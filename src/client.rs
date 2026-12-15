//! Read-only NFSv3 client over TCP with separate MOUNT and NFS endpoints.
use std::{future::Future, pin::Pin, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("RPC deadline")]
    Deadline,
    #[error("invalid RPC/XDR: {0}")]
    Wire(&'static str),
    #[error("RPC accept status {0}")]
    Accepted(u32),
    #[error("RPC reject status {0}")]
    Denied(u32),
    #[error("MOUNT status {0}")]
    Mount(u32),
    #[error("NFS status {0}")]
    Nfs(u32),
}

fn words(out: &mut Vec<u8>, values: &[u32]) {
    for value in values {
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn opaque(out: &mut Vec<u8>, value: &[u8]) {
    words(out, &[value.len() as u32]);
    out.extend_from_slice(value);
    out.resize(out.len().next_multiple_of(4), 0);
}

struct Xdr<'a>(&'a [u8]);

impl<'a> Xdr<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Error::Wire("truncated"))?;
        self.0 = tail;
        Ok(head)
    }

    fn word(&mut self) -> Result<u32, Error> {
        let mut word = [0; 4];
        word.copy_from_slice(self.take(4)?);
        Ok(u32::from_be_bytes(word))
    }

    fn opaque(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let len = self.word()? as usize;
        if len > max {
            return Err(Error::Wire("opaque length"));
        }
        let data = self.take(len)?;
        self.take((4 - len % 4) % 4)?;
        Ok(data)
    }

    fn boolean(&mut self) -> Result<bool, Error> {
        match self.word()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Wire("boolean")),
        }
    }

    fn attrs(&mut self) -> Result<(), Error> {
        if self.boolean()? {
            self.take(84)?; // RFC 1813 fattr3
        }
        Ok(())
    }

    fn end(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Wire("trailing bytes"))
        }
    }
}

fn call(identity: &Identity, xid: u32, program: u32, procedure: u32, args: &[u8]) -> Vec<u8> {
    let mut cred = Vec::new();
    words(&mut cred, &[0]);
    opaque(&mut cred, b"client");
    words(
        &mut cred,
        &[identity.uid, identity.gid, identity.groups.len() as u32],
    );
    words(&mut cred, &identity.groups);
    let mut body = Vec::new();
    words(&mut body, &[xid, 0, 2, program, 3, procedure, 1]);
    opaque(&mut body, &cred);
    words(&mut body, &[0, 0]); // AUTH_NONE verifier
    body.extend_from_slice(args);
    let mut record = Vec::new();
    words(&mut record, &[0x8000_0000 | body.len() as u32]);
    record.extend(body);
    record
}

async fn read_reply<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    loop {
        let mark = stream.read_u32().await?;
        let len = (mark & 0x7fff_ffff) as usize;
        if len > crate::limits::MAX_RECORD - body.len() {
            return Err(Error::Wire("record too large"));
        }
        let start = body.len();
        body.resize(start + len, 0);
        stream.read_exact(body.split_at_mut(start).1).await?;
        if mark & 0x8000_0000 != 0 {
            return Ok(body);
        }
    }
}

fn reply_body(record: &[u8], xid: u32) -> Result<Xdr<'_>, Error> {
    let mut x = Xdr(record);
    if x.word()? != xid || x.word()? != 1 {
        return Err(Error::Wire("XID or message type"));
    }
    match x.word()? {
        0 => {
            x.word()?; // verifier flavor
            x.opaque(400)?;
            match x.word()? {
                0 => Ok(x),
                status => Err(Error::Accepted(status)),
            }
        }
        1 => Err(Error::Denied(x.word()?)),
        _ => Err(Error::Wire("reply status")),
    }
}

type Connect<S> = fn(&str) -> Pin<Box<dyn Future<Output = std::io::Result<S>> + Send + '_>>;

struct Endpoint<S> {
    connect: Connect<S>,
    address: String,
    program: u32,
    stream: Option<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Endpoint<S> {
    fn new(address: &str, program: u32, connect: Connect<S>) -> Self {
        Self {
            connect,
            address: address.into(),
            program,
            stream: None,
        }
    }

    async fn rpc(
        &mut self,
        identity: &Identity,
        xid: u32,
        procedure: u32,
        args: &[u8],
        deadline: Duration,
    ) -> Result<Vec<u8>, Error> {
        // Taking the stream also discards it if the future is cancelled.
        tokio::time::timeout(deadline, async {
            let mut stream = match self.stream.take() {
                Some(stream) => stream,
                None => (self.connect)(&self.address).await?,
            };
            stream
                .write_all(&call(identity, xid, self.program, procedure, args))
                .await?;
            let reply = read_reply(&mut stream).await?;
            let body = reply_body(&reply, xid)?.0.to_vec();
            self.stream = Some(stream);
            Ok(body)
        })
        .await
        .map_err(|_| Error::Deadline)?
    }
}

pub struct Client<S = tokio::net::TcpStream> {
    identity: Identity,
    mount: Endpoint<S>,
    nfs: Endpoint<S>,
    xid: u32,
    deadline: Duration,
}

struct Identity {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
}

impl Client {
    /// Configure TCP endpoints and authenticate using the effective user and groups.
    pub fn new(mount: &str, nfs: &str, deadline: Duration) -> std::io::Result<Self> {
        use nix::unistd::{getegid, geteuid, getgroups};
        let identity = Identity {
            uid: geteuid().as_raw(),
            gid: getegid().as_raw(),
            groups: getgroups()?
                .into_iter()
                .map(|g| g.as_raw())
                .take(16)
                .collect(),
        };
        Ok(Self::with_connector(
            mount,
            nfs,
            deadline,
            identity,
            |addr| Box::pin(tokio::net::TcpStream::connect(addr)),
        ))
    }
}

#[cfg(test)]
impl Client<turmoil::net::TcpStream> {
    pub(crate) fn simulated(mount: &str, nfs: &str, deadline: Duration) -> Self {
        Self::with_connector(
            mount,
            nfs,
            deadline,
            Identity {
                uid: 1234,
                gid: 1234,
                groups: vec![],
            },
            |addr| Box::pin(turmoil::net::TcpStream::connect(addr)),
        )
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    fn with_connector(
        mount: &str,
        nfs: &str,
        deadline: Duration,
        identity: Identity,
        connect: Connect<S>,
    ) -> Self {
        Self {
            identity,
            mount: Endpoint::new(mount, 100005, connect),
            nfs: Endpoint::new(nfs, 100003, connect),
            xid: 0,
            deadline,
        }
    }

    pub async fn mount(&mut self, path: &str) -> Result<Vec<u8>, Error> {
        let mut args = Vec::new();
        if path.len() > 1024 {
            return Err(Error::Wire("export path too long"));
        }
        opaque(&mut args, path.as_bytes());
        self.xid = self.xid.wrapping_add(1);
        let reply = self
            .mount
            .rpc(&self.identity, self.xid, 1, &args, self.deadline)
            .await?;
        let mut x = Xdr(&reply);
        let status = x.word()?;
        if status != 0 {
            return Err(Error::Mount(status));
        }
        let handle = x.opaque(64)?.to_vec();
        let mut sys = false;
        for _ in 0..x.word()? {
            sys |= x.word()? == 1;
        }
        x.end()?;
        if !sys {
            return Err(Error::Wire("AUTH_SYS not advertised"));
        }
        Ok(handle)
    }

    pub async fn lookup(&mut self, dir: &[u8], name: &str) -> Result<Vec<u8>, Error> {
        let mut args = Vec::new();
        if dir.len() > 64 || name.len() > 255 {
            return Err(Error::Wire("invalid LOOKUP arguments"));
        }
        opaque(&mut args, dir);
        opaque(&mut args, name.as_bytes());
        self.xid = self.xid.wrapping_add(1);
        let reply = self
            .nfs
            .rpc(&self.identity, self.xid, 3, &args, self.deadline)
            .await?;
        let mut x = Xdr(&reply);
        let status = x.word()?;
        if status != 0 {
            x.attrs()?;
            x.end()?;
            return Err(Error::Nfs(status));
        }
        let handle = x.opaque(64)?.to_vec();
        x.attrs()?;
        x.attrs()?;
        x.end()?;
        Ok(handle)
    }

    pub async fn read(
        &mut self,
        file: &[u8],
        offset: u64,
        count: u32,
    ) -> Result<(Vec<u8>, bool), Error> {
        let mut args = Vec::new();
        if file.len() > 64 {
            return Err(Error::Wire("file handle too long"));
        }
        opaque(&mut args, file);
        args.extend_from_slice(&offset.to_be_bytes());
        words(&mut args, &[count]);
        self.xid = self.xid.wrapping_add(1);
        let reply = self
            .nfs
            .rpc(&self.identity, self.xid, 6, &args, self.deadline)
            .await?;
        let mut x = Xdr(&reply);
        let status = x.word()?;
        x.attrs()?;
        if status != 0 {
            x.end()?;
            return Err(Error::Nfs(status));
        }
        let returned = x.word()?;
        let eof = x.boolean()?;
        let data = x.opaque(count as usize)?.to_vec();
        x.end()?;
        if returned as usize != data.len() || (returned == 0 && !eof) {
            return Err(Error::Wire("invalid READ count"));
        }
        Ok((data, eof))
    }
    /// Copy consecutive READ replies to the writer until the server reports EOF.
    pub async fn copy_to<W: AsyncWrite + Unpin>(
        &mut self,
        file: &[u8],
        output: &mut W,
    ) -> Result<(), Error> {
        let mut offset: u64 = 0;
        loop {
            let (data, eof) = self.read(file, offset, 4096).await?;
            output.write_all(&data).await?;
            if eof {
                return Ok(());
            }
            offset = offset
                .checked_add(data.len() as u64)
                .ok_or(Error::Wire("READ offset overflow"))?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    #[tokio::test]
    async fn independent_record_fixture() {
        // Two fragments, split inside the XID; followed by a second record.
        let wire = [
            0, 0, 0, 3, 0, 0, 0, 128, 0, 0, 21, 42, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 128, 0, 0, 4, 1, 2, 3, 4,
        ];
        let mut stream = &wire[..];
        let reply = read_reply(&mut stream).await.unwrap();
        assert!(reply_body(&reply, 42).unwrap().0.is_empty());
        assert!(matches!(reply_body(&reply, 43), Err(Error::Wire(_))));
        assert_eq!(read_reply(&mut stream).await.unwrap(), [1, 2, 3, 4]);
        assert!(matches!(
            read_reply(&mut &b"\x80\x00\x00\x04abc"[..]).await,
            Err(Error::Io(_))
        ));
        assert!(matches!(
            read_reply(&mut &b"\xff\xff\xff\xff"[..]).await,
            Err(Error::Wire(_))
        ));
    }

    #[tokio::test]
    async fn short_read_advances_by_returned_count_on_the_same_tcp_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            for (xid, offset, data, eof) in [(1u32, 0u64, b"ab".as_slice(), 0), (2, 2, b"c", 1)] {
                let request = read_reply(&mut stream).await.unwrap();
                assert_eq!(&request[..4], &xid.to_be_bytes());
                let mut args = Xdr(&request[request.len() - 20..]);
                assert_eq!(args.opaque(64).unwrap(), b"FH");
                assert_eq!(args.take(8).unwrap(), &offset.to_be_bytes());
                assert_eq!(args.word().unwrap(), 4096);
                let mut reply = Vec::new();
                words(
                    &mut reply,
                    &[xid, 1, 0, 0, 0, 0, 0, 0, data.len() as u32, eof],
                );
                opaque(&mut reply, data);
                stream
                    .write_u32(0x8000_0000 | reply.len() as u32)
                    .await
                    .unwrap();
                stream.write_all(&reply).await.unwrap();
            }
        };
        let reader = async {
            let mut client = Client::new(&addr, &addr, Duration::from_secs(5)).unwrap();
            let mut bytes = Vec::new();
            client.copy_to(b"FH", &mut bytes).await.unwrap();
            assert_eq!(bytes, b"abc");
        };
        tokio::join!(server, reader);
    }

    #[test]
    fn rpc_status_fixtures() {
        let accepted = [
            0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3,
        ];
        let denied = [0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1];
        assert!(matches!(reply_body(&accepted, 7), Err(Error::Accepted(3))));
        assert!(matches!(reply_body(&denied, 7), Err(Error::Denied(1))));
    }

    #[test]
    fn call_fixture() {
        // XID, CALL, RPC v2, MOUNT v3 MNT, AUTH_SYS with a
        // six-byte machine name, uid/gid 1234, no groups.
        let expected = [
            0x8000_004cu32,
            7,
            0,
            2,
            100005,
            3,
            1,
            1,
            28,
            0,
            6,
            0x636c6965,
            0x6e740000,
            1234,
            1234,
            0,
            0,
            0,
            4,
            0x2f616263,
        ]
        .map(u32::to_be_bytes)
        .concat();
        let args = b"\x00\x00\x00\x04/abc";
        assert_eq!(
            call(
                &Identity {
                    uid: 1234,
                    gid: 1234,
                    groups: vec![]
                },
                7,
                100005,
                1,
                args
            ),
            expected
        );
    }

    #[test]
    fn rpc_deadline_discards_connection() -> turmoil::Result {
        let ready = Arc::new(tokio::sync::Notify::new());
        let received = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut sim = turmoil::Builder::new()
            .rng_seed(82)
            .simulation_duration(Duration::from_secs(10))
            .build();
        sim.host("silent", || {
            let ready = ready.clone();
            let received = received.clone();
            async move {
                let listener = turmoil::net::TcpListener::bind("0.0.0.0:2049").await?;
                ready.notify_one();
                let (mut stream, _) = listener.accept().await?;
                read_reply(&mut stream).await?;
                received.store(true, std::sync::atomic::Ordering::SeqCst);
                std::future::pending::<()>().await;
                Ok(())
            }
        });
        let ready = ready.clone();
        let received = received.clone();
        sim.client("client", async move {
            ready.notified().await;
            let mut client = Client::simulated("unused", "silent:2049", Duration::from_secs(1));
            let result = client
                .nfs
                .rpc(&client.identity, 1, 0, &[], client.deadline)
                .await;
            assert!(matches!(result, Err(Error::Deadline)));
            assert!(received.load(std::sync::atomic::Ordering::SeqCst));
            assert!(client.nfs.stream.is_none());
            Ok(())
        });
        sim.run()
    }
}
