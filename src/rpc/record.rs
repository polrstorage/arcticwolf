//! Record marking (RFC 5531 section 11), read with a bound
//!
//! A record is one or more fragments, each after a four-byte header: the
//! top bit says the fragment is the record's last, the other 31 bits how
//! long it is. A header can claim 2 GiB, and a record can be any number
//! of fragments; neither is believed. Each header is checked, before
//! anything is allocated or read for its fragment, against
//! [`MAX_RECORD`] for all the record's fragments together, and a record
//! that would be longer ends the connection: [`RecordError::TooLong`].
//! The basis and nfsd's way are at [`MAX_RECORD`].

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::sync::CancellationToken;

use crate::limits::MAX_RECORD;

/// The shortest record that can be a call: its xid and message type.
/// nfsd closes the connection on a shorter one (net/sunrpc/svcsock.c,
/// `svc_tcp_recvfrom`: `sk_datalen < 8`, `err_nuts`,
/// `svc_xprt_deferred_close`; v6.12 and master 693c2e0).
pub(crate) const MIN_RECORD: usize = 8;

/// Why no record was read. Each closes the connection.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RecordError {
    /// A fragment header claimed more than the record may hold. Its reply
    /// would need the rest of the record read, to find where the next one
    /// starts.
    #[error(
        "RPC record longer than {MAX_RECORD} bytes: a fragment of {fragment} bytes \
         after {so_far}; closing the connection"
    )]
    TooLong { so_far: usize, fragment: usize },
    /// A whole record shorter than [`MIN_RECORD`].
    #[error("RPC record of {0} bytes, too short to be a call; closing the connection")]
    TooShort(usize),
    #[error("reading an RPC record: {0}")]
    Io(#[from] std::io::Error),
}

/// What the wait for the next record came to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// A whole record is in the buffer.
    Record,
    /// The peer closed the connection before the next record began.
    PeerClosed,
    /// `close` was cancelled before a record was whole.
    CloseRequested,
}

/// Reads the next record into `record`, which it empties first.
///
/// `close` is heeded first and until the record is whole: a record not
/// yet whole carries no request the server has executed, so closing then
/// undoes nothing it did, and a record already whole but not yet read is
/// left unread. A request read whole before `close` is the caller's:
/// `rpc::server` executes it, unless the connection is told to close
/// before it has begun to. nfsd closes a connection
/// marked `XPT_CLOSE` as soon as a thread takes it up, whatever it holds
/// of a record (net/sunrpc/svc_xprt.c, `svc_handle_xprt`), and a thread
/// does not take up one busy with a request until that is answered.
pub(crate) async fn read_record<R: AsyncRead + Unpin>(
    reader: &mut R,
    record: &mut BytesMut,
    close: &CancellationToken,
) -> Result<Next, RecordError> {
    record.clear();
    tokio::select! {
        biased;
        () = close.cancelled() => Ok(Next::CloseRequested),
        next = read_whole(reader, record) => next,
    }
}

async fn read_whole<R: AsyncRead + Unpin>(
    reader: &mut R,
    record: &mut BytesMut,
) -> Result<Next, RecordError> {
    let mut header = [0u8; 4];
    let first = reader.read(&mut header).await?;
    if first == 0 {
        return Ok(Next::PeerClosed);
    }
    if let Some(rest) = header.get_mut(first..) {
        reader.read_exact(rest).await?;
    }
    loop {
        let header_word = u32::from_be_bytes(header);
        let last = header_word & 0x8000_0000 != 0;
        let fragment = (header_word & 0x7fff_ffff) as usize;
        let so_far = record.len();
        if fragment > MAX_RECORD - so_far {
            return Err(RecordError::TooLong { so_far, fragment });
        }
        // Room is made once, at a record's first fragment: the fragment's
        // for a record of one, and all a record may take for a record of
        // more. Growing the buffer fragment by fragment doubles it, and
        // for a moment holds the old one beside the new (three records'
        // worth for one sent in two unequal fragments).
        if so_far == 0 {
            record.reserve(if last { fragment } else { MAX_RECORD });
        }
        let mut wanted = fragment;
        while wanted > 0 {
            let read = (&mut *reader).take(wanted as u64).read_buf(record).await?;
            if read == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
            wanted -= read;
        }
        if last {
            if record.len() < MIN_RECORD {
                return Err(RecordError::TooShort(record.len()));
            }
            return Ok(Next::Record);
        }
        reader.read_exact(&mut header).await?;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn header(last: bool, length: u32) -> [u8; 4] {
        (length | if last { 0x8000_0000 } else { 0 }).to_be_bytes()
    }

    /// Reads one record from what `bytes` holds, the writing side closed
    /// after them.
    async fn read_from(bytes: &[u8]) -> (Result<Next, RecordError>, BytesMut) {
        let mut reader = bytes;
        let mut record = BytesMut::new();
        let next = read_record(&mut reader, &mut record, &CancellationToken::new()).await;
        (next, record)
    }

    /// What `read` does, unless it waits past a ceiling only a reader
    /// that does not do it gets to; in paused time, at once.
    async fn within<T>(read: impl std::future::Future<Output = T>) -> T {
        let ceiling = std::time::Duration::from_secs(20);
        tokio::time::timeout(ceiling, read)
            .await
            .expect("done in time")
    }

    #[tokio::test]
    async fn a_record_of_fragments_is_read_whole() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&header(false, 3));
        bytes.extend_from_slice(b"abc");
        bytes.extend_from_slice(&header(false, 0));
        bytes.extend_from_slice(&header(true, 5));
        bytes.extend_from_slice(b"defgh");
        bytes.extend_from_slice(&header(true, 8));
        bytes.extend_from_slice(b"12345678");

        let mut reader = &bytes[..];
        let mut record = BytesMut::from(&b"left over"[..]);
        let close = CancellationToken::new();
        let next = read_record(&mut reader, &mut record, &close).await.unwrap();
        assert_eq!((next, &record[..]), (Next::Record, &b"abcdefgh"[..]));
        let next = read_record(&mut reader, &mut record, &close).await.unwrap();
        assert_eq!((next, &record[..]), (Next::Record, &b"12345678"[..]));
        let next = read_record(&mut reader, &mut record, &close).await.unwrap();
        assert_eq!(next, Next::PeerClosed);
    }

    /// The buffer of a record is given its room once: a record of one
    /// fragment the fragment's, and no more; a record of several all that
    /// a record may take, at its first, so that it is not grown, and
    /// doubled, fragment by fragment.
    #[tokio::test]
    async fn a_record_is_given_its_room_once() {
        let read = |bytes: Vec<u8>| async move {
            let mut reader = &bytes[..];
            let mut record = BytesMut::with_capacity(8192);
            let close = CancellationToken::new();
            let next = read_record(&mut reader, &mut record, &close).await.unwrap();
            assert_eq!(next, Next::Record);
            (record.len(), record.capacity())
        };
        let one = [&header(true, 100_000)[..], &vec![b'x'; 100_000]].concat();
        let (length, room) = read(one).await;
        assert_eq!(length, 100_000);
        assert!((100_000..110_000).contains(&room), "{room}");

        let two = [
            &header(false, 10)[..],
            &[b'x'; 10],
            &header(true, 10),
            &[b'y'; 10],
        ]
        .concat();
        let (length, room) = read(two).await;
        assert_eq!(length, 20);
        assert!((MAX_RECORD..MAX_RECORD + 4096).contains(&room), "{room}");

        // As long as a record may be, in three unequal fragments.
        let parts = [MAX_RECORD - 300_000, 299_000, 1000];
        let mut longest = Vec::new();
        for (number, part) in parts.iter().enumerate() {
            longest.extend_from_slice(&header(number == 2, *part as u32));
            longest.resize(longest.len() + part, b'z');
        }
        let (length, room) = read(longest).await;
        assert_eq!(length, MAX_RECORD);
        assert!((MAX_RECORD..MAX_RECORD + 4096).contains(&room), "{room}");
    }

    /// A record shorter than an xid and a message type ends the
    /// connection, as nfsd has it; one of eight bytes is read.
    #[tokio::test]
    async fn a_record_under_eight_bytes_is_refused() {
        for length in [0u32, 1, 7] {
            let mut bytes = header(true, length).to_vec();
            bytes.resize(bytes.len() + length as usize, b'x');
            let (next, _) = read_from(&bytes).await;
            assert!(
                matches!(next, Err(RecordError::TooShort(got)) if got == length as usize),
                "{length}: {next:?}"
            );
        }
        let mut bytes = header(true, 8).to_vec();
        bytes.extend_from_slice(b"12345678");
        assert_eq!(read_from(&bytes).await.0.unwrap(), Next::Record);
    }

    /// A header that claims 2 GiB ends the connection before anything is
    /// allocated for it.
    #[tokio::test]
    async fn a_fragment_header_claiming_2_gib_is_refused_at_once() {
        let (next, record) = read_from(&header(true, 0x7fff_ffff)).await;

        assert!(
            matches!(
                next,
                Err(RecordError::TooLong {
                    so_far: 0,
                    fragment: 0x7fff_ffff
                })
            ),
            "{next:?}"
        );
        assert!(record.capacity() < 4096, "{}", record.capacity());
    }

    /// The bound is on the record, not on each fragment: small fragments
    /// without end are refused once they would pass it.
    #[tokio::test]
    async fn endless_small_fragments_are_refused_at_the_bound() {
        let fragment = 4096;
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let sender = tokio::spawn(async move {
            let body = vec![0u8; fragment];
            let mut sent = 0usize;
            // Twice the bound and more, if nothing stops it.
            while sent <= 2 * MAX_RECORD {
                let wrote = async {
                    client.write_all(&header(false, fragment as u32)).await?;
                    client.write_all(&body).await
                };
                if wrote.await.is_err() {
                    break;
                }
                sent += fragment;
            }
            sent
        });

        let mut record = BytesMut::new();
        let next = read_record(&mut server, &mut record, &CancellationToken::new()).await;
        drop(server);

        let full = MAX_RECORD / fragment * fragment;
        assert!(
            matches!(next, Err(RecordError::TooLong { so_far, fragment: 4096 }) if so_far == full),
            "{next:?}"
        );
        assert!(record.len() <= MAX_RECORD);
        let sent = sender.await.unwrap();
        assert!(sent <= 2 * MAX_RECORD, "the sender was stopped: {sent}");
    }

    /// A record of exactly the bound is read; one byte more is not.
    #[tokio::test]
    async fn the_bound_is_inclusive() {
        let mut bytes = header(false, 4).to_vec();
        bytes.extend_from_slice(b"abcd");
        bytes.extend_from_slice(&header(true, (MAX_RECORD - 4) as u32));
        bytes.resize(bytes.len() + MAX_RECORD - 4, b'x');
        let (next, record) = read_from(&bytes).await;
        assert_eq!(next.unwrap(), Next::Record);
        assert_eq!(record.len(), MAX_RECORD);

        let mut bytes = header(false, 4).to_vec();
        bytes.extend_from_slice(b"abcd");
        bytes.extend_from_slice(&header(true, (MAX_RECORD - 3) as u32));
        let (next, _) = read_from(&bytes).await;
        assert!(
            matches!(next, Err(RecordError::TooLong { so_far: 4, .. })),
            "{next:?}"
        );
    }

    /// A record cut short, in a header or in a fragment, is an error.
    #[tokio::test]
    async fn a_record_cut_short_is_an_error() {
        let (next, _) = read_from(&[0x80, 0]).await;
        assert!(matches!(next, Err(RecordError::Io(_))), "{next:?}");
        let mut bytes = header(true, 8).to_vec();
        bytes.extend_from_slice(b"abc");
        let (next, _) = read_from(&bytes).await;
        assert!(matches!(next, Err(RecordError::Io(_))), "{next:?}");
        let mut bytes = header(false, 1).to_vec();
        bytes.extend_from_slice(b"a");
        bytes.extend_from_slice(&[0x80]);
        let (next, _) = read_from(&bytes).await;
        assert!(matches!(next, Err(RecordError::Io(_))), "{next:?}");
    }

    /// A header that arrives a byte at a time is still one header.
    #[tokio::test(start_paused = true)]
    async fn a_header_may_arrive_in_pieces() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let close = CancellationToken::new();
        let writer = tokio::spawn(async move {
            for byte in header(true, 8) {
                client.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
            client.write_all(b"12345678").await.unwrap();
            client
        });
        let mut record = BytesMut::new();
        let next = within(read_record(&mut server, &mut record, &close)).await;
        assert_eq!(
            (next.unwrap(), &record[..]),
            (Next::Record, &b"12345678"[..])
        );
        drop(writer.await.unwrap());
    }

    /// A close is heeded before a record begins, while it is incomplete,
    /// and before one that is whole but not yet read.
    #[tokio::test(start_paused = true)]
    async fn close_is_heeded_until_a_record_is_read_whole() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let close = CancellationToken::new();
        let mut record = BytesMut::new();

        // Begun: part of a record is in, then the close.
        client.write_all(&header(true, 8)).await.unwrap();
        client.write_all(b"1234").await.unwrap();
        let reading = {
            let close = close.clone();
            tokio::spawn(async move {
                let mut record = BytesMut::new();
                let next = read_record(&mut server, &mut record, &close).await;
                (next.unwrap(), server)
            })
        };
        tokio::task::yield_now().await;
        close.cancel();
        let (next, _server) = within(reading).await.unwrap();
        assert_eq!(next, Next::CloseRequested);

        // Whole and waiting: still not read once the close is asked.
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&header(true, 8)).await.unwrap();
        client.write_all(b"abcdefgh").await.unwrap();
        let next = within(read_record(&mut server, &mut record, &close)).await;
        assert_eq!(next.unwrap(), Next::CloseRequested);

        // Without a close, the record is read.
        let open = CancellationToken::new();
        let next = within(read_record(&mut server, &mut record, &open)).await;
        assert_eq!(next.unwrap(), Next::Record);
        assert_eq!(&record[..], b"abcdefgh");
    }
}
