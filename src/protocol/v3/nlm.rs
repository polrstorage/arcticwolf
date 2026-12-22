// NLM Protocol Middleware
//
// Wraps the xdrgen-generated types of the Network Lock Manager, version 4
// (xdr/v3/nlm4.x), with the decoders of its arguments and the encoders of
// its replies.
//
// The decoders fail only as `GarbageArgs`, and a reply's encoder does not:
// a lock call that decodes is answered with an NLM status, never with an
// RPC-level error (`crate::nlm` says why), and these types are what
// holds a handler to that.

use bytes::BytesMut;
use xdr_codec::Pack;

use super::rpc::{GarbageArgs, decode, success_header};

// Include xdrgen-generated NLM types
#[allow(
    dead_code,
    non_camel_case_types,
    unused_assignments,
    non_snake_case,
    non_upper_case_globals,
    clippy::all,
    clippy::restriction,
    reason = "xdrgen output"
)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/nlm4_generated.rs"));
}

// Re-export generated types
pub use generated::*;

/// Decoders of NLM arguments and encoders of NLM replies.
pub struct NlmMessage;

impl NlmMessage {
    /// TEST, TEST_MSG and GRANTED, GRANTED_MSG (`nlm4_testargs`).
    pub fn deserialize_testargs(data: &[u8]) -> Result<nlm4_testargs, GarbageArgs> {
        decode(data)
    }

    /// LOCK, LOCK_MSG and NM_LOCK (`nlm4_lockargs`).
    pub fn deserialize_lockargs(data: &[u8]) -> Result<nlm4_lockargs, GarbageArgs> {
        decode(data)
    }

    /// CANCEL and CANCEL_MSG (`nlm4_cancargs`).
    pub fn deserialize_cancargs(data: &[u8]) -> Result<nlm4_cancargs, GarbageArgs> {
        decode(data)
    }

    /// UNLOCK and UNLOCK_MSG (`nlm4_unlockargs`).
    pub fn deserialize_unlockargs(data: &[u8]) -> Result<nlm4_unlockargs, GarbageArgs> {
        decode(data)
    }

    /// SHARE and UNSHARE (`nlm4_shareargs`).
    pub fn deserialize_shareargs(data: &[u8]) -> Result<nlm4_shareargs, GarbageArgs> {
        decode(data)
    }

    /// FREE_ALL (`nlm4_notify`).
    pub fn deserialize_notify(data: &[u8]) -> Result<nlm4_notify, GarbageArgs> {
        decode(data)
    }

    /// TEST_RES (`nlm4_testres`).
    pub fn deserialize_testres(data: &[u8]) -> Result<nlm4_testres, GarbageArgs> {
        decode(data)
    }

    /// LOCK_RES, CANCEL_RES, UNLOCK_RES and GRANTED_RES (`nlm4_res`).
    pub fn deserialize_res(data: &[u8]) -> Result<nlm4_res, GarbageArgs> {
        decode(data)
    }

    /// GRANTED's arguments, for the server's own call to a client
    /// (`crate::nlm::grant`): the one encoder here that can fail, on a
    /// string past its bound.
    pub fn serialize_testargs(args: &nlm4_testargs) -> anyhow::Result<Vec<u8>> {
        let mut wire = Vec::new();
        args.pack(&mut wire)?;
        Ok(wire)
    }

    /// The accepted reply to `xid` carrying `nlm4_res`: the call's
    /// `cookie`, sent back as it came (RFC 1813 section 6.1.4: the cookie
    /// "is used to match replies to requests"), and `stat`.
    pub fn reply_res(xid: u32, cookie: &netobj, stat: nlm4_stats) -> BytesMut {
        let mut reply = Words(success_header(xid));
        reply.opaque(&cookie.0);
        reply.status(stat);
        reply.0
    }

    /// The accepted reply to `xid` carrying `nlm4_testres`: the cookie,
    /// the status, and for NLM4_DENIED the holder of the lock in the way.
    pub fn reply_testres(xid: u32, cookie: &netobj, test_stat: &nlm4_testrply) -> BytesMut {
        let mut reply = Words(success_header(xid));
        reply.opaque(&cookie.0);
        match test_stat {
            nlm4_testrply::NLM4_DENIED(holder) => {
                reply.status(nlm4_stats::NLM4_DENIED);
                reply.word(u32::from(holder.exclusive));
                reply.word(holder.svid as u32);
                reply.opaque(&holder.oh.0);
                reply.hyper(holder.l_offset);
                reply.hyper(holder.l_len);
            }
            other => reply.status(testrply_status(other)),
        }
        reply.0
    }

    /// The accepted reply to `xid` carrying `nlm4_shareres`.
    pub fn reply_shareres(xid: u32, cookie: &netobj, stat: nlm4_stats, sequence: i32) -> BytesMut {
        let mut reply = Words(success_header(xid));
        reply.opaque(&cookie.0);
        reply.status(stat);
        reply.word(sequence as u32);
        reply.0
    }

    /// The accepted reply to `xid` of a procedure whose result is `void`.
    pub fn reply_void(xid: u32) -> BytesMut {
        success_header(xid)
    }
}

/// The status of an `nlm4_testrply` arm.
fn testrply_status(test_stat: &nlm4_testrply) -> nlm4_stats {
    match test_stat {
        nlm4_testrply::NLM4_DENIED(_) => nlm4_stats::NLM4_DENIED,
        nlm4_testrply::NLM4_GRANTED => nlm4_stats::NLM4_GRANTED,
        nlm4_testrply::NLM4_DENIED_NOLOCKS => nlm4_stats::NLM4_DENIED_NOLOCKS,
        nlm4_testrply::NLM4_BLOCKED => nlm4_stats::NLM4_BLOCKED,
        nlm4_testrply::NLM4_DENIED_GRACE_PERIOD => nlm4_stats::NLM4_DENIED_GRACE_PERIOD,
        nlm4_testrply::NLM4_DEADLCK => nlm4_stats::NLM4_DEADLCK,
        nlm4_testrply::NLM4_ROFS => nlm4_stats::NLM4_ROFS,
        nlm4_testrply::NLM4_STALE_FH => nlm4_stats::NLM4_STALE_FH,
        nlm4_testrply::NLM4_FBIG => nlm4_stats::NLM4_FBIG,
        nlm4_testrply::NLM4_FAILED => nlm4_stats::NLM4_FAILED,
    }
}

/// A reply being written, a word at a time, by rules that cannot fail
/// (RFC 4506): a word big-endian, a hyper as two, an opaque as its
/// length, its bytes and zeros to a whole word.
///
/// An opaque is written whatever its length. Every one written here is
/// a cookie the call brought, which the decoder held to MAXNETOBJ_SZ, or
/// a holder's `oh` the server's own lock table gives.
struct Words(BytesMut);

impl Words {
    fn word(&mut self, word: u32) {
        self.0.extend_from_slice(&word.to_be_bytes());
    }

    fn hyper(&mut self, hyper: u64) {
        self.0.extend_from_slice(&hyper.to_be_bytes());
    }

    fn status(&mut self, stat: nlm4_stats) {
        self.word(stat as u32);
    }

    fn opaque(&mut self, bytes: &[u8]) {
        self.word(bytes.len() as u32);
        self.0.extend_from_slice(bytes);
        self.0.resize(
            self.0.len() + bytes.len().next_multiple_of(4) - bytes.len(),
            0,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::v3::rpc::RpcMessage;

    /// What the generated encoder makes of `value`, after the header.
    fn encoded<T: Pack<Vec<u8>>>(xid: u32, value: &T) -> BytesMut {
        let mut body = Vec::new();
        value.pack(&mut body).unwrap();
        RpcMessage::create_success_reply_with_data(xid, BytesMut::from(&body[..])).unwrap()
    }

    /// Cookies of every length modulo four, the empty one among them, and
    /// one at the most the decoder takes.
    fn cookies() -> Vec<netobj> {
        [0, 1, 2, 3, 4, 5, 32, MAXNETOBJ_SZ as usize]
            .into_iter()
            .map(|n| netobj((0..n).map(|b| b as u8 ^ 0x5a).collect()))
            .collect()
    }

    const EVERY_STATUS: [nlm4_stats; 10] = [
        nlm4_stats::NLM4_GRANTED,
        nlm4_stats::NLM4_DENIED,
        nlm4_stats::NLM4_DENIED_NOLOCKS,
        nlm4_stats::NLM4_BLOCKED,
        nlm4_stats::NLM4_DENIED_GRACE_PERIOD,
        nlm4_stats::NLM4_DEADLCK,
        nlm4_stats::NLM4_ROFS,
        nlm4_stats::NLM4_STALE_FH,
        nlm4_stats::NLM4_FBIG,
        nlm4_stats::NLM4_FAILED,
    ];

    /// `nlm4_res` and `nlm4_shareres` written by hand are what the
    /// generated encoder writes, for every status and cookie.
    #[test]
    fn res_and_shareres_are_the_encoded_ones() {
        for cookie in cookies() {
            for stat in EVERY_STATUS {
                let res = nlm4_res {
                    cookie: cookie.clone(),
                    stat: nlm4_stat { stat },
                };
                let what = format!("{stat:?}, cookie of {}", cookie.0.len());
                assert_eq!(
                    NlmMessage::reply_res(7, &cookie, stat),
                    encoded(7, &res),
                    "{what}"
                );
                for sequence in [0, -1, i32::MAX] {
                    let shareres = nlm4_shareres {
                        cookie: cookie.clone(),
                        stat,
                        sequence,
                    };
                    let reply = NlmMessage::reply_shareres(8, &cookie, stat, sequence);
                    assert_eq!(reply, encoded(8, &shareres), "{what}, {sequence}");
                }
            }
        }
    }

    /// `nlm4_testres` written by hand is what the generated encoder
    /// writes, for every arm, the holder's fields at their extremes.
    #[test]
    fn testres_is_the_encoded_one() {
        let holder = |exclusive, svid, oh: &[u8], l_offset, l_len| nlm4_holder {
            exclusive,
            svid,
            oh: netobj(oh.to_vec()),
            l_offset,
            l_len,
        };
        let mut arms = vec![
            nlm4_testrply::NLM4_GRANTED,
            nlm4_testrply::NLM4_DENIED_NOLOCKS,
            nlm4_testrply::NLM4_BLOCKED,
            nlm4_testrply::NLM4_DENIED_GRACE_PERIOD,
            nlm4_testrply::NLM4_DEADLCK,
            nlm4_testrply::NLM4_ROFS,
            nlm4_testrply::NLM4_STALE_FH,
            nlm4_testrply::NLM4_FBIG,
            nlm4_testrply::NLM4_FAILED,
            nlm4_testrply::NLM4_DENIED(holder(true, 3, b"3@client", 10, 100)),
            nlm4_testrply::NLM4_DENIED(holder(false, -1, b"", u64::MAX, 0)),
            nlm4_testrply::NLM4_DENIED(holder(true, i32::MIN, b"abcde", 0, u64::MAX)),
        ];
        arms.dedup();
        for cookie in cookies() {
            for test_stat in &arms {
                let testres = nlm4_testres {
                    cookie: cookie.clone(),
                    test_stat: test_stat.clone(),
                };
                assert_eq!(
                    NlmMessage::reply_testres(9, &cookie, test_stat),
                    encoded(9, &testres),
                    "{test_stat:?}, cookie of {}",
                    cookie.0.len()
                );
            }
        }
    }

    /// A void reply is the header and nothing after it.
    #[test]
    fn a_void_reply_is_its_header() {
        let reply = NlmMessage::reply_void(10);
        let header = RpcMessage::serialize_reply(&RpcMessage::create_null_reply(10)).unwrap();
        assert_eq!(reply, header);
    }

    /// Arguments written by hand, word by word, in the order RFC 1813
    /// Appendix II section 6.1.4 (and XNFS chapter 14) gives the fields,
    /// not by the generated encoder: a swapped field, a reordered struct
    /// or a renumbered enum in xdr/v3/nlm4.x decodes them wrong, or not
    /// at all.
    struct Wire(Vec<u8>);

    impl Wire {
        fn new() -> Self {
            Self(Vec::new())
        }
        fn word(mut self, word: u32) -> Self {
            self.0.extend_from_slice(&word.to_be_bytes());
            self
        }
        fn hyper(self, hyper: u64) -> Self {
            self.word((hyper >> 32) as u32).word(hyper as u32)
        }
        /// An opaque or a string: its length, its bytes, zeros to a word.
        fn opaque(mut self, bytes: &[u8]) -> Self {
            self = self.word(bytes.len() as u32);
            self.0.extend_from_slice(bytes);
            while self.0.len() % 4 != 0 {
                self.0.push(0);
            }
            self
        }
        /// An `nlm4_lock`: caller_name, fh, oh, svid, l_offset, l_len.
        fn lock(self) -> Self {
            self.opaque(b"client-a")
                .opaque(b"FH-of-thirty-bytes-0123456789a")
                .opaque(b"7@client-a")
                .word(7)
                .hyper(0x0000_0001_0000_0010)
                .hyper(0x0000_0002_0000_0020)
        }
    }

    fn assert_lock(lock: &nlm4_lock) {
        assert_eq!(lock.caller_name.0, b"client-a");
        assert_eq!(lock.fh.0, b"FH-of-thirty-bytes-0123456789a");
        assert_eq!(lock.oh.0, b"7@client-a");
        assert_eq!(lock.svid, 7);
        assert_eq!(lock.l_offset, 0x0000_0001_0000_0010);
        assert_eq!(lock.l_len, 0x0000_0002_0000_0020);
    }

    const COOKIE: &[u8] = &[0xc0, 0x0c, 0x1e];

    /// `nlm4_testargs`: cookie, exclusive, alock.
    #[test]
    fn testargs_are_decoded_field_by_field() {
        let wire = Wire::new().opaque(COOKIE).word(1).lock();
        let args = NlmMessage::deserialize_testargs(&wire.0).unwrap();
        assert_eq!(args.cookie.0, COOKIE);
        assert!(args.exclusive);
        assert_lock(&args.alock);
    }

    /// `nlm4_lockargs`: cookie, block, exclusive, alock, reclaim, state.
    #[test]
    fn lockargs_are_decoded_field_by_field() {
        let wire = Wire::new()
            .opaque(COOKIE)
            .word(1)
            .word(0)
            .lock()
            .word(1)
            .word(3);
        let args = NlmMessage::deserialize_lockargs(&wire.0).unwrap();
        assert_eq!(args.cookie.0, COOKIE);
        assert!(args.block);
        assert!(!args.exclusive);
        assert_lock(&args.alock);
        assert!(args.reclaim);
        assert_eq!(args.state, 3);
    }

    /// `nlm4_cancargs`: cookie, block, exclusive, alock.
    #[test]
    fn cancargs_are_decoded_field_by_field() {
        let wire = Wire::new().opaque(COOKIE).word(0).word(1).lock();
        let args = NlmMessage::deserialize_cancargs(&wire.0).unwrap();
        assert_eq!(args.cookie.0, COOKIE);
        assert!(!args.block);
        assert!(args.exclusive);
        assert_lock(&args.alock);
    }

    /// `nlm4_unlockargs`: cookie, alock.
    #[test]
    fn unlockargs_are_decoded_field_by_field() {
        let wire = Wire::new().opaque(COOKIE).lock();
        let args = NlmMessage::deserialize_unlockargs(&wire.0).unwrap();
        assert_eq!(args.cookie.0, COOKIE);
        assert_lock(&args.alock);
    }

    /// `nlm4_shareargs`: cookie, share (caller_name, fh, oh, mode,
    /// access), reclaim; `fsh4_mode` fsm_DN 0, fsm_DR 1, fsm_DW 2,
    /// fsm_DRW 3 and `fsh4_access` fsa_NONE 0, fsa_R 1, fsa_W 2, fsa_RW 3.
    #[test]
    fn shareargs_are_decoded_field_by_field() {
        let modes = [
            (0, fsh4_mode::fsm_DN),
            (1, fsh4_mode::fsm_DR),
            (2, fsh4_mode::fsm_DW),
            (3, fsh4_mode::fsm_DRW),
        ];
        let accesses = [
            (0, fsh4_access::fsa_NONE),
            (1, fsh4_access::fsa_R),
            (2, fsh4_access::fsa_W),
            (3, fsh4_access::fsa_RW),
        ];
        for ((mode_number, mode), (access_number, access)) in modes.into_iter().zip(accesses) {
            let wire = Wire::new()
                .opaque(COOKIE)
                .opaque(b"pc")
                .opaque(b"a-file-handle")
                .opaque(b"pc-owner")
                .word(mode_number)
                .word((access_number + 1) % 4)
                .word(1);
            let args = NlmMessage::deserialize_shareargs(&wire.0).unwrap();
            assert_eq!(args.cookie.0, COOKIE);
            assert_eq!(args.share.caller_name.0, b"pc");
            assert_eq!(args.share.fh.0, b"a-file-handle");
            assert_eq!(args.share.oh.0, b"pc-owner");
            assert_eq!(args.share.mode, mode, "mode {mode_number}");
            let expected = accesses[(access_number as usize + 1) % 4].1;
            assert_eq!(args.share.access, expected, "access after {access:?}");
            assert!(args.reclaim);
        }
        let mode_past = Wire::new()
            .opaque(COOKIE)
            .opaque(b"pc")
            .opaque(b"fh")
            .opaque(b"oh")
            .word(4)
            .word(0)
            .word(0);
        assert!(NlmMessage::deserialize_shareargs(&mode_past.0).is_err());
    }

    /// `nlm4_notify`: name, then state.
    #[test]
    fn notify_is_decoded_field_by_field() {
        let wire = Wire::new().opaque(b"restarted-host").word(5);
        let notify = NlmMessage::deserialize_notify(&wire.0).unwrap();
        assert_eq!(notify.name, b"restarted-host");
        assert_eq!(notify.state, 5);
    }

    /// `nlm4_testres`: cookie, then the status, and for NLM4_DENIED (1)
    /// the holder (exclusive, svid, oh, l_offset, l_len); `nlm4_res`:
    /// cookie, status.
    #[test]
    fn testres_and_res_are_decoded_field_by_field() {
        let denied = Wire::new()
            .opaque(COOKIE)
            .word(1)
            .word(1)
            .word(9)
            .opaque(b"9@b")
            .hyper(3)
            .hyper(4);
        let testres = NlmMessage::deserialize_testres(&denied.0).unwrap();
        assert_eq!(testres.cookie.0, COOKIE);
        let nlm4_testrply::NLM4_DENIED(holder) = testres.test_stat else {
            panic!("not DENIED: {:?}", testres.test_stat);
        };
        assert!(holder.exclusive);
        assert_eq!(holder.svid, 9);
        assert_eq!(holder.oh.0, b"9@b");
        assert_eq!((holder.l_offset, holder.l_len), (3, 4));
        let nolocks = Wire::new().opaque(COOKIE).word(2);
        let testres = NlmMessage::deserialize_testres(&nolocks.0).unwrap();
        assert_eq!(testres.test_stat, nlm4_testrply::NLM4_DENIED_NOLOCKS);
        let res = NlmMessage::deserialize_res(&nolocks.0).unwrap();
        assert_eq!(res.cookie.0, COOKIE);
        assert_eq!(res.stat.stat, nlm4_stats::NLM4_DENIED_NOLOCKS);
        let past = Wire::new().opaque(COOKIE).word(10);
        assert!(NlmMessage::deserialize_res(&past.0).is_err());
    }

    /// The maxima of the XNFS (chapter 10): a netobj (cookie, fh, oh) and
    /// a host name of 1024 bytes decode, of 1025 do not; nlm4_notify's
    /// name, LM_MAXNAMELEN, takes 1025 and not 1026. A refusal is
    /// GARBAGE_ARGS.
    #[test]
    fn the_maxima_are_the_xnfss() {
        let (most, past) = (vec![b'x'; 1024], vec![b'x'; 1025]);
        let unlock = |cookie: &[u8], name: &[u8], fh: &[u8], oh: &[u8]| {
            let wire = Wire::new()
                .opaque(cookie)
                .opaque(name)
                .opaque(fh)
                .opaque(oh)
                .word(1)
                .hyper(0)
                .hyper(0);
            NlmMessage::deserialize_unlockargs(&wire.0)
        };
        assert!(unlock(&most, &most, &most, &most).is_ok());
        for (what, result) in [
            ("cookie", unlock(&past, b"h", b"f", b"o")),
            ("caller_name", unlock(b"c", &past, b"f", b"o")),
            ("fh", unlock(b"c", b"h", &past, b"o")),
            ("oh", unlock(b"c", b"h", b"f", &past)),
        ] {
            assert!(result.is_err(), "{what} of 1025 bytes");
        }
        let notify =
            |name: &[u8]| NlmMessage::deserialize_notify(&Wire::new().opaque(name).word(1).0);
        assert!(notify(&past).is_ok());
        assert!(notify(&[b'x'; 1026]).is_err());
    }

    /// Each status is its RFC number, the TEST arms' included.
    #[test]
    fn each_status_is_its_number() {
        for (number, stat) in EVERY_STATUS.into_iter().enumerate() {
            assert_eq!(stat as usize, number, "{stat:?}");
        }
        assert_eq!(
            testrply_status(&nlm4_testrply::NLM4_FAILED),
            nlm4_stats::NLM4_FAILED
        );
    }
}
