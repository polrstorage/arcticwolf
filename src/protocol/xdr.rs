//! The reads the generated decoder makes of an opaque or string field,
//! failing when the input ends before the field does.
//!
//! xdrgen's code calls three functions of xdr-codec (0.4.4) to read the
//! bytes of a field, and each misreads input that ends early:
//!
//! - `unpack_opaque_array` (fixed-length opaque: a cookie verifier, a
//!   create verifier) loops for as long as a read gives no byte, so a
//!   request cut before such a field holds its thread for ever;
//! - `unpack_opaque_flex` and `unpack_string` (variable-length opaque and
//!   string: a handle, a name, a symlink's target) read what is there of
//!   the length claimed (`take(n).read_to_end`), so a field cut short is
//!   decoded as a shorter one.
//!
//! build.rs rewrites every call the generated code makes to those three
//! into a call to the function of the same name and signature here, and
//! fails the build if the generated code calls any other function of
//! xdr-codec that reads a field's bytes. These fail, as nfsd's
//! `svcxdr_decode_*` helpers do (fs/nfsd/nfs3xdr.c), when the bytes a
//! field claims, its padding included, are not all there (RFC 4506
//! sections 4.9 to 4.11). Every other read the generated code makes is
//! of a whole word or two (`Unpack` for the integers, `read_exact`
//! underneath), which fails at the end of input already.

use std::io::{self, Read};

use xdr_codec::{Error, Result, Unpack};

/// The most [`unpack_opaque_flex`] makes room for before any byte of a
/// field is read.
const FIRST_READ: usize = 64;

/// The bytes of padding that follow `length` bytes of a field, to a
/// whole number of 4-byte words.
fn padding(length: usize) -> usize {
    (4 - length % 4) % 4
}

/// Reads and drops `count` bytes, or fails if fewer are left.
fn skip<In: Read>(input: &mut In, count: usize) -> Result<()> {
    let skipped = io::copy(&mut input.by_ref().take(count as u64), &mut io::sink())?;
    if skipped < count as u64 {
        return Err(ended(count, skipped).into());
    }
    Ok(())
}

/// The error for a field of `wanted` bytes of which `got` were there.
fn ended(wanted: usize, got: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        format!("a field of {wanted} bytes ends after {got}"),
    )
}

/// A fixed-length opaque of `bytesz` bytes and its padding, into `bytes`
/// (as many as it holds; any more of it are zeroed); the bytes read.
/// What `xdr_codec::unpack_opaque_array` does, except at the end of
/// input, where it fails instead of waiting for a byte.
pub fn unpack_opaque_array<In: Read>(
    input: &mut In,
    bytes: &mut [u8],
    bytesz: usize,
) -> Result<usize> {
    let kept = bytesz.min(bytes.len());
    let (into, rest) = bytes.split_at_mut(kept);
    input.read_exact(into)?;
    rest.fill(0);
    let wire = bytesz + padding(bytesz);
    skip(input, wire - kept)?;
    Ok(wire)
}

/// A variable-length opaque of at most `maxsz` bytes, and its padding;
/// with the bytes read. What `xdr_codec::unpack_opaque_flex` does,
/// except that a field the input does not hold whole fails instead of
/// being read short.
///
/// The bytes are read into a buffer that grows as they arrive, from
/// [`FIRST_READ`] bytes and then by as many as it holds, up to the
/// field's length and never past it: a field sent whole costs its length
/// (`read_to_end` took up to twice it: 2 MiB for a name of 1 MiB), and one
/// that claims more than is sent costs at most twice what is sent, or
/// [`FIRST_READ`] bytes. The length a field claims is never reserved
/// before its bytes are there.
pub fn unpack_opaque_flex<In: Read>(
    input: &mut In,
    maxsz: Option<usize>,
) -> Result<(Vec<u8>, usize)> {
    let (length, word) = u32::unpack(input)?;
    let length = length as usize;
    if let Some(max) = maxsz.filter(|max| length > *max) {
        return Err(Error::invalidlen(max));
    }
    let bytes = read_flex(input, length)?;
    let padding = padding(length);
    skip(input, padding)?;
    Ok((bytes, word + length + padding))
}

/// The `length` bytes of a variable-length field whose length word is
/// read, grown into as they arrive ([`unpack_opaque_flex`] says how).
fn read_flex<In: Read>(input: &mut In, length: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    // Doubling from FIRST_READ, a length of u32::MAX is read in 27 steps;
    // the bound only keeps a loop that makes no progress from spinning.
    for _ in 0..usize::BITS {
        let at = bytes.len();
        let step = at.max(FIRST_READ).min(length - at);
        if step == 0 {
            break;
        }
        bytes.reserve_exact(step);
        bytes.extend(std::iter::repeat_n(0, step));
        if let Some(into) = bytes.get_mut(at..) {
            input.read_exact(into)?;
        }
    }
    Ok(bytes)
}

/// A string of at most `maxsz` bytes, as [`unpack_opaque_flex`] reads
/// it, which must be UTF-8. What `xdr_codec::unpack_string` does, except
/// at the end of input.
pub fn unpack_string<In: Read>(input: &mut In, maxsz: Option<usize>) -> Result<(String, usize)> {
    let (bytes, read) = unpack_opaque_flex(input, maxsz)?;
    Ok((String::from_utf8(bytes)?, read))
}

/// A variable-length opaque of at most `maxsz` bytes, as
/// [`unpack_opaque_flex`] reads it, whatever its bytes; or, for one that
/// claims more, `Err` with the length it claims: its bytes and padding
/// are then read past and kept nowhere, so a claim of any length costs
/// nothing, and what is claimed must still be there whole (a field cut
/// short fails, as every field does). What the hand-written `filename3`
/// decodes with (`super::v3::filename`), which a name over its maximum
/// leaves a request to answer, not undecodable.
pub fn unpack_opaque_or_length<In: Read>(
    input: &mut In,
    maxsz: usize,
) -> Result<(std::result::Result<Vec<u8>, u32>, usize)> {
    let (claimed, word) = u32::unpack(input)?;
    let length = claimed as usize;
    let padding = padding(length);
    if length > maxsz {
        // The bytes, then the padding: no sum of the two to wrap where
        // `usize` is 32 bits and the claim is near 2^32.
        skip(input, length)?;
        skip(input, padding)?;
        return Ok((
            Err(claimed),
            word.saturating_add(length).saturating_add(padding),
        ));
    }
    let bytes = read_flex(input, length)?;
    skip(input, padding)?;
    Ok((Ok(bytes), word + length + padding))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// The words of `bytes` padded with `fill` to a whole word.
    fn padded(bytes: &[u8], fill: u8) -> Vec<u8> {
        let mut wire = bytes.to_vec();
        wire.resize(bytes.len().next_multiple_of(4), fill);
        wire
    }

    fn flex(length: u32, bytes: &[u8]) -> Vec<u8> {
        let mut wire = length.to_be_bytes().to_vec();
        wire.extend(bytes);
        wire
    }

    #[test]
    fn padding_is_to_a_whole_word() {
        assert_eq!([0, 1, 2, 3, 4, 5, 8].map(padding), [0, 3, 2, 1, 0, 3, 0]);
    }

    /// A whole fixed-length opaque is read with its padding, and what
    /// follows it is left; one cut anywhere fails at once.
    #[test]
    fn a_fixed_opaque_is_read_whole_or_refused() {
        for length in [3usize, 8] {
            let field: Vec<u8> = (1..=length as u8).collect();
            let mut wire = padded(&field, 0xEE);
            wire.extend([9, 9, 9, 9]);
            let mut input = Cursor::new(&wire[..]);
            let mut into = vec![0xAA; length];
            let read = unpack_opaque_array(&mut input, &mut into, length).unwrap();
            assert_eq!(into, field);
            assert_eq!(read, length.next_multiple_of(4), "{length}");
            assert_eq!(input.position(), read as u64, "the padding is read");
            for cut in 0..length.next_multiple_of(4) {
                let mut into = vec![0; length];
                let got = unpack_opaque_array(&mut Cursor::new(&wire[..cut]), &mut into, length);
                assert!(got.is_err(), "{length} cut at {cut}");
            }
        }
    }

    /// Into a buffer shorter than the field, its first bytes; into a
    /// longer one, the field and zeros after it. Either way the field and
    /// its padding are read off the wire.
    #[test]
    fn a_fixed_opaque_fills_any_buffer() {
        let wire = [1, 2, 3, 4, 5, 6, 0, 0, 7];
        let mut input = Cursor::new(&wire[..]);
        let mut short = [0u8; 2];
        assert_eq!(unpack_opaque_array(&mut input, &mut short, 6).unwrap(), 8);
        assert_eq!((short, input.position()), ([1, 2], 8));
        let mut input = Cursor::new(&wire[..]);
        let mut long = [0xAAu8; 8];
        assert_eq!(unpack_opaque_array(&mut input, &mut long, 6).unwrap(), 8);
        assert_eq!((long, input.position()), ([1, 2, 3, 4, 5, 6, 0, 0], 8));
        let mut short = [0u8; 2];
        let cut = unpack_opaque_array(&mut Cursor::new(&wire[..7]), &mut short, 6);
        assert!(cut.is_err(), "the bytes past the buffer are still wanted");
    }

    /// A whole variable-length field is read with its padding; cut
    /// anywhere, in its length, its bytes or its padding, it fails.
    #[test]
    fn a_flexible_opaque_is_read_whole_or_refused() {
        for field in [&b""[..], b"abc", b"abcd", b"abcde"] {
            let mut wire = flex(field.len() as u32, &padded(field, 0));
            let whole = wire.len();
            wire.extend([9, 9, 9, 9]);
            let mut input = Cursor::new(&wire[..]);
            let (bytes, read) = unpack_opaque_flex(&mut input, Some(5)).unwrap();
            assert_eq!(bytes, field);
            assert_eq!((read, input.position()), (whole, whole as u64));
            let (text, read) = unpack_string(&mut Cursor::new(&wire[..]), None).unwrap();
            assert_eq!((text.as_bytes(), read), (field, whole));
            for cut in 0..whole {
                let input = &wire[..cut];
                assert!(
                    unpack_opaque_flex(&mut Cursor::new(input), None).is_err(),
                    "{field:?} cut at {cut}"
                );
                assert!(
                    unpack_string(&mut Cursor::new(input), None).is_err(),
                    "{field:?} cut at {cut}"
                );
            }
        }
    }

    /// A length over the maximum is refused before any of its bytes is
    /// read; one at the maximum is read.
    #[test]
    fn a_flexible_opaque_longer_than_its_maximum_is_refused() {
        let wire = flex(4, b"abcd");
        assert!(unpack_opaque_flex(&mut Cursor::new(&wire[..]), Some(3)).is_err());
        assert!(unpack_string(&mut Cursor::new(&wire[..]), Some(3)).is_err());
        assert!(unpack_opaque_flex(&mut Cursor::new(&wire[..]), Some(4)).is_ok());
        let claims = flex(u32::MAX, b"");
        let refused = unpack_opaque_flex(&mut Cursor::new(&claims[..]), Some(400));
        assert!(refused.is_err());
    }

    /// A field sent whole costs its length and little more; one that
    /// claims more than is sent costs at most twice what is sent, and a
    /// claim of a mebibyte with 3 bytes sent stays tiny.
    #[test]
    fn a_flexible_opaque_costs_what_is_sent() {
        use crate::test_allocations::largest_allocation_in;
        let length = 1 << 20;
        let decode = |wire: &[u8]| {
            largest_allocation_in(|| {
                unpack_opaque_flex(&mut Cursor::new(wire), None).map(|(bytes, _)| bytes.len())
            })
        };
        let whole = flex(length as u32, &vec![b'a'; length]);
        let (read, largest) = decode(&whole);
        assert_eq!(read.unwrap(), length);
        assert!(
            (length..=length + FIRST_READ).contains(&largest),
            "{largest} bytes for a field of {length}"
        );
        for sent in [3, 100_000] {
            let (read, largest) = decode(&whole[..4 + sent]);
            assert!(read.is_err(), "{sent}");
            let most = (2 * sent).max(FIRST_READ) + 128;
            assert!(largest <= most, "{largest} bytes for {sent} sent");
        }
    }

    /// A string that is no UTF-8 is refused.
    #[test]
    fn a_string_must_be_utf8() {
        let wire = flex(2, &[0xC3, 0x28, 0, 0]);
        assert!(unpack_string(&mut Cursor::new(&wire[..]), None).is_err());
        assert!(unpack_opaque_flex(&mut Cursor::new(&wire[..]), None).is_ok());
    }
}
