// The checked calls, made of the unchecked ones
//
// The default bodies of `Filesystem`'s checked calls (`read_checked` and
// the others): the object's attributes had (GETATTR), the request's gate
// judged on them (`access::Gate::judge`), the operation, and the
// attributes read again where the answer carries them. Each is a trip of
// its own, so the gate is judged on what may have changed by the time
// the operation acts, and no attributes before a change are vouched for
// (`Around::before` is `None`): correct, and no more. A backend that can
// hold the object across all of it (the local one) overrides each.
//
// Free functions, so that a backend that overrides a call can still
// answer by parts where it has to (`faulty::FaultyBackend`, for a failure
// a test injects into the operation).

use super::access::Subject;
use super::name::LookupName;
use super::{
    Checked, Durable, FileAttributes, FileHandle, Filesystem, Gate, ReadRange, Stopped, Verifier,
    WriteAt, Written,
};
use anyhow::Result;

/// The attributes of the object `handle` names, once `gate` lets the
/// request through on them; a refusal carries them when `seen` says the
/// call answers with them on a refusal.
async fn judged<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &FileHandle,
    gate: &Gate,
    seen: bool,
) -> Result<FileAttributes, Stopped> {
    let attrs = fs.getattr(handle).await.map_err(Stopped::Failed)?;
    match gate.judge(&Subject::from(&attrs)) {
        Ok(()) => Ok(attrs),
        Err(refused) => Err(Stopped::Refused {
            refused,
            seen: seen.then_some(attrs),
        }),
    }
}

/// [`Filesystem::read_checked`], by parts.
pub async fn read<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &FileHandle,
    gate: Gate,
    range: ReadRange,
    into: Vec<u8>,
) -> Result<Result<(Vec<u8>, FileAttributes)>, Stopped> {
    judged(fs, handle, &gate, false).await?;
    Ok(fs.read(handle, range, into).await)
}

/// [`Filesystem::write_checked`], by parts.
pub async fn write<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &FileHandle,
    gate: Gate,
    at: WriteAt,
) -> Result<Result<Written>, Stopped> {
    judged(fs, handle, &gate, false).await?;
    Ok(fs.write(handle, at).await)
}

/// [`Filesystem::commit_checked`], by parts: the attributes after, read
/// once the commit answered.
pub async fn commit<F: Filesystem + ?Sized>(
    fs: &F,
    handle: &FileHandle,
    gate: Gate,
    offset: u64,
    count: u32,
) -> Result<Checked<(Durable<Verifier>, Option<FileAttributes>)>, Stopped> {
    let attrs = judged(fs, handle, &gate, false).await?;
    let done = match fs.commit(handle, offset, count).await {
        Ok(committed) => Ok((committed, fs.getattr(handle).await.ok())),
        Err(error) => Err(error),
    };
    Ok(Checked { attrs, done })
}

/// [`Filesystem::lookup_checked`], by parts: the object reached and its
/// attributes, and the directory's after.
pub async fn lookup<F: Filesystem + ?Sized>(
    fs: &F,
    dir: &FileHandle,
    gate: Gate,
    name: &LookupName,
) -> Result<Checked<(FileHandle, FileAttributes, Option<FileAttributes>)>, Stopped> {
    let attrs = judged(fs, dir, &gate, false).await?;
    let done = async {
        let handle = fs.lookup(dir, name).await?;
        let object = fs.getattr(&handle).await?;
        Ok((handle, object, fs.getattr(dir).await.ok()))
    }
    .await;
    Ok(Checked { attrs, done })
}
