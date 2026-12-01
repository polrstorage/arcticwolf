// A backend for tests that fails chosen operations
//
// Wraps a real backend and passes every call through, except the
// operations a test has told it to fail: those return the given OS error
// without reaching the backend. That is how a handler test meets a refused
// syscall or a failing disk, whoever runs it and on whatever filesystem.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::Mutex;

use anyhow::Result;
use async_trait::async_trait;

use super::name::{EntryName, LookupName};
use super::{
    DirEntry, ExportInfo, ExportRegistry, FileAttributes, FileHandle, FileType, Filesystem,
    FsStats, Owner, SquashPolicy,
};

/// One operation of [`Filesystem`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    Lookup,
    Getattr,
    Read,
    Readdir,
    Write,
    SetattrSize,
    SetattrMode,
    SetattrOwner,
    Create,
    CreateExclusive,
    Remove,
    Mkdir,
    Rmdir,
    Rename,
    Symlink,
    Readlink,
    Link,
    Commit,
    Mknod,
    FsStats,
}

/// `inner`, with failures on demand.
pub struct FaultyBackend<B> {
    inner: B,
    faults: Mutex<HashMap<Op, ErrorKind>>,
}

impl<B> FaultyBackend<B> {
    pub fn new(inner: B) -> Self {
        Self {
            inner,
            faults: Mutex::new(HashMap::new()),
        }
    }

    /// From now on `op` fails with an OS error of `kind`.
    pub fn fail(&self, op: Op, kind: ErrorKind) {
        self.faults.lock().unwrap().insert(op, kind);
    }

    /// The backend underneath, for what a test sets up or inspects.
    pub fn inner(&self) -> &B {
        &self.inner
    }

    /// The error `op` was told to fail with, wrapped the way a backend
    /// wraps an OS error: in a context message.
    fn check(&self, op: Op) -> Result<()> {
        match self.faults.lock().unwrap().get(&op) {
            Some(kind) => Err(anyhow::Error::from(std::io::Error::from(*kind))
                .context(format!("injected failure of {op:?}"))),
            None => Ok(()),
        }
    }
}

#[async_trait]
impl<B: Filesystem> Filesystem for FaultyBackend<B> {
    async fn lookup(&self, dir_handle: &FileHandle, name: &LookupName) -> Result<FileHandle> {
        self.check(Op::Lookup)?;
        self.inner.lookup(dir_handle, name).await
    }

    async fn getattr(&self, handle: &FileHandle) -> Result<FileAttributes> {
        self.check(Op::Getattr)?;
        self.inner.getattr(handle).await
    }

    async fn read(&self, handle: &FileHandle, offset: u64, count: u32) -> Result<Vec<u8>> {
        self.check(Op::Read)?;
        self.inner.read(handle, offset, count).await
    }

    async fn readdir(
        &self,
        dir_handle: &FileHandle,
        cookie: u64,
        count: u32,
    ) -> Result<(Vec<DirEntry>, bool)> {
        self.check(Op::Readdir)?;
        self.inner.readdir(dir_handle, cookie, count).await
    }

    async fn write(&self, handle: &FileHandle, offset: u64, data: &[u8]) -> Result<u32> {
        self.check(Op::Write)?;
        self.inner.write(handle, offset, data).await
    }

    async fn setattr_size(&self, handle: &FileHandle, size: u64) -> Result<()> {
        self.check(Op::SetattrSize)?;
        self.inner.setattr_size(handle, size).await
    }

    async fn setattr_mode(&self, handle: &FileHandle, mode: u32) -> Result<()> {
        self.check(Op::SetattrMode)?;
        self.inner.setattr_mode(handle, mode).await
    }

    async fn setattr_owner(
        &self,
        handle: &FileHandle,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<()> {
        self.check(Op::SetattrOwner)?;
        self.inner.setattr_owner(handle, uid, gid).await
    }

    async fn create(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        mode: u32,
        owner: Option<Owner>,
    ) -> Result<FileHandle> {
        self.check(Op::Create)?;
        self.inner.create(dir_handle, name, mode, owner).await
    }

    async fn create_exclusive(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        owner: Option<Owner>,
        verifier: [u8; 8],
    ) -> Result<FileHandle> {
        self.check(Op::CreateExclusive)?;
        self.inner
            .create_exclusive(dir_handle, name, owner, verifier)
            .await
    }

    async fn remove(&self, dir_handle: &FileHandle, name: &EntryName) -> Result<()> {
        self.check(Op::Remove)?;
        self.inner.remove(dir_handle, name).await
    }

    async fn mkdir(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        mode: u32,
        owner: Option<Owner>,
    ) -> Result<FileHandle> {
        self.check(Op::Mkdir)?;
        self.inner.mkdir(dir_handle, name, mode, owner).await
    }

    async fn rmdir(&self, dir_handle: &FileHandle, name: &EntryName) -> Result<()> {
        self.check(Op::Rmdir)?;
        self.inner.rmdir(dir_handle, name).await
    }

    async fn rename(
        &self,
        from_dir_handle: &FileHandle,
        from_name: &EntryName,
        to_dir_handle: &FileHandle,
        to_name: &EntryName,
    ) -> Result<()> {
        self.check(Op::Rename)?;
        self.inner
            .rename(from_dir_handle, from_name, to_dir_handle, to_name)
            .await
    }

    async fn symlink(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        target: &str,
        owner: Option<Owner>,
    ) -> Result<FileHandle> {
        self.check(Op::Symlink)?;
        self.inner.symlink(dir_handle, name, target, owner).await
    }

    async fn readlink(&self, handle: &FileHandle) -> Result<String> {
        self.check(Op::Readlink)?;
        self.inner.readlink(handle).await
    }

    async fn link(
        &self,
        file_handle: &FileHandle,
        dir_handle: &FileHandle,
        name: &EntryName,
    ) -> Result<FileHandle> {
        self.check(Op::Link)?;
        self.inner.link(file_handle, dir_handle, name).await
    }

    async fn commit(&self, handle: &FileHandle, offset: u64, count: u32) -> Result<()> {
        self.check(Op::Commit)?;
        self.inner.commit(handle, offset, count).await
    }

    async fn mknod(
        &self,
        dir_handle: &FileHandle,
        name: &EntryName,
        file_type: FileType,
        mode: u32,
        rdev: (u32, u32),
        owner: Option<Owner>,
    ) -> Result<FileHandle> {
        self.check(Op::Mknod)?;
        self.inner
            .mknod(dir_handle, name, file_type, mode, rdev, owner)
            .await
    }

    async fn fs_stats(&self, handle: &FileHandle) -> Result<FsStats> {
        self.check(Op::FsStats)?;
        self.inner.fs_stats(handle).await
    }
}

impl<B: ExportRegistry> ExportRegistry for FaultyBackend<B> {
    fn root_handle_for(&self, name: &str) -> Option<FileHandle> {
        self.inner.root_handle_for(name)
    }

    fn list_exports(&self) -> Vec<ExportInfo> {
        self.inner.list_exports()
    }

    fn is_read_only(&self, handle: &FileHandle) -> bool {
        self.inner.is_read_only(handle)
    }

    fn squash_policy(&self, handle: &FileHandle) -> SquashPolicy {
        self.inner.squash_policy(handle)
    }

    fn export_for_handle(&self, handle: &FileHandle) -> Option<u32> {
        self.inner.export_for_handle(handle)
    }

    fn retired_uids(&self) -> Vec<u32> {
        self.inner.retired_uids()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsal::local::LocalFilesystem;
    use crate::fsal::name::{checked_entry, checked_lookup};
    use tempfile::TempDir;

    #[tokio::test]
    async fn only_the_operation_told_to_fail_fails() {
        let root = TempDir::new().unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        let local = LocalFilesystem::new(root.path().to_str().unwrap().to_string(), 1).unwrap();
        let top = local.root_file_handle();
        let backend = FaultyBackend::new(local);
        backend.fail(Op::Rmdir, ErrorKind::StorageFull);

        let error = backend
            .rmdir(&top, &checked_entry("dir"))
            .await
            .unwrap_err();
        let os_error = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .unwrap();
        assert_eq!(os_error.kind(), ErrorKind::StorageFull);
        assert!(
            root.path().join("dir").exists(),
            "the backend was not reached"
        );

        // Everything else still goes through.
        backend.lookup(&top, &checked_lookup("dir")).await.unwrap();
    }
}
