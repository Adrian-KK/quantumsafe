use std::{
    fs, io,
    io::{Read, Write},
    path::Path,
};

pub(crate) fn secure_directory(path: &Path) -> io::Result<()> {
    platform::create_directory(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.is_symlink() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    platform::check_directory(path, &metadata)
}

pub(crate) fn read_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.is_symlink() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8], replace: bool) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    if replace {
        temporary.persist(path)?;
    } else {
        temporary.persist_noclobber(path)?;
    }
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    pub(super) fn create_directory(path: &Path) -> io::Result<()> {
        match fs::DirBuilder::new().mode(0o700).create(path) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            result => result,
        }
    }

    pub(super) fn check_directory(_path: &Path, metadata: &fs::Metadata) -> io::Result<()> {
        if metadata.permissions().mode() & 0o777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

#[cfg(windows)]
#[path = "windows_storage.rs"]
mod platform;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_publication_and_collision_leave_no_temporary_file() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("secure");
        secure_directory(&root).unwrap();
        secure_directory(&root).unwrap();
        let path = root.join("example");
        atomic_write(&path, b"first", false).unwrap();
        assert!(atomic_write(&path, b"collision", false).is_err());
        assert_eq!(read_bounded(&path, 5).unwrap(), b"first");
        atomic_write(&path, b"replace", true).unwrap();
        assert_eq!(read_bounded(&path, 7).unwrap(), b"replace");
        assert!(read_bounded(&path, 6).is_err());
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    }

    #[test]
    fn rejects_unprotected_root() {
        let root = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(secure_directory(root.path()).is_err());
    }
}
