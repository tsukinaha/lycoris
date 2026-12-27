use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

struct TempPath(Option<PathBuf>);

impl Drop for TempPath {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

fn create_temp(file_name: &std::ffi::OsStr, parent: &Path) -> io::Result<(File, PathBuf)> {
    for _ in 0..128 {
        let mut name = OsString::from(".");
        name.push(file_name);
        name.push(format!(
            ".{}.{:016x}.tmp",
            std::process::id(),
            rand::random::<u64>()
        ));
        let candidate = parent.join(name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => return Ok((file, candidate)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique temporary file",
    ))
}

/// Write one complete file without ever sharing a temporary pathname with
/// another writer. The rename stays in the destination directory.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "destination has no file name")
    })?;
    let (mut file, tmp) = create_temp(file_name, parent)?;
    let mut cleanup = TempPath(Some(tmp.clone()));
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    cleanup.0 = None;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn concurrent_writers_never_mix_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = Arc::new(dir.path().join("state.json"));
        let writers = 16;
        let start = Arc::new(Barrier::new(writers + 1));
        let mut handles = Vec::new();
        for writer in 0..writers {
            let path = path.clone();
            let start = start.clone();
            handles.push(std::thread::spawn(move || {
                let json = format!(
                    "{{\"writer\":{writer},\"padding\":\"{}\"}}",
                    "x".repeat((writer + 1) * 31)
                );
                start.wait();
                write_atomic(&path, json.as_bytes())
            }));
        }
        start.wait();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
        let raw = fs::read_to_string(dir.path().join("state.json")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let writer = value["writer"].as_u64().unwrap() as usize;
        assert_eq!(value["padding"].as_str().unwrap().len(), (writer + 1) * 31);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
