//! Passive local checkpoint capability. No path comes from the event.
//! Hold the directory lock through validation, update and atomic publication.
use super::{Checked, Pin};
use rustix::fs::{self, AtFlags, Mode, OFlags, CWD};
use rustix::io::Errno;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use uuid::Uuid;

const DIR: &str = ".scorchkit-stops";
const DENIED: &str = "unsafe or inaccessible review checkpoint";
const FLAGS: OFlags = OFlags::NOFOLLOW.union(OFlags::CLOEXEC).union(OFlags::NONBLOCK);

pub(super) struct Store(File);

fn private(file: &File, dir: bool) -> Checked<()> {
    let m = file.metadata().map_err(|_| DENIED)?;
    if m.uid() != rustix::process::geteuid().as_raw()
        || m.mode() & 0o077 != 0
        || if dir { !m.is_dir() } else { !m.is_file() || m.nlink() != 1 || m.len() > 4096 }
    {
        return Err(DENIED);
    }
    Ok(())
}

impl Store {
    pub(super) fn lock(create: bool) -> Checked<Option<Self>> {
        if create {
            match fs::mkdirat(CWD, DIR, Mode::RWXU) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(_) => return Err(DENIED),
            }
        }
        let dir =
            match fs::openat(CWD, DIR, FLAGS | OFlags::DIRECTORY | OFlags::RDONLY, Mode::empty()) {
                Ok(fd) => File::from(fd),
                Err(Errno::NOENT) if !create => return Ok(None),
                Err(_) => return Err(DENIED),
            };
        private(&dir, true)?;
        fs2::FileExt::try_lock_exclusive(&dir).map_err(|_| "checkpoint busy, retry")?;
        Ok(Some(Self(dir)))
    }

    pub(super) fn load(&self, key: &str) -> Checked<Option<Pin>> {
        let file = match fs::openat(&self.0, key, FLAGS | OFlags::RDONLY, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(DENIED),
        };
        private(&file, false)?;
        let pin: Pin = serde_json::from_reader(file.take(4097)).map_err(|_| DENIED)?;
        pin.validate(key)?;
        Ok(Some(pin))
    }

    pub(super) fn save(&self, pin: &Pin) -> Checked<()> {
        let tmp = Uuid::new_v4().to_string();
        let data = serde_json::to_vec(pin).map_err(|_| DENIED)?;
        let fd = fs::openat(
            &self.0,
            tmp.as_str(),
            FLAGS | OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| DENIED)?;
        let mut file = File::from(fd);
        let mut persist = || -> std::io::Result<()> {
            file.write_all(&data)?;
            file.sync_all()?;
            fs::renameat(&self.0, tmp.as_str(), &self.0, pin.session_sha256.as_str())?;
            self.0.sync_all()
        };
        if persist().is_err() {
            let _ = fs::unlinkat(&self.0, tmp.as_str(), AtFlags::empty());
            return Err(DENIED);
        }
        Ok(())
    }
}
