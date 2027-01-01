use anyhow::{bail, Result};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SYNC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
pub(crate) fn o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "x86"),
    ))]
    {
        0x20000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm"),
    ))]
    {
        0x8000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64", target_arch = "arm"),
        ),
    )))]
    {
        0
    }
}

/// Open an existing regular file without following symlinks (defense-in-depth with `symlink_metadata`,
/// `O_NOFOLLOW` on Unix, and `dev`/`ino` verification).
pub(crate) fn open_nofollow_read(path: &Path) -> Result<(std::fs::File, std::fs::Metadata)> {
    let lmeta = std::fs::symlink_metadata(path)?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        bail!("path {} is not a regular file (symlink rejected)", path.display());
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let fl = o_nofollow_flag();
        if fl != 0 {
            opts.custom_flags(fl);
        }
    }
    let file = opts.open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        bail!("opened path {} is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            bail!("path {} changed concurrently during open", path.display());
        }
    }
    Ok((file, fmeta))
}

pub(super) fn sync_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    if let Ok(f) = std::fs::File::open(dir) {
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

pub(super) fn verify_no_symlink_ancestors(root: &Path, target: &Path) -> Result<()> {
    let rel = target.strip_prefix(root).map_err(|_| {
        anyhow::anyhow!(
            "path {} escapes trusted root {}",
            target.display(),
            root.display()
        )
    })?;
    match std::fs::symlink_metadata(root) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("trusted root {} must not be a symlink", root.display());
        }
        Ok(m) if !m.file_type().is_dir() => {
            bail!("trusted root {} is not a directory", root.display());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    let mut cur = root.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        let std::path::Component::Normal(part) = comp else {
            bail!("non-normal path component in {}", target.display());
        };
        cur.push(part);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                bail!("refusing to traverse symlinked path component: {}", cur.display());
            }
            Ok(m) if idx + 1 < comps.len() && !m.file_type().is_dir() => {
                bail!("ancestor {} is not a directory", cur.display());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub(super) fn ensure_dir_no_symlink_ancestors(
    root: &Path,
    dir: &Path,
    mode: Option<u32>,
) -> Result<()> {
    let rel = dir.strip_prefix(root).map_err(|_| {
        anyhow::anyhow!(
            "directory {} escapes trusted root {}",
            dir.display(),
            root.display()
        )
    })?;
    match std::fs::symlink_metadata(root) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("trusted root {} must not be a symlink", root.display());
        }
        Ok(m) if !m.file_type().is_dir() => {
            bail!("trusted root {} is not a directory", root.display());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(root)?;
        }
        Err(e) => return Err(e.into()),
    }
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let std::path::Component::Normal(part) = comp else {
            bail!("non-normal path component in {}", dir.display());
        };
        cur.push(part);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                bail!("refusing to traverse symlinked directory ancestor: {}", cur.display());
            }
            Ok(m) if !m.file_type().is_dir() => {
                bail!("path {} exists and is not a directory", cur.display());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            bail!("directory {} changed to symlink/non-dir before chmod", dir.display());
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(m))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

pub(super) fn ensure_private_dir(dir: &Path) -> Result<()> {
    if let Ok(m) = std::fs::symlink_metadata(dir) {
        if m.file_type().is_symlink() {
            bail!("refusing to use symlinked directory {}", dir.display());
        }
    }
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            bail!("refusing to chmod symlinked directory {}", dir.display());
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(super) fn ensure_private_dir_under(root: &Path, dir: &Path) -> Result<()> {
    ensure_dir_no_symlink_ancestors(root, dir, Some(0o700))
}

pub(super) fn sync_write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if let Ok(m) = std::fs::symlink_metadata(parent) {
        if m.file_type().is_symlink() {
            bail!("refusing to write under symlinked directory {}", parent.display());
        }
    }
    std::fs::create_dir_all(parent)?;
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid target filename: {}", path.display()))?;
    let pid = std::process::id();
    let mut last_err = None;
    let mut tmp_path = PathBuf::new();
    let mut file_opt = None;
    for _ in 0..8 {
        let seq = SYNC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let cand = parent.join(format!(".{fname}.tmp.{pid}.{seq}"));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
            let fl = o_nofollow_flag();
            if fl != 0 {
                opts.custom_flags(fl);
            }
        }
        match opts.open(&cand) {
            Ok(f) => {
                tmp_path = cand;
                file_opt = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
            }
            Err(e) => return Err(e.into()),
        }
    }
    let Some(mut f) = file_opt else {
        return Err(last_err
            .map(anyhow::Error::from)
            .unwrap_or_else(|| anyhow::anyhow!("failed to allocate unique temp file for {}", path.display())));
    };
    let write_res: Result<()> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, path)?;
        sync_dir_best_effort(parent);
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

pub(super) fn sync_write_file_under(root: &Path, path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent for {}", path.display()))?;
    ensure_dir_no_symlink_ancestors(root, parent, None)?;
    sync_write_file(path, bytes, mode)
}
