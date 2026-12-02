//! One metadata-only traversal of the included scan scope.
use crate::model::*;
use anyhow::{Context, Result, bail};
use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// An expected worker interruption, distinct from a measurement or save failure.
#[derive(Debug)]
pub struct Cancelled;
impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Scan interrupted; previous committed index preserved")
    }
}
impl std::error::Error for Cancelled {}

pub fn check_cancelled(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(Cancelled.into());
    }
    Ok(())
}

struct Frame {
    path: PathBuf,
    node: Node,
    children: std::vec::IntoIter<OsString>,
}

fn signature(m: &fs::Metadata) -> [u64; 6] {
    [
        m.dev(),
        m.ino(),
        m.mode() as u64,
        m.size(),
        (m.mtime() as u64)
            .wrapping_mul(1_000_000_000)
            .wrapping_add(m.mtime_nsec() as u64),
        (m.ctime() as u64)
            .wrapping_mul(1_000_000_000)
            .wrapping_add(m.ctime_nsec() as u64),
    ]
}
fn dataless(m: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        std::os::macos::fs::MetadataExt::st_flags(m) & 0x40000000 != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = m;
        false
    }
}
pub(crate) fn dependency_name(name: &OsStr) -> bool {
    matches!(
        name.as_encoded_bytes(),
        b"node_modules" | b".venv" | b"venv" | b".tox" | b".nox" | b"__pypackages__"
    )
}
pub(crate) fn dependency_path(path: &Path) -> bool {
    path.components().any(|c| dependency_name(c.as_os_str()))
}
fn excluded(
    root: &Path,
    path: &Path,
    meta: &fs::Metadata,
    parent: Option<&Frame>,
    exclusions: &[PathBuf],
) -> bool {
    exclusions.iter().any(|p| path.starts_with(p))
        || dataless(meta)
        || ["/dev", "/proc", "/sys", "/private/dev"]
            .iter()
            .any(|p| path == Path::new(p))
        || (root == Path::new("/") && path == Path::new("/System/Volumes/Data"))
        || parent.is_some_and(|p| {
            p.node.signature[0] != meta.dev()
                && !(root == Path::new("/")
                    && [
                        "/Users",
                        "/Applications",
                        "/Library",
                        "/private",
                        "/usr",
                        "/System",
                        "/bin",
                        "/sbin",
                        "/opt",
                    ]
                    .iter()
                    .any(|s| path == Path::new(s)))
        })
}
fn skipped(meta: &fs::Metadata) -> Node {
    Node {
        signature: signature(meta),
        status: 1,
        ..Node::default()
    }
}
fn error(frame: &mut Frame, path: &Path, code: i32) {
    frame.node.status = if [libc::EACCES, libc::EPERM].contains(&code) {
        3
    } else {
        2
    };
    if frame.node.error_path.is_none() {
        frame.node.error = code;
        frame.node.error_path = Some(path.to_owned());
    }
}
fn open_directory(path: PathBuf, meta: &fs::Metadata, cancel: &AtomicBool) -> Result<Frame> {
    let logical = meta.size();
    let allocated = meta.blocks() * 512;
    let mut frame = Frame {
        path,
        node: Node {
            signature: signature(meta),
            logical,
            allocated,
            own_logical: logical,
            own_allocated: allocated,
            entries: 1,
            own_entries: 1,
            ..Node::default()
        },
        children: Default::default(),
    };
    let mut names = Vec::new();
    let mut read_error = None;
    match fs::read_dir(&frame.path) {
        Ok(entries) => {
            for entry in entries {
                check_cancelled(cancel)?;
                match entry {
                    Ok(entry) => names.push(entry.file_name()),
                    Err(e) => {
                        read_error.get_or_insert(e);
                    }
                }
            }
        }
        Err(e) => read_error = Some(e),
    }
    if let Some(e) = read_error {
        let path = frame.path.clone();
        error(&mut frame, &path, e.raw_os_error().unwrap_or(libc::EIO));
    }
    // Keep hardlink attribution deterministic across scans.
    names.sort_unstable();
    frame.children = names.into_iter();
    Ok(frame)
}
fn add(parent: &mut Node, child: &Node) -> Result<()> {
    parent.logical = parent
        .logical
        .checked_add(child.logical)
        .context("Logical size overflow")?;
    parent.allocated = parent
        .allocated
        .checked_add(child.allocated)
        .context("Allocation overflow")?;
    parent.entries = parent
        .entries
        .checked_add(child.entries)
        .context("Entry count overflow")?;
    if child.status > 1 {
        parent.status = 2;
    }
    if parent.error == 0 && child.error != 0 {
        parent.error = child.error;
        parent.error_path.clone_from(&child.error_path);
    }
    Ok(())
}
fn finish(frames: &mut Vec<Frame>, index: &mut Index) -> Result<()> {
    let mut frame = frames.pop().unwrap();
    if frame.node.status == 0 {
        match fs::symlink_metadata(&frame.path) {
            Ok(m) if signature(&m) == frame.node.signature => (),
            Ok(_) => {
                let p = frame.path.clone();
                error(&mut frame, &p, libc::ESTALE);
            }
            Err(e) => {
                let p = frame.path.clone();
                error(&mut frame, &p, e.raw_os_error().unwrap_or(libc::EIO));
            }
        }
    }
    if let Some(parent) = frames.last_mut() {
        add(&mut parent.node, &frame.node)?;
    }
    index.insert(frame.path, frame.node);
    Ok(())
}
fn publish(
    index: &mut Index,
    frames: &[Frame],
    current: &Path,
    progress: Option<&Arc<Mutex<Progress>>>,
) -> Result<()> {
    let Some(progress) = progress else {
        return Ok(());
    };
    let mut below = Node::default();
    for frame in frames.iter().rev() {
        let mut n = frame.node.clone();
        add(&mut n, &below)?;
        let mut running = n.clone();
        running.status = 4;
        index.insert(frame.path.clone(), running);
        below = n;
    }
    let mut live = progress.lock().unwrap();
    live.current = current.to_owned();
    live.visited = index.visited;
    live.reused = index.reused;
    if let Some(n) = index.root_node() {
        live.logical = n.logical;
        live.allocated = n.allocated;
    }
    live.rows = index.rows(&live.view, false);
    Ok(())
}

fn walk(
    root: &Path,
    exclusions: &[PathBuf],
    cancel: &AtomicBool,
    progress: Option<&Arc<Mutex<Progress>>>,
) -> Result<Index> {
    let meta = fs::symlink_metadata(root)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        bail!("Scan root must be a real directory");
    }
    let mut index = Index::new(root.to_owned());
    index.full_scan = true;
    index.visited = 1;
    if dependency_path(root) || excluded(root, root, &meta, None, exclusions) {
        index.insert(root.to_owned(), skipped(&meta));
        publish(&mut index, &[], root, progress)?;
        return Ok(index);
    }
    let mut frames = vec![open_directory(root.to_owned(), &meta, cancel)?];
    let mut links = HashSet::new();
    let mut directories = HashSet::from([(meta.dev(), meta.ino())]);
    let mut aliased = false;
    let mut last = Instant::now() - Duration::from_secs(1);
    while let Some(parent) = frames.last_mut() {
        check_cancelled(cancel)?;
        let Some(name) = parent.children.next() else {
            finish(&mut frames, &mut index)?;
            continue;
        };
        let path = parent.path.join(&name);
        index.visited += 1;
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                error(parent, &path, e.raw_os_error().unwrap_or(libc::EIO));
                continue;
            }
        };
        if meta.is_dir() {
            let skip =
                dependency_name(&name) || excluded(root, &path, &meta, Some(parent), exclusions);
            let alias = !skip && !directories.insert((meta.dev(), meta.ino()));
            aliased |= alias;
            if skip || alias {
                index.insert(path, skipped(&meta));
                continue;
            }
            frames.push(open_directory(path.clone(), &meta, cancel)?);
        } else {
            parent.node.entries += 1;
            parent.node.own_entries += 1;
            if meta.is_file() && !dataless(&meta) {
                let linked = meta.nlink() > 1;
                let duplicate = linked && !links.insert((meta.dev(), meta.ino()));
                if !duplicate {
                    let n = Node {
                        logical: meta.size(),
                        allocated: meta.blocks() * 512,
                        ..Node::default()
                    };
                    add(&mut parent.node, &n)?;
                    parent.node.own_logical += n.logical;
                    parent.node.own_allocated += n.allocated;
                }
                if linked {
                    parent.node.flags |= LINKED;
                }
            }
        }
        if last.elapsed() >= Duration::from_millis(150) {
            publish(&mut index, &frames, &path, progress)?;
            last = Instant::now();
        }
    }
    if aliased && let Some(mut node) = index.root_node().cloned() {
        node.flags |= LINKED;
        index.insert(root.to_owned(), node);
    }
    publish(&mut index, &[], root, progress)?;
    Ok(index)
}

/// A complete foreground measurement of the included scan scope.
pub fn full(
    root: &Path,
    exclusions: &[PathBuf],
    cancel: &AtomicBool,
    progress: Option<&Arc<Mutex<Progress>>>,
) -> Result<Index> {
    check_cancelled(cancel)?;
    walk(root, exclusions, cancel, progress)
}
