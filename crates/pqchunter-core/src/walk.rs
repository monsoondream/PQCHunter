//! Folder walking built for slow and remote disks as well as local ones (NFS, SMB / Samba, CephFS,
//! NAS shares).
//!
//! On a network disk every folder listing is a round trip to the server, so the walk lists many
//! folders at once on a few threads. Files are picked by name alone: the walk never opens or
//! stats a file. It only asks for a file's type, which the listing already gives on most file
//! systems. Only the files a scanner reads are opened afterwards, each once.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::{fs, thread};

/// Folder names that hold copies of other folders (NAS, ZFS, btrfs and CephFS snapshots, recycle
/// bins) or version-control data. Walking them would read the same files many times over.
const SKIPPED_FOLDERS: &[&str] = &[
    ".snapshot", ".snapshots", "~snapshot", "#snapshot", ".snap", ".zfs", "@eadir", "#recycle", "$recycle.bin", ".git", ".hg", ".svn",
];

/// Folders made up by the kernel, not stored on disk: walking them from `/` is slow and can loop.
const VIRTUAL_ROOTS: &[&str] = &["/proc", "/sys", "/dev"];

/// Stack for each walking or reading thread. File readers recurse only a little.
const THREAD_STACK: usize = 1 << 20;

/// How much of a file is read to tell what it is: one read, enough for the start of any
/// configuration file, and one round trip on most network file systems.
pub const HEAD_BYTES: usize = 64 * 1024;

/// Files larger than this are not configuration files or certificates: not opened for reading.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// The first part of a file.
#[derive(Debug)]
pub struct Head {
    pub bytes: Vec<u8>,
    /// The file is longer than `bytes`.
    pub cut: bool,
}

impl Head {
    /// A NUL byte: not a text file.
    pub fn is_binary(&self) -> bool {
        self.bytes.contains(&0)
    }

    /// The bytes as text; bytes that are not UTF-8 (Latin-1 comments in older files) are replaced.
    pub fn text(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes)
    }
}

/// Why a file's first part was not read.
#[derive(Debug)]
pub enum Unread {
    /// A folder, pipe, device or socket.
    NotRegular,
    Empty,
    /// Larger than `MAX_FILE_BYTES`.
    TooLarge,
    /// The system refused to open or read it (missing, no right to read, ...).
    Io(std::io::Error),
}

impl From<std::io::Error> for Unread {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// A plain I/O error, for callers that only pass the error on.
impl From<Unread> for std::io::Error {
    fn from(u: Unread) -> Self {
        match u {
            Unread::Io(e) => e,
            _ => Self::new(std::io::ErrorKind::InvalidInput, "not a regular file"),
        }
    }
}

/// The reason in words, as a "not scanned" note shows it.
impl std::fmt::Display for Unread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRegular => f.write_str("not a regular file (a pipe, device or socket), so it was not read"),
            Self::Empty => f.write_str("the file is empty"),
            Self::TooLarge => write!(f, "larger than {}, the most PQCHunter reads from one file; split it", size_text(MAX_FILE_BYTES)),
            Self::Io(e) => io_reason(f, e),
        }
    }
}

/// A missing file, or the system's own read error.
fn io_reason(f: &mut std::fmt::Formatter<'_>, e: &std::io::Error) -> std::fmt::Result {
    if e.kind() == std::io::ErrorKind::NotFound {
        return f.write_str("no such file or folder");
    }
    write!(f, "cannot be read: {e}")
}

/// A size limit in words: whole MiB from 1 MiB up, else whole KiB.
fn size_text(max: u64) -> String {
    if max >= 1 << 20 {
        format!("{} MiB", max >> 20)
    } else {
        format!("{} KiB", max >> 10)
    }
}

/// Opens a path only if it is a regular file, and gives its size. On Unix the open does not wait,
/// so a named pipe or a device cannot block the scan; the type check on the opened file then
/// refuses it. (Elsewhere the type is checked before opening as well.)
fn open_checked(path: &Path) -> Result<(fs::File, u64), Unread> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    #[cfg(not(unix))]
    if !fs::metadata(path)?.is_file() {
        return Err(Unread::NotRegular);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Unread::NotRegular);
    }
    Ok((file, meta.len()))
}

/// Reads the first `HEAD_BYTES` of a file with one open and one size check on the open file.
/// An error says why: not a regular file, empty, larger than `MAX_FILE_BYTES`, or the system's
/// own error.
pub fn try_read_head(path: &Path) -> Result<Head, Unread> {
    use std::io::Read;
    let (file, len) = open_checked(path)?;
    if len == 0 {
        return Err(Unread::Empty);
    }
    if len > MAX_FILE_BYTES {
        return Err(Unread::TooLarge);
    }
    let want = usize::try_from(len).map_or(HEAD_BYTES, |l| l.min(HEAD_BYTES));
    let mut bytes = Vec::with_capacity(want);
    file.take(want as u64).read_to_end(&mut bytes)?;
    Ok(Head { cut: len > bytes.len() as u64, bytes })
}

/// The first part of a file, or None when it cannot be read (see `try_read_head`).
pub fn read_head(path: &Path) -> Option<Head> {
    try_read_head(path).ok()
}

/// Reads a whole configuration or certificate file, but only a regular file of at most
/// `MAX_FILE_BYTES`: a device (`/dev/zero`), a pipe or a huge file is refused, so a file named in
/// an include can never make a scan hang or fill memory.
pub fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    read_file_at_most(path, MAX_FILE_BYTES)
}

/// Like `read_file`, with a smaller size limit `max` (in bytes) for files that are always small.
pub fn read_file_at_most(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Error, ErrorKind, Read};
    let (file, len) = open_checked(path)?;
    if len > max {
        return Err(Error::new(ErrorKind::InvalidInput, format!("larger than {}", size_text(max))));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    // A file that grows while it is read is cut at the limit: what was read is what is used.
    file.take(max).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Most paths one file pattern may name. A pattern that names more is refused (reported), never
/// cut short: a shortened list could leave out a file that changes a verdict.
/// Most symbolic links followed while resolving one path inside a root (the Linux limit).
const MAX_LINKS: usize = 40;

/// Where an absolute path named in a scanned file really is: inside `root` (the root folder of a
/// disk image or copied system) when one is given, else on this system.
///
/// The path is resolved the way the image's own programs would see it: `..` never climbs above
/// the root, and a symbolic link to an absolute path starts again at the root, so nothing on
/// this machine outside the root is reached. More than 40 links give a name that cannot be
/// opened (it holds a NUL byte), so the read fails and is reported.
pub fn in_root(root: Option<&Path>, path: &Path) -> PathBuf {
    let Some(root) = root.filter(|_| path.is_absolute()) else { return path.to_path_buf() };
    let mut todo: Vec<std::ffi::OsString> = Vec::new();
    push_parts(&mut todo, path);
    let mut inside = root.to_path_buf();
    let mut depth = 0usize;
    let mut links = 0usize;
    while let Some(part) = todo.pop() {
        if part == ".." {
            if depth > 0 {
                inside.pop();
                depth -= 1;
            }
            continue;
        }
        inside.push(&part);
        let target = fs::symlink_metadata(&inside).ok().filter(|m| m.file_type().is_symlink()).and_then(|_| fs::read_link(&inside).ok());
        let Some(target) = target else {
            depth += 1;
            continue;
        };
        links += 1;
        if links > MAX_LINKS {
            return root.join("\0too-many-links");
        }
        inside.pop();
        if target.is_absolute() {
            inside = root.to_path_buf();
            depth = 0;
        }
        push_parts(&mut todo, &target);
    }
    inside
}

/// Puts the names of `path` on `todo` so that the first name is popped first; `.` and the
/// leading `/` are dropped.
fn push_parts(todo: &mut Vec<std::ffi::OsString>, path: &Path) {
    let start = todo.len();
    for c in path.components() {
        match c {
            std::path::Component::Normal(n) => todo.push(n.to_os_string()),
            std::path::Component::ParentDir => todo.push("..".into()),
            _ => {}
        }
    }
    todo[start..].reverse();
}

/// `path` found on this machine by listing a folder inside `root` (a glob match, a folder
/// entry), resolved again inside the root, since the entry itself may be a link that leads out.
/// A path outside the root gives a name that cannot be opened (it holds a NUL byte), so nothing
/// on this machine outside the root is read.
pub fn reroot(root: Option<&Path>, path: &Path) -> PathBuf {
    let Some(root) = root else { return path.to_path_buf() };
    match under(root, path) {
        Some(rest) => in_root(Some(root), &Path::new("/").join(rest)),
        None => root.join("\0outside-root"),
    }
}

/// The part of `path` below `root`, or None when `path` is not inside it. The root may be named
/// another way in `path`: by a relative path, or through a link to it; then the nearest parent
/// folder that is really the root is found. The root itself may also hold a link (on macOS the
/// temporary folder `/var` is a link to `/private/var`), so both sides are compared as real paths.
fn under(root: &Path, path: &Path) -> Option<PathBuf> {
    if let Ok(rest) = path.strip_prefix(root) {
        return Some(rest.to_path_buf());
    }
    let real_root = fs::canonicalize(root).ok()?;
    let full = std::path::absolute(path).ok()?;
    full.ancestors()
        .find(|a| fs::canonicalize(a).is_ok_and(|c| c == real_root))
        .and_then(|a| full.strip_prefix(a).ok().map(Path::to_path_buf))
}

/// Whether a file named in a scanned file exists, looked up inside `root` when there is one:
/// an absolute path the way the image's own programs would see it, a path already under the
/// root (built from a folder inside it) resolved again inside it. A relative path has no place
/// inside the image, so it counts as missing; nothing on this machine outside the root is checked.
pub fn exists_in(root: Option<&Path>, path: &Path) -> bool {
    let Some(r) = root else { return path.exists() };
    match under(r, path) {
        Some(rest) => in_root(root, &Path::new("/").join(rest)).exists(),
        None if path.is_absolute() => in_root(root, path).exists(),
        None => false,
    }
}

pub const MAX_GLOB_MATCHES: usize = 4096;

/// Expands a file pattern the way the C library's glob(3) does, which nginx, OpenSSH, OpenSSL and
/// MySQL use for their includes: `*`, `?` and `[...]` match within one name and never across `/`;
/// `**` is the same as `*`; a name that starts with `.` matches only a pattern part that starts with
/// `.`. Only paths that exist are returned, sorted. Err when the pattern names more than
/// `MAX_GLOB_MATCHES` paths.
pub fn glob(pattern: &str) -> Result<Vec<PathBuf>, String> {
    let mut found: Vec<PathBuf> = vec![PathBuf::new()];
    for part in Path::new(pattern).components() {
        let text = part.as_os_str().to_string_lossy();
        if !matches!(part, std::path::Component::Normal(_)) || !text.contains(['*', '?', '[']) {
            found.iter_mut().for_each(|p| p.push(part));
            continue;
        }
        let mut next = Vec::new();
        for dir in &found {
            let list = if dir.as_os_str().is_empty() { Path::new(".") } else { dir.as_path() };
            let Ok(entries) = fs::read_dir(list) else { continue };
            for e in entries.flatten() {
                if name_matches(text.as_bytes(), e.file_name().as_encoded_bytes()) {
                    next.push(dir.join(e.file_name()));
                }
            }
            if next.len() > MAX_GLOB_MATCHES {
                return Err(format!("the pattern names more than {MAX_GLOB_MATCHES} paths"));
            }
        }
        found = next;
    }
    found.retain(|p| !p.as_os_str().is_empty() && fs::symlink_metadata(p).is_ok());
    found.sort();
    Ok(found)
}

/// glob(3) matching of one name: `*` (any run, `**` alike), `?` (one character), `[set]`,
/// `[!set]` or `[^set]` with `a-z` ranges, and `\` to take the next character as it is.
fn name_matches(pat: &[u8], name: &[u8]) -> bool {
    if name.first() == Some(&b'.') && pat.first() != Some(&b'.') {
        return false;
    }
    let (mut p, mut n) = (0, 0);
    // Where to resume after the last `*`: (pattern index after it, name index it now covers up to).
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        let step = match pat.get(p) {
            Some(b'*') => {
                while pat.get(p) == Some(&b'*') {
                    p += 1;
                }
                star = Some((p, n));
                continue;
            }
            Some(b'?') => Some(1),
            Some(b'[') => set_matches(&pat[p..], name[n]),
            Some(b'\\') if p + 1 < pat.len() => (pat[p + 1] == name[n]).then_some(2),
            Some(&c) => (c == name[n]).then_some(1),
            None => None,
        };
        match (step, star) {
            (Some(len), _) => {
                p += len;
                n += 1;
            }
            (None, Some((sp, sn))) => {
                p = sp;
                n = sn + 1;
                star = Some((sp, sn + 1));
            }
            (None, None) => return false,
        }
    }
    pat[p..].iter().all(|&c| c == b'*')
}

/// For a pattern starting with `[`: the pattern length of the set when `c` is in it, else None.
/// A `[` with no closing `]` is an ordinary character, as in glob(3).
fn set_matches(pat: &[u8], c: u8) -> Option<usize> {
    let negate = matches!(pat.get(1), Some(b'!' | b'^'));
    let start = 1 + usize::from(negate);
    // A `]` right after `[` or `[!` is part of the set.
    let close = pat.iter().skip(start + 1).position(|&b| b == b']').map(|i| i + start + 1);
    let Some(close) = close else { return (c == b'[').then_some(1) };
    let set = &pat[start..close];
    let mut hit = false;
    let mut i = 0;
    while i < set.len() {
        if i + 2 < set.len() && set[i + 1] == b'-' {
            hit |= (set[i]..=set[i + 2]).contains(&c);
            i += 3;
        } else {
            hit |= set[i] == c;
            i += 1;
        }
    }
    (hit != negate).then_some(close + 1)
}

/// How a walk behaves.
#[derive(Debug, Clone, Copy)]
pub struct Walk {
    /// Deepest level to look at; files directly in the start folder are level 1.
    pub max_depth: usize,
    /// Follow symbolic links. Off by default; the depth limit stops a link loop.
    pub follow_links: bool,
    /// Stay on the start folder's disk; do not go into other mounted disks.
    pub one_file_system: bool,
    /// Folders listed at the same time.
    pub jobs: usize,
}

/// Threads to use when the user did not say: more than the CPU count, because on a network
/// disk the threads mostly wait for the server.
pub fn default_jobs() -> usize {
    thread::available_parallelism().map_or(1, |n| n.get()).saturating_mul(2).clamp(4, 16)
}

/// What a walk found: the picked files, sorted by path with their tag, and the folders it could not list.
#[derive(Debug)]
pub struct Found<T> {
    pub files: Vec<(PathBuf, T)>,
    pub unreadable: Vec<(PathBuf, String)>,
    /// Folders not entered: snapshot copies, recycle bins, version-control data, kernel folders
    /// and (with `one_file_system`) other disks.
    pub skipped_folders: usize,
}

impl<T> Found<T> {
    fn new() -> Self {
        Self { files: Vec::new(), unreadable: Vec::new(), skipped_folders: 0 }
    }
}

/// One folder being listed. Dropping it tells the queue the folder is done, even if listing
/// panicked, so the other threads never wait for it forever.
struct Turn<'a> {
    queue: &'a Queue,
    more: Vec<(PathBuf, usize)>,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.queue.done(std::mem::take(&mut self.more));
    }
}

struct Queue {
    /// Folders still to list (with their level) and how many threads are listing one now.
    state: Mutex<(Vec<(PathBuf, usize)>, usize)>,
    wake: Condvar,
}

impl Queue {
    /// The next folder to list, or None when no folder is left and no thread can add more.
    fn next(&self) -> Option<(PathBuf, usize)> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(job) = st.0.pop() {
                st.1 += 1;
                return Some(job);
            }
            if st.1 == 0 {
                self.wake.notify_all();
                return None;
            }
            st = self.wake.wait(st).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn done(&self, more: Vec<(PathBuf, usize)>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.1 -= 1;
        let wake_all = more.len() > 1 || st.1 == 0;
        st.0.extend(more);
        drop(st);
        if wake_all {
            self.wake.notify_all();
        } else {
            self.wake.notify_one();
        }
    }
}

fn skipped(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy();
    SKIPPED_FOLDERS.iter().any(|s| name.eq_ignore_ascii_case(s))
}

#[cfg(unix)]
fn device_of(path: &Path, follow: bool) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let meta = if follow { fs::metadata(path) } else { fs::symlink_metadata(path) };
    meta.ok().map(|m| m.dev())
}

#[cfg(not(unix))]
fn device_of(_path: &Path, _follow: bool) -> Option<u64> {
    None
}

struct Lister<'a, F> {
    walk: Walk,
    device: Option<u64>,
    pick: &'a F,
}

impl<F> Lister<'_, F> {
    /// Lists one folder: picked files go to `found`, sub-folders are returned for later.
    fn list<T>(&self, dir: &Path, level: usize, found: &mut Found<T>) -> Vec<(PathBuf, usize)>
    where
        F: Fn(&Path) -> Option<T>,
    {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) => {
                found.unreadable.push((dir.to_path_buf(), e.to_string()));
                return Vec::new();
            }
        };
        let mut sub = Vec::new();
        for entry in entries.flatten() {
            let Ok(mut kind) = entry.file_type() else { continue };
            let path = entry.path();
            if kind.is_symlink() {
                if !self.walk.follow_links {
                    continue;
                }
                let Ok(meta) = fs::metadata(&path) else { continue };
                kind = meta.file_type();
            }
            if kind.is_file() {
                if let Some(tag) = (self.pick)(&path) {
                    found.files.push((path, tag));
                }
            } else if kind.is_dir() && level + 1 < self.walk.max_depth {
                if self.enter(&path, &entry.file_name()) {
                    sub.push((path, level + 1));
                } else {
                    found.skipped_folders += 1;
                }
            }
        }
        sub
    }

    fn enter(&self, path: &Path, name: &std::ffi::OsStr) -> bool {
        if skipped(name) || VIRTUAL_ROOTS.iter().any(|v| path == Path::new(v)) {
            return false;
        }
        self.device.is_none() || device_of(path, self.walk.follow_links) == self.device
    }
}

/// Walks the folder `root` and keeps the files `pick` gives a tag to. Sorted by path, so the
/// result is the same on every run whatever order the threads finish in.
pub fn find_files<T: Send, F: Fn(&Path) -> Option<T> + Sync>(root: &Path, walk: Walk, pick: &F) -> Found<T> {
    let mut found = Found::new();
    if walk.max_depth == 0 {
        return found;
    }
    let device = if walk.one_file_system { device_of(root, true) } else { None };
    let lister = Lister { walk, device, pick };
    let queue = Queue { state: Mutex::new((vec![(root.to_path_buf(), 0)], 0)), wake: Condvar::new() };
    let worker = || {
        let mut mine = Found::new();
        while let Some((dir, level)) = queue.next() {
            let mut turn = Turn { queue: &queue, more: Vec::new() };
            turn.more = lister.list(&dir, level, &mut mine);
        }
        mine
    };
    if walk.jobs <= 1 {
        found = worker();
    } else {
        thread::scope(|s| {
            let handles: Vec<_> = (0..walk.jobs)
                .filter_map(|_| thread::Builder::new().stack_size(THREAD_STACK).spawn_scoped(s, worker).ok())
                .collect();
            for h in handles {
                if let Ok(mine) = h.join() {
                    found.files.extend(mine.files);
                    found.unreadable.extend(mine.unreadable);
                    found.skipped_folders += mine.skipped_folders;
                }
            }
        });
    }
    found.files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    found.unreadable.sort_unstable();
    found
}

/// Runs `f` on every item using up to `jobs` threads; results keep the items' order.
pub fn par_map<T: Sync, R: Send, F: Fn(&T) -> R + Sync>(items: &[T], jobs: usize, f: F) -> Vec<R> {
    let jobs = jobs.min(items.len());
    if jobs <= 1 {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let work = || {
        let mut mine = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(i) else { return mine };
            mine.push((i, f(item)));
        }
    };
    let mut done: Vec<(usize, R)> = Vec::with_capacity(items.len());
    thread::scope(|s| {
        let handles: Vec<_> =
            (0..jobs).filter_map(|_| thread::Builder::new().stack_size(THREAD_STACK).spawn_scoped(s, work).ok()).collect();
        // If no thread could start, do the work here.
        if handles.is_empty() {
            done.extend(work());
        }
        for h in handles {
            if let Ok(mine) = h.join() {
                done.extend(mine);
            }
        }
    });
    done.sort_unstable_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, r)| r).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn paths_inside_a_root_never_lead_out_of_it() {
        let t = Tree::new("root");
        let r = t.0.as_path();
        t.file("etc/ssl/openssl.cnf");
        let root = Some(r);
        // Without a root, or for a relative path, nothing changes.
        assert_eq!(in_root(None, Path::new("/etc/x")), Path::new("/etc/x"));
        assert_eq!(in_root(root, Path::new("etc/x")), Path::new("etc/x"));
        // `..` stops at the root.
        assert_eq!(in_root(root, Path::new("/../../etc/./ssl/../ssl/openssl.cnf")), r.join("etc/ssl/openssl.cnf"));
        // A link to an absolute path starts again at the root, as in the image itself.
        fs::create_dir_all(r.join("usr/lib/ssl")).unwrap();
        std::os::unix::fs::symlink("/etc/ssl/openssl.cnf", r.join("usr/lib/ssl/openssl.cnf")).unwrap();
        assert_eq!(in_root(root, Path::new("/usr/lib/ssl/openssl.cnf")), r.join("etc/ssl/openssl.cnf"));
        std::os::unix::fs::symlink("../../../../../../etc", r.join("usr/lib/up")).unwrap();
        assert_eq!(in_root(root, Path::new("/usr/lib/up/ssl/openssl.cnf")), r.join("etc/ssl/openssl.cnf"));
        // A match found by listing a folder is resolved again.
        assert_eq!(reroot(root, &r.join("usr/lib/ssl/openssl.cnf")), r.join("etc/ssl/openssl.cnf"));
        assert_eq!(reroot(root, &r.join("usr/../../outside")), r.join("outside"));
        assert_eq!(reroot(None, Path::new("/a/../b")), Path::new("/a/../b"));
        // File references are looked up inside the root only.
        fs::create_dir_all(r.join("etc/ssl")).unwrap();
        fs::write(r.join("etc/ssl/openssl.cnf"), "x").unwrap();
        assert!(exists_in(root, Path::new("/etc/ssl/openssl.cnf")));
        assert!(exists_in(root, &r.join("usr/lib/ssl/openssl.cnf")));
        assert!(!exists_in(root, Path::new("/etc/passwd")), "this machine's file is not looked at");
        assert!(!exists_in(root, Path::new("etc/ssl/openssl.cnf")), "a relative path has no place in the image");
        // The root named through a link to it, or by a relative path, is still the root.
        let link = std::env::temp_dir().join(format!("pqchunter-reroot-link-{}", std::process::id()));
        std::os::unix::fs::symlink(r, &link).unwrap();
        assert_eq!(reroot(root, &link.join("etc/ssl/openssl.cnf")), r.join("etc/ssl/openssl.cnf"));
        assert!(exists_in(root, &link.join("etc/ssl/openssl.cnf")));
        fs::remove_file(&link).unwrap();
        // The root may itself be named through a link (as macOS's /var is), and is still the root.
        let real = fs::canonicalize(r).unwrap();
        let named = std::env::temp_dir().join(format!("pqchunter-root-named-by-link-{}", std::process::id()));
        std::os::unix::fs::symlink(&real, &named).unwrap();
        assert_eq!(reroot(Some(&named), &real.join("etc/ssl/openssl.cnf")), named.join("etc/ssl/openssl.cnf"));
        assert!(exists_in(Some(&named), &real.join("etc/ssl/openssl.cnf")));
        fs::remove_file(&named).unwrap();
        // A path that is not under the root is never read.
        assert_eq!(reroot(root, Path::new("/etc/passwd")), r.join("\0outside-root"));
        // A loop of links gives a name that cannot be opened.
        std::os::unix::fs::symlink("/loop", r.join("loop")).unwrap();
        assert!(fs::metadata(in_root(root, Path::new("/loop/x"))).is_err());
    }

    struct Tree(PathBuf);
    impl Tree {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!("pqchunter-walk-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            Self(d)
        }
        fn file(&self, rel: &str) {
            let f = self.0.join(rel);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, b"x").unwrap();
        }
        /// A file of `len` bytes that takes no disk space (a sparse file).
        fn sized(&self, name: &str, len: u64) -> PathBuf {
            let p = self.0.join(name);
            fs::File::create(&p).unwrap().set_len(len).unwrap();
            p
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn walk(jobs: usize, max_depth: usize) -> Walk {
        Walk { max_depth, follow_links: false, one_file_system: false, jobs }
    }

    fn conf(p: &Path) -> Option<u8> {
        p.extension().is_some_and(|e| e == "conf").then_some(1)
    }

    fn names<T>(root: &Path, f: &Found<T>) -> Vec<String> {
        f.files.iter().map(|(p, _)| p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/")).collect()
    }

    #[test]
    fn names_match_like_glob3() {
        let m = |p: &str, n: &str| name_matches(p.as_bytes(), n.as_bytes());
        assert!(m("*.conf", "a.conf") && m("**.conf", "a.conf") && !m("*.conf", "a.conf.bak"));
        assert!(m("a?c", "abc") && !m("a?c", "ac"));
        assert!(m("[ab]x", "bx") && !m("[!ab]x", "bx") && m("[^ab]x", "cx") && m("[a-c]", "b") && !m("[a-c]", "d"));
        assert!(m("[]]", "]") && m("[", "[") && m("a\\*", "a*") && !m("a\\*", "ab"));
        assert!(!m("*", ".hidden") && m(".*", ".hidden") && m("*", "x") && m("*a*b", "xxaxxb") && !m("*a*b", "xxaxx"));
        assert!(m("", "") && !m("", "x") && m("*", ""));
    }

    #[test]
    fn glob_is_one_level_per_star_and_refuses_huge_lists() {
        let d = std::env::temp_dir().join(format!("pqchunter-glob-{}", std::process::id()));
        for f in ["a/x.conf", "a/deep/y.conf", "a/.hidden.conf", "b/z.conf"] {
            let p = d.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "x").unwrap();
        }
        let g = |p: &str| glob(&d.join(p).to_string_lossy()).unwrap();
        assert_eq!(g("a/*.conf"), vec![d.join("a/x.conf")]);
        // `**` is `*`: one level, not every folder below.
        assert_eq!(g("**/*.conf"), vec![d.join("a/x.conf"), d.join("b/z.conf")]);
        assert_eq!(g("a/.*.conf"), vec![d.join("a/.hidden.conf")]);
        assert_eq!(g("a/x.conf"), vec![d.join("a/x.conf")]);
        assert!(g("a/none.conf").is_empty() && g("nowhere/*").is_empty());
        for i in 0..=MAX_GLOB_MATCHES {
            fs::write(d.join(format!("b/{i}.many")), "").unwrap();
        }
        assert!(glob(&d.join("b/*.many").to_string_lossy()).is_err());
        let file = d.join("a/x.conf");
        assert_eq!(read_file(&file).unwrap(), b"x");
        assert!(read_file(&d).is_err());
        #[cfg(unix)]
        {
            assert!(read_file(Path::new("/dev/zero")).is_err());
            // A named pipe with no writer: opening it must not wait.
            let fifo = d.join("pipe");
            assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
            assert!(read_file(&fifo).is_err() && read_head(&fifo).is_none());
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn picks_by_name_skips_copies_and_keeps_to_the_depth() {
        let t = Tree::new("pick");
        for f in [
            "a.conf", "b.txt", "x/c.conf", "x/y/d.conf", "x/y/z/e.conf", ".snapshot/hourly.0/a.conf", ".ZFS/snap/a.conf",
            "#recycle/a.conf", ".git/a.conf", "@eaDir/a.conf",
        ] {
            t.file(f);
        }
        for jobs in [1, 4] {
            let found = find_files(&t.0, walk(jobs, 3), &conf);
            assert_eq!(names(&t.0, &found), ["a.conf", "x/c.conf", "x/y/d.conf"], "jobs {jobs}");
            assert_eq!(found.skipped_folders, 5);
            assert!(found.unreadable.is_empty());
        }
        assert!(find_files(&t.0, walk(4, 0), &conf).files.is_empty());
        assert_eq!(names(&t.0, &find_files(&t.0, walk(2, 1), &conf)), ["a.conf"]);
    }

    #[test]
    fn many_folders_in_parallel_give_the_same_sorted_list() {
        let t = Tree::new("wide");
        for i in 0..40 {
            t.file(&format!("d{i:02}/s/f.conf"));
        }
        let one = find_files(&t.0, walk(1, 8), &conf);
        let many = find_files(&t.0, walk(16, 8), &conf);
        assert_eq!(one.files.len(), 40);
        assert_eq!(names(&t.0, &one), names(&t.0, &many));
    }

    #[test]
    fn a_missing_start_folder_is_reported() {
        let found = find_files(Path::new("/no/such/pqchunter/folder"), walk(4, 4), &conf);
        assert!(found.files.is_empty());
        assert_eq!(found.unreadable.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn links_are_followed_only_when_asked_and_loops_stop_at_the_depth() {
        let t = Tree::new("links");
        t.file("real/a.conf");
        std::os::unix::fs::symlink(t.0.join("real"), t.0.join("link")).unwrap();
        std::os::unix::fs::symlink(&t.0, t.0.join("real/up")).unwrap();
        std::os::unix::fs::symlink(t.0.join("real/a.conf"), t.0.join("b.conf")).unwrap();
        assert_eq!(names(&t.0, &find_files(&t.0, walk(2, 6), &conf)), ["real/a.conf"]);
        let follow = Walk { follow_links: true, ..walk(2, 3) };
        let got = names(&t.0, &find_files(&t.0, follow, &conf));
        assert!(got.contains(&"b.conf".to_string()) && got.contains(&"link/a.conf".to_string()), "{got:?}");
        assert!(got.len() < 10, "{got:?}");
        // One file system: the start folder's own disk is still walked.
        let same = Walk { one_file_system: true, ..walk(2, 6) };
        assert_eq!(names(&t.0, &find_files(&t.0, same, &conf)), ["real/a.conf"]);
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_folder_is_reported_and_the_rest_is_walked() {
        use std::os::unix::fs::PermissionsExt;
        let t = Tree::new("perm");
        t.file("ok/a.conf");
        t.file("locked/b.conf");
        let locked = t.0.join("locked");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let found = find_files(&t.0, walk(4, 4), &conf);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(names(&t.0, &found).contains(&"ok/a.conf".to_string()));
        // Root can read any folder; then there is nothing to report.
        if names(&t.0, &found).len() == 1 {
            assert_eq!(found.unreadable[0].0, locked);
        }
    }

    #[test]
    fn a_panic_while_listing_does_not_hang_the_other_threads() {
        let t = Tree::new("panic");
        for i in 0..8 {
            t.file(&format!("d{i}/boom.conf"));
        }
        let boom = |p: &Path| -> Option<u8> { if p.ends_with("d3/boom.conf") { panic!("test") } else { conf(p) } };
        // The walk ends; only the files the failed thread had found are lost.
        let found = find_files(&t.0, walk(4, 4), &boom);
        assert!(found.files.len() < 8);
    }

    #[test]
    fn heads_are_read_once_and_bounded() {
        let t = Tree::new("head");
        t.file("small.conf");
        let big = t.0.join("big.txt");
        fs::write(&big, vec![b'a'; HEAD_BYTES + 10]).unwrap();
        fs::write(t.0.join("empty"), b"").unwrap();
        fs::write(t.0.join("bin"), b"a\0b").unwrap();
        let small = read_head(&t.0.join("small.conf")).unwrap();
        assert!(!small.cut && small.text() == "x" && !small.is_binary());
        let h = read_head(&big).unwrap();
        assert!(h.cut && h.bytes.len() == HEAD_BYTES);
        assert!(read_head(&t.0.join("empty")).is_none() && read_head(&t.0.join("missing")).is_none());
        assert!(read_head(&t.0.join("bin")).unwrap().is_binary());
    }

    #[test]
    fn par_map_keeps_order() {
        let items: Vec<usize> = (0..1000).collect();
        assert_eq!(par_map(&items, 8, |i| i * 2), items.iter().map(|i| i * 2).collect::<Vec<_>>());
        assert_eq!(par_map(&items[..1], 8, |i| i + 1), [1]);
        assert!(par_map(&items[..0], 8, |i| *i).is_empty());
        assert!(default_jobs() >= 4 && default_jobs() <= 16);
    }

    // ---- Why a file's first part was not read, kept so a "not scanned" note can say so ----

    /// The name of the `Unread` value, or "head" for a file that was read.
    fn kind(r: &Result<Head, Unread>) -> &'static str {
        use std::io::ErrorKind;
        match r {
            Ok(_) => "head",
            Err(Unread::NotRegular) => "not regular",
            Err(Unread::Empty) => "empty",
            Err(Unread::TooLarge) => "too large",
            Err(Unread::Io(e)) if e.kind() == ErrorKind::NotFound => "not found",
            Err(Unread::Io(e)) if e.kind() == ErrorKind::PermissionDenied => "denied",
            Err(Unread::Io(_)) => "other io",
        }
    }

    #[test]
    fn each_reason_a_file_is_not_read_is_kept() {
        let d = Tree::new("head-reasons");
        let text = d.0.join("small.conf");
        fs::write(&text, b"x").unwrap();
        let Ok(head) = try_read_head(&text) else { panic!("a small text file is read") };
        assert!(head.bytes == b"x" && !head.cut);
        assert_eq!(kind(&try_read_head(&d.0.join("missing"))), "not found");
        assert_eq!(kind(&try_read_head(&d.sized("empty", 0))), "empty");
        // A folder is not a regular file on every system.
        assert_eq!(kind(&try_read_head(&d.0)), "not regular");
        // Exactly 16 MiB is still read (its first part); one byte more is too large.
        let Ok(edge) = try_read_head(&d.sized("edge", MAX_FILE_BYTES)) else { panic!("16 MiB is read") };
        assert!(edge.cut && edge.bytes.len() == HEAD_BYTES);
        assert_eq!(kind(&try_read_head(&d.sized("over", MAX_FILE_BYTES + 1))), "too large");
        assert_eq!(kind(&try_read_head(&d.sized("big", 17 << 20))), "too large");
        // A name below a file is neither missing nor denied: some other read error.
        assert_eq!(kind(&try_read_head(&text.join("below"))), if cfg!(unix) { "other io" } else { "not found" });
    }

    #[test]
    fn read_head_is_the_head_or_nothing() {
        let d = Tree::new("head-same");
        let text = d.0.join("a.conf");
        fs::write(&text, b"abc").unwrap();
        for p in [text.clone(), d.0.join("missing"), d.sized("empty", 0), d.sized("big", 17 << 20), d.0.clone()] {
            assert_eq!(read_head(&p).map(|h| h.bytes), try_read_head(&p).ok().map(|h| h.bytes), "{}", p.display());
        }
    }

    #[test]
    fn the_reasons_read_as_the_not_scanned_note_shows_them() {
        use std::io::{Error, ErrorKind};
        assert_eq!(Unread::TooLarge.to_string(), "larger than 16 MiB, the most PQCHunter reads from one file; split it");
        assert_eq!(Unread::Io(Error::from(ErrorKind::NotFound)).to_string(), "no such file or folder");
        assert_eq!(Unread::Io(Error::other("disk gone")).to_string(), "cannot be read: disk gone");
        // As a plain I/O error, the system's own error is kept and anything else is "not a regular file".
        assert_eq!(Error::from(Unread::Io(Error::other("disk gone"))).to_string(), "disk gone");
        assert_eq!(Error::from(Unread::NotRegular).to_string(), "not a regular file");
        assert_eq!(read_file_at_most(&std::env::current_exe().unwrap(), 2048).unwrap_err().to_string(), "larger than 2 KiB");
    }

    #[cfg(unix)]
    #[test]
    fn a_pipe_is_not_regular_and_never_blocks() {
        let d = Tree::new("head-fifo");
        let p = d.0.join("pipe");
        assert!(std::process::Command::new("mkfifo").arg(&p).status().unwrap().success(), "mkfifo");
        // No one writes to the pipe: a blocking open would wait for ever, so read it on another
        // thread and fail the test if it does not finish in time.
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(kind(&try_read_head(&p)));
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(10)).expect("reading a pipe's head must not block");
        assert_eq!(got, "not regular");
    }

    #[cfg(unix)]
    #[test]
    fn a_file_without_read_right_is_an_io_error() {
        use std::os::unix::fs::PermissionsExt;
        let d = Tree::new("head-perm");
        let p = d.0.join("locked.conf");
        fs::write(&p, b"x").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
        // Root may read any file; then there is no error to see.
        let root = fs::read(&p).is_ok();
        let got = kind(&try_read_head(&p));
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(got, if root { "head" } else { "denied" });
    }
}
