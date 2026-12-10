//! Writes the output file so that a failed run never destroys the old one: the text goes to
//! `OUT.<process id>.part`, made with `create_new`, which is synced and then renamed over `OUT`.

use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process;

/// Size of the one buffer the output goes through.
const WRITE_BUF: usize = 64 * 1024;
/// The longest file name most file systems take, in bytes.
const NAME_MAX: usize = 255;
/// The text when the side file cannot be made for lack of rights.
const FOLDER_NOT_WRITABLE: &str = "its folder must be writable (the new file is made next to it, then renamed)";

/// Writes `OUT` through its side file. `body` gets a 64 KiB buffered writer; its error is
/// returned as it is. Any other failure is "cannot write OUT: <reason>". On any error the side
/// file is removed and `OUT` is left exactly as it was. A read-only `OUT` is refused on every
/// system. An `OUT` that is not a plain file (a device or a pipe), and on Unix /dev/stdout,
/// /dev/stderr, /dev/fd/N and /proc/self/fd/N, is written straight.
/// pqchunter-cli has its own copy (`write_atomic` in crates/pqchunter-cli/src/main.rs).
pub fn write_atomic<T>(out: &Path, body: impl FnOnce(&mut dyn Write) -> Result<T, String>) -> Result<T, String> {
    if is_special(out) {
        return write_straight(out, open_stream(out), body);
    }
    let keep = match old_permissions(out).map_err(|e| cannot_write(out, &e))? {
        Old::NotPlain => return write_straight(out, open_not_plain(out), body),
        Old::Keep(keep) => keep,
    };
    let part = side_name(out);
    let file = create_side_file(&part, out)?;
    let done = fill(out, file, keep, body).and_then(|v| rename_into_place(&part, out).map(|()| v).map_err(|e| cannot_write(out, &e)));
    if done.is_err() {
        let _ = fs::remove_file(&part);
    }
    done
}

/// Writes the output to stdout, straight and through the same buffer, for `-o -`.
pub fn write_stdout<T>(body: impl FnOnce(&mut dyn Write) -> Result<T, String>) -> Result<T, String> {
    write_straight(Path::new("stdout"), stdout_file(), body)
}

/// A second handle on stdout, as a file, so stdout is written by the same code as a device.
#[cfg(unix)]
fn stdout_file() -> io::Result<fs::File> {
    use std::os::fd::AsFd;
    io::stdout().as_fd().try_clone_to_owned().map(fs::File::from)
}

/// A second handle on stdout, as a file, so stdout is written by the same code as a device.
#[cfg(windows)]
fn stdout_file() -> io::Result<fs::File> {
    use std::os::windows::io::AsHandle;
    io::stdout().as_handle().try_clone_to_owned().map(fs::File::from)
}

/// The side file's name: `OUT.<process id>.part`. When that name would be longer than a file
/// name may be, the name of `OUT` is cut (on a letter boundary) to make room for the ending.
fn side_name(out: &Path) -> PathBuf {
    let end = format!(".{}.part", process::id());
    let name = out.file_name().unwrap_or_default();
    if name.len() + end.len() <= NAME_MAX {
        let mut whole = out.as_os_str().to_owned();
        whole.push(&end);
        return PathBuf::from(whole);
    }
    let name = name.to_string_lossy();
    let cut = (0..=NAME_MAX - end.len()).rev().find(|&i| name.is_char_boundary(i)).unwrap_or(0);
    out.with_file_name(format!("{}{end}", &name[..cut]))
}

/// True for a name of a stream this program already has open: /dev/stdout, /dev/stderr,
/// /dev/fd/N or /proc/self/fd/N. No side file can be made next to it. Other names under /dev
/// (such as /dev/shm, which anyone can write to) take the usual side file.
#[cfg(unix)]
fn is_special(out: &Path) -> bool {
    out.to_str().is_some_and(|s| matches!(s, "/dev/stdout" | "/dev/stderr") || is_fd_name(s, "/dev/fd/") || is_fd_name(s, "/proc/self/fd/"))
}

/// True when `name` is `prefix` followed by a file number only, such as /dev/fd/1.
#[cfg(unix)]
fn is_fd_name(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// No such names outside Unix.
#[cfg(not(unix))]
fn is_special(_out: &Path) -> bool {
    false
}

/// The one text for a file that cannot be written.
fn cannot_write(out: &Path, e: &io::Error) -> String {
    format!("cannot write {}: {e}", out.display())
}

/// What is already at the output's name.
enum Old {
    /// Nothing, or a plain file whose permissions the new file takes (so a private file stays
    /// private).
    Keep(Option<fs::Permissions>),
    /// A device such as /dev/null, or a pipe: a rename cannot replace it, so it is written straight.
    NotPlain,
}

/// Looks at what is at the output's name. A read-only file is an error: on Unix a rename would
/// replace it and on Windows it would fail, so it is refused first and every system behaves the same.
fn old_permissions(out: &Path) -> io::Result<Old> {
    match fs::metadata(out) {
        Ok(m) if m.permissions().readonly() => Err(io::Error::other("it is read-only")),
        Ok(m) if !m.is_file() => Ok(Old::NotPlain),
        Ok(m) => Ok(Old::Keep(Some(m.permissions()))),
        Err(_) => Ok(Old::Keep(None)),
    }
}

/// Makes the side file, readable by its owner only until the old file's permissions are copied.
/// `create_new` fails when the name exists, even as a link, so a link planted there is never
/// followed. A side file left by a stopped run has another process id and never blocks.
fn create_side_file(part: &Path, out: &Path) -> Result<fs::File, String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(part).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => format!("{} already exists; remove it", part.display()),
        io::ErrorKind::PermissionDenied => format!("cannot write {}: {FOLDER_NOT_WRITABLE}", out.display()),
        _ => cannot_write(out, &e),
    })
}

/// Gives the side file the old file's permissions (on the open file, never by name), runs `body`
/// into it through the buffer, then syncs it to disk, so a crash after the rename cannot leave
/// an empty file.
fn fill<T>(out: &Path, file: fs::File, keep: Option<fs::Permissions>, body: impl FnOnce(&mut dyn Write) -> Result<T, String>) -> Result<T, String> {
    let fail = |e: io::Error| cannot_write(out, &e);
    if let Some(p) = keep {
        file.set_permissions(p).map_err(fail)?;
    }
    let mut w = BufWriter::with_capacity(WRITE_BUF, file);
    let v = body(&mut w)?;
    let file = w.into_inner().map_err(|e| fail(e.into_error()))?;
    file.sync_data().map_err(fail)?;
    Ok(v)
}

/// Writes straight into `file`, opened from `out` without a side file.
fn write_straight<T>(out: &Path, file: io::Result<fs::File>, body: impl FnOnce(&mut dyn Write) -> Result<T, String>) -> Result<T, String> {
    let fail = |e: io::Error| cannot_write(out, &e);
    let mut w = BufWriter::with_capacity(WRITE_BUF, file.map_err(fail)?);
    let v = body(&mut w)?;
    w.flush().map_err(fail)?;
    Ok(v)
}

/// Opens `OUT` for writing as it is, without emptying it (a device or a pipe has nothing to
/// empty, and /dev/stdout may stand for a file the shell has just emptied or appends to).
fn open_straight(out: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new().write(true).create(true).truncate(false).open(out)
}

/// Opens a stream name such as /dev/stdout. It is never made: only something already open
/// is written, and at its end, so a file the shell opened with `>>` is not overwritten.
fn open_stream(out: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new().append(true).open(out)
}

/// Opens an `OUT` that was not a plain file, and checks the opened file, not the name: if the
/// name was swapped for a plain file (or a link to one) after it was first checked, or is gone
/// and was made anew, nothing is written into it.
fn open_not_plain(out: &Path) -> io::Result<fs::File> {
    let file = open_straight(out)?;
    if file.metadata()?.is_file() {
        return Err(io::Error::other("it changed while being written; run again"));
    }
    Ok(file)
}

/// Renames the side file over `OUT`. A virus scanner or indexer can hold a file for a moment, so a
/// rename refused for that reason (access denied or a sharing violation) is tried again, up to 5
/// more times, 100 ms apart.
#[cfg(windows)]
fn rename_into_place(part: &Path, out: &Path) -> io::Result<()> {
    let mut tries = 0;
    loop {
        match fs::rename(part, out) {
            Err(e) if tries < 5 && matches!(e.raw_os_error(), Some(5 | 32)) => tries += 1,
            done => return done,
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Renames the side file over `OUT`.
#[cfg(not(windows))]
fn rename_into_place(part: &Path, out: &Path) -> io::Result<()> {
    fs::rename(part, out)
}

// Each assert counts towards the complexity limit, so the limit is for the code, not its tests.
#[cfg(test)]
#[allow(clippy::cognitive_complexity)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::process;

    /// A name swapped for a plain file after it was checked is never written into.
    #[test]
    fn a_plain_file_is_never_written_straight() {
        let p = std::env::temp_dir().join(format!("pqchunter-not-plain-{}-{}", std::process::id(), line!()));
        std::fs::write(&p, b"keep").unwrap();
        assert!(open_not_plain(&p).is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"keep");
        let _ = std::fs::remove_file(&p);
    }

    /// A device is still opened for writing.
    #[cfg(unix)]
    #[test]
    fn a_device_opens_for_writing() {
        assert!(open_not_plain(std::path::Path::new("/dev/null")).is_ok());
    }

    const OLD: &[u8] = b"the old cbom\n";

    /// Writes bytes the way the converter's body does.
    fn put(bytes: &'static [u8]) -> impl FnOnce(&mut dyn Write) -> Result<(), String> {
        move |w| w.write_all(bytes).map_err(|e| e.to_string())
    }

    /// A folder of its own for one test, removed at the end. Tests run as threads of one process,
    /// so each needs its own folder: they share one process id and so one side-file name.
    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("nmap-to-cbom-out-{tag}-{}", process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        /// The output file, holding the old CBOM.
        fn old_out(&self) -> PathBuf {
            let out = self.0.join("r.cbom.json");
            fs::write(&out, OLD).unwrap();
            out
        }

        /// Every name in the folder, sorted.
        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
            names.sort();
            names
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The side file this process writes before the rename.
    fn part(out: &Path) -> PathBuf {
        PathBuf::from(format!("{}.{}.part", out.display(), process::id()))
    }

    /// Makes a file writable again, so it can be removed on every system.
    #[allow(clippy::permissions_set_readonly_false)]
    fn make_writable(p: &Path) {
        let mut perm = fs::metadata(p).unwrap().permissions();
        perm.set_readonly(false);
        fs::set_permissions(p, perm).unwrap();
    }

    #[test]
    fn a_normal_write_replaces_the_old_file_and_leaves_no_side_file() {
        let d = Dir::new("normal");
        let out = d.old_out();
        write_atomic(&out, put(b"the new cbom\n")).expect("the write succeeds");
        assert_eq!(fs::read(&out).unwrap(), b"the new cbom\n");
        assert_eq!(d.names(), ["r.cbom.json"], "no side file is left");
    }

    #[test]
    fn a_new_file_is_written_where_none_was_and_the_body_value_comes_back() {
        let d = Dir::new("fresh");
        let out = d.0.join("r.cbom.json");
        let n = write_atomic(&out, |w| w.write_all(b"first\n").map(|()| 7).map_err(|e| e.to_string())).expect("the write succeeds");
        assert_eq!(n, 7);
        assert_eq!(fs::read(&out).unwrap(), b"first\n");
        assert_eq!(d.names(), ["r.cbom.json"]);
    }

    #[test]
    fn the_body_writes_into_the_side_file_not_into_out() {
        let d = Dir::new("side");
        let out = d.old_out();
        write_atomic(&out, |w| {
            w.write_all(b"new\n").map_err(|e| e.to_string())?;
            w.flush().map_err(|e| e.to_string())?;
            assert_eq!(fs::read(&out).unwrap(), OLD, "OUT is untouched until the rename");
            assert!(fs::symlink_metadata(part(&out)).is_ok(), "the side file exists while writing");
            Ok(())
        })
        .expect("the write succeeds");
        assert_eq!(fs::read(&out).unwrap(), b"new\n");
    }

    #[test]
    fn a_body_error_keeps_the_old_file_and_comes_back_as_it_is() {
        let d = Dir::new("middle");
        let out = d.old_out();
        let err = write_atomic(&out, |w| -> Result<(), String> {
            w.write_all(b"half of the new cb").map_err(|e| e.to_string())?;
            Err(String::from("the XML ends early; the scan did not finish"))
        })
        .expect_err("the body fails");
        assert_eq!(err, "the XML ends early; the scan did not finish");
        assert_eq!(fs::read(&out).unwrap(), OLD, "the old file is byte-identical");
        assert_eq!(d.names(), ["r.cbom.json"], "the side file is removed");
    }

    #[test]
    fn a_body_error_with_no_old_file_leaves_nothing() {
        let d = Dir::new("middle-new");
        let out = d.0.join("r.cbom.json");
        let err = write_atomic(&out, |_| -> Result<(), String> { Err(String::from("refused")) });
        assert_eq!(err, Err(String::from("refused")));
        assert!(d.names().is_empty(), "{:?}", d.names());
    }

    #[test]
    fn a_missing_folder_fails_cleanly() {
        let d = Dir::new("missing");
        let out = d.0.join("no-such-folder").join("r.cbom.json");
        let err = write_atomic(&out, put(b"new\n")).expect_err("the folder is missing");
        assert!(err.starts_with(&format!("cannot write {}: ", out.display())), "{err}");
        assert!(d.names().is_empty(), "nothing is written: {:?}", d.names());
    }

    #[test]
    fn a_read_only_file_is_refused_on_every_system() {
        let d = Dir::new("read-only");
        let out = d.old_out();
        let mut perm = fs::metadata(&out).unwrap().permissions();
        perm.set_readonly(true);
        fs::set_permissions(&out, perm).unwrap();
        let mut ran = false;
        let err = write_atomic(&out, |w| {
            ran = true;
            w.write_all(b"new\n").map_err(|e| e.to_string())
        });
        let names = d.names();
        let kept = fs::read(&out).unwrap();
        make_writable(&out);
        assert_eq!(err, Err(format!("cannot write {}: it is read-only", out.display())));
        assert!(!ran, "refused before anything is converted");
        assert_eq!(kept, OLD, "the old file is byte-identical");
        assert_eq!(names, ["r.cbom.json"], "no side file is left");
    }

    #[test]
    fn a_side_file_planted_with_this_process_id_is_refused_and_left_alone() {
        let d = Dir::new("planted");
        let out = d.old_out();
        let planted = part(&out);
        fs::write(&planted, b"planted\n").unwrap();
        let err = write_atomic(&out, put(b"new\n"));
        assert_eq!(err, Err(format!("{} already exists; remove it", planted.display())));
        assert_eq!(fs::read(&out).unwrap(), OLD, "the old file is byte-identical");
        assert_eq!(fs::read(&planted).unwrap(), b"planted\n", "the planted file is not written to");
        let mut want = vec![format!("r.cbom.json.{}.part", process::id()), String::from("r.cbom.json")];
        want.sort();
        assert_eq!(d.names(), want, "no other side file is made");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_planted_as_the_side_file_is_never_followed() {
        let d = Dir::new("link");
        let out = d.old_out();
        let target = d.0.join("target.txt");
        fs::write(&target, b"someone else's file\n").unwrap();
        let planted = part(&out);
        std::os::unix::fs::symlink(&target, &planted).unwrap();
        let err = write_atomic(&out, put(b"new\n"));
        assert_eq!(err, Err(format!("{} already exists; remove it", planted.display())));
        assert_eq!(fs::read(&target).unwrap(), b"someone else's file\n", "the link's target is unchanged");
        assert!(fs::symlink_metadata(&planted).unwrap().file_type().is_symlink(), "the link is left as it was");
        assert_eq!(fs::read(&out).unwrap(), OLD, "the old file is byte-identical");
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_link_planted_as_the_side_file_creates_nothing() {
        let d = Dir::new("dangling");
        let out = d.old_out();
        let target = d.0.join("would-be-created.txt");
        let planted = part(&out);
        std::os::unix::fs::symlink(&target, &planted).unwrap();
        let err = write_atomic(&out, put(b"new\n"));
        assert_eq!(err, Err(format!("{} already exists; remove it", planted.display())));
        assert!(fs::symlink_metadata(&target).is_err(), "nothing is made through the link");
        assert_eq!(fs::read(&out).unwrap(), OLD);
    }

    #[cfg(unix)]
    #[test]
    fn a_device_is_written_straight_without_a_side_file() {
        let out = Path::new("/dev/null");
        write_atomic(out, put(b"new\n")).expect("a device is written straight");
        assert!(fs::symlink_metadata(part(out)).is_err(), "no side file is made next to a device");
        assert!(!fs::metadata(out).unwrap().is_file(), "the device is still a device");
    }

    #[test]
    fn a_side_file_left_by_another_process_does_not_block() {
        let d = Dir::new("leftover");
        let out = d.old_out();
        // No running process has id 0 or the largest id, so neither is this one's.
        let leftovers = [d.0.join("r.cbom.json.0.part"), d.0.join(format!("r.cbom.json.{}.part", u32::MAX))];
        for l in &leftovers {
            fs::write(l, b"left by a killed run\n").unwrap();
        }
        write_atomic(&out, put(b"new\n")).expect("an old leftover never blocks");
        assert_eq!(fs::read(&out).unwrap(), b"new\n");
        for l in &leftovers {
            assert_eq!(fs::read(l).unwrap(), b"left by a killed run\n", "a leftover is not touched");
        }
        assert!(fs::symlink_metadata(part(&out)).is_err(), "this run's side file is gone");
    }

    /// A folder at the output's name is not a plain file, so it is opened straight; the open
    /// fails and nothing is made inside the folder.
    #[cfg(unix)]
    #[test]
    fn a_folder_at_the_outputs_name_is_refused() {
        let d = Dir::new("folder");
        let out = d.0.join("r.cbom.json");
        fs::create_dir(&out).unwrap();
        let err = write_atomic(&out, put(b"new\n")).expect_err("a folder cannot be written");
        assert!(err.starts_with(&format!("cannot write {}: ", out.display())), "{err}");
        assert_eq!(d.names(), ["r.cbom.json"], "no side file is made");
    }

    /// The body's own error comes back as it is when a device is written straight.
    #[cfg(unix)]
    #[test]
    fn a_body_error_on_a_device_comes_back_as_it_is() {
        let err = write_atomic::<()>(Path::new("/dev/null"), |_| Err(String::from("not nmap XML")));
        assert_eq!(err, Err(String::from("not nmap XML")));
    }

    /// A device that takes no bytes fails when the buffer is written out at the end.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_full_device_fails_when_the_buffer_is_written_out() {
        let out = Path::new("/dev/full");
        let err = write_atomic(out, put(b"small\n")).expect_err("/dev/full takes no bytes");
        assert!(err.starts_with("cannot write /dev/full: "), "{err}");
    }

    /// A new OUT is made private (0o600); an old OUT's permissions are kept.
    #[cfg(unix)]
    #[test]
    fn the_side_file_is_private_and_takes_the_old_files_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let d = Dir::new("mode");
        let out = d.0.join("r.cbom.json");
        write_atomic(&out, |w| {
            assert_eq!(mode(&part(&out)), 0o600, "the side file is private while it is written");
            w.write_all(b"new\n").map_err(|e| e.to_string())
        })
        .unwrap();
        assert_eq!(mode(&out), 0o600, "a new OUT stays private");
        fs::set_permissions(&out, fs::Permissions::from_mode(0o644)).unwrap();
        write_atomic(&out, put(b"again\n")).unwrap();
        assert_eq!(mode(&out), 0o644, "the old permissions are kept");
    }

    /// A name that vanished between the check and the open is made as a plain file, and the check
    /// on the open file refuses it.
    #[test]
    fn a_not_plain_name_that_vanished_is_refused_on_the_open_file() {
        let d = Dir::new("vanished");
        let p = d.0.join("gone");
        let err = open_not_plain(&p).expect_err("a plain file now").to_string();
        assert_eq!(err, "it changed while being written; run again");
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_written_says_so() {
        use std::os::unix::fs::PermissionsExt;
        let d = Dir::new("locked");
        let out = d.old_out();
        fs::set_permissions(&d.0, fs::Permissions::from_mode(0o555)).unwrap();
        // Root may write into any folder, so there is nothing to check.
        let root = fs::File::create(d.0.join("probe")).is_ok();
        let err = write_atomic(&out, put(b"new\n"));
        fs::set_permissions(&d.0, fs::Permissions::from_mode(0o755)).unwrap();
        if root {
            return;
        }
        assert_eq!(err, Err(format!("cannot write {}: its folder must be writable (the new file is made next to it, then renamed)", out.display())));
        assert_eq!(fs::read(&out).unwrap(), OLD);
    }

    #[test]
    fn a_long_out_name_gets_a_side_file_name_that_fits() {
        let d = Dir::new("long");
        // 255 bytes, the most most file systems take: two-byte letters, so the cut must find a
        // letter boundary.
        let name = format!("{}a", "\u{e9}".repeat(127));
        assert_eq!(name.len(), 255);
        let out = d.0.join(&name);
        write_atomic(&out, put(b"new\n")).expect("the side file name is cut to fit");
        assert_eq!(fs::read(&out).unwrap(), b"new\n");
        assert_eq!(d.names(), [name.as_str()], "no side file is left");
        let side = side_name(&out);
        let side = side.file_name().unwrap();
        assert!(side.len() <= 255, "{}", side.len());
        assert!(side.to_str().is_some(), "cut on a letter boundary");
    }

    #[cfg(unix)]
    #[test]
    fn only_the_standard_stream_names_are_written_straight() {
        for name in ["/dev/stdout", "/dev/stderr", "/dev/fd/1", "/proc/self/fd/12"] {
            assert!(is_special(Path::new(name)), "{name}");
        }
        // /dev/shm is a folder anyone can write to: a report there gets a side file like any other.
        for name in ["/dev/shm/r.json", "/dev/fd/", "/dev/fd/1x", "/proc/self/fd/../r", "/proc/1/fd/1", "/devices/r.json", "dev/stdout", "/tmp/r.json"] {
            assert!(!is_special(Path::new(name)), "{name}");
        }
    }

    #[test]
    fn large_output_is_written_whole() {
        let d = Dir::new("large");
        let out = d.0.join("r.cbom.json");
        let big: Vec<u8> = (0..300_000u32).map(|i| b'a' + (i % 26) as u8).collect();
        write_atomic(&out, |w| w.write_all(&big).map_err(|e| e.to_string())).expect("the write succeeds");
        assert_eq!(fs::read(&out).unwrap(), big, "every buffered byte reaches the file");
    }
}
