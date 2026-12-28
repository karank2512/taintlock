//! Empty files that the vendor's sandbox leaves in the workspace, and who may remove them.
//!
//! The sandbox puts them there while a shell call runs, so that nothing else can appear under those
//! names, and takes them away again unless it is killed before that. How such a file looks does not
//! tell who made it: a user can have one that looks the same. So a session removes a file of its own
//! only if there was certainly nothing under its name when the session started.
//!
//! A killed session can only be cleaned up after by a later one, and that a name was free before the
//! kill does not tell who made the file that has it now. So a running session keeps looking at the
//! names that were free, and writes down in the user's state directory which files it sees there. A
//! later session removes exactly those files, and no other one that has the same name by then.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::{flock, FlockArg};
use nix::libc::{O_NOFOLLOW, O_NONBLOCK};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::compose::refuse;
use crate::error::Result;
use crate::lockfile::lowercase_hex;
use crate::sandbox::resolve_canonical_path;

const PLACEHOLDERS: [&str; 13] = [
    ".bash_profile",
    ".bashrc",
    ".gitconfig",
    ".gitmodules",
    ".idea",
    ".mcp.json",
    ".profile",
    ".ripgreprc",
    ".vscode",
    ".zprofile",
    ".zshrc",
    ".git/config",
    ".git/config.lock",
];

type Names = BTreeSet<&'static str>;
/// Files that a session saw appear, by name.
type Leftovers = BTreeMap<&'static str, Identity>;

/// Below the home directory. No box and no workspace of a session holds it.
const STATE_DIR: &str = ".local/state/taintlock/compose-stubs";
const RECORD_SCHEMA: &str = "taintlock.compose-stubs.v2";
const MAX_RECORD_BYTES: u64 = 64 * 1024;
/// How often a running session looks for new placeholders. What a kill leaves before it was seen and
/// the record was written is not recorded, and so it stays.
const WATCH_PAUSE: Duration = Duration::from_millis(15);
/// Another session keeps a lock to itself only while it starts, writes the record or cleans up.
const LOCK_LIMIT: Duration = Duration::from_secs(5);
const LOCK_PAUSE: Duration = Duration::from_millis(10);
/// How long a session that just ended may take to be gone.
const LOCK_HANDOVER: Duration = Duration::from_millis(100);

/// What tells one file from any other. The times tell it from a later file with the same inode, and
/// from the same file after somebody changed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    dev: u64,
    ino: u64,
    ctime_sec: i64,
    ctime_nsec: i64,
    mtime_sec: i64,
    mtime_nsec: i64,
}

#[derive(Debug, PartialEq, Eq)]
enum Found {
    Nothing,
    /// What the vendor leaves behind looks like this: an empty read-only file with one link.
    Lookalike(Identity),
    /// Anything else, and what cannot be looked at.
    Other,
}

fn look(path: &Path) -> Found {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Found::Nothing,
        Err(_) => return Found::Other,
    };
    let mode = meta.mode() & 0o7777;
    match meta.is_file() && meta.len() == 0 && mode == 0o444 && meta.nlink() == 1 {
        true => Found::Lookalike(Identity {
            dev: meta.dev(),
            ino: meta.ino(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
        }),
        false => Found::Other,
    }
}

/// The placeholders of one session, and those that a killed session left before it.
pub(crate) struct Placeholders {
    workspace: PathBuf,
    /// Under these names there was nothing when this session started.
    free: Names,
    watch: Watch,
    store: Arc<Store>,
}

impl Placeholders {
    /// Look which names are free, and watch them from now on. Comes before the command starts.
    pub(crate) fn claim(workspace: &Path, home: &Path) -> Result<Self> {
        let store = Arc::new(Store::open(workspace, home)?);
        let is_free = |name: &&'static str| look(&workspace.join(name)) == Found::Nothing;
        let free: Names = PLACEHOLDERS.into_iter().filter(is_free).collect();
        let watch = store
            .share()
            .and_then(|()| Watch::start(Arc::clone(&store), free.clone()))
            .map_err(|err| {
                refuse(format!(
                    "placeholder files cannot be recorded in {}: {err}",
                    store.record.display()
                ))
            })?;
        Ok(Self {
            workspace: workspace.to_path_buf(),
            free,
            watch,
            store,
        })
    }

    /// Remove what appeared during this session and what the record covers. Returns the number of
    /// files, and the names of those that appeared or look like a placeholder and are still there.
    /// While another session runs in the workspace nothing is removed: what is there may be in use,
    /// and the last session cleans up.
    pub(crate) fn clean(self) -> (usize, Vec<&'static str>) {
        let Self {
            workspace,
            free,
            watch,
            store,
        } = self;
        drop(watch);
        // Before this session gives up its lock, so that the last one finds it all.
        let _ = store.note(&free);
        let alone = store.try_alone().unwrap_or(false);
        let recorded = store.read();
        let (mut removed, mut left) = (0, Vec::new());
        for name in PLACEHOLDERS {
            let path = workspace.join(name);
            let appeared = free.contains(name);
            match look(&path) {
                Found::Lookalike(file)
                    if alone
                        && (appeared || recorded.get(name) == Some(&file))
                        && fs::remove_file(&path).is_ok() =>
                {
                    removed += 1
                }
                Found::Lookalike(_) => left.push(name),
                Found::Other if appeared => left.push(name),
                _ => {}
            }
        }
        if alone {
            store.close();
        }
        (removed, left)
    }
}

/// Records placeholders as they appear, until it is dropped.
struct Watch {
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Watch {
    fn start(store: Arc<Store>, free: Names) -> io::Result<Self> {
        let (stop, stopped) = mpsc::channel();
        let thread = thread::Builder::new().spawn(move || {
            let mut noted = Leftovers::new();
            while stopped.recv_timeout(WATCH_PAUSE) == Err(RecvTimeoutError::Timeout) {
                let seen = store.lookalikes(&free);
                if seen
                    .iter()
                    .any(|(name, file)| noted.get(name) != Some(file))
                {
                    // What could not be recorded is tried again.
                    noted = store.note(&free).unwrap_or(noted);
                }
            }
        })?;
        Ok(Self {
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Which placeholders were seen while a session ran. It is there while the session runs and
/// afterwards only if something is left to remove, so a record that nobody has a lock for tells of a
/// session that was killed.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: String,
    workspace: PathBuf,
    /// Another directory of the same name is another workspace.
    device: u64,
    inode: u64,
    leftovers: BTreeMap<String, Identity>,
}

/// The record for one workspace and the lock that every session there holds.
struct Store {
    workspace: PathBuf,
    device: u64,
    inode: u64,
    record: PathBuf,
    lock_path: PathBuf,
    lock: File,
    /// Held for the moment in which one of several sessions changes the record.
    writing_path: PathBuf,
    writing: File,
    /// Whether no other session ran here when this one started.
    alone: bool,
}

impl Store {
    fn open(workspace: &Path, home: &Path) -> Result<Self> {
        let dir = resolve_canonical_path(&home.join(STATE_DIR));
        let shown = dir.display();
        if dir.starts_with(workspace) {
            return Err(refuse(format!(
                "the workspace holds {shown}, where TaintLock keeps its own state"
            )));
        }
        let unusable = |err: io::Error| refuse(format!("{shown} cannot be used: {err}"));
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(&dir).map_err(unusable)?;
        let meta = fs::symlink_metadata(&dir).map_err(unusable)?;
        let me = nix::unistd::geteuid().as_raw();
        if !meta.is_dir() || meta.uid() != me || meta.mode() & 0o077 != 0 {
            return Err(refuse(format!(
                "{shown} is not a private directory of this user (mode 0700)"
            )));
        }
        let place = fs::metadata(workspace).map_err(unusable)?;
        let name = lowercase_hex(&Sha256::digest(workspace.as_os_str().as_bytes()));
        let lock_path = dir.join(format!("{name}.lock"));
        let (lock, alone) = locked(&lock_path).map_err(unusable)?;
        // Only a session that has the first lock to itself removes this file, so it stays the same
        // one from here on.
        let writing_path = dir.join(format!("{name}.write"));
        let writing = open_lock(&writing_path).map_err(unusable)?;
        Ok(Self {
            workspace: workspace.to_path_buf(),
            device: place.dev(),
            inode: place.ino(),
            record: dir.join(format!("{name}.json")),
            lock_path,
            lock,
            writing_path,
            writing,
            alone,
        })
    }

    /// The files in the record. One that is missing, damaged, about something else or of the first
    /// version, which held only names, has none.
    fn read(&self) -> Leftovers {
        let mut options = OpenOptions::new();
        options.read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK);
        let mut text = Vec::new();
        let read = options
            .open(&self.record)
            .and_then(|file| file.take(MAX_RECORD_BYTES).read_to_end(&mut text));
        let record = read.ok().and_then(|_| serde_json::from_slice(&text).ok());
        let about_this = |record: &Record| {
            record.schema == RECORD_SCHEMA
                && record.workspace == self.workspace
                && (record.device, record.inode) == (self.device, self.inode)
        };
        let files = record
            .filter(about_this)
            .map_or_else(BTreeMap::new, |record| record.leftovers);
        let known = PLACEHOLDERS.into_iter();
        known
            .filter_map(|name| Some((name, *files.get(name)?)))
            .collect()
    }

    /// Replace the record as a whole, without the files that are gone. Only a session that has one
    /// of the locks to itself does that.
    fn write(&self, files: &Leftovers) -> io::Result<()> {
        let there = files.iter().filter(|(name, file)| self.has(name, file));
        let record = Record {
            schema: RECORD_SCHEMA.to_string(),
            workspace: self.workspace.clone(),
            device: self.device,
            inode: self.inode,
            leftovers: there
                .map(|(name, file)| (name.to_string(), *file))
                .collect(),
        };
        let new = self.record.with_extension("new");
        let _ = fs::remove_file(&new);
        let mut options = OpenOptions::new();
        let mut file = options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)?;
        file.write_all(&serde_json::to_vec(&record)?)?;
        file.sync_all()?;
        fs::rename(&new, &self.record)
    }

    fn has(&self, name: &str, file: &Identity) -> bool {
        look(&self.workspace.join(name)) == Found::Lookalike(*file)
    }

    fn lookalikes(&self, names: &Names) -> Leftovers {
        let file = |name: &&'static str| match look(&self.workspace.join(name)) {
            Found::Lookalike(file) => Some((*name, file)),
            _ => None,
        };
        names.iter().filter_map(file).collect()
    }

    /// Add what is there under `names` to the record, and return it. Other sessions may do the same
    /// at this moment. Nothing is written if the record has it all.
    fn note(&self, names: &Names) -> io::Result<Leftovers> {
        let begun = Instant::now();
        while !lock_now(&self.writing, FlockArg::LockExclusiveNonblock)? {
            if begun.elapsed() >= LOCK_LIMIT {
                return Err(io::Error::new(ErrorKind::TimedOut, "it stayed locked"));
            }
            thread::sleep(LOCK_PAUSE);
        }
        let seen = self.lookalikes(names);
        let recorded = self.read();
        let mut all = recorded.clone();
        all.extend(&seen);
        let written = match all == recorded {
            true => Ok(()),
            false => self.write(&all),
        };
        flock(self.writing.as_raw_fd(), FlockArg::Unlock)?;
        written.map(|()| seen)
    }

    /// The first session of a workspace passes on what is left of an earlier one, which also shows
    /// that a record can be written, and lets others in.
    fn share(&self) -> io::Result<()> {
        if self.alone {
            self.write(&self.read())?;
            flock(self.lock.as_raw_fd(), FlockArg::LockSharedNonblock)?;
        }
        Ok(())
    }

    fn try_alone(&self) -> io::Result<bool> {
        lock_now(&self.lock, FlockArg::LockExclusiveNonblock)
    }

    /// Take the record and the lock files away, but keep the record of what could not be removed.
    fn close(&self) {
        let recorded = self.read();
        let _ = match recorded.iter().any(|(name, file)| self.has(name, file)) {
            true => self.write(&recorded),
            false => fs::remove_file(&self.record),
        };
        // A session that was killed while it wrote leaves the first one.
        let new = self.record.with_extension("new");
        for path in [&new, &self.writing_path, &self.lock_path] {
            let _ = fs::remove_file(path);
        }
    }
}

fn open_lock(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).mode(0o600);
    options.custom_flags(O_NOFOLLOW | O_NONBLOCK).open(path)
}

fn lock_now(file: &File, kind: FlockArg) -> io::Result<bool> {
    match flock(file.as_raw_fd(), kind) {
        Ok(()) => Ok(true),
        Err(Errno::EWOULDBLOCK | Errno::EINTR) => Ok(false),
        Err(err) => Err(err.into()),
    }
}

/// Lock the file at `path`, and say whether nobody else has. The kernel gives the lock back when its
/// holder ends, however that happens.
fn locked(path: &Path) -> io::Result<(File, bool)> {
    let begun = Instant::now();
    loop {
        let file = open_lock(path)?;
        let alone = lock_now(&file, FlockArg::LockExclusiveNonblock)?;
        let waited = begun.elapsed() >= LOCK_HANDOVER;
        if alone || waited && lock_now(&file, FlockArg::LockSharedNonblock)? {
            // The last session removes the file, perhaps after it was opened here.
            let opened = file.metadata()?;
            let named = fs::symlink_metadata(path);
            if named.is_ok_and(|named| (named.dev(), named.ino()) == (opened.dev(), opened.ino())) {
                return Ok((file, alone));
            }
        }
        if begun.elapsed() >= LOCK_LIMIT {
            return Err(io::Error::new(ErrorKind::TimedOut, "it stayed locked"));
        }
        thread::sleep(LOCK_PAUSE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Fixture {
        _dir: tempfile::TempDir,
        ws: PathBuf,
        home: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(dir.path()).unwrap();
            let [ws, home] = ["ws", "home"].map(|name| root.join(name));
            fs::create_dir_all(ws.join(".git")).unwrap();
            fs::create_dir(&home).unwrap();
            Self {
                _dir: dir,
                ws,
                home,
            }
        }

        fn claim(&self) -> Placeholders {
            Placeholders::claim(&self.ws, &self.home).unwrap()
        }

        /// End a session as a kill does: the lock is gone and nothing was cleaned.
        fn killed(&self) {
            drop(self.claim());
        }

        fn stub(&self, name: &str) -> PathBuf {
            let path = self.ws.join(name);
            fs::write(&path, "").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
            path
        }

        /// End a session as a kill does, after it had these placeholders for a while.
        fn killed_with(&self, names: &[&str]) {
            let claimed = self.claim();
            for name in names {
                self.stub(name);
            }
            self.wait_until_recorded(names);
            drop(claimed);
        }

        fn wait_until_recorded(&self, names: &[&str]) {
            let deadline = Instant::now() + Duration::from_secs(20);
            let known = |text: &str| names.iter().all(|name| text.contains(&format!("{name:?}")));
            while !fs::read_to_string(self.record()).is_ok_and(|text| known(&text)) {
                assert!(Instant::now() < deadline, "{names:?} were not recorded");
                thread::sleep(Duration::from_millis(5));
            }
        }

        fn state(&self) -> Vec<PathBuf> {
            let entries = fs::read_dir(self.home.join(STATE_DIR)).unwrap();
            entries.map(|entry| entry.unwrap().path()).collect()
        }

        fn record(&self) -> PathBuf {
            let json = |path: &PathBuf| path.extension().is_some_and(|kind| kind == "json");
            self.state().into_iter().find(json).unwrap()
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    /// Device, inode, mode, links and size.
    fn facts(path: &Path) -> (u64, u64, u32, u64, u64) {
        let meta = fs::symlink_metadata(path).unwrap();
        let mode = meta.mode() & 0o7777;
        (meta.dev(), meta.ino(), mode, meta.nlink(), meta.len())
    }

    /// That a name was free before a kill does not say who made the file that has it now.
    #[test]
    fn a_file_made_after_an_idle_session_was_killed_is_kept() {
        let site = Fixture::new();
        site.killed();
        let mine = site.stub(".gitconfig");
        let before = facts(&mine);
        assert_eq!((before.2, before.3, before.4), (0o444, 1, 0));
        // Not in the first session after that and not in a later one.
        for _ in 0..2 {
            assert_eq!(site.claim().clean(), (0, vec![".gitconfig"]));
            assert_eq!(facts(&mine), before);
        }
        assert_eq!(site.state(), Vec::<PathBuf>::new());
    }

    #[test]
    fn a_file_that_took_the_place_of_a_leftover_is_kept() {
        let site = Fixture::new();
        site.killed_with(&[".mcp.json", ".zshrc"]);
        // Both exist at once, so that they cannot have the same inode.
        let new = site.stub("new");
        let mine = site.ws.join(".zshrc");
        assert_ne!(facts(&new).1, facts(&mine).1);
        fs::rename(&new, &mine).unwrap();
        let before = facts(&mine);
        assert_eq!(site.claim().clean(), (1, vec![".zshrc"]));
        assert_eq!(facts(&mine), before);
        assert!(!site.ws.join(".mcp.json").exists());
        assert_eq!(site.state(), Vec::<PathBuf>::new());
    }

    /// The same inode is not enough: it can be used again, and a file can be taken into use.
    #[test]
    fn a_leftover_that_was_changed_since_is_kept() {
        let site = Fixture::new();
        site.killed_with(&[".zshrc"]);
        let mine = site.ws.join(".zshrc");
        let before = facts(&mine);
        thread::sleep(Duration::from_millis(20));
        for mode in [0o644, 0o444] {
            fs::set_permissions(&mine, fs::Permissions::from_mode(mode)).unwrap();
        }
        assert_eq!(facts(&mine), before);
        assert_eq!(site.claim().clean(), (0, vec![".zshrc"]));
        assert_eq!(facts(&mine), before);
    }

    #[test]
    fn sessions_killed_side_by_side_leave_only_what_they_had() {
        let site = Fixture::new();
        let first = site.claim();
        site.stub(".zshrc");
        let second = site.claim();
        site.stub(".idea");
        site.wait_until_recorded(&[".zshrc", ".idea"]);
        drop(first);
        drop(second);
        let mine = site.stub(".gitconfig");
        let before = facts(&mine);
        assert_eq!(site.claim().clean(), (2, vec![".gitconfig"]));
        assert_eq!(facts(&mine), before);
        assert_eq!(site.state(), Vec::<PathBuf>::new());
    }

    #[test]
    fn sessions_that_record_at_the_same_time_lose_nothing() {
        let site = Fixture::new();
        let first = Store::open(&site.ws, &site.home).unwrap();
        first.share().unwrap();
        let second = Store::open(&site.ws, &site.home).unwrap();
        assert!(first.alone && !second.alone);
        let [one, other] = [".idea", ".zshrc"].map(|name| Names::from([name]));
        for _ in 0..20 {
            for name in one.union(&other) {
                let _ = fs::remove_file(site.ws.join(name));
                site.stub(name);
            }
            thread::scope(|scope| {
                scope.spawn(|| first.note(&one).unwrap());
                scope.spawn(|| second.note(&other).unwrap());
            });
            let there = first.lookalikes(&one.union(&other).copied().collect());
            assert_eq!((there.len(), first.read()), (2, there));
        }
    }

    /// The first version of the record held only names that had been free.
    #[test]
    fn a_record_of_free_names_alone_removes_nothing() {
        let site = Fixture::new();
        site.killed();
        let mine = site.stub(".zshrc");
        let place = fs::metadata(&site.ws).unwrap();
        let old = serde_json::json!({
            "schema": "taintlock.compose-stubs.v1", "workspace": site.ws,
            "device": place.dev(), "inode": place.ino(), "names": PLACEHOLDERS,
        });
        fs::write(site.record(), old.to_string()).unwrap();
        assert_eq!(site.claim().clean(), (0, vec![".zshrc"]));
        assert!(mine.exists());
        assert_eq!(site.state(), Vec::<PathBuf>::new());
    }

    #[test]
    fn the_record_is_private_tells_what_was_seen_and_goes_away() {
        let site = Fixture::new();
        site.stub(".bashrc");
        fs::write(site.ws.join(".profile"), "mine").unwrap();
        let claimed = site.claim();
        let record = site.record();
        assert_eq!(
            (mode(&record), mode(record.parent().unwrap())),
            (0o600, 0o700)
        );
        let read = || serde_json::from_slice::<Record>(&fs::read(&record).unwrap()).unwrap();
        assert_eq!(read().workspace, site.ws);
        // Neither the names that were free nor what was there before.
        assert_eq!(read().leftovers, BTreeMap::new());
        let stub = site.stub(".zshrc");
        site.wait_until_recorded(&[".zshrc"]);
        let now = fs::symlink_metadata(&stub).unwrap();
        let seen = read().leftovers;
        assert_eq!(seen.keys().collect::<Vec<_>>(), [".zshrc"]);
        let seen = seen[".zshrc"];
        assert_eq!((seen.dev, seen.ino), (now.dev(), now.ino()));
        assert_eq!(
            (seen.ctime_sec, seen.ctime_nsec),
            (now.ctime(), now.ctime_nsec())
        );
        assert_eq!(
            (seen.mtime_sec, seen.mtime_nsec),
            (now.mtime(), now.mtime_nsec())
        );
        assert_eq!(mode(&record), 0o600);
        assert_eq!(claimed.clean(), (1, vec![".bashrc"]));
        assert_eq!(site.state(), Vec::<PathBuf>::new());
    }

    #[test]
    fn the_record_is_written_only_for_something_new() {
        let site = Fixture::new();
        let claimed = site.claim();
        let written = || {
            let meta = fs::metadata(site.record()).unwrap();
            (meta.ino(), meta.mtime(), meta.mtime_nsec())
        };
        let empty = written();
        thread::sleep(WATCH_PAUSE * 10);
        assert_eq!(written(), empty);
        let stub = site.stub(".zshrc");
        site.wait_until_recorded(&[".zshrc"]);
        let first = written();
        assert_ne!(first, empty);
        thread::sleep(WATCH_PAUSE * 10);
        assert_eq!(written(), first);
        // The next shell call has files of its own under the same names.
        fs::remove_file(&stub).unwrap();
        site.stub(".zshrc");
        let deadline = Instant::now() + Duration::from_secs(20);
        while written() == first {
            assert!(Instant::now() < deadline, "the new file was not recorded");
            thread::sleep(LOCK_PAUSE);
        }
        drop(claimed);
        assert_eq!(site.claim().clean(), (1, vec![]));
    }

    #[test]
    fn only_what_a_killed_session_had_is_removed_after_it() {
        let site = Fixture::new();
        let mine = site.stub(".git/config");
        // Two in a row: the second one passes on what the first one left.
        site.killed_with(&[".git/config.lock"]);
        site.killed_with(&[".zshrc"]);
        fs::write(site.ws.join(".idea"), "").unwrap();
        assert_eq!(site.claim().clean(), (2, vec![".git/config"]));
        let gone = |name| !site.ws.join(name).exists();
        assert!(mine.exists() && gone(".git/config.lock") && gone(".zshrc"));
        assert_eq!(site.state(), Vec::<PathBuf>::new());
        // Nothing is known about it any more.
        site.stub(".zshrc");
        assert_eq!(site.claim().clean(), (0, vec![".zshrc", ".git/config"]));
    }

    #[test]
    fn a_record_that_is_not_about_these_files_counts_for_nothing() {
        type Change = fn(&mut Record);
        fn seen(record: &mut Record) -> &mut Identity {
            record.leftovers.get_mut(".zshrc").unwrap()
        }
        let changes: [Change; 10] = [
            |record| record.schema.push('x'),
            |record| record.workspace.push("x"),
            |record| record.device += 1,
            |record| record.inode += 1,
            |record| seen(record).dev += 1,
            |record| seen(record).ino += 1,
            |record| seen(record).ctime_sec += 1,
            |record| seen(record).ctime_nsec ^= 1,
            |record| seen(record).mtime_sec += 1,
            |record| seen(record).mtime_nsec ^= 1,
        ];
        for change in changes {
            let site = Fixture::new();
            site.killed_with(&[".zshrc"]);
            let stub = site.ws.join(".zshrc");
            let path = site.record();
            let mut record = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            change(&mut record);
            fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
            assert_eq!(site.claim().clean(), (0, vec![".zshrc"]));
            assert!(stub.exists());
        }
        for (text, link) in [("{", false), ("", false), ("", true)] {
            let site = Fixture::new();
            site.killed_with(&[".zshrc"]);
            let path = site.record();
            if link {
                let elsewhere = site.home.join("elsewhere");
                fs::rename(&path, &elsewhere).unwrap();
                std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
            } else {
                fs::write(&path, text).unwrap();
            }
            assert_eq!(site.claim().clean(), (0, vec![".zshrc"]));
        }
    }

    #[test]
    fn a_name_that_cannot_be_looked_at_is_not_free() {
        let site = Fixture::new();
        // In a worktree `.git` is a file, so there is no directory to look into.
        fs::remove_dir(site.ws.join(".git")).unwrap();
        fs::write(site.ws.join(".git"), "gitdir: elsewhere").unwrap();
        let claimed = site.claim();
        fs::remove_file(site.ws.join(".git")).unwrap();
        fs::create_dir(site.ws.join(".git")).unwrap();
        site.stub(".git/config");
        assert_eq!(claimed.clean(), (0, vec![".git/config"]));
    }

    #[test]
    fn the_last_of_several_sessions_cleans_up() {
        let site = Fixture::new();
        let first = site.claim();
        let early = site.stub(".zshrc");
        let second = site.claim();
        let late = site.stub(".idea");
        let both = vec![".idea", ".zshrc"];
        assert_eq!(first.clean(), (0, both));
        // One was there before the second session started. The first one recorded it.
        assert_eq!(second.clean(), (2, vec![]));
        assert!(!early.exists() && !late.exists());
        assert_eq!(site.state(), Vec::<PathBuf>::new());
    }

    #[test]
    fn a_state_directory_that_is_not_private_or_in_the_workspace_is_refused() {
        let site = Fixture::new();
        let refused = |ws: &Path, why: &str| {
            let told = Placeholders::claim(ws, &site.home).err().unwrap();
            let told = told.to_string();
            assert!(
                told.contains("compose mode: ") && told.contains(why),
                "{told}"
            );
        };
        refused(&site.home.join(".local"), "keeps its own state");
        assert!(!site.home.join(".local").exists());
        site.claim().clean();
        let dir = site.home.join(STATE_DIR);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        refused(&site.ws, "is not a private directory of this user");
    }
}
