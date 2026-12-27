//! Empty files that the vendor's sandbox leaves in the workspace, and who may remove them.
//!
//! The sandbox puts them there while a shell call runs, so that nothing else can appear under those
//! names, and takes them away again unless it is killed before that. How such a file looks does not
//! tell who made it: a user can have one that looks the same. So a session removes a file only if
//! there was certainly nothing under its name when the session started. It writes those names down
//! first, in the user's state directory, because a killed session can only be cleaned up after by
//! a later one.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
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

/// Below the home directory. No box and no workspace of a session holds it.
const STATE_DIR: &str = ".local/state/taintlock/compose-stubs";
const RECORD_SCHEMA: &str = "taintlock.compose-stubs.v1";
const MAX_RECORD_BYTES: u64 = 64 * 1024;
/// Another session keeps the lock to itself only while it starts or cleans up.
const LOCK_LIMIT: Duration = Duration::from_secs(5);
const LOCK_PAUSE: Duration = Duration::from_millis(10);
/// How long a session that just ended may take to be gone.
const LOCK_HANDOVER: Duration = Duration::from_millis(100);

#[derive(Debug, PartialEq, Eq)]
enum Found {
    Nothing,
    /// What the vendor leaves behind looks like this: an empty read-only file with one link.
    Lookalike,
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
        true => Found::Lookalike,
        false => Found::Other,
    }
}

/// The placeholders of one session, and those that a killed session left before it.
pub(crate) struct Placeholders {
    workspace: PathBuf,
    /// Under these names there was nothing when this session started, or when one started that was
    /// killed since. No other name is ever removed.
    ours: Names,
    store: Store,
}

impl Placeholders {
    /// Look at every name and write down which are free. Comes before the command starts.
    pub(crate) fn claim(workspace: &Path, home: &Path) -> Result<Self> {
        let store = Store::open(workspace, home)?;
        let recorded = store.read();
        let ours = |name: &&'static str| match look(&workspace.join(name)) {
            // With another session in this workspace the record is that of the first one.
            Found::Nothing => store.alone || recorded.contains(name),
            Found::Lookalike => store.alone && recorded.contains(name),
            Found::Other => false,
        };
        let ours: Names = PLACEHOLDERS.into_iter().filter(ours).collect();
        store.share(&ours).map_err(|err| {
            refuse(format!(
                "the names of placeholder files cannot be recorded in {}: {err}",
                store.record.display()
            ))
        })?;
        Ok(Self {
            workspace: workspace.to_path_buf(),
            ours,
            store,
        })
    }

    /// Remove what this session may remove. Returns the number of files, and the names of those that
    /// appeared or look like a placeholder and are still there. While another session runs in the
    /// workspace nothing is removed: what is there may be in use, and the last session cleans up.
    pub(crate) fn clean(self) -> (usize, Vec<&'static str>) {
        let alone = self.store.try_alone().unwrap_or(false);
        let (mut removed, mut left) = (0, Vec::new());
        for name in PLACEHOLDERS {
            let path = self.workspace.join(name);
            let ours = self.ours.contains(name);
            match look(&path) {
                Found::Lookalike if alone && ours && fs::remove_file(&path).is_ok() => removed += 1,
                Found::Lookalike => left.push(name),
                Found::Other if ours => left.push(name),
                _ => {}
            }
        }
        if alone {
            let mut known = self.store.read();
            known.extend(&self.ours);
            known.retain(|name| look(&self.workspace.join(name)) == Found::Lookalike);
            self.store.close(&known);
        }
        (removed, left)
    }
}

/// Which names were free when a session started. It is there while the session runs and afterwards
/// only if something is left to remove, so a record that nobody has a lock for tells of a session
/// that was killed.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: String,
    workspace: PathBuf,
    /// Another directory of the same name is another workspace.
    device: u64,
    inode: u64,
    names: BTreeSet<String>,
}

/// The record for one workspace and the lock that every session there holds.
struct Store {
    workspace: PathBuf,
    device: u64,
    inode: u64,
    record: PathBuf,
    lock_path: PathBuf,
    lock: File,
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
        Ok(Self {
            workspace: workspace.to_path_buf(),
            device: place.dev(),
            inode: place.ino(),
            record: dir.join(format!("{name}.json")),
            lock_path,
            lock,
            alone,
        })
    }

    /// The names in the record. One that is missing, damaged or about something else has none.
    fn read(&self) -> Names {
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
        let names = record
            .filter(about_this)
            .map_or_else(BTreeSet::new, |record| record.names);
        let known = PLACEHOLDERS.into_iter();
        known.filter(|name| names.contains(*name)).collect()
    }

    /// Replace the record as a whole. Only a session that has the lock to itself does that.
    fn write(&self, names: &Names) -> io::Result<()> {
        let record = Record {
            schema: RECORD_SCHEMA.to_string(),
            workspace: self.workspace.clone(),
            device: self.device,
            inode: self.inode,
            names: names.iter().map(|name| name.to_string()).collect(),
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

    /// Record the names of the first session of a workspace, and let others in.
    fn share(&self, names: &Names) -> io::Result<()> {
        if self.alone {
            self.write(names)?;
            flock(self.lock.as_raw_fd(), FlockArg::LockSharedNonblock)?;
        }
        Ok(())
    }

    fn try_alone(&self) -> io::Result<bool> {
        lock_now(&self.lock, FlockArg::LockExclusiveNonblock)
    }

    /// Take the record and the lock file away, unless `names` are left to remove.
    fn close(&self, names: &Names) {
        let _ = match names.is_empty() {
            true => fs::remove_file(&self.record),
            false => self.write(names),
        };
        let _ = fs::remove_file(&self.lock_path);
    }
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
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).mode(0o600);
        let file = options.custom_flags(O_NOFOLLOW | O_NONBLOCK).open(path)?;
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
        std::thread::sleep(LOCK_PAUSE);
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

    #[test]
    fn the_record_is_private_names_what_was_free_and_goes_away() {
        let site = Fixture::new();
        site.stub(".bashrc");
        fs::write(site.ws.join(".profile"), "mine").unwrap();
        let claimed = site.claim();
        let record = site.record();
        assert_eq!(
            (mode(&record), mode(record.parent().unwrap())),
            (0o600, 0o700)
        );
        let text: Record = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
        assert_eq!(text.workspace, site.ws);
        assert_eq!(text.names.len(), PLACEHOLDERS.len() - 2);
        assert!(!text.names.contains(".bashrc") && !text.names.contains(".profile"));
        assert_eq!(claimed.clean(), (0, vec![".bashrc"]));
        assert_eq!(site.state(), Vec::<PathBuf>::new());
    }

    #[test]
    fn only_what_a_killed_session_found_free_is_removed_after_it() {
        let site = Fixture::new();
        let mine = site.stub(".git/config");
        // Two in a row: the second one passes on what the first one left.
        site.killed();
        let left = site.stub(".git/config.lock");
        site.killed();
        let more = site.stub(".zshrc");
        fs::write(site.ws.join(".idea"), "").unwrap();
        assert_eq!(site.claim().clean(), (2, vec![".git/config"]));
        assert!(mine.exists() && !left.exists() && !more.exists());
        assert_eq!(site.state(), Vec::<PathBuf>::new());
        // Nothing is known about it any more.
        site.stub(".zshrc");
        assert_eq!(site.claim().clean(), (0, vec![".zshrc", ".git/config"]));
    }

    #[test]
    fn a_record_that_is_not_about_this_workspace_counts_for_nothing() {
        type Change = fn(&mut Record);
        let changes: [Change; 4] = [
            |record| record.schema.push('x'),
            |record| record.workspace.push("x"),
            |record| record.device += 1,
            |record| record.inode += 1,
        ];
        for change in changes {
            let site = Fixture::new();
            site.killed();
            let stub = site.stub(".zshrc");
            let path = site.record();
            let mut record = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            change(&mut record);
            fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
            assert_eq!(site.claim().clean(), (0, vec![".zshrc"]));
            assert!(stub.exists());
        }
        for (text, link) in [("{", false), ("", false), ("", true)] {
            let site = Fixture::new();
            site.killed();
            site.stub(".zshrc");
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
        // What was there before the second one started is not for that one to remove, but it stays
        // on record.
        assert_eq!(second.clean(), (1, vec![".zshrc"]));
        assert!(early.exists() && !late.exists());
        assert_eq!(site.claim().clean(), (1, vec![]));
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
