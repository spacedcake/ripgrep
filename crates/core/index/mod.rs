//! A shared search accelerator for Windows Git worktrees. Missing or invalid
//! generations leave the foreground walk alone. A short-lived, low priority
//! child builds the replacement. Subsequent searches verify the change
//! journal and reopen every candidate with the original matcher.

use std::{
    collections::hash_map::DefaultHasher,
    fs::{self, File, OpenOptions},
    hash::{Hash, Hasher},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use anyhow::{Context, Result, ensure};
use ignore::{DirEntry, ParallelVisitor, ParallelVisitorBuilder, WalkState};
use windows_sys::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, CREATE_NO_WINDOW,
};

use crate::{
    flags::HiArgs,
    messages,
    search::{PatternMatcher, SearchWorker},
};

pub(crate) mod format;
mod journal;
use self::{format::Entry, journal::Journal};

const BUILD: &str = "--rg-index-build-v2";

pub(crate) enum Plan {
    Live,
    Missing { root: PathBuf, path: PathBuf, started: AtomicBool },
    Hit(Vec<PathBuf>),
}

impl Plan {
    pub fn prepare(args: &HiArgs, matcher: &PatternMatcher) -> Plan {
        let Some(root) = args.index_scope() else { return Plan::Live };
        let regex = args.filterable_regex(matcher);
        if journal::redirected()
            || std::env::var_os("RIPGREP_INDEX").is_some_and(|v| v == "0")
        {
            return Plan::Live;
        }
        match Self::open(args, root, regex) {
            Ok(plan) => plan,
            Err(err) => {
                log::debug!(
                    "index unavailable, using live traversal: {err:#}"
                );
                Plan::Live
            }
        }
    }

    fn open(
        args: &HiArgs,
        root: &Path,
        regex: Option<&grep::regex::RegexMatcher>,
    ) -> Result<Plan> {
        let canonical = root.canonicalize()?;
        let (path, mut state) = destination(&canonical)?;
        let mut load = || -> Result<Option<Vec<PathBuf>>> {
            let file = journal::source(&path)?;
            let Some(regex) = regex else {
                return Ok(None);
            };
            let hashed =
                |s: &[u8]| format::keys(s).take(24).collect::<Vec<_>>();
            let needles = if let Some(needle) =
                regex.required_literal().filter(|s| s.len() >= 4)
            {
                vec![hashed(needle)]
            } else {
                regex.index_alternatives().iter().map(|s| hashed(s)).collect()
            };
            if needles.is_empty() {
                return Ok(None);
            }
            ensure!(
                file.metadata()?.len() <= format::MAX_BYTES as u64,
                "oversized index"
            );
            let journal = Journal::open(&canonical)?;
            external_rules(&canonical, &mut state)?;
            let prefix =
                if args.has_implicit_path() { Path::new("") } else { root };
            // SAFETY: source denies writable handles on Windows. Writers
            // replace the file atomically and never update a mapped inode.
            let map = unsafe { memmap2::Mmap::map(&file)? };
            format::lookup(
                &map,
                state.finish(),
                &journal,
                &needles,
                prefix,
                args,
            )
        };
        match load() {
            Ok(Some(paths)) => return Ok(Plan::Hit(paths)),
            Ok(None) => return Ok(Plan::Live),
            Err(err) => {
                log::debug!("index miss at {}: {err:#}", path.display())
            }
        }
        if !canonical.ancestors().any(|dir| dir.join(".git").is_dir()) {
            return Ok(Plan::Live);
        }
        Ok(Plan::Missing {
            root: root.to_owned(),
            path,
            started: AtomicBool::new(false),
        })
    }

    /// Called once per traversal thread, after its first normal search.
    /// No lock wait, directory creation, index construction or pipe to the
    /// worker in the foreground. Another visitor can continue searching.
    pub fn started(&self) {
        let Plan::Missing { root, path, started } = self else { return };
        if started.swap(true, Ordering::Relaxed) {
            return;
        }
        if let Ok(lock) = File::open(path.with_extension("lock")) {
            if lock.try_lock().is_err() {
                log::debug!("index build already active");
                return;
            }
        }
        match launch(root) {
            Ok(pid) => log::debug!("index worker PID {pid}"),
            Err(err) => log::debug!("cannot start index worker: {err}"),
        }
    }
}

/// Explicitly disable *all* handle inheritance. Redirecting just the three
/// standard streams still lets a child keep an agent's output pipe open.
fn launch(root: &Path) -> io::Result<u32> {
    use std::{os::windows::ffi::OsStrExt, ptr};
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{
            CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW,
        },
    };
    let mut exe: Vec<_> =
        std::env::current_exe()?.as_os_str().encode_wide().collect();
    exe.push(0);
    let mut argv: Vec<_> = format!("rg {BUILD} {} \"", std::process::id())
        .encode_utf16()
        .collect();
    for c in root.as_os_str().encode_wide() {
        if c == 0 || c == u16::from(b'"') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        argv.push(c);
    }
    // Escape trailing backslashes in the single quoted Windows path.
    let trailing = argv.iter().rev().take_while(|&&c| c == 92).count();
    argv.resize(argv.len() + trailing, 92);
    argv.extend([34, 0]);
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut child = PROCESS_INFORMATION::default();
    // SAFETY: The executable is an absolute, explicit application path.
    // Both UTF-16 buffers are NUL-terminated and live through the call.
    // Windows may mutate argv. No shell or inherited handles are used.
    unsafe {
        if CreateProcessW(
            exe.as_ptr(),
            argv.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS,
            ptr::null(),
            ptr::null(),
            &startup,
            &mut child,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
    }
    Ok(child.dwProcessId)
}

fn destination(root: &Path) -> Result<(PathBuf, DefaultHasher)> {
    let mut state = DefaultHasher::new();
    root.hash(&mut state);
    let dir = location()?;
    ensure!(dir.is_absolute(), "cache path must be absolute");
    Ok((dir.join(format!("{:016x}.rgix", state.finish())), state))
}

/// Internal child entry point. No query, configuration flags, external
/// commands, inherited stdin or caller output paths are processed here.
pub(crate) fn worker() -> Option<Result<()>> {
    let mut argv = std::env::args_os().skip(1);
    if argv.next()? != BUILD {
        return None;
    }
    let first = argv.next()?;
    let (root, parent) = if let Some(path) = argv.next() {
        (path, Some(first.to_str()?.parse::<u32>().ok()?))
    } else {
        (first, None)
    };
    if argv.next().is_some() {
        return None;
    }
    Some(build(Path::new(&root), parent))
}

/// Only the child may wait. Finish the foreground scan before dispatching
/// additional file reads. If it has already exited, there is nothing to do.
fn yield_to_search(pid: u32) {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{
            OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
        },
    };
    // SAFETY: The handle has synchronization access only and is closed once.
    unsafe {
        let caller = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if !caller.is_null() {
            WaitForSingleObject(caller, 60_000);
            CloseHandle(caller);
        }
    }
}

fn build(root: &Path, parent: Option<u32>) -> Result<()> {
    let canonical = root.canonicalize()?;
    let (path, mut state) = destination(&canonical)?;
    let dir = path.parent().context("missing cache parent")?;
    let ancestor =
        dir.ancestors().find(|p| p.is_dir()).context("no cache parent")?;
    ensure!(
        !ancestor.canonicalize()?.starts_with(&canonical),
        "cache inside search root"
    );
    fs::create_dir_all(dir)?;
    ensure!(
        !dir.canonicalize()?.starts_with(&canonical),
        "cache inside search root"
    );
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_extension("lock"))?;
    lock.try_lock().context("another process is indexing")?;
    if let Some(pid) = parent {
        yield_to_search(pid);
    }
    let journal = Journal::open(&canonical)?;
    external_rules(&canonical, &mut state)?;
    let builder = Builder {
        path,
        key: state.finish(),
        journal,
        prefix: root.to_owned(),
        failed: AtomicBool::new(false),
        bytes: AtomicUsize::new(0),
        dirs: Mutex::new(vec![]),
        files: Mutex::new(vec![]),
        skipped: Mutex::new(vec![]),
    };
    let mut visitors = Visitors(&builder);
    ignore::WalkBuilder::new(root)
        .add_custom_ignore_filename(".rgignore")
        .current_dir(std::env::current_dir()?)
        .threads(
            std::thread::available_parallelism()
                .map_or(1, |n| n.get().clamp(1, 4)),
        )
        .build_parallel()
        .visit(&mut visitors);
    ensure!(!builder.failed.load(Ordering::Relaxed), "incomplete traversal");
    builder.publish()
}

fn location() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("RIPGREP_INDEX_DIR") {
        return Ok(dir.into());
    }
    if let Some(dir) = option_env!("RIPGREP_INDEX_DEFAULT") {
        return Ok(dir.into());
    }
    let local =
        std::env::var_os("LOCALAPPDATA").context("no local app data")?;
    Ok(PathBuf::from(local).join("ripgrep").join("indexes"))
}

/// Rules outside the watched subtree, including global Git excludes, must
/// still invalidate the view. A linked worktree can have a separate common
/// Git directory. Use a live walk there until it can be tracked faithfully.
fn external_rules(root: &Path, state: &mut DefaultHasher) -> Result<()> {
    let mut git = false;
    for parent in root.ancestors() {
        let vcs = parent.join(".git");
        ensure!(!vcs.is_file(), "linked worktree");
        let active = vcs.is_dir();
        git |= active;
        active.hash(state);
        parent.join(".jj").is_dir().hash(state);
        if active {
            hash_file(&vcs.join("info/exclude"), state)?;
        }
        if parent != root {
            for name in [".ignore", ".rgignore", ".gitignore"] {
                hash_file(&parent.join(name), state)?;
            }
        }
    }
    ensure!(git, "not a Git worktree");
    if let Some(path) = ignore::gitignore::gitconfig_excludes_path() {
        path.hash(state);
        hash_file(&path, state)?;
    }
    Ok(())
}

fn hash_file(path: &Path, state: &mut DefaultHasher) -> Result<()> {
    match File::open(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => false.hash(state),
        Err(err) => return Err(err.into()),
        Ok(file) => {
            true.hash(state);
            let mut contents = Vec::new();
            file.take(1_048_577).read_to_end(&mut contents)?;
            ensure!(contents.len() <= 1_048_576, "large ignore file");
            contents.hash(state);
        }
    }
    Ok(())
}

struct Visitors<'a>(&'a Builder);

impl<'a> ParallelVisitorBuilder<'a> for Visitors<'a> {
    fn build(&mut self) -> Box<dyn ParallelVisitor + 'a> {
        Box::new(Visitors(self.0))
    }
}

impl ParallelVisitor for Visitors<'_> {
    fn visit(&mut self, entry: Result<DirEntry, ignore::Error>) -> WalkState {
        let index = self.0;
        if index.failed.load(Ordering::Relaxed) {
            return WalkState::Quit;
        }
        if entry
            .as_ref()
            .is_ok_and(|e| e.error().is_none() && index.visit(e).is_ok())
        {
            WalkState::Continue
        } else {
            index.abort();
            WalkState::Quit
        }
    }

    fn skipped(&mut self, entry: &DirEntry, hidden: bool) {
        if self.0.skip(entry, hidden).is_err() {
            self.0.abort();
        }
    }
}

struct Builder {
    path: PathBuf,
    key: u64,
    journal: Journal,
    prefix: PathBuf,
    failed: AtomicBool,
    bytes: AtomicUsize,
    dirs: Mutex<Vec<u64>>,
    files: Mutex<Vec<Entry>>,
    skipped: Mutex<Vec<(String, u8)>>,
}

impl Builder {
    fn abort(&self) {
        self.failed.store(true, Ordering::Relaxed);
    }

    fn directory(&self, path: &Path) -> Result<()> {
        let id = self.journal.dir_id(path)?;
        if id != self.journal.stamp.root {
            ensure!(!path.join(".git").try_exists()?, "nested repository");
        }
        let mut dirs = self.dirs.lock().unwrap();
        ensure!(dirs.len() < format::MAX_FILES, "too many directories");
        dirs.push(id);
        Ok(())
    }

    fn relative(&self, path: &Path) -> Result<String> {
        Ok(path
            .strip_prefix(&self.prefix)?
            .to_str()
            .context("non-UTF8 path")?
            .to_owned())
    }

    fn skip(&self, entry: &DirEntry, hidden: bool) -> Result<()> {
        let ty = entry.file_type().context("unknown file type")?;
        if !ty.is_dir() && !ty.is_file() {
            return Ok(());
        }
        let name = self.relative(entry.path())?;
        ensure!(
            self.bytes.fetch_add(name.len() + 5, Ordering::Relaxed)
                < format::MAX_BYTES,
            "too many exclusions"
        );
        let kind = if ty.is_dir() {
            format::DIR
        } else if hidden {
            format::HIDDEN
        } else {
            format::IGNORED
        };
        self.skipped.lock().unwrap().push((name, kind));
        Ok(())
    }

    fn visit(&self, entry: &DirEntry) -> Result<()> {
        let path = entry.path();
        let ty = entry.file_type().context("unknown file type")?;
        if ty.is_dir() {
            return self.directory(path);
        }
        if !ty.is_file() {
            return Ok(());
        }
        let name = self.relative(path)?;
        // Ignore rules can be whitelisted by another ignore file. Their
        // contents affect other paths, so never treat them as ordinary edits.
        if let Some(".gitignore" | ".ignore" | ".rgignore") =
            path.file_name().and_then(|v| v.to_str())
        {
            anyhow::bail!("searchable ignore file");
        }
        let file = journal::source(path)?;
        let id = self.journal.file_id(&file)?;
        let size = file.metadata()?.len();
        let entry = if size > 4 << 20 {
            Entry::unfiltered(id, name)
        } else {
            let mut bytes = Vec::with_capacity(size as usize);
            file.take(size + 1).read_to_end(&mut bytes)?;
            ensure!(bytes.len() as u64 == size, "file changed");
            let entry = if bytes.starts_with(&[255, 254])
                || bytes.starts_with(&[254, 255])
            {
                Entry::unfiltered(id, name)
            } else {
                Entry::new(id, name, &bytes)
            };
            entry
        };
        let cost = entry.cost();
        ensure!(
            self.bytes.fetch_add(cost, Ordering::Relaxed) + cost
                < format::MAX_BYTES,
            "index too large"
        );
        let mut files = self.files.lock().unwrap();
        ensure!(files.len() < format::MAX_FILES, "too many files");
        files.push(entry);
        Ok(())
    }

    fn publish(self) -> Result<()> {
        let files = self.files.into_inner().unwrap();
        if files.len() < 32 {
            return Ok(());
        }
        let count = files.len();
        let bytes = format::encode(
            self.key,
            self.journal.stamp,
            self.dirs.into_inner().unwrap(),
            files,
            self.skipped.into_inner().unwrap(),
        )?;
        let tmp =
            self.path.with_extension(format!("{}.tmp", std::process::id()));
        let mut file = File::create_new(&tmp)?;
        let result = (|| -> io::Result<()> {
            file.write_all(&bytes)?;
            drop(file);
            fs::rename(&tmp, &self.path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result?;
        log::debug!("index built for {count} files ({} bytes)", bytes.len());
        Ok(())
    }
}

/// Reopen all candidates. An index is never used to produce a match,
/// search result, replacement or count directly.
pub(crate) fn search(
    args: &HiArgs,
    paths: &[PathBuf],
    printer: &termcolor::BufferWriter,
    worker: &SearchWorker<termcolor::Buffer>,
) -> bool {
    let matched = AtomicBool::new(false);
    let stop = AtomicBool::new(false);
    let next = AtomicUsize::new(0);
    let run = |mut worker: SearchWorker<termcolor::Buffer>| {
        while !stop.load(Ordering::Relaxed) {
            let Some(path) = paths.get(next.fetch_add(1, Ordering::Relaxed))
            else {
                break;
            };
            worker.printer().get_mut().clear();
            match worker.search_candidate(path) {
                Ok(result) if result.has_match() => {
                    matched.store(true, Ordering::Relaxed);
                    if args.quit_after_match() {
                        stop.store(true, Ordering::Relaxed);
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    err_message!(
                        "{}: {}",
                        messages::stderr_path(path).display(),
                        err
                    );
                }
            }
            if let Err(err) = printer.print(worker.printer().get_mut()) {
                if err.kind() != io::ErrorKind::BrokenPipe {
                    err_message!("{err}");
                }
                stop.store(true, Ordering::Relaxed);
            }
        }
    };
    std::thread::scope(|scope| {
        for _ in 1..args.threads().min(paths.len().div_ceil(4)) {
            let thread_worker = worker.clone();
            scope.spawn(move || run(thread_worker));
        }
        run(worker.clone());
    });
    matched.load(Ordering::Relaxed)
}
