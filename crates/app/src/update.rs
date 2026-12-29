//! Keeps a released copy up to date. A release carries `update.txt`: its version and the length and
//! hash of its zip, signed with a key only the release workflow has. The zip is unpacked beside the
//! program and takes its place at the next start, when nothing of it is in use. The old files are
//! kept until the new program has shown its window, and come back if it does not.

use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Set by the release workflow. A copy built from source is its builder's to update.
pub const RELEASED: bool = option_env!("FARFROMTHETREE_RELEASE").is_some();
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const PROGRAM: &str = "farfromthetree.exe";
const RELEASES: &str = "https://github.com/1ajh/farfromthetree/releases";
/// The public half of the key releases are signed with.
const KEY: &str = include_str!("../update.pub");
/// So that opening the player has the network and the disk to itself.
const FIRST: Duration = Duration::from_secs(10);
const DAILY: Duration = Duration::from_secs(24 * 60 * 60);
/// How long a new version may take to show its window.
const PATIENCE: Duration = Duration::from_secs(60);
/// Far more than a release takes.
const LARGEST: u64 = 200 << 20;

/// Where releases are, and the key they are signed with.
pub struct Source {
    pub agent: ureq::Agent,
    pub releases: String,
    pub key: Vec<u8>,
}

#[derive(Debug, PartialEq)]
struct Offer {
    version: String,
    length: u64,
    sha256: String,
}

/// `farfromthetree <version>`, `<length> <sha256>` of the zip, then the signature of those two lines.
fn read_offer(text: &str, key: &[u8]) -> Result<Offer> {
    let (body, signature) = text.trim_end().rsplit_once('\n').context("the update file is damaged")?;
    let signature = base64::engine::general_purpose::STANDARD.decode(signature.trim()).context("the update file is damaged")?;
    let body = format!("{body}\n");
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(body.as_bytes(), &signature)
        .map_err(|_| anyhow::anyhow!("the update is not signed by Farfromthetree"))?;
    let read = || {
        let (name, rest) = body.split_once(' ')?;
        let (version, file) = rest.split_once('\n')?;
        let (length, sha256) = file.trim_end().split_once(' ')?;
        let offer = Offer { version: version.into(), length: length.parse().ok()?, sha256: sha256.into() };
        (name == "farfromthetree" && number(version).is_some() && offer.length <= LARGEST).then_some(offer)
    };
    read().context("the update file says something unexpected")
}

fn number(version: &str) -> Option<[u32; 3]> {
    let mut parts = version.split('.').map(|p| p.bytes().all(|b| b.is_ascii_digit()).then(|| p.parse().ok())?);
    let number = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(number)
}

fn newer(version: &str, than: &str) -> bool {
    number(version).is_some_and(|v| Some(v) > number(than))
}

/// Virus scanners hold on to files that are new or have just run, for a moment.
fn rename(from: &Path, to: &Path) -> Result<()> {
    let mut tries = 0;
    while let Err(e) = std::fs::rename(from, to) {
        tries += 1;
        if tries == 20 {
            return Err(e).with_context(|| format!("moving {}", from.display()));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = std::fs::File::create(path)?;
    file.write_all(bytes)?;
    // On the disk before anything relies on it, or a power cut can leave it empty.
    Ok(file.sync_all()?)
}

fn clear(dir: &Path) -> Result<()> {
    if dir.exists() {
        std::fs::remove_dir_all(dir).with_context(|| format!("emptying {}", dir.display()))?;
    }
    Ok(())
}

impl Source {
    fn github() -> Result<Source> {
        Ok(Source {
            agent: farfromthetree_net::agent(farfromthetree_net::GITHUB, "Farfromthetree", Duration::from_secs(10 * 60)),
            releases: RELEASES.into(),
            key: base64::engine::general_purpose::STANDARD.decode(KEY.trim())?,
        })
    }

    /// None when there is no such file.
    fn get(&self, path: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        let mut answer = self.agent.get(format!("{}/{path}", self.releases)).call()?;
        match answer.status().as_u16() {
            200 => {}
            404 => return Ok(None),
            status => bail!("GitHub answered {status}"),
        }
        let mut bytes = Vec::new();
        answer.body_mut().with_config().limit(limit + 2).reader().take(limit + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= limit, "the download is longer than it should be");
        Ok(Some(bytes))
    }
}

/// The folder the program is in. Its `update` folder holds, while there is something to hold:
/// `ready`, a new version's files; `old`, the files it replaced; `swapping`, the new version and
/// its files' names, from the first move until its window was there; `bad`, a version that failed.
#[derive(Clone)]
pub struct Folder(PathBuf);

impl Folder {
    /// None for a copy that is not to update itself.
    pub fn own() -> Option<Folder> {
        let program = std::env::current_exe().ok()?;
        (RELEASED && program.file_name()? == PROGRAM).then(|| Folder(program.parent().unwrap_or(Path::new(".")).into()))
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join("update").join(name)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.at("ready").join("files").join(name)
    }

    /// The version waiting to take over.
    pub fn ready(&self, mine: &str) -> Option<String> {
        std::fs::read_to_string(self.at("ready").join("version")).ok().filter(|v| newer(v, mine))
    }

    /// Looks for a newer version and gets it ready. None when there is none.
    pub fn check(&self, from: &Source, mine: &str) -> Result<Option<String>> {
        let Some(text) = from.get("latest/download/update.txt", 4096)? else { return Ok(None) };
        let offer = read_offer(std::str::from_utf8(&text)?, &from.key)?;
        let version = &offer.version;
        if !newer(version, mine) {
            return Ok(None);
        }
        if self.ready(mine).as_ref() == Some(version) {
            return Ok(Some(offer.version));
        }
        if std::fs::read_to_string(self.at("bad")).is_ok_and(|bad| bad == *version) {
            bail!("{version} did not start on this PC, waiting for the next one");
        }
        // One each, as the player can be open twice.
        let fetched = self.at(&format!("new-{}", std::process::id()));
        clear(&fetched)?;
        std::fs::create_dir_all(fetched.join("files")).context("the player's folder cannot be written to")?;
        let done = self.fetch(from, &offer, &fetched);
        if done.is_err() {
            let _ = clear(&fetched);
            self.tidy();
        }
        done.map(|()| Some(offer.version))
    }

    fn fetch(&self, from: &Source, offer: &Offer, to: &Path) -> Result<()> {
        let version = &offer.version;
        let name = format!("farfromthetree-v{version}-windows-x64");
        let zip = from.get(&format!("download/v{version}/{name}.zip"), offer.length)?.context("the update is missing its file")?;
        let hash: String = ring::digest::digest(&ring::digest::SHA256, &zip).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        ensure!(hash == offer.sha256, "the update's file is not the one that was signed");
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip))?;
        for i in 0..zip.len() {
            let mut file = zip.by_index(i)?;
            if file.is_dir() {
                continue;
            }
            let path = file.name()?.replace('\\', "/");
            let plain = path.strip_prefix(&format!("{name}/")).filter(|n| !n.is_empty() && !n.contains(['/', '\\', ':']) && *n != "update");
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            write(&to.join("files").join(plain.with_context(|| format!("the update holds an odd file: {path}"))?), &bytes)?;
        }
        ensure!(to.join("files").join(PROGRAM).exists(), "the update does not hold the program");
        write(&to.join("version"), version.as_bytes())?;
        clear(&self.at("ready"))?;
        rename(to, &self.at("ready"))
    }

    fn swapping(&self) -> Option<(String, Vec<String>)> {
        let text = std::fs::read_to_string(self.at("swapping")).ok()?;
        let mut lines = text.lines().map(String::from);
        Some((lines.next()?, lines.collect()))
    }

    fn begin(&self, version: &str) -> Result<()> {
        clear(&self.at("old"))?;
        std::fs::create_dir_all(self.at("old"))?;
        let mut names = Vec::new();
        for file in std::fs::read_dir(self.at("ready").join("files"))? {
            names.push(file?.file_name().to_string_lossy().into_owned());
        }
        // The program last: once it is the new one, everything is.
        names.sort_by_key(|n| n == PROGRAM);
        let list = format!("{version}\n{}\n", names.join("\n"));
        write(&self.at("swapping.tmp"), list.as_bytes())?;
        rename(&self.at("swapping.tmp"), &self.at("swapping"))
    }

    fn swap(&self, name: &str) -> Result<()> {
        let (current, old) = (self.0.join(name), self.at("old").join(name));
        if current.exists() {
            rename(&current, &old)?;
        }
        rename(&self.file(name), &current)
    }

    /// Puts the old files back, however far the swap got, the program first.
    fn undo(&self, names: &[String]) -> Result<()> {
        for name in names.iter().rev() {
            let (current, old, new) = (self.0.join(name), self.at("old").join(name), self.file(name));
            if !new.exists() && current.exists() {
                rename(&current, &new)?;
            }
            if old.exists() {
                rename(&old, &current)?;
            }
        }
        Ok(std::fs::remove_file(self.at("swapping"))?)
    }

    /// Lets the version that is ready take over, and waits until its window is there. False when it
    /// did not start: then everything is as it was.
    pub fn install(&self, mine: &str, start: impl FnOnce(&Path) -> std::io::Result<Child>, limit: Duration) -> Result<bool> {
        let version = self.ready(mine).context("no update is ready")?;
        self.begin(&version)?;
        let (_, names) = self.swapping().context("reading the list of files")?;
        if let Err(e) = names.iter().try_for_each(|n| self.swap(n)) {
            self.undo(&names)?;
            return Err(e);
        }
        if self.shows(start(&self.0.join(PROGRAM)), limit) {
            return Ok(true);
        }
        self.undo(&names)?;
        write(&self.at("bad"), version.as_bytes())?;
        clear(&self.at("ready"))?;
        Ok(false)
    }

    /// Whether the new program came as far as [`Folder::started`].
    fn shows(&self, program: std::io::Result<Child>, limit: Duration) -> bool {
        let Ok(mut program) = program else { return false };
        let began = Instant::now();
        loop {
            let ended = !matches!(program.try_wait(), Ok(None));
            if !self.at("swapping").exists() {
                return true;
            }
            if ended || began.elapsed() > limit {
                let _ = program.kill();
                let _ = program.wait();
                // It may have made it in the last moment.
                return !self.at("swapping").exists();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// At the start: undoes a swap that was cut short, by a power cut for one.
    pub fn recover(&self, mine: &str) {
        if let Some((version, names)) = self.swapping().filter(|(v, _)| v != mine) {
            if let Err(e) = self.undo(&names) {
                eprintln!("undoing the update to {version} failed: {e:#}");
            }
        }
    }

    /// Once the window is there: this version works, and what the last one left can go.
    pub fn started(&self, mine: &str) {
        if self.swapping().is_some_and(|(v, _)| v == mine) {
            let _ = std::fs::remove_file(self.at("swapping"));
        }
        if self.swapping().is_none() {
            // The old program may still be running for a moment; then it goes next time.
            let _ = clear(&self.at("old"));
        }
        if self.ready(mine).is_none() {
            let _ = clear(&self.at("ready"));
        }
        if !std::fs::read_to_string(self.at("bad")).is_ok_and(|v| newer(&v, mine)) {
            let _ = std::fs::remove_file(self.at("bad"));
        }
        self.tidy();
    }

    fn tidy(&self) {
        // Only goes when it is empty.
        let _ = std::fs::remove_dir(self.0.join("update"));
    }

    /// [`Folder::install`] with the real program.
    pub fn take_over(&self) -> Result<bool> {
        self.install(VERSION, |program| std::process::Command::new(program).spawn(), PATIENCE)
    }
}

pub enum News {
    Checking,
    Current,
    Ready(String),
    Failed(String),
}

/// Checks soon and then daily while `auto` is set, and whenever something is sent.
pub fn watch(folder: Folder, auto: Arc<AtomicBool>, tell: impl Fn(News) + Send + 'static) -> Sender<()> {
    let (ask, asked) = channel();
    std::thread::spawn(move || {
        let mut wait = FIRST;
        loop {
            match asked.recv_timeout(wait) {
                Ok(()) => {}
                Err(RecvTimeoutError::Timeout) if auto.load(Ordering::Relaxed) => {}
                Err(RecvTimeoutError::Timeout) => {
                    wait = DAILY;
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => return,
            }
            wait = DAILY;
            tell(News::Checking);
            tell(match Source::github().and_then(|from| folder.check(&from, VERSION)) {
                Ok(None) => News::Current,
                Ok(Some(version)) => News::Ready(version),
                Err(e) => News::Failed(format!("{e:#}")),
            });
        }
    });
    ask
}

#[cfg(test)]
#[path = "update_tests.rs"]
mod tests;
