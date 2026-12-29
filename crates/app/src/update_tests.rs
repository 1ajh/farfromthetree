use super::*;
use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::io::{Read, Write};
use std::process::Command;

const SOON: Duration = Duration::from_secs(20);

fn pair(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn signed(body: &str, by: &Ed25519KeyPair) -> String {
    format!("{body}{}\n", base64::engine::general_purpose::STANDARD.encode(by.sign(body.as_bytes())))
}

fn offer(version: &str, zip: &[u8], by: &Ed25519KeyPair) -> String {
    let hash: String = ring::digest::digest(&ring::digest::SHA256, zip).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    signed(&format!("farfromthetree {version}\n{} {hash}\n", zip.len()), by)
}

fn zip(version: &str, files: &[(&str, &str)]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, text) in files {
        z.start_file(format!("farfromthetree-v{version}-windows-x64/{name}"), zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(text.as_bytes()).unwrap();
    }
    z.finish().unwrap().into_inner()
}

const NEW: &[(&str, &str)] = &[("farfromthetree.exe", "new"), ("farfromthetree-engine.exe", "new engine"), ("added.txt", "added")];

/// A folder with version 0.1.0 in it, gone when dropped.
struct Installed(Folder);
impl Installed {
    fn new(name: &str) -> Installed {
        let dir = std::env::temp_dir().join(format!("farfromthetree-update-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("farfromthetree.exe"), "old").unwrap();
        std::fs::write(dir.join("farfromthetree-engine.exe"), "old engine").unwrap();
        std::fs::write(dir.join("mine.txt"), "mine").unwrap();
        Installed(Folder(dir))
    }
    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0 .0.join(name)).unwrap_or_else(|_| "nothing".into())
    }
    fn is_old(&self) {
        assert_eq!(self.read("farfromthetree.exe"), "old");
        assert_eq!(self.read("farfromthetree-engine.exe"), "old engine");
        assert_eq!(self.read("added.txt"), "nothing");
        assert_eq!(self.read("mine.txt"), "mine");
    }
    fn is_new(&self) {
        assert_eq!(self.read("farfromthetree.exe"), "new");
        assert_eq!(self.read("farfromthetree-engine.exe"), "new engine");
        assert_eq!(self.read("added.txt"), "added");
        assert_eq!(self.read("mine.txt"), "mine");
    }
}
impl Drop for Installed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0 .0);
    }
}

/// GitHub, as far as this goes: answers these paths, and 404 to the rest.
fn serve(pages: Vec<(String, Vec<u8>)>, key: &Ed25519KeyPair) -> Source {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let releases = format!("http://{}", server.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in server.incoming() {
            let mut stream = stream.unwrap();
            let mut asked = Vec::new();
            let mut byte = [0];
            while !asked.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                asked.push(byte[0]);
            }
            let asked = String::from_utf8(asked).unwrap();
            let path = asked.split(' ').nth(1).unwrap_or_default();
            let (status, body) = match pages.iter().find(|(p, _)| p == path) {
                Some((_, body)) => ("200 OK", body.as_slice()),
                None => ("404 Not Found", &b"no"[..]),
            };
            let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = stream.write_all(body);
        }
    });
    Source {
        agent: ureq::Agent::config_builder().http_status_as_error(false).build().into(),
        releases,
        key: key.public_key().as_ref().to_vec(),
    }
}

fn release(version: &str, zip: Vec<u8>) -> Source {
    let text = offer(version, &zip, &pair(1));
    let file = format!("/download/v{version}/farfromthetree-v{version}-windows-x64.zip");
    serve(vec![("/latest/download/update.txt".into(), text.into()), (file, zip)], &pair(1))
}

/// Stands in for a new program that shows its window, or fails to.
fn starts(folder: &Folder) -> impl FnOnce(&Path) -> std::io::Result<Child> {
    let folder = folder.clone();
    move |_| {
        folder.started("0.2.0");
        Command::new("cmd").args(["/c", "exit 0"]).spawn()
    }
}
fn fails(_: &Path) -> std::io::Result<Child> {
    Command::new("cmd").args(["/c", "exit 3"]).spawn()
}

#[test]
fn versions_are_compared_as_numbers() {
    for (a, b) in [("0.2.0", "0.1.0"), ("0.10.0", "0.9.9"), ("1.0.0", "0.99.99"), ("0.1.1", "0.1.0")] {
        assert!(newer(a, b), "{a} {b}");
        assert!(!newer(b, a), "{b} {a}");
    }
    for bad in ["0.1.0", "0.2", "0.2.0.1", "0.2.0-beta", "", "../../x", "+1.0.0", "1.0.0/.."] {
        assert!(!newer(bad, "0.1.0"), "{bad}");
    }
}

#[test]
fn an_offer_counts_only_with_the_right_signature() {
    let (ours, other) = (pair(1), pair(2));
    let key = ours.public_key().as_ref();
    let good = offer("0.2.0", b"zip", &ours);
    let read = read_offer(&good, key).unwrap();
    assert_eq!((read.version.as_str(), read.length, read.sha256.len()), ("0.2.0", 3, 64));
    assert!(read_offer(&offer("0.2.0", b"zip", &other), key).is_err());
    assert!(read_offer(&good.replace("0.2.0", "0.3.0"), key).is_err(), "an old release given a new number");
    for bad in ["", "\n", "farfromthetree 0.2.0\n3 aa\n", "<html>Not Found</html>"] {
        assert!(read_offer(bad, key).is_err(), "{bad}");
    }
    assert!(read_offer(&signed("something else 0.2.0\n3 aa\n", &ours), key).is_err(), "signed, but not an offer");
}

#[test]
fn a_new_release_is_fetched_and_takes_over_at_the_next_start() {
    let at = Installed::new("whole");
    let from = release("0.2.0", zip("0.2.0", NEW));
    assert_eq!(at.0.ready("0.1.0"), None);
    assert_eq!(at.0.check(&from, "0.1.0").unwrap().as_deref(), Some("0.2.0"));
    at.is_old();
    assert_eq!(at.0.ready("0.1.0").as_deref(), Some("0.2.0"));
    assert_eq!(at.0.check(&from, "0.1.0").unwrap().as_deref(), Some("0.2.0"), "asked again, it is still there");
    assert!(at.0.install("0.1.0", starts(&at.0), SOON).unwrap());
    at.is_new();
    assert_eq!(at.0.ready("0.2.0"), None);
    at.0.started("0.2.0");
    at.is_new();
    assert!(!at.0 .0.join("update").exists(), "nothing is left lying about");
}

#[test]
fn nothing_newer_is_nothing_to_do() {
    let at = Installed::new("current");
    for mine in ["0.2.0", "0.3.0"] {
        assert_eq!(at.0.check(&release("0.2.0", zip("0.2.0", NEW)), mine).unwrap(), None);
    }
    assert_eq!(at.0.check(&serve(vec![], &pair(1)), "0.1.0").unwrap(), None, "no release yet");
    assert!(!at.0 .0.join("update").exists());
}

#[test]
fn a_file_that_is_not_the_signed_one_is_thrown_away() {
    let at = Installed::new("tampered");
    let (real, evil) = (
        zip("0.2.0", NEW),
        zip("0.2.0", &[("farfromthetree.exe", "bad"), ("farfromthetree-engine.exe", "new engine"), ("added.txt", "added")]),
    );
    let file = "/download/v0.2.0/farfromthetree-v0.2.0-windows-x64.zip";
    for body in [evil, [real.clone(), real.clone()].concat(), real[..real.len() - 1].to_vec()] {
        let from =
            serve(vec![("/latest/download/update.txt".into(), offer("0.2.0", &real, &pair(1)).into()), (file.into(), body)], &pair(1));
        assert!(at.0.check(&from, "0.1.0").is_err());
        assert_eq!(at.0.ready("0.1.0"), None);
    }
    at.is_old();
}

#[test]
fn a_zip_writes_nowhere_but_its_own_folder_and_must_hold_the_program() {
    let at = Installed::new("paths");
    for name in ["../out.txt", "sub/out.txt", "..\\out.txt", "c:out.txt"] {
        let from = release("0.2.0", zip("0.2.0", &[("farfromthetree.exe", "new"), (name, "out")]));
        assert!(at.0.check(&from, "0.1.0").is_err(), "{name}");
    }
    assert!(at.0.check(&release("0.2.0", zip("0.2.0", &[("README.md", "x")])), "0.1.0").is_err());
    assert_eq!(at.0.ready("0.1.0"), None);
    at.is_old();
}

#[test]
fn a_zip_from_windows_own_powershell_is_read_too() {
    let at = Installed::new("backslashes");
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    z.start_file("farfromthetree-v0.2.0-windows-x64\\farfromthetree.exe", zip::write::SimpleFileOptions::default()).unwrap();
    z.write_all(b"new").unwrap();
    let from = release("0.2.0", z.finish().unwrap().into_inner());
    assert_eq!(at.0.check(&from, "0.1.0").unwrap().as_deref(), Some("0.2.0"));
}

#[test]
fn a_version_that_does_not_start_is_undone_and_not_tried_again() {
    let at = Installed::new("broken");
    let from = release("0.2.0", zip("0.2.0", NEW));
    at.0.check(&from, "0.1.0").unwrap();
    assert!(!at.0.install("0.1.0", fails, SOON).unwrap());
    at.is_old();
    assert_eq!(at.0.ready("0.1.0"), None);
    assert!(at.0.check(&from, "0.1.0").unwrap_err().to_string().contains("did not start"));
    let next = release("0.3.0", zip("0.3.0", NEW));
    assert_eq!(at.0.check(&next, "0.1.0").unwrap().as_deref(), Some("0.3.0"), "the one after it is");
}

#[test]
fn a_version_that_hangs_is_ended_and_undone() {
    let at = Installed::new("hangs");
    at.0.check(&release("0.2.0", zip("0.2.0", NEW)), "0.1.0").unwrap();
    let hangs = |_: &Path| Command::new("ping").args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn();
    let began = std::time::Instant::now();
    assert!(!at.0.install("0.1.0", hangs, Duration::from_millis(500)).unwrap());
    assert!(began.elapsed() < Duration::from_secs(10));
    at.is_old();
}

#[test]
fn a_swap_cut_short_is_undone_by_the_old_and_accepted_by_the_new() {
    let at = Installed::new("cut");
    at.0.check(&release("0.2.0", zip("0.2.0", NEW)), "0.1.0").unwrap();
    // As the power would leave it at each move: everything but the program goes first.
    at.0.begin("0.2.0").unwrap();
    for moves in 0..2 {
        let names = at.0.swapping().unwrap().1;
        assert_eq!(names.last().unwrap(), "farfromthetree.exe");
        names.iter().take(moves + 1).for_each(|n| at.0.swap(n).unwrap());
        at.0.recover("0.1.0");
        at.is_old();
        at.0.check(&release("0.2.0", zip("0.2.0", NEW)), "0.1.0").unwrap();
        at.0.begin("0.2.0").unwrap();
    }
    at.0.swapping().unwrap().1.iter().for_each(|n| at.0.swap(n).unwrap());
    at.0.recover("0.2.0");
    at.is_new();
    assert!(at.0.swapping().is_some(), "not accepted before the window is there");
    at.0.started("0.2.0");
    assert!(at.0.swapping().is_none());
    at.is_new();
}

#[test]
fn a_file_in_use_puts_everything_back_for_another_time() {
    let at = Installed::new("locked");
    at.0.check(&release("0.2.0", zip("0.2.0", NEW)), "0.1.0").unwrap();
    use std::os::windows::fs::OpenOptionsExt;
    let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(at.0 .0.join("farfromthetree.exe")).unwrap();
    assert!(at.0.install("0.1.0", |_| panic!("nothing to start"), SOON).is_err());
    drop(held);
    at.is_old();
    assert_eq!(at.0.ready("0.1.0").as_deref(), Some("0.2.0"));
    assert!(at.0.install("0.1.0", starts(&at.0), SOON).unwrap());
    at.is_new();
}

#[test]
fn a_prepared_update_older_than_the_program_is_dropped() {
    let at = Installed::new("stale");
    at.0.check(&release("0.2.0", zip("0.2.0", NEW)), "0.1.0").unwrap();
    assert_eq!(at.0.ready("0.2.0"), None);
    at.0.started("0.2.0");
    assert!(!at.0 .0.join("update").exists());
    at.is_old();
}

/// Made by .github/sign.sh with the key releases are signed with.
#[test]
fn what_the_release_workflow_signs_is_accepted() {
    let text = "farfromthetree 0.0.0\n3 98ea6e4f216f2fb4b69fff9b3a44842c38686ca685f3f55dc48c5d3fb1107be4\nHKge2DnOKvVqn8KFYFeQPofZB8jgLTG19ffNkWSiKOh1A6zyv8wXGoHLNf7sJIBqL++i49mfDpmYREvVeXd0Cg==\n";
    let offer = read_offer(text, &Source::github().unwrap().key).unwrap();
    assert_eq!((offer.version.as_str(), offer.length), ("0.0.0", 3));
}

#[test]
#[ignore = "asks GitHub"]
fn github_is_reached_and_answers() {
    let from = Source::github().unwrap();
    let text = from.get("latest/download/update.txt", 4096).unwrap();
    if let Some(text) = text {
        read_offer(std::str::from_utf8(&text).unwrap(), &from.key).unwrap();
    }
}
