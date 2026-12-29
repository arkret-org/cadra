//! Local pipe tests only. No Station success response or media is fabricated.
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdout, Command, Stdio};

fn worker(root: &std::path::Path) -> (Child, BufReader<ChildStdout>) {
    let outbox = root.join("outbox");
    let dedup = root.join("dedup");
    std::fs::create_dir(&outbox).unwrap();
    std::fs::create_dir(&dedup).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dedup, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_cadra"));
    command.env_clear();
    for key in ["SystemRoot", "TEMP", "TMP", "TMPDIR"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let mut child = command
        .env("CADRA_KEY_PIPE", "1")
        .env("CADRA_STATION", "https://station.example")
        .env("CADRA_VERIFIED_ROUTE", root.join("unavailable"))
        .env("CADRA_SIGNING_METHOD", "did:web:media.example#capture")
        .env("CADRA_DESTINATION", "ak:did_core:web:station.example")
        .env("CADRA_DOMAIN", "example")
        .env("CADRA_FOCUS", "test-focus")
        .env("CADRA_OUTBOX", outbox)
        .env("CADRA_DEDUP_DIR", dedup)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    child.stdin.as_mut().unwrap().write_all(&[5; 32]).unwrap();
    for label in ["CADRA_KEY_AGREEMENT=", "CADRA_PUBLIC="] {
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        assert!(line.starts_with(label));
    }
    writeln!(child.stdin.as_mut().unwrap(), "go").unwrap();
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "CADRA_WAITING");
    (child, out)
}

#[test]
fn sealer_aborts_and_refuses_untyped_frames_without_an_intent() {
    for frame in ["abort", "[]", r#"{"unknown":"untrusted-detail"}"#] {
        let root = tempfile::tempdir().unwrap();
        let (mut child, _out) = worker(root.path());
        writeln!(child.stdin.as_mut().unwrap(), "{frame}").unwrap();
        let result = child.wait_with_output().unwrap();
        assert_eq!(result.status.success(), frame == "abort");
        assert!(!String::from_utf8_lossy(&result.stderr).contains("untrusted-detail"));
        assert_eq!(root.path().join("outbox").read_dir().unwrap().count(), 0);
    }
}

#[test]
fn open_silent_controller_expires() {
    let root = tempfile::tempdir().unwrap();
    let (mut child, _out) = worker(root.path());
    let _open = child.stdin.take().unwrap();
    let started = std::time::Instant::now();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed().as_secs() > 20 {
            child.kill().unwrap();
            panic!("silent controller pinned worker");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert_eq!(child.wait().unwrap().code(), Some(124));
}

#[test]
fn supervisor_reaps_stalled_job_and_releases_lock() {
    let status = Command::new(if cfg!(windows) { "python" } else { "python3" })
        .args([
            "-I",
            "-B",
            "tests/supervised_worker.py",
            env!("CARGO_BIN_EXE_cadra"),
        ])
        .status()
        .unwrap();
    assert!(status.success());
}
