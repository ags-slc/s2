// Exit codes and byte counts only. Never include a captured value in a failure.
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn exec(dir: &Path, args: &[&str], target: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_s2"))
        .env_clear()
        .env("HOME", dir)
        .env("SAMPLE", "ambient")
        .current_dir(dir)
        .arg("exec")
        .args(args)
        .arg("--")
        .args(target)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn file(dir: &Path, data: &str) {
    let path = dir.join("input");
    fs::write(&path, data).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

const MODE: &[&str] = &["--stdin-key", "SAMPLE", "-f", "input"];

#[test]
fn private_input_is_exactly_one_value_and_eof() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    for value in ["a".to_owned(), "λ\nβ".to_owned(), "x".repeat(4096)] {
        file(dir, &format!("OTHER=ignore\nSAMPLE=\"{value}\"\n"));
        let result = exec(dir, MODE, &["/usr/bin/wc", "-c"]);
        assert!(result.status.success() && result.stderr.is_empty());
        assert!(std::str::from_utf8(&result.stdout).unwrap().trim() == value.len().to_string());
    }
    let result = exec(dir, MODE, &["/usr/bin/env"]);
    assert!(result.status.success() && result.stdout.is_empty() && result.stderr.is_empty());
    let result = exec(dir, MODE, &["/usr/bin/false"]);
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty() && result.stderr.is_empty());
}

#[test]
fn refusal_never_starts_a_target_or_falls_back() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    for value in [
        "OTHER=absent",
        "SAMPLE=",
        "SAMPLE=env://SAMPLE",
        "SAMPLE=ssm:///test",
        "SAMPLE=vault://test",
        "invalid",
        &format!("SAMPLE={}", "x".repeat(4097)),
    ] {
        file(dir, value);
        let result = exec(dir, MODE, &["/usr/bin/touch", "started"]);
        assert_eq!(result.status.code(), Some(1));
        assert!(
            result.stdout.is_empty()
                && result.stderr == b"s2: exec failed: stdin delivery refused\n"
        );
        assert!(!dir.join("started").exists());
    }
    file(dir, "SAMPLE=valid");
    for target in [&["touch", "started"], &["/missing/s2-target", "started"]] {
        let result = exec(dir, MODE, target);
        assert_eq!(result.status.code(), Some(1));
        assert!(
            result.stdout.is_empty()
                && result.stderr == b"s2: exec failed: stdin delivery refused\n"
        );
    }
    for flags in [
        &["-k", "SAMPLE"][..],
        &["--profile", "prod"],
        &["--dry-run"],
        &["-f", "input"],
        &["--stdin-key", "SAMPLE"],
    ] {
        let args = [MODE, flags].concat();
        let result = exec(dir, &args, &["/usr/bin/touch", "started"]);
        assert!(!result.status.success() && result.stdout.is_empty());
    }
    fs::set_permissions(dir.join("input"), Permissions::from_mode(0o644)).unwrap();
    assert!(!exec(dir, MODE, &["/usr/bin/touch", "started"])
        .status
        .success());
    assert!(!dir.join("started").exists());
}
