use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use assert_cmd::Command;
use serde_json::Value;

const CANARY: &str = "synthetic-health-canary";

fn s2() -> Command {
    assert_cmd::cargo::cargo_bin_cmd!("s2")
}

fn fixture(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn strict(paths: &[&Path], exit: i32) -> Vec<Value> {
    let mut cmd = s2();
    cmd.args(["health", "--require-encrypted", "--json"])
        .env("AWS_CONFIG_FILE", "/dev/null")
        .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_REGION", "us-east-1")
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env_remove("AWS_SESSION_TOKEN")
        .env_remove("AWS_PROFILE")
        .env_remove("AWS_WEB_IDENTITY_TOKEN_FILE")
        .env_remove("AWS_CONTAINER_CREDENTIALS_FULL_URI")
        .env_remove("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI");
    for path in paths {
        cmd.arg("-f").arg(path);
    }
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(exit));
    for bytes in [&out.stdout, &out.stderr] {
        assert!(!String::from_utf8_lossy(bytes).contains(CANARY));
    }
    let reports: Vec<Value> = std::str::from_utf8(&out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(reports.len(), paths.len());
    reports
}

#[test]
fn strict_rejects_plaintext_before_parsing_or_provider_probe() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plain.env");
    for content in [
        "KEY=synthetic-health-canary",
        "not a valid assignment",
        "*=ssm:///synthetic-health-canary",
        "",
    ] {
        fixture(&path, content);
        let r = &strict(&[&path], 1)[0];
        assert_eq!(r["status"], "fail");
        assert_eq!(r["reason"], "encryption_required");
        assert_eq!(r["stages"]["permissions"], "ok");
        assert_eq!(r["stages"]["decryption"], "fail");
        assert_eq!(r["stages"]["provider"], "skipped");
        assert_eq!(fs::read_to_string(&path).unwrap(), content);
    }
    let out = s2()
        .args(["health", "--require-encrypted", "-f"])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("encryption_required"));
}

#[test]
fn strict_preserves_earlier_failures_and_reports_every_file() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    let unsafe_file = dir.path().join("unsafe");
    fixture(&unsafe_file, "KEY=synthetic-health-canary");
    fs::set_permissions(&unsafe_file, fs::Permissions::from_mode(0o644)).unwrap();
    let plain = dir.path().join("plain");
    fixture(&plain, "KEY=synthetic-health-canary");
    let encrypted = dir.path().join("encrypted");
    s2().arg("init").arg(&encrypted).assert().success();
    let r = strict(&[&missing, &unsafe_file, &plain, &encrypted], 1);
    assert_eq!(r[0]["reason"], "not_found");
    assert_eq!(r[1]["reason"], "bad_permissions");
    assert_eq!(r[1]["stages"]["decryption"], "skipped");
    assert_eq!(r[2]["reason"], "encryption_required");
    assert_eq!(r[3]["reason"], "healthy");
    assert_eq!(r[3]["stages"]["decryption"], "ok");
}

#[test]
fn strict_requires_real_decryption() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("encrypted");
    fixture(&path, "KEY=synthetic-health-canary");
    s2().arg("encrypt").arg(&path).assert().success();
    assert_eq!(strict(&[&path], 0)[0]["status"], "ok");

    // A copy has no key under its new path. A damaged original still has a key.
    let copy = dir.path().join("copy");
    fs::copy(&path, &copy).unwrap();
    fixture(&path, "-----BEGIN AGE ENCRYPTED FILE-----\nbroken\n");
    let r = strict(&[&copy, &path], 1);
    assert_eq!(r[0]["reason"], "passphrase_missing");
    assert_eq!(r[1]["reason"], "decryption_failed");
}

#[test]
fn strict_checks_decrypted_content_and_redacts_parse_errors() {
    let dir = tempfile::tempdir().unwrap();
    let malformed = dir.path().join("malformed");
    let provider = dir.path().join("provider");
    fixture(&malformed, "KEY=\"synthetic-health-canary");
    fixture(&provider, "*=ssm:///offline/example");
    for path in [&malformed, &provider] {
        s2().arg("encrypt").arg(path).assert().success();
    }
    let r = strict(&[&malformed, &provider], 1);
    assert_eq!(r[0]["reason"], "parse_error");
    assert_eq!(r[1]["reason"], "provider_unreachable");
    assert_eq!(r[1]["stages"]["decryption"], "ok");
    assert_eq!(r[1]["stages"]["provider"], "fail");
}
