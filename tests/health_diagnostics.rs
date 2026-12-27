//! Regression for the information disclosed to a caller capturing s2's streams.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Output;

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;

#[test]
fn malformed_values_do_not_change_parent_visible_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture");
    let observe = |synthetic: &str| -> [Output; 2] {
        // Keep path, failure class and line fixed. Vary both value and length.
        fs::write(&path, format!("# fixture\nKEY=\"{synthetic}")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        cargo_bin_cmd!("s2")
            .env("XDG_CONFIG_HOME", dir.path())
            .arg("encrypt")
            .arg(&path)
            .assert()
            .success();
        [false, true].map(|json| {
            let mut cmd = cargo_bin_cmd!("s2");
            cmd.env("XDG_CONFIG_HOME", dir.path())
                .args(["health", "-f"])
                .arg(&path);
            if json {
                cmd.arg("--json");
            }
            let out = cmd.output().unwrap();
            assert_eq!(out.status.code(), Some(1));
            if json {
                let report: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(report["reason"], "parse_error");
                assert_eq!(report["stages"]["decryption"], "ok");
                assert_eq!(report["stages"]["provider"], "skipped");
            } else {
                assert!(out.stdout.is_empty());
                assert!(String::from_utf8_lossy(&out.stderr).contains("parse_error"));
            }
            out
        })
    };

    let a = observe("sample-a");
    let b = observe("sample-b-with-different-length");
    for (left, right) in a.iter().zip(&b) {
        // Avoid printing a failing transcript, even in test logs.
        assert!(
            left.stdout == right.stdout && left.stderr == right.stderr,
            "health diagnostic varied with private content"
        );
    }
}
