use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn test_scan_dev_stdin() {
    Command::cargo_bin("s2")
        .unwrap()
        .args(["scan", "/dev/stdin"])
        .write_stdin("AWS_KEY=AKIAIOSFODNN7EXAMPLE\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("aws-access-key"));
}

#[test]
fn test_scan_shows_hash_in_output() {
    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join(".env");
    std::fs::write(&env_file, "DB_PASSWORD=xK9mL2nP4qR7tY0w\n").unwrap();

    Command::cargo_bin("s2")
        .unwrap()
        .current_dir(dir.path())
        .args(["scan", env_file.to_str().unwrap()])
        .assert()
        .failure()
        .stderr(predicate::str::is_match("[0-9a-f]{16}").unwrap());
}

#[test]
fn test_scan_allow_creates_allowlist() {
    let dir = tempfile::tempdir().unwrap();

    Command::cargo_bin("s2")
        .unwrap()
        .current_dir(dir.path())
        .args(["scan", "--allow", "a1b2c3d4e5f6a7b8"])
        .assert()
        .success()
        .stderr(predicate::str::contains("Added"));

    let content = std::fs::read_to_string(dir.path().join(".s2allowlist")).unwrap();
    assert!(content.contains("a1b2c3d4e5f6a7b8"));
}

#[test]
fn test_scan_allow_respects_allowlist_flag_path() {
    let dir = tempfile::tempdir().unwrap();
    let custom = dir.path().join("nested").join("my-allow.txt");

    Command::cargo_bin("s2")
        .unwrap()
        .current_dir(dir.path())
        .args([
            "scan",
            "--allowlist",
            custom.to_str().unwrap(),
            "--allow",
            "a1b2c3d4e5f6a7b8",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("Added"));

    let content = std::fs::read_to_string(&custom).unwrap();
    assert!(content.contains("a1b2c3d4e5f6a7b8"));
    assert!(custom.exists());
}

#[test]
fn test_scan_allow_rejects_short_hash() {
    let dir = tempfile::tempdir().unwrap();

    Command::cargo_bin("s2")
        .unwrap()
        .current_dir(dir.path())
        .args(["scan", "--allow", "abc"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("too short"));
}

#[test]
fn test_scan_allowed_finding_exits_zero() {
    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join(".env");
    std::fs::write(&env_file, "DB_PASSWORD=xK9mL2nP4qR7tY0w\n").unwrap();

    // First scan to get the hash
    let output = Command::cargo_bin("s2")
        .unwrap()
        .current_dir(dir.path())
        .args(["scan", env_file.to_str().unwrap()])
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    // Extract the 16-char hex hash from output
    let hash: String = stderr
        .chars()
        .collect::<Vec<_>>()
        .windows(16)
        .find(|w| w.iter().all(|c| c.is_ascii_hexdigit()))
        .unwrap()
        .iter()
        .collect();

    // Allow it
    Command::cargo_bin("s2")
        .unwrap()
        .current_dir(dir.path())
        .args(["scan", "--allow", &hash])
        .assert()
        .success();

    // Scan again — should exit 0
    Command::cargo_bin("s2")
        .unwrap()
        .current_dir(dir.path())
        .args(["scan", env_file.to_str().unwrap()])
        .assert()
        .success()
        .stderr(predicate::str::contains("allowed"));
}

fn inventory_command(root: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("s2").unwrap();
    cmd.env_clear()
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root)
        .current_dir(root)
        .arg("scan");
    cmd
}

#[test]
fn test_scan_list_rules_json() {
    use serde_json::{json, Value};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let builtin_ids = [
        "aws-access-key",
        "github-token",
        "github-fine-pat",
        "stripe-key",
        "slack-token",
        "slack-webhook",
        "private-key",
        "jwt",
        "google-api-key",
        "twilio-key",
        "sendgrid-key",
        "shopify-token",
        "shopify-shared-secret",
        "gitlab-pat",
        "digitalocean-token",
        "anthropic-key",
        "openai-key",
        "npm-token",
        "pypi-token",
        "supabase-key",
        "datadog-key",
        "heroku-key",
        "azure-key",
    ];
    let mut expected: Vec<_> = builtin_ids
        .into_iter()
        .map(|id| {
            json!({
                "id": id,
                "origin": "builtin",
                "has_keyword": matches!(id, "datadog-key" | "heroku-key" | "azure-key"),
            })
        })
        .collect();

    let check = |args: &[&str], expected: &[Value]| {
        let output = inventory_command(root).args(args).output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let stdout = std::str::from_utf8(&output.stdout).expect("UTF-8 inventory");
        let rows: Vec<_> = stdout
            .strip_suffix('\n')
            .expect("final LF")
            .split('\n')
            .map(|line| serde_json::from_str::<Value>(line).expect("one JSON object per line"))
            .collect();
        assert!(rows == expected);
    };

    check(&["--list-rules", "--json"], &expected);
    std::fs::create_dir(root.join("s2")).unwrap();
    std::fs::write(
        root.join("s2/config.toml"),
        r#"
[[scan.rules]]
id = "測試\"\\\n\t\u0001"
description = "synthetic description"
pattern = "synthetic-pattern"
keyword = "synthetic-keyword"

[[scan.rules]]
id = "aws-access-key"
description = "duplicate ID"
pattern = "other-pattern"
"#,
    )
    .unwrap();
    expected.push(json!({"id": "測試\"\\\n\t\u{1}", "origin": "custom", "has_keyword": true}));
    expected.push(json!({"id": "aws-access-key", "origin": "custom", "has_keyword": false}));
    check(&["--json", "--list-rules"], &expected);
    check(
        &["--list-rules", "--json", "--allow", "a1b2c3d4e5f6a7b8"],
        &expected,
    );
    assert!(!root.join(".s2allowlist").exists());
}

#[test]
fn test_scan_list_rules_json_config_errors() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("s2")).unwrap();
    let path = root.join("s2/config.toml");
    let check_error = || {
        let output = inventory_command(root)
            .args(["--list-rules", "--json"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(output.stderr == b"s2: config error: cannot list scan rules\n");
    };

    std::fs::write(&path, b"invalid-utf8 = \xff").unwrap();
    check_error();
    std::fs::write(&path, "broken = 'unterminated").unwrap();
    check_error();
    std::fs::write(
        &path,
        r#"
[[scan.rules]]
id = "valid"
description = "must not be printed"
pattern = "valid"

[[scan.rules]]
id = "rejected"
description = "synthetic"
pattern = "invalid["
"#,
    )
    .unwrap();
    check_error();

    // A lookup error must not silently select the default rules.
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("config.toml", &path).unwrap();
    check_error();
}

#[test]
fn test_scan_json_summary_counts_occurrences() {
    use serde_json::{json, Value};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let check = |paths: &[&str], active: u64, allowed: u64| {
        let output = inventory_command(root)
            .args(["--json", "--summary", "--allowlist", "exceptions"])
            .args(paths)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(if active > 0 { 1 } else { 0 }));
        assert!(output.stderr.is_empty());
        let row: Value = serde_json::from_slice(&output.stdout).expect("one JSON summary");
        assert!(row == json!({"active": active, "allowed": allowed}));
        assert!(output.stdout == format!("{row}\n").as_bytes());
    };

    std::fs::write(root.join("clean"), "MODE=test\n").unwrap();
    check(&["clean"], 0, 0);

    let repeated = "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n";
    std::fs::write(root.join("first"), repeated).unwrap();
    std::fs::write(root.join("second"), repeated).unwrap();
    std::fs::write(root.join("third"), "DB_PASSWORD=xK9mL2nP4qR7tY0w\n").unwrap();
    check(&["first", "second", "third"], 3, 0);

    let finding = inventory_command(root)
        .args(["--json", "first"])
        .output()
        .unwrap();
    let row: Value = serde_json::from_slice(&finding.stdout).expect("one ordinary finding");
    let hash = row["hash"].as_str().expect("finding hash");
    std::fs::write(root.join("exceptions"), hash).unwrap();
    check(&["first", "second", "third"], 1, 2);
    check(&["first", "second"], 0, 2);
    assert!(std::fs::read_to_string(root.join("exceptions")).unwrap() == hash);
}

#[test]
fn test_scan_json_summary_errors() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let check = |args: &[&str]| {
        let output = inventory_command(root)
            .env("PATH", root)
            .args(["--summary", "--json"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(output.stderr == b"s2: config error: cannot summarize scan\n");
    };

    check(&["--staged"]); // No git in the synthetic PATH.
    std::fs::create_dir(root.join("s2")).unwrap();
    let path = root.join("s2/config.toml");
    std::fs::write(&path, b"broken = \xff").unwrap();
    check(&[]);
    std::fs::write(&path, "broken = 'unterminated").unwrap();
    check(&[]);
    std::fs::write(
        &path,
        "[[scan.rules]]\nid='synthetic'\ndescription='test'\npattern='['\n",
    )
    .unwrap();
    check(&[]);
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("config.toml", &path).unwrap();
    check(&[]);
}

#[test]
fn test_scan_summary_output_failure() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("clean"), "MODE=test\n").unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_s2"))
        .env_clear()
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .current_dir(dir.path())
        .args(["scan", "--json", "--summary", "clean"])
        .stdout(writer)
        .output()
        .unwrap();
    let broken = std::io::Error::from_raw_os_error(nix::libc::EPIPE);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr == format!("s2: {broken}\n").as_bytes());
}

#[test]
fn test_scan_summary_usage_errors_precede_config() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("s2")).unwrap();
    std::fs::write(root.join("s2/config.toml"), "broken = [").unwrap();
    for args in [
        &[][..],
        &["--json", "--list-rules"],
        &["--json", "--learn", "input"],
        &["--json", "--allow", "a1b2c3d4e5f6a7b8"],
        &["--json", "--allow-with-context", "a1b2c3d4e5f6a7b8"],
    ] {
        let output = inventory_command(root)
            .arg("--summary")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
    assert!(!root.join(".s2allowlist").exists());
}
