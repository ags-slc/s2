//! Each case has a private home. Check the public wire format without dumping either stream.
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Command, Output};

const HEALTH: &[&str] = &["health", "--json"];
const RULES: &[&str] = &["scan", "--list-rules", "--json"];
const BATCH: &[&str] = &["-f", "z.env", "-f", "missing", "-f", "A.env", "-f", "z.env"];
const CUSTOM: &str = r#"
[[scan.rules]]
id = 'aws-access-key'
description = 'first'
pattern = 'alpha'
keyword = 'demo'
[[scan.rules]]
id = 'Zéro"1'
description = 'sort before lowercase'
pattern = 'beta'
[[scan.rules]]
id = 'aws-access-key'
description = 'second'
pattern = 'gamma'
"#;

struct Fixture(tempfile::TempDir);

impl Fixture {
    fn new() -> Self {
        let f = Self(tempfile::tempdir().expect("temporary directory"));
        fs::create_dir(f.0.path().join("s2")).expect("config directory");
        f
    }

    fn file(&self, name: &str, text: &str) {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.0.path().join(name))
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .expect("write synthetic fixture");
    }

    fn health() -> Self {
        let f = Self::new();
        for file in ["A.env", "z.env"] {
            f.file(file, "MODE=synthetic\n");
        }
        f
    }

    fn rules() -> Self {
        let f = Self::new();
        f.file("s2/config.toml", CUSTOM);
        f
    }

    fn run(&self, args: &[&str]) -> Output {
        let home = self.0.path();
        Command::new(env!("CARGO_BIN_EXE_s2"))
            .env_clear()
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home)
            .current_dir(home)
            .args(args)
            .output()
            .expect("launch CLI")
    }

    #[track_caller]
    fn json(&self, args: &[&str], code: i32) -> Vec<Value> {
        let out = self.run(args);
        assert!(
            out.status.code() == Some(code) && out.stderr.is_empty(),
            "unexpected CLI result"
        );
        let mut rows: Vec<Value> = out
            .stdout
            .split_inclusive(|&b| b == b'\n')
            .map(|line| {
                assert!(line.ends_with(b"\n"), "missing LF");
                let row: Value = serde_json::from_slice(line).expect("invalid JSON");
                assert!(
                    row.to_string().len() + 1 == line.len(),
                    "expected compact JSON"
                );
                row
            })
            .collect();
        if args.contains(&"--array") {
            assert!(rows.len() == 1 && rows[0].is_array(), "expected one array");
            rows.pop().unwrap().as_array().unwrap().clone()
        } else {
            assert!(rows.iter().all(Value::is_object), "expected JSON Lines");
            rows
        }
    }

    #[track_caller]
    fn usage(&self, args: &[&str]) {
        let out = self.run(args);
        assert!(out.status.code() == Some(2) && out.stdout.is_empty() && !out.stderr.is_empty());
    }
}

#[test]
fn health_counts() {
    let f = Fixture::health();
    assert!(
        f.json(&[HEALTH, &["--counts"], BATCH].concat(), 1) == [json!({"healthy":3,"unhealthy":1})]
    );
    let args = [
        "health",
        "--json",
        "--counts",
        "--require-encrypted",
        "-f",
        "A.env",
    ];
    assert!(f.json(&args, 1) == [json!({"healthy":0,"unhealthy":1})]);
}

#[test]
fn health_status() {
    let f = Fixture::health();
    let mut expected = f.json(&[HEALTH, BATCH].concat(), 1);
    expected.remove(1);
    // The missing report is filtered out but still determines the exit status.
    assert!(f.json(&[HEALTH, &["--status", "ok"], BATCH].concat(), 1) == expected);
    assert!(f
        .json(&["health", "--json", "--status", "fail", "-f", "A.env"], 0)
        .is_empty());
}

#[test]
fn health_sort() {
    let f = Fixture::health();
    let rows = f.json(&[HEALTH, &["--sort-by-file"], BATCH].concat(), 1);
    assert!(rows
        .iter()
        .map(|r| r["file"].as_str().unwrap())
        .eq(["A.env", "missing", "z.env", "z.env"]));
}

#[test]
fn health_array() {
    let f = Fixture::health();
    let rows = f.json(&[HEALTH, BATCH].concat(), 1);
    assert!(rows.len() == 4 && rows[1]["reason"] == "not_found" && rows[0] == rows[3]);
    assert!(f.json(&[HEALTH, &["--array"], BATCH].concat(), 1) == rows);
}

#[test]
fn health_brief() {
    let f = Fixture::health();
    let args = ["health", "--json", "--brief", "-f", "missing"];
    assert!(f.json(&args, 1) == [json!({"file":"missing","status":"fail","reason":"not_found"})]);
}

#[test]
fn rule_counts() {
    let builtin = Fixture::new().json(RULES, 0).len();
    assert!(
        builtin > 0
            && Fixture::rules().json(&[RULES, &["--counts"]].concat(), 0)
                == [json!({"builtin":builtin,"custom":3})]
    );
}

#[test]
fn rule_origin() {
    let f = Fixture::rules();
    let builtin = f.json(&[RULES, &["--origin", "builtin"]].concat(), 0);
    let custom = f.json(&[RULES, &["--origin", "custom"]].concat(), 0);
    assert!(custom.len() == 3 && custom.iter().all(|r| r["origin"] == "custom"));
    assert!(builtin == Fixture::new().json(RULES, 0));
    assert!(f.json(RULES, 0) == [builtin, custom].concat());
}

#[test]
fn rule_sort() {
    let rows = Fixture::rules().json(&[RULES, &["--sort-by-id"]].concat(), 0);
    assert!(rows
        .windows(2)
        .all(|r| r[0]["id"].as_str() <= r[1]["id"].as_str()));
    let ties: Vec<_> = rows
        .iter()
        .filter(|r| r["id"] == "aws-access-key")
        .map(|r| {
            (
                r["origin"].as_str().unwrap(),
                r["has_keyword"].as_bool().unwrap(),
            )
        })
        .collect();
    assert!(ties == [("builtin", false), ("custom", true), ("custom", false)]);
}

#[test]
fn rule_array() {
    let f = Fixture::rules();
    assert!(f.json(&[RULES, &["--array"]].concat(), 0) == f.json(RULES, 0));
}

#[test]
fn rule_ids() {
    let f = Fixture::rules();
    let expected: Vec<_> = f
        .json(RULES, 0)
        .iter()
        .map(|r| json!({"id":r["id"]}))
        .collect();
    assert!(f.json(&[RULES, &["--ids-only"]].concat(), 0) == expected);
}

#[test]
fn health_combinations() {
    let f = Fixture::health();
    let view = ["--array", "--sort-by-file", "--brief", "--status", "ok"];
    let rows = f.json(&[HEALTH, &view, BATCH].concat(), 1);
    let ok = |file: &str| json!({"file":file,"status":"ok","reason":"healthy"});
    assert!(rows == [ok("A.env"), ok("z.env"), ok("z.env")]);
    assert!(f
        .json(&[HEALTH, &view, &["-f", "missing"]].concat(), 1)
        .is_empty());
    f.usage(&[HEALTH, &view, &["--counts"]].concat());
    let error = f.run(&[HEALTH, &view, &["-p", "absent"]].concat());
    assert!(
        error.status.code() == Some(1)
            && error.stdout.is_empty()
            && error.stderr == b"s2: config error: cannot report health\n"
    );
}

#[test]
fn rule_combinations() {
    let view = [
        "--array",
        "--sort-by-id",
        "--ids-only",
        "--origin",
        "custom",
    ];
    let args = [RULES, &view].concat();
    let id = |s: &str| json!({"id":s});
    assert!(
        Fixture::rules().json(&args, 0)
            == [id("Zéro\"1"), id("aws-access-key"), id("aws-access-key")]
    );
    let f = Fixture::new();
    assert!(f.json(&args, 0).is_empty());
    f.usage(&[RULES, &view, &["--counts"]].concat());
    f.file(
        "s2/config.toml",
        &format!("{CUSTOM}\n[[scan.rules]]\nid='bad'\ndescription='late'\npattern='['\n"),
    );
    let out = f.run(&[RULES, &["--origin", "builtin", "--array", "--ids-only"]].concat());
    assert!(
        out.status.code() == Some(1)
            && out.stdout.is_empty()
            && out.stderr == b"s2: config error: cannot list scan rules\n"
    );
}

#[test]
fn rule_id_prefix_preserves_duplicates() {
    let f = Fixture::rules();
    let args = [RULES, &["--id-prefix", "aws-"]].concat();
    let rule = |origin: &str, keyword: bool| json!({"id":"aws-access-key","origin":origin,"has_keyword":keyword});
    assert!(
        f.json(&args, 0)
            == [
                rule("builtin", false),
                rule("custom", true),
                rule("custom", false)
            ]
    );
    let view = [
        "--origin",
        "custom",
        "--sort-by-id",
        "--ids-only",
        "--array",
    ];
    let id = json!({"id":"aws-access-key"});
    assert!(f.json(&[args.as_slice(), &view].concat(), 0) == [id.clone(), id]);
}

#[test]
fn rule_id_prefix_is_literal() {
    let f = Fixture::rules();
    assert!(
        f.json(&[RULES, &["--id-prefix", "Zé", "--ids-only"]].concat(), 0)
            == [json!({"id":"Zéro\"1"})]
    );
    for prefix in ["AWS-", "aws.*", " aws-", "access-", "Ze\u{301}"] {
        assert!(f
            .json(&[RULES, &["--id-prefix", prefix]].concat(), 0)
            .is_empty());
    }
    assert!(f
        .json(&[RULES, &["--id-prefix", "AWS-", "--array"]].concat(), 0)
        .is_empty());
}

#[test]
fn rule_id_prefix_usage() {
    let f = Fixture::rules();
    f.usage(&["scan", "--json", "--id-prefix", "aws-"]);
    f.usage(&["scan", "--list-rules", "--id-prefix", "aws-"]);
    f.usage(&[RULES, &["--id-prefix"]].concat());
    f.usage(&[RULES, &["--id-prefix", ""]].concat());
    for conflict in [
        &["--counts"][..],
        &["--summary"],
        &["--learn", "example"],
        &["--allow", "example"],
        &["--allow-with-context", "example"],
        &["--id-prefix", "aws-"],
    ] {
        f.usage(&[RULES, &["--id-prefix", "aws-"], conflict].concat());
    }
}

#[test]
fn rule_id_prefix_miss_still_validates_every_rule() {
    let f = Fixture::new();
    f.file(
        "s2/config.toml",
        &format!("{CUSTOM}\n[[scan.rules]]\nid='bad'\ndescription='late'\npattern='['\n"),
    );
    let out = f.run(&[RULES, &["--id-prefix", "absent", "--array"]].concat());
    assert!(
        out.status.code() == Some(1)
            && out.stdout.is_empty()
            && out.stderr == b"s2: config error: cannot list scan rules\n"
    );
}
