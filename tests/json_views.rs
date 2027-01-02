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

#[test]
fn rule_keyword_gate_selects_individual_occurrences() {
    let f = Fixture::rules();
    let args = [RULES, &["--id-prefix", "aws-", "--keyword-gate"]].concat();
    let present = f.json(&[args.as_slice(), &["present"]].concat(), 0);
    assert!(present == [json!({"id":"aws-access-key","origin":"custom","has_keyword":true})]);
    let absent = f.json(&[args.as_slice(), &["absent", "--sort-by-id"]].concat(), 0);
    assert!(
        absent
            == [
                json!({"id":"aws-access-key","origin":"builtin","has_keyword":false}),
                json!({"id":"aws-access-key","origin":"custom","has_keyword":false}),
            ]
    );
}

#[test]
fn rule_keyword_gate_intersects_before_projection() {
    let f = Fixture::rules();
    let view = [
        "--origin",
        "custom",
        "--id-prefix",
        "aws-",
        "--keyword-gate",
        "absent",
        "--ids-only",
        "--sort-by-id",
        "--array",
    ];
    assert!(f.json(&[RULES, &view].concat(), 0) == [json!({"id":"aws-access-key"})]);

    let miss = [RULES, &["--keyword-gate", "present", "--id-prefix", "Zé"]].concat();
    assert!(f.json(&miss, 0).is_empty());
    assert!(f
        .json(&[miss.as_slice(), &["--array"]].concat(), 0)
        .is_empty());
}

#[test]
fn rule_keyword_gate_usage() {
    let f = Fixture::rules();
    f.usage(&["scan", "--list-rules", "--keyword-gate", "present"]);
    f.usage(&["scan", "--json", "--keyword-gate", "absent"]);
    f.usage(&[RULES, &["--keyword-gate"]].concat());
    for value in ["", "Present", "true", "unknown"] {
        f.usage(&[RULES, &["--keyword-gate", value]].concat());
    }
    for conflict in [
        &["--counts"][..],
        &["--summary"],
        &["--learn", "example"],
        &["--allow", "example"],
        &["--allow-with-context", "example"],
        &["--keyword-gate", "absent"],
    ] {
        f.usage(&[RULES, &["--keyword-gate", "present"], conflict].concat());
    }
}

#[test]
fn rule_keyword_gate_validates_excluded_rules() {
    let f = Fixture::new();
    f.file(
        "s2/config.toml",
        &format!("{CUSTOM}\n[[scan.rules]]\nid='bad'\ndescription='late'\npattern='['\n"),
    );
    let out = f.run(&[RULES, &["--keyword-gate", "present", "--array"]].concat());
    assert!(
        out.status.code() == Some(1)
            && out.stdout.is_empty()
            && out.stderr == b"s2: config error: cannot list scan rules\n"
    );
}

#[test]
fn rule_duplicates_only_keeps_all_occurrences_in_order() {
    let f = Fixture::new();
    f.file(
        "s2/config.toml",
        &format!(
            r#"{CUSTOM}
[[scan.rules]]
id = 'AWS-access-key'
description = 'distinct case'
pattern = 'delta'
[[scan.rules]]
id = 'Zéro"1'
description = 'another match'
pattern = 'epsilon'
keyword = 'demo'
"#
        ),
    );
    let rule = |id: &str, origin: &str, keyword: bool| json!({"id":id,"origin":origin,"has_keyword":keyword});
    let mut expected = [
        rule("aws-access-key", "builtin", false),
        rule("aws-access-key", "custom", true),
        rule("Zéro\"1", "custom", false),
        rule("aws-access-key", "custom", false),
        rule("Zéro\"1", "custom", true),
    ];
    let args = [RULES, &["--duplicates-only"]].concat();
    assert!(f.json(&args, 0) == expected);
    expected.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    assert!(f.json(&[args.as_slice(), &["--sort-by-id"]].concat(), 0) == expected);
}

#[test]
fn rule_duplicates_only_after_filters() {
    let f = Fixture::rules();
    let singleton = [RULES, &["--duplicates-only", "--id-prefix", "Zé"]].concat();
    assert!(f.json(&singleton, 0).is_empty());
    let args = [RULES, &["--duplicates-only", "--id-prefix", "aws-"]].concat();
    let view = [
        "--origin",
        "custom",
        "--sort-by-id",
        "--ids-only",
        "--array",
    ];
    let id = json!({"id":"aws-access-key"});
    assert!(f.json(&[args.as_slice(), &view].concat(), 0) == [id.clone(), id]);

    // The built-in match is unique once the two custom rows are excluded.
    let builtin = [args.as_slice(), &["--origin", "builtin"]].concat();
    assert!(f.json(&builtin, 0).is_empty());
    assert!(f
        .json(&[builtin.as_slice(), &["--array"]].concat(), 0)
        .is_empty());
}

#[test]
fn rule_duplicates_only_usage() {
    let f = Fixture::rules();
    f.usage(&["scan", "--json", "--duplicates-only"]);
    f.usage(&["scan", "--list-rules", "--duplicates-only"]);
    f.usage(&[RULES, &["--duplicates-only=true"]].concat());
    for conflict in [
        &["--counts"][..],
        &["--summary"],
        &["--learn", "example"],
        &["--allow", "example"],
        &["--allow-with-context", "example"],
        &["--duplicates-only"],
    ] {
        f.usage(&[RULES, &["--duplicates-only"], conflict].concat());
    }
}

#[test]
fn rule_duplicates_only_validates_excluded_rules() {
    let f = Fixture::new();
    f.file(
        "s2/config.toml",
        &format!("{CUSTOM}\n[[scan.rules]]\nid='bad'\ndescription='late'\npattern='['\n"),
    );
    let view = [
        "--duplicates-only",
        "--origin",
        "builtin",
        "--id-prefix",
        "absent",
        "--array",
    ];
    let out = f.run(&[RULES, &view].concat());
    assert!(
        out.status.code() == Some(1)
            && out.stdout.is_empty()
            && out.stderr == b"s2: config error: cannot list scan rules\n"
    );
}

#[test]
fn rule_limit_keeps_first_rows_after_stable_sort() {
    let f = Fixture::rules();
    let args = ["--origin", "custom", "--limit", "002", "--sort-by-id"];
    assert!(
        f.json(&[RULES, &args].concat(), 0)
            == [
                json!({"id":"Zéro\"1","origin":"custom","has_keyword":false}),
                json!({"id":"aws-access-key","origin":"custom","has_keyword":true}),
            ]
    );
}

#[test]
fn rule_limit_counts_each_matching_occurrence() {
    let f = Fixture::rules();
    let args = [
        "--limit",
        "2",
        "--origin",
        "custom",
        "--id-prefix",
        "aws-",
        "--ids-only",
        "--array",
    ];
    let id = json!({"id":"aws-access-key"});
    assert!(f.json(&[RULES, &args].concat(), 0) == [id.clone(), id]);
}

#[test]
fn rule_limit_zero_and_maximum() {
    let f = Fixture::rules();
    assert!(f.json(&[RULES, &["--limit", "0"]].concat(), 0).is_empty());
    assert!(f
        .json(&[RULES, &["--limit", "0", "--array"]].concat(), 0)
        .is_empty());
    let max = usize::MAX.to_string();
    assert!(f.json(&[RULES, &["--limit", &max]].concat(), 0) == f.json(RULES, 0));
}

#[test]
fn rule_limit_usage() {
    let f = Fixture::rules();
    f.usage(&["scan", "--json", "--limit", "1"]);
    f.usage(&["scan", "--list-rules", "--limit", "1"]);
    f.usage(&[RULES, &["--limit"]].concat());
    let overflow = format!("{}0", usize::MAX);
    for invalid in ["", "-1", "+1", " 1", "1 ", "1.0", "1x", "１", &overflow] {
        f.usage(&[RULES, &["--limit", invalid]].concat());
    }
    for conflict in [
        &["--counts"][..],
        &["--summary"],
        &["--learn", "example"],
        &["--allow", "example"],
        &["--allow-with-context", "example"],
        &["--limit", "2"],
    ] {
        f.usage(&[RULES, &["--limit", "1"], conflict].concat());
    }
}

#[test]
fn rule_limit_zero_still_validates_late_rules() {
    let f = Fixture::new();
    f.file(
        "s2/config.toml",
        &format!("{CUSTOM}\n[[scan.rules]]\nid='bad'\ndescription='late'\npattern='['\n"),
    );
    let out = f.run(&[RULES, &["--limit", "0", "--array"]].concat());
    assert!(
        out.status.code() == Some(1)
            && out.stdout.is_empty()
            && out.stderr == b"s2: config error: cannot list scan rules\n"
    );
}

#[test]
fn health_files_only_keeps_input_order_and_duplicates() {
    let f = Fixture::health();
    let files = ["-f", "z.env", "-f", "A.env", "-f", "z.env"];
    let rows = f.json(&[HEALTH, &["--files-only"], &files].concat(), 0);
    let path = |file: &str| json!({"file":file});
    assert!(rows == [path("z.env"), path("A.env"), path("z.env")]);
}

#[test]
fn health_files_only_keeps_the_full_verdict() {
    let f = Fixture::health();
    let view = [
        "--files-only",
        "--status",
        "ok",
        "--sort-by-file",
        "--array",
    ];
    let rows = f.json(&[HEALTH, &view, BATCH].concat(), 1);
    let path = |file: &str| json!({"file":file});
    assert!(rows == [path("A.env"), path("z.env"), path("z.env")]);
    assert!(f
        .json(
            &[HEALTH, &view, &["--require-encrypted"], BATCH].concat(),
            1
        )
        .is_empty());
    let failed = ["--files-only", "--status", "fail"];
    assert!(f.json(&[HEALTH, &failed, BATCH].concat(), 1) == [path("missing")]);
    assert!(f
        .json(&[HEALTH, &failed, &["-f", "A.env"]].concat(), 0)
        .is_empty());
}

#[test]
fn health_files_only_usage() {
    let f = Fixture::health();
    f.usage(&["health", "--files-only", "-f", "A.env"]);
    f.usage(&[HEALTH, &["--files-only=true"], BATCH].concat());
    for conflict in ["--brief", "--counts", "--files-only"] {
        f.usage(&[HEALTH, &["--files-only", conflict], BATCH].concat());
    }
}

#[test]
fn health_files_only_setup_error() {
    let out = Fixture::health().run(&[HEALTH, &["--files-only", "-p", "absent"]].concat());
    assert!(
        out.status.code() == Some(1)
            && out.stdout.is_empty()
            && out.stderr == b"s2: config error: cannot report health\n"
    );
}

#[test]
fn health_reason_counts_only_observed_reasons() {
    let f = Fixture::health();
    let args = ["health", "--json", "--reason-counts", "-f", "A.env"];
    assert!(f.json(&args, 0) == [json!({"healthy":1})]);
}

#[test]
fn health_reason_counts_include_repeats_and_failures() {
    let f = Fixture::health();
    let view = ["--reason-counts"];
    assert!(f.json(&[HEALTH, &view, BATCH].concat(), 1) == [json!({"healthy":3,"not_found":1})]);
    assert!(
        f.json(
            &[HEALTH, &view, &["--require-encrypted"], BATCH].concat(),
            1
        ) == [json!({"encryption_required":3,"not_found":1})]
    );
}

#[test]
fn health_reason_counts_usage() {
    let f = Fixture::health();
    f.usage(&["health", "--reason-counts", "-f", "A.env"]);
    f.usage(&["health", "--json", "--reason-counts=true", "-f", "A.env"]);
    for conflict in [
        &["--reason-counts"][..],
        &["--counts"],
        &["--status", "ok"],
        &["--sort-by-file"],
        &["--brief"],
        &["--array"],
    ] {
        f.usage(&[HEALTH, &["--reason-counts"], conflict, BATCH].concat());
    }
}

#[test]
fn health_reason_counts_profile_error() {
    let f = Fixture::health();
    let out = f.run(&["health", "--json", "--reason-counts", "-p", "absent"]);
    assert!(
        out.status.code() == Some(1)
            && out.stdout.is_empty()
            && out.stderr == b"s2: config error: cannot report health\n"
    );
}

#[test]
fn inventory_view_pipeline() {
    let f = Fixture::new();
    // A is a singleton after keyword filtering. The first row belongs to Z.
    let mut config = String::new();
    for (id, gate) in [
        ("Z", true),
        ("A", false),
        ("B", true),
        ("A", true),
        ("Z", true),
        ("B", true),
    ] {
        config.push_str(&format!(
            "[[scan.rules]]\nid='{id}'\ndescription='fixture'\npattern='sample'\n"
        ));
        if gate {
            config.push_str("keyword='sample'\n");
        }
    }
    f.file("s2/config.toml", &config);
    let options = [
        "--limit",
        "3",
        "--duplicates-only",
        "--sort-by-id",
        "--keyword-gate",
        "present",
        "--origin",
        "custom",
        "--ids-only",
        "--array",
    ];
    let rows = f.json(&[RULES, &options].concat(), 0);
    assert!(rows == [json!({"id":"B"}), json!({"id":"B"}), json!({"id":"Z"})]);
}

#[test]
fn health_exclusive_views() {
    let f = Fixture::health();
    for flags in [
        ["--files-only", "--reason-counts"],
        ["--reason-counts", "--files-only"],
    ] {
        f.usage(&[HEALTH, &flags, BATCH].concat());
    }
}

#[test]
fn health_reason_keeps_matching_repeats_in_order() {
    let f = Fixture::health();
    let view = ["--files-only", "--reason", "healthy"];
    let rows = f.json(&[HEALTH, &view, BATCH].concat(), 1);
    let path = |file: &str| json!({"file":file});
    assert!(rows == [path("z.env"), path("A.env"), path("z.env")]);
}

#[test]
fn health_reason_distinguishes_failures_before_sorting() {
    let f = Fixture::health();
    let view = [
        "--require-encrypted",
        "--files-only",
        "--reason",
        "encryption_required",
        "--status",
        "fail",
        "--sort-by-file",
        "--array",
    ];
    let path = |file: &str| json!({"file":file});
    let rows = f.json(&[HEALTH, &view, BATCH].concat(), 1);
    assert!(rows == [path("A.env"), path("z.env"), path("z.env")]);
}

#[test]
fn health_reason_empty_intersection_keeps_failed_exit() {
    let f = Fixture::health();
    let view = ["--files-only", "--reason", "not_found"];
    assert!(f.json(&[HEALTH, &view, BATCH].concat(), 1) == [json!({"file":"missing"})]);
    let args = [HEALTH, &view, &["--status", "ok"], BATCH].concat();
    assert!(f.json(&args, 1).is_empty());
    assert!(f
        .json(&[args.as_slice(), &["--array"]].concat(), 1)
        .is_empty());
}

#[test]
fn health_reason_usage() {
    let f = Fixture::health();
    f.usage(&["health", "--files-only", "--reason", "healthy"]);
    f.usage(&["health", "--json", "--reason", "healthy"]);
    let args = ["health", "--json", "--files-only", "--reason"];
    f.usage(&args);
    for code in ["", "NOT_FOUND", "not-found", "not_found ", "unknown"] {
        f.usage(&[&args[..], &[code]].concat());
    }
    for conflict in [
        &["--brief"][..],
        &["--counts"],
        &["--reason-counts"],
        &["--reason", "healthy"],
    ] {
        f.usage(&[&args[..], &["healthy"], conflict].concat());
    }
}

#[test]
fn health_reason_successful_batch() {
    let f = Fixture::health();
    let args = [
        "health",
        "--json",
        "--files-only",
        "-f",
        "A.env",
        "--reason",
    ];
    assert!(f.json(&[&args[..], &["healthy"]].concat(), 0) == [json!({"file":"A.env"})]);
    assert!(f
        .json(&[&args[..], &["parse_error"]].concat(), 0)
        .is_empty());
}

#[test]
fn health_unique_files_keeps_first_of_nonadjacent_repeats() {
    let f = Fixture::health();
    let view = ["--files-only", "--unique-files"];
    let files = ["-f", "z.env", "-f", "A.env", "-f", "./z.env", "-f", "z.env"];
    let rows = f.json(&[HEALTH, &view, &files].concat(), 0);
    let path = |file: &str| json!({"file":file});
    assert!(rows == [path("z.env"), path("A.env"), path("./z.env")]);
}

#[test]
fn health_unique_files_sorts_exact_names_in_an_array() {
    let f = Fixture::health();
    let files = ["-f", "missing", "-f", "Missing", "-f", "missing"];
    let view = [
        "--files-only",
        "--unique-files",
        "--reason",
        "not_found",
        "--sort-by-file",
        "--array",
    ];
    let rows = f.json(&[HEALTH, &view, &files].concat(), 1);
    assert!(rows == [json!({"file":"Missing"}), json!({"file":"missing"})]);
}

#[test]
fn health_unique_files_keeps_hidden_failures_in_the_verdict() {
    let f = Fixture::health();
    let view = ["--files-only", "--unique-files", "--status", "ok"];
    let rows = f.json(&[HEALTH, &view, BATCH].concat(), 1);
    assert!(rows == [json!({"file":"z.env"}), json!({"file":"A.env"})]);
    let empty = [HEALTH, &view, &["--reason", "not_found"], BATCH].concat();
    assert!(f.json(&empty, 1).is_empty());
    assert!(f
        .json(&[empty.as_slice(), &["--array"]].concat(), 1)
        .is_empty());
}

#[test]
fn health_unique_files_usage() {
    let f = Fixture::health();
    f.usage(&["health", "--unique-files"]);
    f.usage(&["health", "--files-only", "--unique-files"]);
    f.usage(&["health", "--json", "--unique-files"]);
    f.usage(&[HEALTH, &["--files-only", "--unique-files=true"], BATCH].concat());
    for conflict in ["--unique-files", "--brief", "--counts", "--reason-counts"] {
        f.usage(&[HEALTH, &["--files-only", "--unique-files", conflict], BATCH].concat());
    }
}

#[test]
fn health_unique_files_is_off_by_default() {
    let f = Fixture::health();
    let view = ["--files-only", "--reason", "not_found"];
    let files = ["-f", "missing.env", "-f", "missing.env"];
    let args = [HEALTH, &view, &files].concat();
    let missing = json!({"file":"missing.env"});
    assert!(f.json(&args, 1) == [missing.clone(), missing.clone()]);
    assert!(f.json(&[args.as_slice(), &["--unique-files"]].concat(), 1) == [missing]);
}

#[test]
fn health_unique_files_filters_profile_checks_by_reason() {
    let f = Fixture::health();
    f.file(
        "s2/config.toml",
        "[profiles.ci]\nfiles = ['z.env', 'missing', 'A.env', 'z.env']\n",
    );
    let view = [
        "--files-only",
        "--unique-files",
        "--require-encrypted",
        "--reason",
        "encryption_required",
        "--status",
        "fail",
    ];
    let rows = f.json(&[HEALTH, &view, &["-p", "ci"]].concat(), 1);
    assert!(rows == [json!({"file":"z.env"}), json!({"file":"A.env"})]);
    let out = f.run(&[HEALTH, &view, &["-p", "absent"]].concat());
    assert!(
        out.status.code() == Some(1)
            && out.stdout.is_empty()
            && out.stderr == b"s2: config error: cannot report health\n"
    );
}

#[test]
fn health_limit_follows_filters_sort_and_unique_files() {
    let f = Fixture::health();
    // A.env fails the encryption policy, so only the missing paths match.
    let files = [
        "-f", "A.env", "-f", "z", "-f", "z", "-f", "b", "-f", "a", "-f", "a",
    ];
    let view = [
        "--files-only",
        "--limit",
        "002",
        "--require-encrypted",
        "--status",
        "fail",
        "--reason",
        "not_found",
    ];
    let args = [HEALTH, &view, &files].concat();
    let path = |file: &str| json!({"file":file});
    assert!(f.json(&args, 1) == [path("z"), path("z")]);
    let unique = [args.as_slice(), &["--unique-files"]].concat();
    assert!(f.json(&unique, 1) == [path("z"), path("b")]);
    let sorted = [unique.as_slice(), &["--sort-by-file", "--array"]].concat();
    assert!(f.json(&sorted, 1) == [path("a"), path("b")]);
}

#[test]
fn health_limit_keeps_failures_beyond_the_last_row() {
    let f = Fixture::health();
    let args = [HEALTH, &["--files-only", "--limit=1", "-f", "z.env"]].concat();
    let expected = [json!({"file":"z.env"})];
    assert!(f.json(&args, 0) == expected);
    let batch = [args.as_slice(), &["-f", "missing"]].concat();
    assert!(f.json(&batch, 1) == expected);
    let empty = ["--status", "ok", "--reason", "not_found"];
    assert!(f.json(&[batch.as_slice(), &empty].concat(), 1).is_empty());
}

#[test]
fn health_limit_zero_preserves_framing_and_setup_errors() {
    let f = Fixture::health();
    let view = ["--files-only", "--limit", "0"];
    assert!(f.json(&[HEALTH, &view, BATCH].concat(), 1).is_empty());
    assert!(f
        .json(&[HEALTH, &view, &["--array"], BATCH].concat(), 1)
        .is_empty());
    let out = f.run(&[HEALTH, &view, &["-p", "absent"]].concat());
    assert!(
        out.status.code() == Some(1)
            && out.stdout.is_empty()
            && out.stderr == b"s2: config error: cannot report health\n"
    );
}

#[test]
fn health_limit_usage() {
    let f = Fixture::health();
    f.usage(&["health", "--limit", "1"]);
    f.usage(&["health", "--files-only", "--limit", "1"]);
    f.usage(&["health", "--json", "--limit", "1"]);
    let args = ["health", "--json", "--files-only", "--limit"];
    f.usage(&args);
    let overflow = format!("{}0", usize::MAX);
    for bad in ["", "-1", "+1", " 1", "1 ", "1.0", "1x", "１", &overflow] {
        f.usage(&[&args[..], &[bad]].concat());
    }
    for conflict in ["--brief", "--counts", "--reason-counts", "--limit=2"] {
        f.usage(&[&args[..], &["1", conflict]].concat());
    }
}

#[test]
fn health_limit_omitted_or_maximum_keeps_every_row() {
    let f = Fixture::health();
    let args = [HEALTH, &["--files-only"], BATCH].concat();
    let path = |file: &str| json!({"file":file});
    let expected = [path("z.env"), path("missing"), path("A.env"), path("z.env")];
    assert!(f.json(&args, 1) == expected);
    let max = usize::MAX.to_string();
    assert!(f.json(&[args.as_slice(), &["--limit", &max]].concat(), 1) == expected);
}

#[test]
fn rule_fail_on_duplicates_after_filters_across_origins() {
    let f = Fixture::rules();
    let args = [
        RULES,
        &["--fail-on-duplicates", "--id-prefix", "aws-", "--ids-only"],
    ]
    .concat();
    let id = json!({"id":"aws-access-key"});
    let absent = [args.as_slice(), &["--keyword-gate", "absent"]].concat();
    // One builtin and one custom occurrence remain without a keyword.
    assert!(f.json(&absent, 1) == [id.clone(), id.clone()]);
    assert!(f.json(&[absent.as_slice(), &["--origin", "custom"]].concat(), 0) == [id.clone()]);
    assert!(
        f.json(
            &[args.as_slice(), &["--keyword-gate", "present"]].concat(),
            0
        ) == [id]
    );
    let single = [RULES, &["--fail-on-duplicates", "--id-prefix", "Zé"]].concat();
    assert!(f.json(&single, 0).len() == 1);
}

#[test]
fn rule_fail_on_duplicates_uses_exact_ids() {
    let f = Fixture::new();
    let mut config = String::new();
    for id in ["Café", "café", "Café ", "Cafe\u{301}"] {
        config.push_str(&format!(
            "[[scan.rules]]\nid='{id}'\ndescription='fixture'\npattern='sample'\n"
        ));
    }
    f.file("s2/config.toml", &config);
    let args = [RULES, &["--fail-on-duplicates", "--origin", "custom"]].concat();
    assert!(f.json(&args, 0).len() == 4);
    assert!(f
        .json(&[args.as_slice(), &["--duplicates-only"]].concat(), 0)
        .is_empty());
}

#[test]
fn rule_fail_on_duplicates_checks_hidden_rows() {
    let f = Fixture::rules();
    let args = [RULES, &["--fail-on-duplicates", "--limit", "0", "--array"]].concat();
    // Identical empty previews can have opposite exit codes.
    assert!(f.json(&args, 1).is_empty());
    assert!(f
        .json(&[args.as_slice(), &["--origin", "builtin"]].concat(), 0)
        .is_empty());
    let view = [
        "--fail-on-duplicates",
        "--origin",
        "custom",
        "--sort-by-id",
        "--limit",
        "1",
        "--ids-only",
    ];
    assert!(f.json(&[RULES, &view].concat(), 1) == [json!({"id":"Zéro\"1"})]);
}

#[test]
fn rule_fail_on_duplicates_preserves_output_and_is_opt_in() {
    let f = Fixture::rules();
    for view in [&[][..], &["--duplicates-only", "--ids-only", "--array"]] {
        let plain = f.run(&[RULES, view].concat());
        let checked = f.run(&[RULES, view, &["--fail-on-duplicates"]].concat());
        assert!(plain.status.code() == Some(0) && plain.stderr.is_empty());
        assert!(checked.status.code() == Some(1) && checked.stderr.is_empty());
        assert!(!plain.stdout.is_empty() && checked.stdout == plain.stdout);
    }
}

#[test]
fn rule_fail_on_duplicates_usage() {
    let f = Fixture::rules();
    f.usage(&["scan", "--json", "--fail-on-duplicates"]);
    f.usage(&["scan", "--list-rules", "--fail-on-duplicates"]);
    f.usage(&[RULES, &["--fail-on-duplicates=true"]].concat());
    f.usage(&[RULES, &["--fail-on-duplicates=false"]].concat());
    for conflict in [
        &["--counts"][..],
        &["--summary"],
        &["--learn", "example"],
        &["--allow", "example"],
        &["--allow-with-context", "example"],
        &["--fail-on-duplicates"],
    ] {
        f.usage(&[RULES, &["--fail-on-duplicates"], conflict].concat());
    }
}

#[test]
fn rule_fail_on_duplicates_validates_the_full_inventory() {
    let f = Fixture::new();
    f.file(
        "s2/config.toml",
        &format!("{CUSTOM}\n[[scan.rules]]\nid='bad'\ndescription='late'\npattern='['\n"),
    );
    let view = [
        "--fail-on-duplicates",
        "--id-prefix",
        "aws-",
        "--limit",
        "0",
        "--array",
    ];
    let out = f.run(&[RULES, &view].concat());
    assert!(
        out.status.code() == Some(1)
            && out.stdout.is_empty()
            && out.stderr == b"s2: config error: cannot list scan rules\n"
    );
}
