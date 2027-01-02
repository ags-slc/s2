use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

#[derive(clap::Args, Debug, Default, PartialEq)]
#[group(multiple = true, requires = "json")]
pub struct HealthView {
    /// Only healthy and unhealthy totals for the full batch (requires --json)
    #[arg(long, conflicts_with_all = ["status", "sort_by_file", "brief", "files_only", "array"])]
    pub counts: bool,

    /// Count each observed reason, including healthy and repeated inputs.
    /// Use alone with --json. Other report options conflict.
    #[arg(long, conflicts_with_all = ["counts", "status", "sort_by_file", "brief", "files_only", "array"])]
    pub reason_counts: bool,

    /// Filter reports without changing the full batch exit status
    #[arg(long, value_enum)]
    pub status: Option<crate::commands::health::Status>,

    /// Select files by exact, case-sensitive reason code. Requires --json --files-only.
    /// Matches must also satisfy --status if given. Hidden failures still cause exit 1.
    #[arg(
        long,
        value_enum,
        value_name = "CODE",
        requires = "files_only",
        conflicts_with_all = ["brief", "counts", "reason_counts"]
    )]
    pub reason: Option<crate::commands::health::Reason>,

    /// Sort reports by displayed file name after checking all inputs
    #[arg(long)]
    pub sort_by_file: bool,

    /// Keep only file, status and reason
    #[arg(long)]
    pub brief: bool,

    /// Keep only the file field of each selected report. Conflicts with
    /// --brief and both count options. Hidden failures still affect exit status.
    #[arg(long, conflicts_with = "brief")]
    pub files_only: bool,

    /// Show only the first match for each exact displayed file name after
    /// --status and --reason filtering. Requires --json --files-only.
    /// Every occurrence is checked and contributes to the exit status.
    #[arg(
        long,
        requires = "files_only",
        conflicts_with_all = ["brief", "counts", "reason_counts"]
    )]
    pub unique_files: bool,

    /// Keep the first N rows after filtering, sorting and optional --unique-files.
    /// Requires --json --files-only. Use ASCII decimal digits only. Zero emits
    /// no rows. Every input is checked and any failure still gives exit 1.
    #[arg(
        long,
        value_name = "N",
        value_parser = parse_health_limit,
        requires = "files_only",
        conflicts_with_all = ["brief", "counts", "reason_counts"]
    )]
    pub limit: Option<usize>,

    /// Write one JSON array instead of one object per line
    #[arg(long)]
    pub array: bool,
}

#[derive(clap::Args, Debug)]
#[group(
    multiple = true,
    requires_all = ["list_rules", "json"],
    conflicts_with_all = ["summary", "learn", "allow", "allow_with_context"]
)]
pub struct RuleView {
    /// Only builtin and custom totals for the entire inventory
    #[arg(long, conflicts_with_all = [
        "origin", "id_prefix", "keyword_gate", "duplicates_only", "fail_on_duplicates",
        "sort_by_id", "limit", "ids_only", "array"
    ])]
    pub counts: bool,

    /// Filter rules by origin after validating the entire inventory
    #[arg(long, value_enum)]
    pub origin: Option<RuleOrigin>,

    /// Select rule IDs by a nonempty, case-sensitive literal prefix.
    /// Combine with --origin and --keyword-gate. No matches
    /// produce empty stdout or [] with --array. Conflicts with --counts,
    /// --summary, --learn, --allow and --allow-with-context.
    #[arg(
        long,
        value_name = "PREFIX",
        value_parser = clap::builder::NonEmptyStringValueParser::new()
    )]
    pub id_prefix: Option<String>,

    /// Select rules by has_keyword (present for true, absent for false).
    /// Apply all filters to each occurrence before checking for duplicates.
    #[arg(long, value_enum)]
    pub keyword_gate: Option<KeywordGate>,

    /// Keep all occurrences of exact, case-sensitive IDs that occur at
    /// least twice after filtering, including matches across origins.
    #[arg(long)]
    pub duplicates_only: bool,

    /// Exit 1 if an exact, case-sensitive ID repeats across the filtered rules,
    /// even with --limit 0. Otherwise exit 0. Requires --list-rules --json.
    /// Leaves the report unchanged. Conflicts with --counts.
    #[arg(long)]
    pub fail_on_duplicates: bool,

    /// Sort rule IDs in case-sensitive order, preserving ties
    #[arg(long)]
    pub sort_by_id: bool,

    /// Keep the first N rows after filtering and sorting. Use ASCII decimal
    /// digits only. Zero selects no rows. A limit can split a duplicate group.
    #[arg(long, value_name = "N", value_parser = parse_rule_limit)]
    pub limit: Option<usize>,

    /// Keep only the id field, including duplicate IDs
    #[arg(long)]
    pub ids_only: bool,

    /// Write the rule inventory as one JSON array
    #[arg(long)]
    pub array: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleOrigin {
    Builtin,
    Custom,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq)]
pub enum KeywordGate {
    Present,
    Absent,
}

fn parse_rule_limit(value: &str) -> Result<usize, &'static str> {
    parse_limit(value, "rule limit is too large")
}

fn parse_health_limit(value: &str) -> Result<usize, &'static str> {
    parse_limit(value, "file limit is too large")
}

fn parse_limit(value: &str, overflow: &'static str) -> Result<usize, &'static str> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected one or more ASCII decimal digits");
    }
    value.parse().map_err(|_| overflow)
}

#[derive(Parser, Debug)]
#[command(
    name = "s2",
    about = "Simple Secrets — deliver secrets to a trusted program via environment or stdin",
    version
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run a trusted command. Default environment injection may be visible to same-user observers.
    ///
    /// For a cooperating target, --stdin-key sends one value via a pipe with
    /// an empty environment. Use public arguments and an absolute executable.
    /// Consume stdin before starting descendants. The target can disclose its input.
    Exec {
        /// Secret files to load
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        files: Vec<PathBuf>,

        /// Only inject these keys (comma-separated)
        #[arg(short = 'k', long = "keys", value_delimiter = ',')]
        keys: Vec<String>,

        /// Use a named profile from config
        #[arg(short = 'p', long = "profile")]
        profile: Option<String>,

        /// Pipe a local key (1–4096 bytes, no added newline) to stdin. Requires one -f file.
        #[arg(long, value_name = "NAME", conflicts_with_all = ["keys", "profile", "dry_run"])]
        stdin_key: Option<String>,

        /// Filter inherited variables. Environment mode still exposes selected values.
        #[arg(long = "clean-env")]
        clean_env: bool,

        /// Print the keys that would be injected and the command, then exit (no values, no exec)
        #[arg(long = "dry-run")]
        dry_run: bool,

        /// Command and arguments to execute
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },

    /// List secret key names (never values)
    List {
        /// Secret files to load
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        files: Vec<PathBuf>,

        /// Use a named profile from config
        #[arg(short = 'p', long = "profile")]
        profile: Option<String>,
    },

    /// Check if keys exist (exit 0 = all present, exit 1 = missing)
    Check {
        /// Keys to check for
        keys: Vec<String>,

        /// Secret files to load
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        files: Vec<PathBuf>,

        /// Use a named profile from config
        #[arg(short = 'p', long = "profile")]
        profile: Option<String>,
    },

    /// Create a new secret file (encrypted by default)
    Init {
        /// Path for the new file (default: .env)
        path: Option<PathBuf>,

        /// Create as plaintext instead of encrypted
        #[arg(long = "no-encrypt")]
        no_encrypt: bool,
    },

    /// Set a secret (reads value from stdin, NEVER from arguments)
    Set {
        /// Key name
        key: String,

        /// Target file
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        file: Option<PathBuf>,
    },

    /// Import every KEY=value from a .env-style file into a secret file
    Migrate {
        /// Source .env file to import from (absolute or relative path)
        source: PathBuf,

        /// Target secret file (defaults to first entry in config.default_files)
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        file: Option<PathBuf>,

        /// Rewrite each value as an SSM URI under the given path prefix
        /// (e.g. `--ssm /prod/myapp` produces `KEY=ssm:///prod/myapp/KEY`).
        /// Source values are discarded — useful for converting a plaintext
        /// `.env` into a reference file whose real values live in SSM.
        #[arg(long = "ssm", value_name = "PREFIX")]
        ssm: Option<String>,
    },

    /// Remove a secret from a file
    Unset {
        /// Key name
        key: String,

        /// Target file
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        file: Option<PathBuf>,
    },

    /// Encrypt a file with age (passphrase stored in system keychain)
    Encrypt {
        /// File to encrypt
        path: PathBuf,
    },

    /// Decrypt an age-encrypted file
    Decrypt {
        /// File to decrypt
        path: PathBuf,
    },

    /// Decrypt a file, open in $EDITOR, re-encrypt on save
    Edit {
        /// Encrypted file to edit
        path: PathBuf,
    },

    /// Health-check secret file(s): walk a detection-gated chain — existence →
    /// permissions → decryption (if age-encrypted) → provider (if ssm:/// refs present)
    /// — and report the outcome and a classified reason. Human summary on stderr by
    /// default; pass --json for a machine-readable report per file on stdout. No writes.
    /// Exit 0 = all files healthy.
    Health {
        /// Secret files to check
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        files: Vec<PathBuf>,

        /// Use a named profile from config
        #[arg(short = 'p', long = "profile")]
        profile: Option<String>,

        /// Require age encryption and successful decryption for every file
        #[arg(long)]
        require_encrypted: bool,

        /// Write JSON to stdout (one report per file by default)
        #[arg(long)]
        json: bool,

        #[command(flatten, next_help_heading = "Report options (require --json)")]
        view: HealthView,
    },

    /// Scan files for secrets (pattern matching + entropy analysis)
    Scan {
        /// Files or directories to scan (default: current directory)
        paths: Vec<PathBuf>,

        /// Only scan git staged files (pre-commit hook mode)
        #[arg(long)]
        staged: bool,

        /// Include files ignored by .gitignore and hidden dotfiles like .env
        /// (vendored directories like node_modules/ and target/ are still skipped)
        #[arg(long)]
        no_ignore: bool,

        /// Write one JSON object per line (JSONL) to stdout, one per finding
        /// or one per regex rule with --list-rules, or counts with --summary
        #[arg(long)]
        json: bool,

        /// Print one object with active and allowed finding counts to stdout (requires --json).
        /// Counts include duplicates. Exit 1 for active findings, 0 otherwise.
        /// Zero findings still produce a row. Setup errors exit 1 with no row.
        #[arg(
            long,
            requires = "json",
            conflicts_with_all = ["list_rules", "learn", "allow", "allow_with_context"]
        )]
        summary: bool,

        /// Shannon entropy threshold for medium-confidence detection (default: 4.5)
        #[arg(long, default_value = "4.5")]
        entropy: f64,

        /// Test coverage against a file of known secrets and suggest new rules
        #[arg(long, value_name = "FILE")]
        learn: Option<PathBuf>,

        /// Add finding hashes to the allowlist file (see --allowlist / .s2allowlist)
        #[arg(long, value_name = "HASH")]
        allow: Vec<String>,

        /// Add finding hashes to the allowlist with source context comments
        /// (runs a scan first to look up file, line, rule, and description)
        #[arg(long, value_name = "HASH", conflicts_with_all = ["allow", "learn", "list_rules"])]
        allow_with_context: Vec<String>,

        /// Allowlist file (precedence: this flag > S2_ALLOWLIST env > [scan].allowlist > .s2allowlist)
        #[arg(long, value_name = "FILE")]
        allowlist: Option<PathBuf>,

        /// List built-in and custom regex rules without scanning.
        /// Use --list-rules --json for one JSON object per line (JSONL)
        /// with id (public rule ID), origin (builtin or custom) and
        /// has_keyword (true if a keyword is configured)
        #[arg(long)]
        list_rules: bool,

        #[command(
            flatten,
            next_help_heading = "Inventory options (require --list-rules --json)"
        )]
        view: RuleView,
    },

    /// AI agent PreToolUse hook (reads JSON from stdin, emits JSON to stdout)
    Hook {
        /// Agent hook format
        #[arg(long, value_enum, default_value = "claude")]
        format: HookFormat,
    },

    /// Generate shell completion scripts
    Completions {
        /// Shell to generate completions for
        shell: Shell,
    },

    /// Pipe filter: replace secret values with [REDACTED]
    Redact {
        /// Secret files to load (values become redaction patterns)
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        files: Vec<PathBuf>,

        /// Use a named profile from config
        #[arg(short = 'p', long = "profile")]
        profile: Option<String>,
    },
}

#[derive(ValueEnum, Clone, Debug)]
pub enum HookFormat {
    /// Claude Code / GitHub Copilot
    Claude,
    /// GitHub Copilot (alias for claude)
    Copilot,
    /// Cursor IDE
    Cursor,
}
