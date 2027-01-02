```
       .-------.
      /         \
     |           |
  .--+-----------+--.
  |                  |
  |      //S2        |
  |  Simple Secrets  |
  |                  |
  '------------------'
```

Deliver secrets to a trusted program while keeping the calling shell's environment unchanged. Environment injection is the default. For programs that accept credentials on stdin, use [stdin delivery](#stdin-delivery) to keep values out of target arguments and the initial environment.

## Install

```bash
# All users (/usr/local/bin, may prompt for sudo)
curl -fsSL https://raw.githubusercontent.com/ags-slc/s2/main/install.sh | sh

# Single user (~/.local/bin)
curl -fsSL https://raw.githubusercontent.com/ags-slc/s2/main/install.sh | sh -s -- --user
```

Or with Rust:

```bash
cargo install s2-simple-secrets   # from crates.io
cargo install --path .      # from source
```

**Windows:** use [WSL](https://learn.microsoft.com/en-us/windows/wsl/install) and follow the Linux instructions.

### Verifying a Release

Release tarballs are signed with [GitHub Artifact Attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations), proving they were built by this repo's release workflow from a specific commit. To verify:

```bash
gh attestation verify s2-aarch64-apple-darwin.tar.gz --repo ags-slc/s2
```

### Shell Completions

```bash
# Bash
s2 completions bash > ~/.bash_completion.d/s2

# Zsh
s2 completions zsh > ~/.zfunc/_s2

# Fish
s2 completions fish > ~/.config/fish/completions/s2.fish
```

## Quick Start

To list missing files in CI, run the following check. A missing file produces
`{"file":"missing.env"}` and exit 1. An empty list can still mean exit 1 if a
file fails for a different reason.

```bash
s2 health --json --files-only --reason not_found -f missing.env
```

To trigger one CI action per missing file name, add `--unique-files`.
If `missing.env` is absent, s2 checks it twice. The result is one row
(`{"file":"missing.env"}`) and exit 1.

```bash
s2 health --json --files-only --unique-files --reason not_found -f missing.env -f missing.env
```

To queue at most two distinct paths in CI, run

```bash
s2 health --json --files-only --limit 2 --unique-files -f z.env -f z.env -f a.env -f b.env
```

s2 checks all four inputs. The second `z.env` uses no extra slot, so the two rows
are `{"file":"z.env"}` and `{"file":"a.env"}` in that order. Missing files give
exit 1, even if only `b.env` is missing.

For CI, run `s2 scan --json --summary` to count `active` and `allowed` findings.
It prints one row even when both counts are zero. The scan exits 1 for
active findings and 0 otherwise. Setup errors exit 1 with no row.

To compare scan rules across builds, run `s2 scan --list-rules --json`.
It writes one JSON object per line (JSONL) to stdout with the rule `id`, its
`origin` (`builtin` or `custom`) and `has_keyword` (a boolean).
Rule IDs are public metadata, so keep secrets out of them.

To check for duplicate IDs in CI without printing any rows, run

```bash
s2 scan --list-rules --json --fail-on-duplicates --limit 0 --array
```

The report is `[]` followed by LF. Expect exit 1 if duplicate IDs exist
and exit 0 otherwise. The limit only hides rows.

```bash
s2 scan --list-rules --json

# Compare just the GitHub rule family across builds
s2 scan --list-rules --json --id-prefix github-

# Preview up to three repeated rows among rules with keyword gates
s2 scan --list-rules --json --keyword-gate present --duplicates-only --sort-by-id --limit 3

# Compare custom rule IDs as one sorted array
s2 scan --list-rules --json --origin custom --sort-by-id --ids-only --array
s2 scan --list-rules --json --counts

# Create a secret file (encrypted by default, passphrase stored in keychain)
s2 init ~/.secrets

# Verify the file is encrypted, can be decrypted and passes all health checks
s2 health --require-encrypted -f ~/.secrets

# Show failures by path or count the full batch
s2 health --json --status fail --sort-by-file --brief --array -f ~/.secrets
s2 health --json --counts -f ~/.secrets

# A healthy file produces no failed paths and one healthy result
s2 health --json --files-only --status fail -f ~/.secrets
s2 health --json --reason-counts -f ~/.secrets

# Add secrets (reads values from stdin, never from CLI args)
# set/unset transparently handle encrypted files
echo "AKIA..." | s2 set AWS_SECRET_ACCESS_KEY -f ~/.secrets

# Bulk import an existing .env file (upserts each KEY=value into ~/.secrets)
s2 migrate ./legacy.env -f ~/.secrets

# Convert a plaintext .env into an SSM-reference file (values discarded,
# each KEY becomes `ssm:///<prefix>/<KEY>`). Resolves at `s2 exec` time.
s2 migrate ./legacy.env -f ~/.secrets --ssm /prod/myapp

# For a trusted program that accepts a token on stdin and an empty environment
s2 exec -f ~/.secrets --stdin-key DEPLOY_TOKEN -- /opt/app/bin/deploy --token-stdin

# Environment injection can expose values to same-user observers
s2 exec -f ~/.secrets -- aws s3 ls
s2 exec -f ~/.secrets -- terraform apply
s2 exec -f ~/.secrets -- kubectl get pods

# Preview which keys would be injected without running the command (names only, no values)
s2 exec -f ~/.secrets --dry-run -- terraform apply

# List available keys (never shows values)
s2 list -f ~/.secrets

# Check if required keys exist
s2 check AWS_SECRET_ACCESS_KEY -f ~/.secrets

# Edit encrypted file (decrypts → $EDITOR → re-encrypts)
s2 edit ~/.secrets

# Filter sensitive output through redact
kubectl logs pod | s2 redact -f ~/.secrets
```

## Commands

| Command | Description |
|---------|-------------|
| `s2 exec` | Inject selected environment variables, or use `--stdin-key NAME` for [stdin delivery](#stdin-delivery). `--dry-run` previews environment injection. |
| `s2 list` | List secret key names and source files (never values) |
| `s2 check` | Exit 0 if all specified keys exist, exit 1 with missing names |
| `s2 init` | Create a new secret file (encrypted by default, `--no-encrypt` for plaintext) |
| `s2 set` | Set a secret (reads value from stdin, handles encrypted files) |
| `s2 unset` | Remove a secret from a file (handles encrypted files) |
| `s2 migrate` | Bulk import `KEY=value` entries from a `.env`-style file into a secret file. Pass `--ssm <prefix>` to rewrite each value as `ssm:///<prefix>/<KEY>` instead of copying the source value. |
| `s2 encrypt` | Encrypt an existing plaintext file with age |
| `s2 decrypt` | Decrypt an age-encrypted file |
| `s2 edit` | Decrypt → $EDITOR → re-encrypt |
| `s2 health` | Check files without writing. Add `--require-encrypted` to reject plaintext. The default summary goes to stderr. With `--json`, choose `--counts` or `--reason-counts` alone, or select reports with `--status`, `--sort-by-file`, `--brief` or `--files-only`, and `--array`. Use `--json --files-only --reason not_found` to list missing paths. Use `--json --files-only --unique-files` to list each matching file name once. Use `--json --files-only --limit N` for at most N matching rows. See [Health checks](#health-checks). |
| `s2 redact` | Pipe filter replacing secret values with `[REDACTED]` |
| `s2 scan` | Scan files using regex patterns and entropy analysis. Use `s2 scan --json --summary` for just the `active` and `allowed` counts, including zeros. Exit 1 for active findings or 0 otherwise. Setup errors exit 1 with empty stdout. |
| `s2 scan --list-rules` | List rules without scanning. With `--json`, use `--counts` alone or combine `--id-prefix PREFIX`, `--origin`, `--keyword-gate`, `--duplicates-only`, `--sort-by-id`, `--limit N`, `--ids-only` and `--array`. Add `--fail-on-duplicates` to exit 1 if any filtered ID repeats before the limit. See [List Rules](#list-rules). |
| `s2 completions` | Generate shell completion scripts (bash, zsh, fish, powershell) |

## Stdin delivery

Use a trusted **noninteractive** program that accepts a value on stdin and runs with an empty environment. For example, if your deploy tool accepts a token on stdin, give s2 its absolute path and public arguments.

```sh
s2 exec -f ~/.secrets --stdin-key DEPLOY_TOKEN -- /opt/app/bin/deploy --token-stdin
```

s2 reads one named local value from one explicit `-f` file. Plaintext and age-encrypted stores use the same file permission checks. The target receives the parsed UTF-8 bytes (1 to 4096 bytes), with **no added newline**, then EOF. The pipe replaces the caller's stdin. The argument vector passed to `execve` contains only your target and its public arguments. Its initial environment is empty, including `PATH`, `HOME` and any pre-existing copy of the requested variable.

- Keep values out of the command you type. Shell expansion happens before s2 starts. Use an absolute executable path. s2 does no PATH lookup or shell fallback in this mode.
- Provider references, `-k`, profiles and `--dry-run` are unsupported here. `--clean-env` is redundant. A missing key, empty or oversized value, failed pipe setup or failed exec stops delivery. There is no retry through environment injection. Audit records contain a fixed attempt label.
- Consume the pipe and close stdin before launching descendants. Unread input can be inherited. s2 closes the writer and extra read descriptor before exec. Other caller-owned descriptors retain their normal exec behavior. A successful exec cannot guarantee that the program read or protected the bytes.
- Trust the recipient, its interpreter and its output handling. This mode keeps s2 from copying values into launch arguments and the environment. It provides no protection against malicious target code, privileged inspection or someone who can read the store or the input stream.

With ordinary `s2 exec`, `--clean-env` filters inherited variables and still adds selected secrets. An OS-authorized observer, including another process under your account on some systems, may read that environment. A test with one protected platform executable cannot establish that other programs are protected.

## Health checks

`s2 health [--require-encrypted] -f FILE [-f FILE ...]` verifies that a secret file is actually usable and
reports *why* it is (or isn't) — not just that it is. Nothing is ever written.

By default, `s2 health` prints a summary on stderr. With `--json` it prints one compact
object per file on stdout, in input order. Completed checks leave stderr empty.
**The exit code covers every input**, including reports hidden by a filter. If any
file fails, even `--status ok` exits 1. All healthy files give exit 0.

| Option with `--json` | Result |
| --- | --- |
| `--counts` | One object such as `{"healthy":2,"unhealthy":1}`. Count repeated inputs separately. No paths. |
| `--reason-counts` | One object mapping each observed reason (including `healthy`) to its positive count. No paths, details, totals or zero buckets. |
| `--status ok` or `--status fail` | Keep matching reports after checking all inputs. |
| `--reason CODE` | Requires `--json --files-only`. Use one exact, case-sensitive reason from the table below. |
| `--sort-by-file` | Sort by the displayed path in ascending case-sensitive order. Keep ties in input order. |
| `--brief` | Keep only `file`, `status` and `reason`. The path remains visible. |
| `--files-only` | Keep only the path, for example `{"file":"example.env"}`. A path alone does not indicate success. |
| `--unique-files` | Requires `--json --files-only`. Keep the first matching row for each exact displayed file name. |
| `--limit N` | Requires `--json --files-only`. Keep the first N rows after filtering, sorting and optional duplicate removal. |
| `--array` | Emit one array in place of JSON Lines. No matches produce `[]`, or zero bytes without this flag. |

Use either count view alone. Both conflict with each other and with all
other report options. For individual reports, filter and sort first, then
optionally select **one** of `--brief` and `--files-only`. Both support
`--array`. Repeated file arguments produce repeated checks.

By default, repeated matches produce repeated rows. With
`s2 health --json --files-only --unique-files`, s2 applies both `--reason`
and `--status` filters before keeping the first occurrence of each displayed
name in input order. Case and spelling matter, so `app.env`, `App.env` and
`./app.env` stay distinct even if they refer to the same file. Add
`--sort-by-file` for sorted output. Every check still counts toward the exit code.

Use `s2 health --json --files-only --limit N` or `--limit=N` to cap the output.
After `--status` and `--reason` filtering, s2 preserves input order unless you
request `--sort-by-file`. Each repeat takes a slot unless `--unique-files`
removes it before the limit. Omit the limit to keep every selected row.
Use one or more ASCII decimal digits that fit the platform's `usize`. Leading
zeros are allowed. With `--limit 0`, s2 still checks every input and returns
exit 1 for any failure. It emits zero bytes or, with `--array`, `[]` and LF.

For example, `s2 health --json --files-only --reason not_found -f missing.env`
lists only missing files. If you also specify `--status`, each file must match
both filters before sorting. Combining `--reason not_found` with `--status ok`
always gives an empty list, yet any failed check still causes exit 1.

```bash
s2 health --json --files-only --status fail --array -f example.env -f missing.env
s2 health --json --reason-counts -f example.env -f missing.env -f example.env
```

If `example.env` is healthy and `missing.env` is absent, these commands
emit `[{"file":"missing.env"}]` and `{"healthy":2,"not_found":1}` respectively.
Key order is immaterial. Both exit 1 with empty stderr. Each object or
array ends with LF. Profiles and `--require-encrypted` still apply.

In these views, invalid configuration, unknown profile during
file selection or no input selection yields exit 1, empty stdout and only
`s2: config error: cannot report health` on stderr. A missing file is a report.
Missing required flags, repeated view options, an invalid status or reason,
and conflicting views give exit 2, empty stdout and a usage diagnostic on stderr.
Failed output writes produce an I/O error.

It walks a **detection-gated escalation** — each stage runs only if it applies and every
prior stage passed:

```
existence → permissions → decryption (passphrase test for encrypted files; plaintext accepted by default)
                        → provider   (only if the content references ssm:/// URIs)
```

A full report for a healthy file looks like this.

```json
{"file":"/path/.secrets","status":"ok","reason":"healthy","stages":{"existence":"ok","permissions":"ok","decryption":"ok","provider":"skipped"}}
```

- `status` — `ok` iff every applicable stage passed, else `fail`.
- `stages.*` — `ok` | `fail` | `skipped` (`skipped` = stage didn't apply, or a prior stage failed).
- `reason` — a **stable machine code**; `detail` carries the human message on failure.

| `reason` | Meaning | Typical remediation |
|---|---|---|
| `healthy` | all applicable stages passed | none |
| `not_found` | file does not exist | config/deploy problem |
| `bad_permissions` | file is not `0600` | fix permissions |
| `unreadable` | I/O fault (perm-denied, broken symlink, non-UTF-8) | config/deploy problem |
| `encryption_required` | `--require-encrypted` found no age header | verify the input and encrypt it if appropriate |
| `passphrase_missing` | keychain/file-store passphrase evicted or churned | re-import / re-key |
| `decryption_failed` | wrong passphrase or corrupted ciphertext | restore from backup |
| `parse_error` | decrypts but content isn't valid `KEY=value` | fix the file |
| `provider_unreachable` | provider creds/region/endpoint couldn't be reached | transient — do **not** re-key |
| `access_denied` | provider reached but IAM denies the path | grant the policy |

Use the reason code for recovery decisions. A failed or skipped stage alone
does not tell you whether a passphrase is missing. For example, to list only files
that need a passphrase lookup, use

```bash
s2 health --require-encrypted --json --files-only --reason passphrase_missing -f .secrets
```

The provider stage is a reachability + authorization probe (one SSM `GetParametersByPath`
per referenced prefix, `max_results=1`, `with_decryption=false`): it pulls no secret values
and writes no cache.

**Encryption policy.** By default a readable plaintext file passes the decryption
stage and continues to parsing and provider checks. Use `--require-encrypted`
for an encrypted-only preflight. After file and permission checks, a file without
an age header fails with `reason: encryption_required`, `decryption: fail` and
`provider: skipped`. The command never parses that file or probes its providers.
Check the reason before considering key recovery. A plaintext file has no key to recover.

An age header alone cannot pass. The file must decrypt, parse and pass any required
provider checks. All modes check every file and omit offending input lines from
parse errors.

**Touch ID caveat.** With `biometric = true`, decrypting each encrypted file triggers a
Touch ID prompt on macOS — so `s2 health` is **not** non-interactive there. On Linux/EKS
biometric is ignored (fine for unattended preflights).

## Secret Scanning

Detect secrets in files before they're committed.

```bash
# Scan current directory
s2 scan .

# Scan specific files
s2 scan src/config.rs .env

# Pre-commit hook mode (only git staged files)
s2 scan --staged

# JSON output for CI
s2 scan . --json

# Include .gitignored files (vendored dirs like node_modules/ are still skipped)
s2 scan --no-ignore .
```

The scan exits 1 for active findings and 0 otherwise.

Use `s2 scan --json --summary` to keep finding details out of CI logs.
Each completed scan writes one compact JSON object and a newline to stdout,
with empty stderr. The `active` count includes every finding outside the
allowlist. The `allowed` count includes every allowlisted finding. Repeated
findings count each time, even across files. Use `--allowlist FILE` to read
an existing allowlist.

For example, a scan that prints `{"active":1,"allowed":2}` exits 1. A clean scan prints
`{"active":0,"allowed":0}` and exits 0. If configuration, regex compilation
or scan setup fails, the command exits 1 with empty stdout and only
`s2: config error: cannot summarize scan` on stderr. A failed write exits 1
with an I/O diagnostic. Discard incomplete output.

`--summary` requires `--json`. Combining it with `--list-rules`, `--learn`,
`--allow` or `--allow-with-context` is a usage error (exit 2).

When `--no-ignore` is used, `.gitignore` rules are disabled but vendored/build directories
(`node_modules`, `target`, `.venv`, `build`, `dist`, etc.) are always skipped. To skip
additional directories, add them in `~/.config/s2/config.toml`:

```toml
[scan]
skip_dirs = ["custom_vendor", "third_party"]
# Optional default allowlist path (overridden by --allowlist and S2_ALLOWLIST)
# allowlist = "~/.config/s2/default.s2allowlist"
```

### List Rules

Use `s2 scan --list-rules --json` to compare rule IDs in CI. It writes one JSON object per line
(JSONL) to stdout, one per regex rule. Rule IDs are public metadata and are visible to anyone
who can read the output. Never put secrets in rule IDs.

```bash
# Human-readable table
s2 scan --list-rules

# Machine-readable inventory
s2 scan --list-rules --json

# Compare built-in GitHub rule IDs in a stable order
s2 scan --list-rules --json --id-prefix github- --origin builtin --sort-by-id --ids-only --array

# Show at most three rows whose IDs repeat within the gated custom rules
s2 scan --list-rules --json --origin custom --keyword-gate present --duplicates-only --sort-by-id --limit 3 --ids-only --array
```

By default each compact JSON line has three fields and ends with LF.

- `id` is the original rule ID string, with JSON escaping.
- `origin` is `builtin` for a built-in rule or `custom` for a configured rule.
- `has_keyword` is a boolean. It is `true` if a keyword is configured and `false` otherwise.

For example, these rows show a built-in rule and a custom rule with a keyword gate.

```jsonl
{"id":"aws-access-key","origin":"builtin","has_keyword":false}
{"id":"example","origin":"custom","has_keyword":true}
```

With `--list-rules --json`, `--counts` gives one object such as
`{"builtin":23,"custom":2}`. This counts all regex rules, including duplicates.
Use `--summary` on a separate scan to count findings.

Alternatively, combine any of the following options in any order.

| Option | Result |
| --- | --- |
| `--origin builtin` or `--origin custom` | Select matching rules after validating the whole inventory. |
| `--id-prefix PREFIX` | Keep IDs that start with the nonempty literal prefix. Matching is case-sensitive. |
| `--keyword-gate present` or `--keyword-gate absent` | Select occurrences with `has_keyword` true or false, respectively. Only these lowercase values are valid. |
| `--duplicates-only` | Keep every occurrence of each exact, case-sensitive ID that appears at least twice after filtering. |
| `--fail-on-duplicates` | Exit 1 if any exact, case-sensitive ID occurs at least twice after filtering, or exit 0 otherwise. Leave the report unchanged. |
| `--sort-by-id` | Sort IDs in ascending case-sensitive order. Preserve the original order for equal IDs. |
| `--limit N` | Keep the first N rows after filtering and sorting. Zero selects nothing. Oversized selections return all available matches. |
| `--ids-only` | Keep only `id` on each object. Repeated IDs stay separate. |
| `--array` | Write one compact array followed by LF. No matches produce `[]`, or zero bytes without this flag. |

s2 validates every rule first, even with `--limit 0`. Origin, prefix and keyword
filters must all match each occurrence. The prefix is literal, with no trimming,
Unicode normalization or pattern interpretation. Duplicate detection counts
the remaining rows across origins. For example, if two rules share an ID
but only one has a gate, `--keyword-gate present --duplicates-only` drops
the singleton. IDs are compared without trimming, case folding or Unicode
normalization. With `--fail-on-duplicates`, only `--origin`, `--id-prefix` and
`--keyword-gate` affect the verdict. The output options, including
`--duplicates-only` and `--limit 0`, cannot hide a duplicate from this check.

Sorting comes next. A limit counts individual rows and can split a group.
For example, limiting sorted IDs A, A, B, B to three gives A, A, B.
Use ASCII decimal digits within the platform's `usize` range. Leading zeros
are valid. Signs, whitespace, fractions and overflow are usage errors.
Projection and array framing come last. An empty report writes zero bytes
or `[]` followed by LF with `--array`. Either can still give exit 1.

These views require both `--list-rules` and `--json` and reject `--learn`, `--allow`,
`--allow-with-context` and `--summary`. Using `--counts` with another view, repeating
a view option, invalid values or missing prerequisites give exit 2 with empty
stdout and a usage diagnostic.

By default, built-ins come first, followed by custom rules in configuration order. Duplicate IDs
are preserved. Entropy detection is separate. The JSON inventory omits patterns,
descriptions, keyword text, findings, paths and values. Listing skips scans and
allowlist changes. Completed reports leave stderr empty and exit 0 unless
`--fail-on-duplicates` detects a duplicate. If s2 cannot read or parse
the configuration or compile a regex, it exits 1 with empty stdout and writes only
`s2: config error: cannot list scan rules` to stderr. A failed output write
produces a separate I/O error that takes precedence over the duplicate verdict.

### Custom Rules

Add company-specific patterns to `~/.config/s2/config.toml`:

```toml
[[scan.rules]]
id = "quickbooks-token"
description = "QuickBooks Online API Token"
pattern = 'qbo_[a-zA-Z0-9]{32}'

[[scan.rules]]
id = "vercel-token"
description = "Vercel API Token"
pattern = '[a-zA-Z0-9]{24}'
keyword = "VERCEL"    # only flag if "VERCEL" appears on the same line
```

### Pattern Learning

Test scan coverage against a file of known secrets and auto-generate rules for anything missed:

```bash
s2 scan --learn known-secrets.txt
```

Output shows which secrets are covered, suggests regex rules for gaps, and optionally appends them to your config.

### Allowlist

When a finding is a false positive, allow it by hash so it doesn't block future scans:

```bash
# Scan shows a hash for each finding
s2 scan --staged
#   .env:5  DB_PASSWORD  high-entropy  xK9m████████  97eb0519eeb61ed6

# Allow a specific finding
s2 scan --allow 97eb0519eeb61ed6

# Future scans skip that finding
s2 scan --staged
#   No secrets found (1 files scanned, 1 allowed)
```

Hashes are stored in an allowlist file (default: **`.s2allowlist`** in the current directory). Use **`--allowlist /path/to/file`**, the **`S2_ALLOWLIST`** environment variable, or **`[scan] allowlist`** in config (precedence: flag, then env, then config, then `.s2allowlist`). Parent directories are created when appending new entries. Commit the allowlist to share with your team, or gitignore it for personal use. Prefix matching is supported (minimum 8 characters).

```bash
# Use a shared or out-of-repo allowlist path
s2 scan --staged --allowlist ~/secrets/s2-allowlists/myapp/.s2allowlist
```

To add context comments alongside each hash (file, line, rule, and description), use `--allow-with-context`:

```bash
s2 scan --allow-with-context 97eb0519eeb61ed6

# Produces in .s2allowlist:
# .env:5 — DB_PASSWORD — high-entropy (High-entropy string)
97eb0519eeb61ed6
```

This runs a scan first to look up the finding details, making allowlists easier to audit.

### Pre-commit Hook

**Global (all repos):**

```bash
# Create global hooks directory
mkdir -p ~/.config/git/hooks

# Create the hook (chains to repo-local hooks if they exist)
cat > ~/.config/git/hooks/pre-commit << 'EOF'
#!/bin/sh
s2 scan --staged || exit 1

# Chain to repo-local hook if it exists
if [ -x .git/hooks/pre-commit ]; then
    exec .git/hooks/pre-commit
fi
EOF
chmod +x ~/.config/git/hooks/pre-commit

# Tell git to use it
git config --global core.hooksPath ~/.config/git/hooks
```

**Per-repo:**

```bash
echo '#!/bin/sh
exec s2 scan --staged' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

### What it Detects

**High confidence** (pattern matching): AWS access keys, GitHub tokens, Stripe keys, Slack tokens/webhooks, PEM private keys, JWTs, Google API keys, Twilio/SendGrid keys, Shopify tokens, GitLab PATs, DigitalOcean tokens, Anthropic/OpenAI API keys, npm/PyPI tokens, Supabase keys, Datadog keys, Heroku keys, Azure secrets.

**Medium confidence** (entropy analysis): Strings with high Shannon entropy (>4.5) and length >20 characters. Catches secrets without a known pattern format. Placeholder values (`changeme`, `REPLACE_ME`, `your-*-here`, etc.) are automatically excluded to reduce false positives.

## Biometric Authentication (Touch ID)

Require Touch ID on macOS before any secret is decrypted or injected:

```toml
# ~/.config/s2/config.toml
biometric = true
```

When enabled, `s2 exec`, `s2 edit`, `s2 decrypt`, `s2 set`, and `s2 health` trigger a Touch ID prompt. Commands that don't access secrets (`s2 scan`, `s2 hook`, `s2 list` on plaintext files) don't prompt.

Existing keychain items auto-migrate to biometric protection on next access. On Linux or headless systems, the option is ignored.

## Configuration

Create `~/.config/s2/config.toml`:

```toml
default_files = ["~/.secrets"]
biometric = true   # optional: require Touch ID on macOS
audit_log = "~/.config/s2/audit.log"

[profiles.aws]
files = ["~/.secrets"]
keys = ["AWS_SECRET_ACCESS_KEY"]

[profiles.deploy]
files = ["~/.secrets", ".env.local"]

# Per-profile provider overrides (replaces global [providers] for this profile)
[profiles.prod.providers.ssm]
profile = "prod-account"
region = "us-east-1"
```

Then use profiles:

```bash
s2 exec -p aws -- terraform apply
```

## CI/CD

In CI, scope each injection to a trusted step. Protect its logs, artifacts and subprocesses as well.

### GitHub Actions

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install s2
        run: curl -fsSL https://raw.githubusercontent.com/ags-slc/s2/main/install.sh | sh

      - name: Deploy
        run: |
          # Bridge CI secrets into s2, then inject into deploy script
          echo "${{ secrets.AWS_SECRET_ACCESS_KEY }}" | s2 set AWS_SECRET_ACCESS_KEY -f .secrets --no-encrypt
          s2 exec -f .secrets --clean-env -- ./deploy.sh
        # --clean-env ensures only secrets + minimal vars reach the subprocess

      - name: Scrub logs
        run: kubectl logs deploy/app | s2 redact -f .secrets
```

### SSM in CI

If your CI runner has AWS access, s2 can pull secrets directly from SSM — no pipeline variables needed:

```bash
# .secrets — individual parameters
DB_PASSWORD=ssm:///prod/apps/myapp/secrets/DB_PASSWORD
API_KEY=ssm:///prod/apps/myapp/secrets/API_KEY

# Or import all parameters under a prefix at once
*=ssm:///prod/apps/myapp/secrets/
```

The `*=ssm:///prefix/` syntax auto-discovers all parameters under the path and injects them as environment variables. Parameter names are converted: `/prod/apps/myapp/secrets/db_password` becomes `DB_PASSWORD` (prefix stripped, `/`/`-`/`.` replaced with `_`, uppercased).

By default, nested paths are included (recursive). Use `#shallow` to fetch only immediate children: `*=ssm:///prefix/#shallow`.

> **IAM note:** s2 always sends the prefix to `GetParametersByPath` with a trailing slash (`.../secrets/`). An IAM policy scoped to `arn:aws:ssm:...:parameter/prod/apps/myapp/secrets/*` is sufficient; you do not need to also grant the bare `.../secrets` node.

**Converting an existing `.env` into a reference file:**

```bash
# Produces: DB_PASSWORD=ssm:///prod/apps/myapp/DB_PASSWORD (etc.)
s2 migrate ./legacy.env -f .secrets --ssm /prod/apps/myapp
```

Source values are *discarded* — the resulting file contains only `ssm://` URIs that resolve at `s2 exec` time. Upload the real values to SSM separately (the AWS CLI, Terraform, or console).

```yaml
- name: Run migrations
  run: s2 exec -f .secrets --clean-env -- ./run-migrations.sh
```

### Why s2 in CI?

- **Scoped injection** — secrets only reach the subprocess, not the entire runner environment
- **`--clean-env`** — strips runner env pollution, subprocess gets only what it needs
- **`s2 redact`** — pipe build or deploy logs through s2 to scrub any leaked values
- **`execve` replacement** — no extra s2 wrapper remains after a successful launch

## AI Agent Integration

s2 includes hooks that automatically inject secrets when AI agents run commands. The agent runs `aws s3 ls` and s2 transparently wraps it with `s2 exec`. Supports Claude Code, GitHub Copilot, Cursor, Codex, and OpenCode.

### Shared Config

Add a `[hook]` section to `~/.config/s2/config.toml` (used by all agents):

```toml
[hook]
commands = ["aws", "terraform", "kubectl", "docker"]
profile = "aws"       # or use: files = ["~/.secrets"]
```

### Guard (Secret Exposure Protection)

The hook includes a guard that blocks commands which would expose secrets to the agent. Enabled by default when hook files are configured.

**What it blocks:**
- **Env dumps**: bare `env`, `printenv` (allows `env VAR=val cmd`, `env -i cmd`, and `printenv HOME`)
- **File readers**: `cat`, `head`, `tail`, `less`, `more`, `bat`, `base64`, `xxd`, `strings`, `tee`, `vim`, `nano`, etc. targeting a configured secret file
- **File operations**: `cp`, `mv`, `scp`, `rsync`, `curl`, `wget` targeting a configured secret file
- **Search tools**: `grep`, `rg`, `ag`, `ack`, `sed`, `awk` targeting a configured secret file
- **Script interpreters**: `python`, `ruby`, `perl`, `node`, `source`, `.` targeting a configured secret file
- **Redirects & @-refs**: `< ~/.secrets`, `curl -d @~/.secrets`

**Configuration:**

```toml
[hook.guard]
enabled = true                              # default: true
env_deny = ["env", "printenv"]              # default
extra_files = [".env.local", "~/.aws/credentials"]  # guard additional files
# file_deny uses a sensible default (cat, head, grep, base64, cp, curl, etc.)
```

The guard resolves secret file paths from the same source as `s2 exec` (profile, files, or default_files) plus any `extra_files`.

### Claude Code / GitHub Copilot

Add to `~/.claude/settings.json` (or `.github/copilot-instructions.md` hook config):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "s2 hook"
          }
        ]
      }
    ]
  }
}
```

For Copilot, use `s2 hook --format copilot` (same behavior, explicit format).

### Cursor

Add to `~/.cursor/hooks.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "s2 hook --format cursor"
          }
        ]
      }
    ]
  }
}
```

Or use the provided shell wrapper: `hooks/cursor/s2-rewrite.sh`.

### Codex

Copy `hooks/codex/s2-awareness.md` into your project's `AGENTS.md` or Codex instructions. Codex doesn't support programmatic hooks — the awareness file instructs the agent to use `s2 exec` directly.

### OpenCode

Copy `hooks/opencode/s2.ts` to `~/.config/opencode/plugins/s2.ts`. The plugin intercepts shell commands and pipes them through `s2 hook --format cursor`.

## Security Model

### How is this different from `source ~/.secrets`?

**With `source ~/.secrets` (current):**
- `env` / `printenv` shows all secrets in cleartext
- `echo $SECRET` prints the value
- `cat ~/.secrets` reads the plaintext file
- Every subprocess inherits all secrets automatically
- AI coding agents see secrets via process environment

**With default `s2 exec` environment injection**
- The calling shell retains its previous environment, including any values it already had
- `cat ~/.secrets` shows ciphertext (encrypted at rest)
- `s2 list` shows key names only, never values
- The target receives the selected values and can pass them on to descendants
- The target can write to inherited output streams, including pipes captured by the caller. Use a trusted target. `--clean-env` limits inherited variables and still injects the selected secrets.

### Security layers

| Threat | Mitigation |
|--------|-----------|
| Unattended terminal access | Touch ID required before any secret access (`biometric = true`) |
| `env`/`printenv` in parent shell | Secrets never loaded into parent — only in exec'd subprocess |
| stdout/stderr | Health parse errors report line numbers and omit input text. Target output is outside this guarantee. |
| Shell history | `set` reads from stdin, not args; `exec` args are the target command |
| Files on disk | Encrypted at rest with keychain-backed passphrase (file-based fallback on headless Linux); 0600 enforced |
| AI agent reads secret files | Hook guard blocks `cat`, `grep`, `base64`, etc. on secret files |
| AI agent dumps environment | Hook guard blocks bare `env`/`printenv` |
| `/proc/<pid>/environ` | On Linux, processes with sufficient permissions can inspect the target’s initial environment. Use OS isolation. |
| Memory after use | `secrecy`/`zeroize` clear memory on drop |
| Process listing (`ps`) | Environment-aware views may expose injected values to same-user observers. `--stdin-key` sends the value only on stdin. Keep caller-supplied arguments public. |

### Key design decisions

- **`execve` replaces the process**: The target takes over s2’s process ID. The calling shell remains a separate process. It can still observe output, exit status and other channels it has permission to access.
- **Transparent encryption**: When loading files, s2 auto-detects age-encrypted content and decrypts in-memory using the keychain passphrase. No manual decrypt step needed.
- **0600 enforcement**: s2 refuses to read any file that is group or world readable.
- `s2 set` reads values from stdin. `s2 exec --stdin-key` delivers one value on stdin to a cooperating recipient.

## File Format

Supports both formats, auto-detected per line:

```bash
# Shell-sourceable format
export API_KEY=my-key
export DB_PASSWORD="has spaces"

# Dotenv format
API_KEY=my-key
DB_PASSWORD="has spaces"

# Single-quoted (literal, no escapes)
PATTERN='foo$bar'

# Comments and blank lines are skipped
```

## Similar Tools

| Tool | Description | Differentiator |
|------|-------------|----------------|
| [Teller](https://github.com/tellerops/teller) | Multi-provider secret injection via `teller run`. CNCF project, now archived. | Aggregates external backends; no local encrypted store. |
| [SOPS](https://github.com/getsops/sops) | Encrypts structured files at rest (age/PGP/KMS). Has `sops exec-env`. | File-format-centric (YAML/JSON field-level encryption), not a dedicated exec wrapper. |
| [Chamber](https://github.com/segmentio/chamber) | `chamber exec svc -- cmd` injects secrets from AWS SSM Parameter Store. | AWS-only backend. |
| [envconsul](https://github.com/hashicorp/envconsul) | Subprocess injection from Consul KV and Vault. | Locked to HashiCorp ecosystem. |
| [envchain](https://github.com/sorah/envchain) | Stores secrets in system keychain, injects via `envchain ns cmd`. | No encrypted files, no config profiles, no redact. |
| [Infisical](https://github.com/Infisical/infisical) | Full platform (server + dashboard + CLI) with `infisical run`. | Heavy; requires running a server. |
| [dotenvx](https://github.com/dotenvx/dotenvx) | Encrypts `.env` files with ECIES. `dotenvx run -- cmd`. | Focused on `.env` format, not subprocess security model. |
| [1Password CLI `op run`](https://developer.1password.com/docs/cli/reference/commands/run/) | Resolves `op://` references, injects into subprocess. | Proprietary, single-backend (1Password). |
| [Doppler CLI](https://github.com/DopplerHQ/cli) | `doppler run -- cmd` injects from Doppler cloud. | SaaS-only, not local-first. |

s2 combines a local encrypted store, `execve` process replacement, opt-in stdin delivery, 0600 file checks and stream redaction. Environment injection remains visible to observers with sufficient OS permissions.
