# secretsweep

Find leaked secrets in your files and your diffs - and fail the build before they ship.

`secretsweep` is a zero-dependency secret scanner for Node 24+. It replaces the paid tier of
tools like GitHub secret scanning (GHAS), GitGuardian, Snyk Secrets and TruffleHog Enterprise
for the everyday case: scanning a working tree, a staged change or a pull-request range for
credentials, with a baseline file for findings you have already accepted.

It is a heuristic scanner, not an oracle: it matches known token formats, PEM key headers,
credentialed connection strings, `.env` files and high-entropy assignments. It never calls the
network to check whether a secret is live, and it never prints a secret in full.

## Requirements

- Node.js 24 or newer (TypeScript runs directly through native type stripping - no build step)

## Install

```sh
git clone https://github.com/shivang-jindal/secretsweep.git
cd secretsweep
npm install -g .
```

Or run it straight from a checkout without installing:

```sh
node src/cli.ts --help
```

## Usage

```
secretsweep [path] [options]

Options:
  --staged               scan only staged changes (git diff --cached)
  --diff <range>         scan only lines added in a git range, e.g. main...HEAD
  --json                 machine-readable JSON report
  --sarif                SARIF 2.1.0 report (GitHub code scanning, CI dashboards)
  --baseline <file>      suppress findings recorded in a baseline file
  --update-baseline      write current findings to the baseline file and exit 0
                         (default file: .secretsweep-baseline.json)
  --ignore-file <file>   hide findings matching patterns in a file
                         (default when present: .secretsweepignore)
  --min-severity <level> report only findings at or above low|medium|high|critical
  --exclude-rule <id>    drop one rule from the report and exit code (repeatable)
  -h, --help             show this help
  -v, --version          show the version

Encryption at rest:
  secretsweep encrypt [--baseline <file>] [--yes]
  secretsweep decrypt [--baseline <file>] [--yes]
```

`path` defaults to `.`. It can be a directory or a single file. In diff mode the path is the
repository root handed to `git -C`.

### Scan a project

```sh
secretsweep .
```

```
src/config.ts:12:24  high      github-token            ghp_********abcd
    fix: Revoke the token in GitHub settings and purge history with git filter-repo.
1 finding(s) (1 high) in 42 files scanned.
```

### Pre-commit hook: only what you are about to commit

```sh
secretsweep --staged
```

### Pull requests: only lines this branch adds

```sh
secretsweep --diff origin/main...HEAD
```

Both diff modes scan the added lines only, with their real line numbers in the new file.
Deleting a secret is not a finding; adding one is.

### Machine-readable output

```sh
secretsweep . --json > report.json
secretsweep . --sarif > secretsweep.sarif
```

The SARIF report uploads to GitHub code scanning with
[`github/codeql-action/upload-sarif`](https://github.com/github/codeql-action), and every rule
carries a `security-severity` score so alerts sort by risk.

### Baseline: accept what is already there, fail on what is new

```sh
secretsweep . --update-baseline     # writes .secretsweep-baseline.json, exits 0
secretsweep .                      # accepted findings are suppressed from here on
```

A baseline fingerprint is `rule|file|masked text`, so moving code around does not resurface an
accepted finding, while a changed secret does. `--update-baseline` merges into the existing
baseline instead of replacing it, so accepting one new finding never un-accepts the others.
Pass `--baseline <file>` to use a different file; a plain run reads
`<scanned root>/.secretsweep-baseline.json` automatically when it exists.

### Encryption at rest

The baseline records which secrets you have accepted, so it is worth protecting. Set
`NEX_SECRETSWEEP_PASSPHRASE` and the baseline file is written AES-256-GCM encrypted instead of
plain JSON, with the key derived from the passphrase via scrypt. Reads decrypt it transparently:

```sh
export NEX_SECRETSWEEP_PASSPHRASE="a long passphrase"
secretsweep encrypt --yes             # convert .secretsweep-baseline.json; the original is kept as .bak
secretsweep . --update-baseline        # written encrypted from here on
secretsweep .                         # reads it back

secretsweep decrypt --yes             # convert back to plain JSON
secretsweep encrypt --baseline path/to/baseline.json --yes
```

Encrypted files start with a `NEXENC1` header, so they are recognisable and never parsed as
JSON. A wrong passphrase or a modified file fails the GCM authentication check and the command
errors out - it never falls back to reading the file as plaintext. `encrypt`/`decrypt` ask for
confirmation (unless `--yes`), keep the original as `.bak` and never delete or overwrite an
existing `.bak`.

Honest limits:

- It protects a stolen file (a backup, a synced folder, a copied disk). It does not protect a
  compromised machine: while a command runs, the passphrase and the decrypted baseline are in
  memory.
- The passphrase is not stored anywhere. Lose it and the baseline cannot be recovered - the
  scanner will simply report every accepted finding again.
- The scanned secrets themselves are not encrypted by this: only the baseline file is. The
  source files it scans are yours to protect.
- File size and modification times are still visible.
- The `.bak` left by `encrypt` holds the plaintext original; delete it once the conversion is
  verified.

### Ignore file: hide known noise without accepting it

```sh
secretsweep . --ignore-file .secretsweepignore
```

A plain run reads `<scanned root>/.secretsweepignore` automatically when it exists. One pattern
per line, `#` starts a full-line comment. A line matches a finding when **every** token on it
matches:

- a **path glob**, gitignore-style: `*` stays in one path segment, `**` crosses directories,
  `?` is one character, a pattern without `/` matches at any depth, a pattern with `/` is
  rooted at the scan root, a leading `/` anchors a single-segment pattern, and a trailing `/`
  (or any pattern naming a directory) covers everything inside it.
- `rule:<id>`, limiting the line to one rule from the table below.

```
# test fixtures and generated files
test/fixtures/**
generated/

# a noisy heuristic, only in legacy code
rule:generic-assignment src/legacy/**

# any .env sample anywhere
*.env.example
```

Ignored findings are **not** the same as a baseline: nothing is recorded as accepted, so they
are recounted on every run, and `--update-baseline` leaves them out of the baseline. The report
counts them separately (`N ignored by ignore file` next to `N suppressed by baseline`), in text,
JSON (`summary.ignored`) and SARIF (`properties.ignored`). There is no negation: make the other
pattern more specific instead. An unknown rule id, a malformed line or an unreadable file is a
usage error (exit 2), never silently skipped.

## Rules

| Rule | Severity | Detects |
| --- | --- | --- |
| `private-key-block` | critical | PEM private key headers (RSA, EC, DSA, OpenSSH, PGP, encrypted) |
| `aws-secret-access-key` | critical | `aws_secret_access_key = ...` (40-character value) |
| `stripe-secret-key` | critical | Stripe live keys (`sk_live_`, `rk_live_`) |
| `github-token` | high | GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`) |
| `google-api-key` | high | Google API keys (`AIza...`) |
| `slack-token` | high | Slack tokens (`xoxb-`, `xoxp-`, ...) |
| `aws-access-key-id` | high | AWS access key IDs (`AKIA...`, `ASIA...`) |
| `connection-string` | high | Database and broker URLs with `user:password@` (PostgreSQL, MySQL, MongoDB, Redis, AMQP, MSSQL, ...) |
| `env-secret` | high | `.env`-style files with a secret-like key and a real-looking value |
| `jwt` | medium | JSON Web Tokens (`eyJ...`) |
| `generic-assignment` | medium | `api_key = ...`, `password = ...` and friends with a high-entropy value |
| `stripe-test-key` | low | Stripe test keys (`sk_test_`, `rk_test_`) |

## How a line is judged

1. Each rule is a regular expression with an optional capture group holding the secret.
2. Heuristic rules then reject matches that are placeholders (`changeme`, `<your-key>`,
   `${VAR}`, `process.env.X`, file paths, repeated blocks, known sequences) or that score low
   on **Shannon entropy** - bits per character over the captured value. The generic rule
   needs at least 3 bits per character, connection-string passwords 2.5, `.env` values 2.5.
3. When several rules match the same text on the same line, the most severe finding wins.
4. The snippet is masked before it is ever printed: 2-4 leading and trailing characters are
   kept, the middle becomes a fixed-width `********`, so the mask does not reveal the length.

Binary files (a NUL byte in the first 4 KiB), lockfiles, `.git`/`.hg`/`.svn` and files matched
by `.gitignore` are skipped while walking a directory.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | no reported findings at high or critical severity |
| 1 | at least one reported finding at high or critical severity |
| 2 | usage error, unreadable baseline, or failing git command |

`--min-severity` filters what is reported and therefore what can fail the run: with
`--min-severity critical`, a high finding is not reported and does not set exit code 1.
`--exclude-rule <id>` does the same for one rule and can be repeated, for a noisy heuristic you
have reviewed; unknown rule ids are a usage error.

## Limits (read this)

- **Heuristic, not proof.** Both errors happen: random-looking non-secrets get flagged, and
  secrets in unusual formats get missed. Treat a clean run as "no known pattern matched".
- **No history scanning.** It scans the working tree and diffs, not every commit ever made.
  A secret that is already in history must be removed with `git filter-repo` - and rotated,
  because removal from history does not un-leak it.
- **No online verification.** It never calls a provider to check whether a key is live.
- **Masked, not safe.** Reports keep the first and last few characters; treat them as
  sensitive anyway.
- **`.gitignore` basics.** Comments, negation, anchoring, directory-only patterns and
  `*`, `**`, `?` are supported. Exotic patterns may be missed.
- **The ignore file is finding-level.** It hides findings after scanning; it does not skip
  files (use `.gitignore` for that) and it has no negation.
- **Binary detection** is a NUL-byte check on the first 4 KiB.
- This does not replace rotating the credential. If it is real, rotate it first.

## Layout

```
src/
  cli.ts        argument dispatch, scanning pipeline, exit codes
  args.ts       flag parsing and --help text
  rules.ts      the rule table, placeholder and acceptance heuristics
  scan.ts       line scanning, streaming files, dedupe
  entropy.ts    Shannon entropy
  mask.ts       secret masking
  walk.ts       directory walk: .git, lockfiles, binaries
  gitignore.ts  minimal .gitignore matching
  diff.ts       git diff invocation and unified-diff parsing
  baseline.ts   fingerprints, load/write/apply, encryption at rest
  crypto.ts     AES-256-GCM + scrypt (node:crypto only)
  passphrase.ts passphrase from the environment or a hidden prompt
  ignore.ts     .secretsweepignore patterns and finding matching
  report.ts     text, JSON and SARIF output
  types.ts      shared types and severity ranks
test/           node:test suites and per-rule fixtures
```

## Development

```sh
npm test          # node --test
npm run help      # node src/cli.ts --help
```

## License

MIT - see [LICENSE](LICENSE).
