import { SEVERITIES, type Severity } from "./types.ts";
import { VERSION } from "./version.ts";

export class UsageError extends Error {}

export interface Options {
  path: string;
  staged: boolean;
  diff: string | undefined;
  json: boolean;
  sarif: boolean;
  baseline: string | undefined;
  updateBaseline: boolean;
  ignoreFile: string | undefined;
  minSeverity: Severity;
  excludeRules: string[];
  help: boolean;
  version: boolean;
}

export const HELP_TEXT = `secretsweep ${VERSION} - find leaked secrets in files and diffs

Usage:
  secretsweep [path] [options]

Scans every text file under <path> (default: .), or only the lines added in a
git diff. Output lists file:line:column, severity, rule and a masked snippet:
the middle of every secret is replaced, it is never printed whole.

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
  --exclude-rule <id>    drop one rule from the report (repeatable)
  -h, --help             show this help
  -v, --version          show the version

Ignore file:
  One pattern per line, # starts a comment. A line matches when every token
  matches: a path glob (gitignore-style) and/or rule:<id>, for example
  "test/fixtures/**" or "rule:generic-assignment src/legacy/**".
  Ignored findings are counted apart from baseline-suppressed ones.

Encryption at rest:
  secretsweep encrypt [--baseline <file>] [--yes]
  secretsweep decrypt [--baseline <file>] [--yes]
  Set NEX_SECRETSWEEP_PASSPHRASE to encrypt the baseline file (default
  .secretsweep-baseline.json) with AES-256-GCM. Reads and writes of the
  baseline are then encrypted transparently, and the original is kept as
  <file>.bak when converting.

Exit codes:
  0  no reported findings at high or critical severity
  1  at least one reported finding at high or critical severity
  2  usage error, unreadable baseline, or failing git command
`;

function nonEmpty(value: string, flag: string): string {
  if (value === "") throw new UsageError(`${flag} requires a value`);
  return value;
}

function nextValue(args: string[], flag: string): string {
  const value = args.shift();
  if (value === undefined) throw new UsageError(`${flag} requires a value`);
  if (value.startsWith("-")) throw new UsageError(`${flag} requires a value (got option-like "${value}")`);
  return nonEmpty(value, flag);
}

function parseSeverity(raw: string): Severity {
  const value = raw.toLowerCase();
  if ((SEVERITIES as readonly string[]).includes(value)) return value as Severity;
  throw new UsageError(`invalid --min-severity "${raw}" (expected ${SEVERITIES.join(", ")})`);
}

export function parseArgs(argv: readonly string[]): Options {
  const options: Options = {
    path: ".",
    staged: false,
    diff: undefined,
    json: false,
    sarif: false,
    baseline: undefined,
    updateBaseline: false,
    ignoreFile: undefined,
    minSeverity: "low",
    excludeRules: [],
    help: false,
    version: false,
  };
  const positional: string[] = [];
  const args = [...argv];
  let literal = false;

  while (args.length > 0) {
    const arg = args.shift() as string;
    if (literal) {
      positional.push(arg);
      continue;
    }
    if (arg === "--") {
      literal = true;
      continue;
    }
    switch (arg) {
      case "-h":
      case "--help":
        options.help = true;
        break;
      case "-v":
      case "--version":
        options.version = true;
        break;
      case "--staged":
        options.staged = true;
        break;
      case "--json":
        options.json = true;
        break;
      case "--sarif":
        options.sarif = true;
        break;
      case "--update-baseline":
        options.updateBaseline = true;
        break;
      case "--diff":
        options.diff = nextValue(args, "--diff");
        break;
      case "--baseline":
        options.baseline = nextValue(args, "--baseline");
        break;
      case "--ignore-file":
        options.ignoreFile = nextValue(args, "--ignore-file");
        break;
      case "--min-severity":
        options.minSeverity = parseSeverity(nextValue(args, "--min-severity"));
        break;
      case "--exclude-rule":
        options.excludeRules.push(nextValue(args, "--exclude-rule"));
        break;
      default:
        if (arg.startsWith("--diff=")) {
          options.diff = nonEmpty(arg.slice("--diff=".length), "--diff");
        } else if (arg.startsWith("--baseline=")) {
          options.baseline = nonEmpty(arg.slice("--baseline=".length), "--baseline");
        } else if (arg.startsWith("--ignore-file=")) {
          options.ignoreFile = nonEmpty(arg.slice("--ignore-file=".length), "--ignore-file");
        } else if (arg.startsWith("--min-severity=")) {
          options.minSeverity = parseSeverity(nonEmpty(arg.slice("--min-severity=".length), "--min-severity"));
        } else if (arg.startsWith("--exclude-rule=")) {
          options.excludeRules.push(nonEmpty(arg.slice("--exclude-rule=".length), "--exclude-rule"));
        } else if (arg.startsWith("-") && arg !== "-") {
          throw new UsageError(`unknown option: ${arg}`);
        } else {
          positional.push(arg);
        }
    }
  }

  if (positional.length > 1) {
    throw new UsageError(
      `unexpected argument: ${positional[1] as string} (only one path is scanned; use --diff for git ranges)`,
    );
  }
  if (positional.length === 1) options.path = positional[0] as string;
  if (options.staged && options.diff !== undefined) {
    throw new UsageError("--staged and --diff cannot be combined");
  }
  if (options.json && options.sarif) {
    throw new UsageError("--json and --sarif cannot be combined");
  }
  return options;
}
