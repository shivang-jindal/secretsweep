import { shannonEntropy } from "./entropy.ts";
import type { Severity } from "./types.ts";

export interface RuleContext {
  /** File path relative to the scan root, always with forward slashes. */
  path: string;
  /** True for .env and .env.* files, where bare KEY=value lines are meaningful. */
  isEnvFile: boolean;
}

export interface Rule {
  id: string;
  severity: Severity;
  title: string;
  /** Actionable advice shown next to the finding. */
  fix: string;
  /** Global regular expression applied line by line. */
  pattern: RegExp;
  /** Capture group that holds the secret. Defaults to the whole match. */
  secretGroup?: number;
  /** Restrict the rule to certain files (e.g. .env-style files). */
  appliesTo?: (context: RuleContext) => boolean;
  /** Extra filter for matches a regex cannot reject on its own. */
  accept?: (secret: string, match: RegExpMatchArray) => boolean;
  /** Custom display for matches whose sensitive part is not the matched text. */
  display?: (secret: string) => string;
}

const PLACEHOLDER_VALUES = new Set([
  "changeme",
  "change_me",
  "change-me",
  "dummy",
  "example",
  "fake",
  "fixme",
  "none",
  "null",
  "password",
  "passwd",
  "placeholder",
  "redacted",
  "sample",
  "secret",
  "test",
  "testing",
  "todo",
  "token",
  "undefined",
]);

/**
 * Values that look like secrets to a regex but are placeholders, template
 * references or file paths. Shared by the heuristic rules.
 */
export function isPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed === "") return true;
  if (/[<>{}]/.test(trimmed)) return true; // <your-key>, ${VAR}, {{ var }}
  if (/^\$/.test(trimmed)) return true; // $ENV_VAR
  if (/%[A-Z0-9_]+%/.test(trimmed)) return true; // Windows-style env reference
  if (/^(?:\.{3,}|\*+|x+)$/i.test(trimmed)) return true; // ..., ***, xxxx
  if (PLACEHOLDER_VALUES.has(trimmed.toLowerCase())) return true;
  if (/^(?:your|my)[-_ ]/i.test(trimmed)) return true;
  if (/^(?:change[-_ ]?me|example)/i.test(trimmed)) return true;
  if (/^(?:process\.|os\.environ)/.test(trimmed)) return true;
  if (/(?:^|[._-])env(?:[._-]|$)/i.test(trimmed)) return true; // process.env.X
  if (/^(?:\.{0,2}\/|~\/|[A-Za-z]:[\\/])/.test(trimmed)) return true; // file paths
  if (/^(.{1,8})\1+$/.test(trimmed)) return true; // abcabcabc, 123412341234
  if (/^(?:0123456789|9876543210|abcdefghij|qwerty)/i.test(trimmed)) return true;
  return false;
}

function acceptGenericSecret(secret: string): boolean {
  if (isPlaceholder(secret)) return false;
  if (secret.length < 12) return false;
  return shannonEntropy(secret) >= 3;
}

function acceptConnectionPassword(secret: string): boolean {
  if (isPlaceholder(secret)) return false;
  return shannonEntropy(secret) >= 2.5;
}

/** Keys whose value is a location or a setting, not a secret. */
const ENV_KEY_NOISE =
  /(?:^|_)(?:PATH|FILE|DIR|SOCK|HOST|PORT|URL|URI|NAME|ID|TYPE|MODE|ENABLED|TTL|EXPIRES?|REGION|VERSION|PREFIX|SUFFIX)$/;

function acceptEnvSecret(secret: string, match: RegExpMatchArray): boolean {
  const key = match[1] ?? "";
  if (ENV_KEY_NOISE.test(key)) return false;
  if (isPlaceholder(secret)) return false;
  if (secret.length < 8) return false;
  return shannonEntropy(secret) >= 2.5;
}

/**
 * Every rule, most specific first. When two rules match the same text the
 * higher severity wins (see dedupe in scan.ts), so ordering only breaks ties.
 */
export const RULES: readonly Rule[] = [
  {
    id: "private-key-block",
    severity: "critical",
    title: "Private key block",
    fix: "Remove the key from the repository, rotate the key pair, and purge history with git filter-repo.",
    pattern: /-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----/g,
    // The header is not secret material; the block body is, and is never printed.
    display: (secret) => secret,
  },
  {
    id: "aws-secret-access-key",
    severity: "critical",
    title: "AWS secret access key",
    fix: "Deactivate the key in IAM, issue a replacement, and purge history with git filter-repo.",
    pattern: /(?:aws_?secret_?access_?key)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/gi,
    secretGroup: 1,
  },
  {
    id: "stripe-secret-key",
    severity: "critical",
    title: "Stripe live secret key",
    fix: "Roll the key in the Stripe dashboard and purge history with git filter-repo.",
    pattern: /\b[sr]k_live_[0-9A-Za-z]{20,}\b/g,
  },
  {
    id: "github-token",
    severity: "high",
    title: "GitHub token",
    fix: "Revoke the token in GitHub settings and purge history with git filter-repo.",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
  },
  {
    id: "google-api-key",
    severity: "high",
    title: "Google API key",
    fix: "Delete the key in the Google Cloud console, restrict the replacement, and purge history with git filter-repo.",
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    id: "slack-token",
    severity: "high",
    title: "Slack token",
    fix: "Revoke the token in the Slack app settings and purge history with git filter-repo.",
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
  },
  {
    id: "aws-access-key-id",
    severity: "high",
    title: "AWS access key ID",
    fix: "Deactivate the key in IAM and purge history with git filter-repo; check CloudTrail for use.",
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    id: "connection-string",
    severity: "high",
    title: "Connection string with credentials",
    fix: "Change the database password, move it to a secret manager, and purge history with git filter-repo.",
    pattern:
      /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqp|amqps|mssql|clickhouse|ftp|ldap):\/\/[^\s:@/]+:([^\s@/]+)@/gi,
    secretGroup: 1,
    accept: acceptConnectionPassword,
  },
  {
    id: "env-secret",
    severity: "high",
    title: "Secret in an .env-style file",
    fix: "Move the value out of the file, rotate it at the provider, and add the file to .gitignore.",
    pattern:
      /^\s*(?:export\s+)?((?:[A-Z0-9]+_)*(?:SECRET|TOKEN|PASSWORD|PASSWD|PASS|PWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|AUTH|CREDENTIALS?|CRED)(?:_[A-Z0-9]+)*)\s*=\s*['"]?([^\s#'"]{8,})/gi,
    secretGroup: 2,
    appliesTo: (context) => context.isEnvFile,
    accept: acceptEnvSecret,
  },
  {
    id: "jwt",
    severity: "medium",
    title: "JSON Web Token",
    fix: "Treat the signing secret as leaked, rotate it, and purge history with git filter-repo.",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  },
  {
    id: "generic-assignment",
    severity: "medium",
    title: "High-entropy value assigned to a secret-like name",
    fix: "Rotate the value at its provider, load it from the environment, and purge history with git filter-repo.",
    pattern:
      /\b(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|refresh[_-]?token|private[_-]?key|password|passwd|pwd|secret|token)\b\s*[:=]\s*['"`]?([A-Za-z0-9_\-+=./]{12,})['"`]?/gi,
    secretGroup: 1,
    accept: acceptGenericSecret,
  },
  {
    id: "stripe-test-key",
    severity: "low",
    title: "Stripe test secret key",
    fix: "Keep test keys out of shared history; roll the key if it was ever used against live data.",
    pattern: /\b[sr]k_test_[0-9A-Za-z]{20,}\b/g,
  },
];

export function ruleById(id: string): Rule | undefined {
  return RULES.find((rule) => rule.id === id);
}
