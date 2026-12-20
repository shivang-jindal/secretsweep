/**
 * Finding-level ignore file (.secretsweepignore or --ignore-file).
 *
 * One pattern per line, `#` starts a full-line comment. A line is a list of
 * tokens that must all match:
 *   - a path glob (gitignore-style: `*` stays in one segment, `**` crosses
 *     directories, a pattern without `/` matches at any depth)
 *   - `rule:<id>` to limit the line to one rule
 *
 * This hides findings from the report; it is not a baseline (nothing is
 * recorded as accepted) and not a .gitignore (files are still scanned).
 */
import { readFile } from "node:fs/promises";
import { globToRegExp } from "./gitignore.ts";
import { RULES } from "./rules.ts";
import type { Finding } from "./types.ts";

export interface IgnoreRule {
  /** 1-based line number in the ignore file. */
  line: number;
  /** Rule id this line is limited to, or null for any rule. */
  rule: string | null;
  /** Compiled path pattern, or null for any file. */
  path: RegExp | null;
  /** The trimmed source line, for diagnostics. */
  source: string;
}

/** Compile one path token. Throws with file:line context on an empty pattern. */
function compilePath(token: string, file: string, line: number): RegExp {
  let pattern = token;
  let anchored = false;
  if (pattern.startsWith("/")) {
    anchored = true;
    pattern = pattern.slice(1);
  }
  if (pattern.endsWith("/")) pattern += "**";
  if (pattern === "") {
    throw new Error(`${file}:${line}: empty path pattern`);
  }
  const hasSlash = pattern.includes("/");
  const prefix = anchored || hasSlash ? "" : "(?:.*/)?";
  // A pattern that names a directory also covers everything inside it.
  return new RegExp(`^${prefix}${globToRegExp(pattern)}(?:/.*)?$`);
}

/**
 * Parse an ignore file. Throws on unknown rules, duplicate tokens, negation
 * and empty lines of tokens, always naming the file and line.
 */
export function parseIgnoreFile(content: string, file: string): IgnoreRule[] {
  const knownRules = new Set(RULES.map((rule) => rule.id));
  const rules: IgnoreRule[] = [];
  const lines = content.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const lineNumber = index + 1;
    const source = (lines[index] as string).trim();
    if (source === "" || source.startsWith("#")) continue;
    if (source.startsWith("!")) {
      throw new Error(
        `${file}:${lineNumber}: negation ("!") is not supported; remove the line or make the other pattern more specific`,
      );
    }
    const tokens = source.split(/\s+/);
    let rule: string | null = null;
    let path: RegExp | null = null;
    for (const token of tokens) {
      if (token.startsWith("rule:")) {
        const id = token.slice("rule:".length);
        if (id === "") throw new Error(`${file}:${lineNumber}: "rule:" needs a rule id`);
        if (!knownRules.has(id)) {
          throw new Error(`${file}:${lineNumber}: unknown rule "${id}" (expected one of ${[...knownRules].join(", ")})`);
        }
        if (rule !== null) throw new Error(`${file}:${lineNumber}: only one rule: token per line`);
        rule = id;
      } else {
        if (path !== null) throw new Error(`${file}:${lineNumber}: only one path pattern per line`);
        path = compilePath(token, file, lineNumber);
      }
    }
    rules.push({ line: lineNumber, rule, path, source });
  }
  return rules;
}

/** True when every token of one line matches this finding. */
export function findingIsIgnored(rules: readonly IgnoreRule[], finding: Finding): boolean {
  return rules.some(
    (rule) =>
      (rule.rule === null || rule.rule === finding.rule) &&
      (rule.path === null || rule.path.test(finding.file)),
  );
}

/** Split findings into reported and ignored ones. */
export function applyIgnoreRules(
  findings: readonly Finding[],
  rules: readonly IgnoreRule[],
): { findings: Finding[]; ignored: number } {
  const kept: Finding[] = [];
  let ignored = 0;
  for (const finding of findings) {
    if (findingIsIgnored(rules, finding)) ignored += 1;
    else kept.push(finding);
  }
  return { findings: kept, ignored };
}

/** Read and parse one ignore file. */
export async function loadIgnoreFile(file: string): Promise<IgnoreRule[]> {
  let raw: string;
  try {
    raw = await readFile(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new Error(`ignore file not found: ${file}. Create it, or drop --ignore-file.`);
    }
    throw new Error(`cannot read ignore file ${file}: ${(error as Error).message}`);
  }
  return parseIgnoreFile(raw, file);
}
