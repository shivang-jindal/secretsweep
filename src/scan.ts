import { createReadStream } from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { maskSecret } from "./mask.ts";
import { RULES, type Rule } from "./rules.ts";
import { SEVERITY_RANK, type Finding } from "./types.ts";

export function isEnvFile(filePath: string): boolean {
  const name = path.basename(filePath).toLowerCase();
  return name === ".env" || name.startsWith(".env.") || name.endsWith(".env") || /\.env\.[a-z]+$/.test(name);
}

/** One line through every applicable rule. Pure - safe to reuse for diffs. */
export function scanLine(
  rawLine: string,
  lineNumber: number,
  file: string,
  rules: readonly Rule[] = RULES,
): Finding[] {
  const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
  const context = { path: file, isEnvFile: isEnvFile(file) };
  const findings: Finding[] = [];
  for (const rule of rules) {
    if (rule.appliesTo !== undefined && !rule.appliesTo(context)) continue;
    for (const match of line.matchAll(rule.pattern)) {
      const secret = match[rule.secretGroup ?? 0];
      if (secret === undefined || secret === "") continue;
      if (rule.accept !== undefined && !rule.accept(secret, match)) continue;
      const offset = rule.secretGroup === undefined ? 0 : Math.max(0, match[0].indexOf(secret));
      findings.push({
        rule: rule.id,
        severity: rule.severity,
        file,
        line: lineNumber,
        column: (match.index ?? 0) + offset + 1,
        masked: rule.display?.(secret) ?? maskSecret(secret),
        fix: rule.fix,
      });
    }
  }
  return findings;
}

/** Keep one finding per location and masked text, the most severe one. */
export function dedupe(findings: readonly Finding[]): Finding[] {
  const best = new Map<string, Finding>();
  for (const finding of findings) {
    const key = `${finding.file}:${finding.line}:${finding.masked}`;
    const existing = best.get(key);
    if (existing === undefined || SEVERITY_RANK[finding.severity] > SEVERITY_RANK[existing.severity]) {
      best.set(key, finding);
    }
  }
  return [...best.values()];
}

/** Stream a file line by line, so a 2 GB log costs one line of memory. */
export async function scanFile(
  root: string,
  relPath: string,
  rules: readonly Rule[] = RULES,
): Promise<Finding[]> {
  const stream = createReadStream(path.join(root, relPath), { encoding: "utf8" });
  const lines = readline.createInterface({ input: stream, crlfDelay: Infinity });
  const findings: Finding[] = [];
  let lineNumber = 0;
  for await (const line of lines) {
    lineNumber += 1;
    findings.push(...scanLine(line, lineNumber, relPath.replaceAll("\\", "/"), rules));
  }
  return dedupe(findings);
}
