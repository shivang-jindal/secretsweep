import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import type { Finding } from "./types.ts";

export const BASELINE_VERSION = 1;

export interface BaselineFile {
  version: number;
  fingerprints: string[];
}

/**
 * A finding's identity for baseline purposes: rule, file and masked text.
 * Line numbers are deliberately excluded so moving code does not resurface an
 * accepted finding, while a changed secret still produces a new fingerprint.
 */
export function fingerprint(finding: Finding): string {
  return `${finding.rule}|${finding.file}|${finding.masked}`;
}

export async function loadBaseline(file: string): Promise<Set<string>> {
  let raw: string;
  try {
    raw = await readFile(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new Error(
        `baseline file not found: ${file}. Create it with --update-baseline or pass an existing --baseline path.`,
      );
    }
    throw new Error(`cannot read baseline file ${file}: ${(error as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`baseline file ${file} is not valid JSON. Fix it, or delete it and run --update-baseline.`);
  }
  if (typeof parsed !== "object" || parsed === null || !Array.isArray((parsed as BaselineFile).fingerprints)) {
    throw new Error(`baseline file ${file} is missing a "fingerprints" array. Delete it and run --update-baseline.`);
  }
  const version = (parsed as { version?: unknown }).version;
  if (version !== undefined && version !== BASELINE_VERSION) {
    throw new Error(
      `baseline file ${file} has unsupported version ${String(version)} (expected ${BASELINE_VERSION}). Delete it and run --update-baseline.`,
    );
  }
  return new Set((parsed as BaselineFile).fingerprints.filter((entry): entry is string => typeof entry === "string"));
}

/**
 * Merge current findings into a baseline and write it atomically. Existing
 * fingerprints are kept so accepting one new finding never un-accepts others.
 * Returns the number of fingerprints in the written file.
 */
export async function writeBaseline(
  file: string,
  findings: readonly Finding[],
  existing: ReadonlySet<string> = new Set(),
): Promise<number> {
  const fingerprints = [...new Set([...existing, ...findings.map(fingerprint)])].sort();
  const payload: BaselineFile = { version: BASELINE_VERSION, fingerprints };
  const target = path.resolve(file);
  await mkdir(path.dirname(target), { recursive: true });
  const temp = `${target}.tmp-${process.pid}`;
  await writeFile(temp, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
  await rename(temp, target);
  return fingerprints.length;
}

/** Split findings into new ones and ones the baseline already knows. */
export function applyBaseline(
  findings: readonly Finding[],
  baseline: ReadonlySet<string>,
): { findings: Finding[]; suppressed: number } {
  const kept: Finding[] = [];
  let suppressed = 0;
  for (const finding of findings) {
    if (baseline.has(fingerprint(finding))) suppressed += 1;
    else kept.push(finding);
  }
  return { findings: kept, suppressed };
}
