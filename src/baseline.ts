import { existsSync } from "node:fs";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import type { Finding } from "./types.ts";
import { decryptBytes, encryptBytes, isEncrypted } from "./crypto.ts";
import { passphraseConfigured, requirePassphrase } from "./passphrase.ts";

export const BASELINE_VERSION = 1;

export interface BaselineFile {
  version: number;
  fingerprints: string[];
}

/** What a conversion did to a baseline file. */
export type Conversion = "converted" | "already";

/**
 * A finding's identity for baseline purposes: rule, file and masked text.
 * Line numbers are deliberately excluded so moving code does not resurface an
 * accepted finding, while a changed secret still produces a new fingerprint.
 */
export function fingerprint(finding: Finding): string {
  return `${finding.rule}|${finding.file}|${finding.masked}`;
}

export async function loadBaseline(file: string): Promise<Set<string>> {
  let data: Buffer;
  try {
    data = await readFile(file);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new Error(
        `baseline file not found: ${file}. Create it with --update-baseline or pass an existing --baseline path.`,
      );
    }
    throw new Error(`cannot read baseline file ${file}: ${(error as Error).message}`);
  }
  const raw = decodeBaseline(data, file);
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
 * Read a baseline file's JSON text, decrypting it when it is encrypted.
 * Fails closed: an encrypted baseline without a passphrase is an error, and
 * so is a plaintext baseline while a passphrase is configured.
 */
function decodeBaseline(data: Buffer, file: string): string {
  if (!isEncrypted(data)) {
    if (passphraseConfigured()) {
      throw new Error(
        `baseline file ${file} is not encrypted but NEX_SECRETSWEEP_PASSPHRASE is set. Run "secretsweep encrypt --baseline ${file}" first, or unset it.`,
      );
    }
    return data.toString("utf8");
  }
  try {
    return decryptBytes(data, requirePassphrase()).toString("utf8");
  } catch (error) {
    throw new Error(`baseline file ${file}: ${(error as Error).message}`);
  }
}

/** Encode baseline JSON, encrypting it when a passphrase is configured. */
function encodeBaseline(text: string): Buffer {
  if (!passphraseConfigured()) return Buffer.from(text, "utf8");
  return encryptBytes(Buffer.from(text, "utf8"), requirePassphrase());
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
  await writeFile(temp, encodeBaseline(`${JSON.stringify(payload, null, 2)}\n`));
  await rename(temp, target);
  return fingerprints.length;
}

/**
 * Convert a baseline file to or from encrypted form, keeping the original
 * as <file>.bak. Never overwrites an existing backup - it is never deleted.
 */
export async function convertBaseline(
  file: string,
  direction: "encrypt" | "decrypt",
  passphrase: string,
): Promise<Conversion> {
  const target = path.resolve(file);
  let data: Buffer;
  try {
    data = await readFile(target);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new Error(`baseline file not found: ${target}. Create it with --update-baseline first.`);
    }
    throw new Error(`cannot read baseline file ${target}: ${(error as Error).message}`);
  }
  const encrypted = isEncrypted(data);
  if ((direction === "encrypt") === encrypted) return "already";

  let contents: Buffer;
  if (direction === "encrypt") {
    contents = encryptBytes(data, passphrase);
  } else {
    try {
      contents = decryptBytes(data, passphrase);
    } catch (error) {
      throw new Error(`${target}: ${(error as Error).message}`);
    }
  }

  const backup = `${target}.bak`;
  if (existsSync(backup)) {
    throw new Error(`backup already exists: ${backup}. Move it away first - it is never deleted automatically.`);
  }
  await rename(target, backup);
  try {
    await writeFile(target, contents, { mode: 0o600 });
  } catch (error) {
    // Put the original back rather than leaving it only in the .bak.
    await rename(backup, target);
    throw error;
  }
  return "converted";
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
