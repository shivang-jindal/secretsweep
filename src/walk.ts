import { open, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { isIgnored, parseGitignore, type IgnorePattern } from "./gitignore.ts";

/** Version control internals are never scanned, ignored or not. */
const SKIP_DIRECTORIES = new Set([".git", ".hg", ".svn"]);

/** Lockfiles are generated, huge, and full of hashes that trip entropy rules. */
const LOCKFILES = new Set([
  "package-lock.json",
  "npm-shrinkwrap.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "bun.lockb",
  "Cargo.lock",
  "poetry.lock",
  "Pipfile.lock",
  "uv.lock",
  "Gemfile.lock",
  "composer.lock",
  "go.sum",
  "mix.lock",
  "pubspec.lock",
  "Podfile.lock",
  "packages.lock.json",
]);

export function isLockfile(name: string): boolean {
  return LOCKFILES.has(name) || name.endsWith(".lock");
}

/** A file is treated as binary when its first 4 KiB contain a NUL byte. */
export async function isBinaryFile(absPath: string): Promise<boolean> {
  const handle = await open(absPath, "r");
  try {
    const buffer = Buffer.alloc(4096);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    for (let index = 0; index < bytesRead; index += 1) {
      if (buffer[index] === 0) return true;
    }
    return false;
  } finally {
    await handle.close();
  }
}

export interface WalkOptions {
  /** Directory to walk. */
  root: string;
  onWarning?: (message: string) => void;
}

export interface WalkResult {
  /** Relative paths with forward slashes, sorted. */
  files: string[];
  /** Files deliberately not scanned: lockfiles, binaries, ignored entries. */
  skipped: number;
}

/**
 * Collect every scannable text file under `root`. Directories matched by
 * .gitignore are pruned entirely (git cannot re-include a file below an
 * excluded directory either), symlinks are skipped to avoid cycles.
 */
export async function collectFiles(options: WalkOptions): Promise<WalkResult> {
  const files: string[] = [];
  let skipped = 0;

  async function walk(relDir: string, inherited: readonly IgnorePattern[]): Promise<void> {
    const absDir = relDir === "" ? options.root : path.join(options.root, relDir);
    let rules = inherited;
    try {
      const content = await readFile(path.join(absDir, ".gitignore"), "utf8");
      rules = [...inherited, ...parseGitignore(content, relDir)];
    } catch {
      // No .gitignore here: inherit the parent's rules.
    }

    let entries;
    try {
      entries = await readdir(absDir, { withFileTypes: true });
    } catch (error) {
      options.onWarning?.(`cannot read directory ${relDir === "" ? "." : relDir}: ${(error as Error).message}`);
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const rel = relDir === "" ? entry.name : `${relDir}/${entry.name}`;
      if (entry.isDirectory()) {
        if (SKIP_DIRECTORIES.has(entry.name)) continue;
        if (isIgnored(rules, rel, true)) continue;
        await walk(rel, rules);
        continue;
      }
      if (!entry.isFile()) {
        skipped += 1; // symlinks, sockets, devices
        continue;
      }
      if (isLockfile(entry.name)) {
        skipped += 1;
        continue;
      }
      if (isIgnored(rules, rel, false)) continue;
      let binary = false;
      try {
        binary = await isBinaryFile(path.join(absDir, entry.name));
      } catch (error) {
        options.onWarning?.(`cannot read ${rel}: ${(error as Error).message}`);
        skipped += 1;
        continue;
      }
      if (binary) {
        skipped += 1;
        continue;
      }
      files.push(rel);
    }
  }

  await walk("", []);
  return { files: files.sort(), skipped };
}
