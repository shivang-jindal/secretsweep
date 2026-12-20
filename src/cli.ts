#!/usr/bin/env node
import { stat } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HELP_TEXT, parseArgs, UsageError } from "./args.ts";
import { applyBaseline, convertBaseline, loadBaseline, writeBaseline } from "./baseline.ts";
import { gitDiff, parseUnifiedDiff } from "./diff.ts";
import { applyIgnoreRules, loadIgnoreFile } from "./ignore.ts";
import { confirm, requirePassphrase } from "./passphrase.ts";
import { formatJson, formatSarif, formatText } from "./report.ts";
import { RULES } from "./rules.ts";
import { dedupe, scanFile, scanLine } from "./scan.ts";
import { SEVERITY_RANK, type Finding, type ScanResult } from "./types.ts";
import { collectFiles } from "./walk.ts";
import { VERSION } from "./version.ts";

const DEFAULT_BASELINE = ".secretsweep-baseline.json";
const DEFAULT_IGNORE = ".secretsweepignore";

async function pathExists(target: string): Promise<boolean> {
  try {
    await stat(target);
    return true;
  } catch {
    return false;
  }
}

function readDiff(root: string, args: string[]): string {
  try {
    return gitDiff(root, args);
  } catch (error) {
    const stderr = (error as { stderr?: Buffer | string }).stderr;
    const detail = typeof stderr === "string" ? stderr.trim() : stderr?.toString().trim();
    throw new Error(
      `git diff failed${detail ? `: ${detail}` : `: ${(error as Error).message}`}. Run inside a git repository and check the range.`,
    );
  }
}

/**
 * `secretsweep encrypt|decrypt [--baseline <file>] [--yes]`: convert the
 * baseline file, keeping the original as <file>.bak.
 */
async function convertCommand(direction: "encrypt" | "decrypt", args: readonly string[]): Promise<number> {
  let baseline = DEFAULT_BASELINE;
  let yes = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] as string;
    if (arg === "--yes" || arg === "-y") {
      yes = true;
    } else if (arg === "--baseline") {
      const value = args[i + 1];
      if (value === undefined || value.startsWith("-")) throw new UsageError("--baseline requires a value");
      baseline = value;
      i += 1;
    } else if (arg.startsWith("--baseline=")) {
      baseline = arg.slice("--baseline=".length);
      if (baseline === "") throw new UsageError("--baseline requires a value");
    } else if (arg === "-h" || arg === "--help") {
      process.stdout.write(HELP_TEXT);
      return 0;
    } else {
      throw new UsageError(`unknown option for ${direction}: ${arg}`);
    }
  }

  const file = path.resolve(baseline);
  // Resolve the passphrase first: no point asking for confirmation without a key.
  const passphrase = requirePassphrase();
  const verb = direction === "encrypt" ? "Encrypt" : "Decrypt";
  if (!yes && !(process.stdin.isTTY && confirm(`${verb} ${file}? The original is kept as ${file}.bak. [y/N] `))) {
    throw new UsageError("aborted, nothing changed (pass --yes to convert without confirmation)");
  }
  const result = await convertBaseline(file, direction, passphrase);
  if (result === "already") {
    process.stdout.write(direction === "encrypt" ? `already encrypted: ${file}\n` : `already plain JSON: ${file}\n`);
  } else {
    process.stdout.write(
      `${direction === "encrypt" ? "encrypted" : "decrypted"} ${file} (original kept as ${file}.bak)\n`,
    );
  }
  return 0;
}

export async function main(argv: readonly string[] = process.argv): Promise<number> {
  try {
    const [maybeCommand, ...commandArgs] = argv.slice(2);
    if (maybeCommand === "encrypt" || maybeCommand === "decrypt") {
      return await convertCommand(maybeCommand, commandArgs);
    }
    const options = parseArgs(argv.slice(2));
    if (options.help) {
      process.stdout.write(HELP_TEXT);
      return 0;
    }
    if (options.version) {
      process.stdout.write(`secretsweep ${VERSION}\n`);
      return 0;
    }

    const knownRules = new Set(RULES.map((rule) => rule.id));
    for (const id of options.excludeRules) {
      if (!knownRules.has(id)) {
        throw new UsageError(`unknown rule "${id}" (expected one of ${[...knownRules].join(", ")})`);
      }
    }
    const excludedRules = new Set(options.excludeRules);

    const root = path.resolve(options.path);
    let findings: Finding[] = [];
    let filesScanned = 0;
    let filesSkipped = 0;

    if (options.staged || options.diff !== undefined) {
      const diff = readDiff(root, options.staged ? ["--cached"] : [options.diff as string]);
      const added = parseUnifiedDiff(diff);
      filesScanned = new Set(added.map((line) => line.file)).size;
      findings = dedupe(added.flatMap((line) => scanLine(line.text, line.line, line.file)));
    } else {
      let info;
      try {
        info = await stat(root);
      } catch {
        throw new UsageError(`path not found: ${options.path}`);
      }
      const scanRoot = info.isDirectory() ? root : path.dirname(root);
      const single = info.isDirectory() ? undefined : path.basename(root);
      const collected =
        single === undefined
          ? await collectFiles({
              root: scanRoot,
              onWarning: (message) => process.stderr.write(`secretsweep: warning: ${message}\n`),
            })
          : { files: [single], skipped: 0 };
      filesScanned = collected.files.length;
      filesSkipped = collected.skipped;
      for (const file of collected.files) {
        try {
          findings.push(...(await scanFile(scanRoot, file)));
        } catch (error) {
          process.stderr.write(`secretsweep: warning: cannot scan ${file}: ${(error as Error).message}\n`);
        }
      }
      findings = dedupe(findings);
    }

    if (excludedRules.size > 0) {
      findings = findings.filter((finding) => !excludedRules.has(finding.rule));
    }

    // The ignore file hides findings without accepting them: they never reach
    // the baseline and are counted separately from baseline suppressions.
    let ignored = 0;
    const ignorePath = options.ignoreFile ?? path.join(root, DEFAULT_IGNORE);
    if (options.ignoreFile !== undefined || (await pathExists(ignorePath))) {
      const applied = applyIgnoreRules(findings, await loadIgnoreFile(ignorePath));
      findings = applied.findings;
      ignored = applied.ignored;
    }

    let suppressed = 0;
    // An explicit --baseline always wins. Otherwise .secretsweep-baseline.json
    // lives in the scanned root, is read when present and is written by
    // --update-baseline, so accepting findings once keeps them accepted.
    const baselinePath = options.baseline ?? path.join(root, DEFAULT_BASELINE);
    if (options.updateBaseline) {
      const existing = (await pathExists(baselinePath)) ? await loadBaseline(baselinePath) : new Set<string>();
      const written = await writeBaseline(baselinePath, findings, existing);
      const ignoredNote = ignored > 0 ? `, ${ignored} ignored finding(s) left out` : "";
      process.stderr.write(
        `secretsweep: baseline written to ${baselinePath} (${written} fingerprint(s)${ignoredNote}).\n`,
      );
      return 0;
    }
    if (options.baseline !== undefined || (await pathExists(baselinePath))) {
      const applied = applyBaseline(findings, await loadBaseline(baselinePath));
      findings = applied.findings;
      suppressed = applied.suppressed;
    }

    const minimum = SEVERITY_RANK[options.minSeverity];
    const visible = findings.filter((finding) => SEVERITY_RANK[finding.severity] >= minimum);
    const result: ScanResult = { findings: visible, filesScanned, filesSkipped, suppressed, ignored };
    const output = options.sarif ? formatSarif(result) : options.json ? formatJson(result) : formatText(result);
    process.stdout.write(`${output}\n`);

    const failing = visible.some((finding) => SEVERITY_RANK[finding.severity] >= SEVERITY_RANK.high);
    return failing ? 1 : 0;
  } catch (error) {
    if (error instanceof UsageError) {
      process.stderr.write(`secretsweep: ${error.message}\n\n`);
      process.stderr.write(HELP_TEXT);
      return 2;
    }
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`secretsweep: ${message}\n`);
    return 2;
  }
}

const entry = process.argv[1] ? path.resolve(process.argv[1]) : "";
const self = path.resolve(fileURLToPath(import.meta.url));
const isWindows = process.platform === "win32";
const isEntry =
  entry !== "" && (isWindows ? entry.toLowerCase() === self.toLowerCase() : entry === self);

if (isEntry) {
  process.exitCode = await main();
}
