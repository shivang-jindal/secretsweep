import assert from "node:assert/strict";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { cleanup, makeTempDir, runCli } from "./helpers.ts";

const LEAKY = "GITHUB_TOKEN=ghp_000000000000000000000000000000000000\n";

test("cli: --help documents every flag and exits 0", () => {
  const result = runCli(["--help"]);
  assert.equal(result.status, 0);
  for (const flag of ["--staged", "--diff", "--json", "--sarif", "--baseline", "--update-baseline", "--ignore-file", "--min-severity", "--exclude-rule"]) {
    assert.match(result.stdout, new RegExp(flag));
  }
});

test("cli: --version prints the package version", () => {
  const result = runCli(["--version"]);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /^secretsweep \d+\.\d+\.\d+\n$/);
});

test("cli: unknown option is a usage error", () => {
  const result = runCli(["--nope"]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /unknown option: --nope/);
});

test("cli: conflicting output formats are rejected", () => {
  const result = runCli(["--json", "--sarif"]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /cannot be combined/);
});

test("cli: an option value cannot swallow the next option", () => {
  const result = runCli(["--diff", "--stat"]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /--diff requires a value/);
});

test("cli: the default baseline lives in the scanned root", async (t) => {
  const parent = await makeTempDir();
  t.after(() => cleanup(parent));
  const project = path.join(parent, "project");
  await mkdir(project);
  await writeFile(path.join(project, "config.txt"), LEAKY);

  const update = runCli([project, "--update-baseline"], parent);
  assert.equal(update.status, 0, update.stderr);
  const baseline = await readFile(path.join(project, ".secretsweep-baseline.json"), "utf8");
  assert.match(baseline, /github-token/);
  await assert.rejects(readFile(path.join(parent, ".secretsweep-baseline.json"), "utf8"));
});

test("cli: a missing path is a usage error", () => {
  const result = runCli(["does-not-exist-anywhere"]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /path not found/);
});

test("cli: a leaked secret exits 1 and is never printed in full", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  await writeFile(path.join(dir, "config.txt"), LEAKY);
  const result = runCli(["."], dir);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /github-token/);
  assert.ok(!result.stdout.includes("ghp_000000000000000000000000000000000000"), "full token must never be printed");
});

test("cli: a clean directory exits 0", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  await writeFile(path.join(dir, "app.ts"), "export const answer = 42;\n");
  const result = runCli(["."], dir);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /No findings/);
});

test("cli: --json emits one parseable report", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  await writeFile(path.join(dir, "config.txt"), LEAKY);
  const result = runCli([".", "--json"], dir);
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout);
  assert.equal(report.tool, "secretsweep");
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].rule, "github-token");
});

test("cli: --sarif emits a valid SARIF run", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  await writeFile(path.join(dir, "config.txt"), LEAKY);
  const result = runCli([".", "--sarif"], dir);
  assert.equal(result.status, 1);
  const sarif = JSON.parse(result.stdout);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results[0].ruleId, "github-token");
});

test("cli: --update-baseline then a plain rescan exits 0", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  await writeFile(path.join(dir, "config.txt"), LEAKY);
  const update = runCli([".", "--update-baseline"], dir);
  assert.equal(update.status, 0);
  const rescan = runCli(["."], dir);
  assert.equal(rescan.status, 0);
  assert.match(rescan.stdout, /suppressed by baseline/);
});

test("cli: --exclude-rule removes a rule from the report and exit code", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  await writeFile(path.join(dir, "config.txt"), LEAKY);

  const excluded = runCli([".", "--json", "--exclude-rule", "github-token"], dir);
  assert.equal(excluded.status, 0);
  const report = JSON.parse(excluded.stdout);
  assert.deepEqual(report.findings, []);

  const invalid = runCli([".", "--exclude-rule", "not-a-rule"], dir);
  assert.equal(invalid.status, 2);
  assert.match(invalid.stderr, /unknown rule/);
});

test("cli: --min-severity filters the report", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  await writeFile(path.join(dir, "app.ts"), 'const apiKey = "v9Kq2mZx7Lp4Rt8Wn";\n');
  const all = runCli(["."], dir);
  assert.equal(all.status, 0);
  assert.match(all.stdout, /generic-assignment/);
  const high = runCli([".", "--min-severity", "high"], dir);
  assert.match(high.stdout, /No findings/);
  const invalid = runCli([".", "--min-severity", "urgent"], dir);
  assert.equal(invalid.status, 2);
  assert.match(invalid.stderr, /invalid --min-severity/);
});

test("cli: --ignore-file hides findings and counts them apart from baseline", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  await writeFile(path.join(dir, "config.txt"), LEAKY);
  await writeFile(path.join(dir, "fixture.txt"), LEAKY);
  await writeFile(path.join(dir, "ignore.txt"), "fixture.txt\n");

  const partial = runCli([".", "--json", "--ignore-file", "ignore.txt"], dir);
  assert.equal(partial.status, 1);
  const partialReport = JSON.parse(partial.stdout);
  assert.equal(partialReport.findings.length, 1);
  assert.equal(partialReport.summary.ignored, 1);
  assert.equal(partialReport.summary.suppressed, 0);

  await writeFile(path.join(dir, "ignore.txt"), "**/*.txt\n");
  const all = runCli([".", "--json", "--ignore-file=ignore.txt"], dir);
  assert.equal(all.status, 0, all.stderr);
  const allReport = JSON.parse(all.stdout);
  assert.deepEqual(allReport.findings, []);
  assert.equal(allReport.summary.ignored, 2);
});

test("cli: .secretsweepignore in the scanned root is applied automatically", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  await writeFile(path.join(dir, "config.txt"), LEAKY);
  await writeFile(path.join(dir, ".secretsweepignore"), "config.txt\n");
  const result = runCli(["."], dir);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /1 ignored by ignore file/);
});

test("cli: ignored findings stay out of the baseline and are reported apart", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  await writeFile(path.join(dir, "config.txt"), LEAKY);
  await writeFile(path.join(dir, "fixture.txt"), LEAKY);
  await writeFile(path.join(dir, ".secretsweepignore"), "fixture.txt\n");

  const update = runCli([".", "--update-baseline"], dir);
  assert.equal(update.status, 0, update.stderr);
  assert.match(update.stderr, /1 ignored finding\(s\) left out/);
  const baseline = JSON.parse(await readFile(path.join(dir, ".secretsweep-baseline.json"), "utf8"));
  assert.equal(baseline.fingerprints.length, 1);

  const rescan = runCli(["."], dir);
  assert.equal(rescan.status, 0, rescan.stderr);
  assert.match(rescan.stdout, /1 suppressed by baseline, 1 ignored by ignore file/);
});

test("cli: a bad ignore file is a usage error", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  await writeFile(path.join(dir, "config.txt"), LEAKY);
  await writeFile(path.join(dir, "ignore.txt"), "rule:not-a-rule\n");

  const invalid = runCli([".", "--ignore-file", "ignore.txt"], dir);
  assert.equal(invalid.status, 2);
  assert.match(invalid.stderr, /unknown rule "not-a-rule"/);

  const missing = runCli([".", "--ignore-file", "missing.txt"], dir);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /ignore file not found/);
});
