import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { cleanup, makeTempDir, runCli } from "./helpers.ts";

const LEAKY = "GITHUB_TOKEN=ghp_000000000000000000000000000000000000\n";

test("cli: --help documents every flag and exits 0", () => {
  const result = runCli(["--help"]);
  assert.equal(result.status, 0);
  for (const flag of ["--staged", "--diff", "--json", "--sarif", "--baseline", "--update-baseline", "--min-severity"]) {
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
