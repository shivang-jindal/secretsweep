import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { parseUnifiedDiff } from "../src/diff.ts";
import { cleanup, makeTempDir, runCli, runGit } from "./helpers.ts";

const DIFF = [
  "diff --git a/src/app.ts b/src/app.ts",
  "index 1111111..2222222 100644",
  "--- a/src/app.ts",
  "+++ b/src/app.ts",
  "@@ -2 +2,2 @@",
  " const keep = 1;",
  "-const old = 2;",
  "+const added = 3;",
  "+const alsoAdded = 4;",
].join("\n");

test("diff: keeps only added lines with their new line numbers", () => {
  assert.deepEqual(parseUnifiedDiff(DIFF), [
    { file: "src/app.ts", line: 3, text: "const added = 3;" },
    { file: "src/app.ts", line: 4, text: "const alsoAdded = 4;" },
  ]);
});

test("diff: unquotes git's octal-escaped file names", () => {
  const diff = [
    "diff --git a/café.txt b/café.txt",
    "--- /dev/null",
    '+++ "b/caf\\303\\251.txt"',
    "@@ -0,0 +1 @@",
    "+hello",
  ].join("\n");
  assert.deepEqual(parseUnifiedDiff(diff), [{ file: "café.txt", line: 1, text: "hello" }]);
});

test("diff: an added line beginning with ++ is content, not a header", () => {
  const diff = [
    "diff --git a/x.txt b/x.txt",
    "--- a/x.txt",
    "+++ b/x.txt",
    "@@ -1 +1,2 @@",
    "+++counter;",
    "+normal;",
  ].join("\n");
  assert.deepEqual(
    parseUnifiedDiff(diff).map((line) => line.text),
    ["++counter;", "normal;"],
  );
});

test("diff: deleted files produce nothing", () => {
  const diff = [
    "diff --git a/gone.txt b/gone.txt",
    "deleted file mode 100644",
    "--- a/gone.txt",
    "+++ /dev/null",
    "@@ -1 +0,0 @@",
    "-secret",
  ].join("\n");
  assert.deepEqual(parseUnifiedDiff(diff), []);
});

function initRepo(dir: string): void {
  runGit(dir, "init", "-q", "-b", "main");
  runGit(dir, "config", "user.email", "test@example.com");
  runGit(dir, "config", "user.name", "Test");
  runGit(dir, "config", "core.autocrlf", "false");
}

test("diff: --staged scans only staged lines end to end", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  initRepo(dir);
  const file = path.join(dir, "app.txt");
  await writeFile(file, "clean line\n");
  runGit(dir, "add", ".");
  runGit(dir, "commit", "-q", "-m", "init");

  await writeFile(file, "clean line\nGITHUB_TOKEN=ghp_000000000000000000000000000000000000\n");
  runGit(dir, "add", "app.txt");
  const result = runCli(["--staged"], dir);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /github-token/);
  assert.match(result.stdout, /app\.txt:2/);
});

test("diff: --diff <range> scans committed changes", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  initRepo(dir);
  const file = path.join(dir, "app.txt");
  await writeFile(file, "clean line\n");
  runGit(dir, "add", ".");
  runGit(dir, "commit", "-q", "-m", "base");

  await writeFile(file, "clean line\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n");
  runGit(dir, "add", ".");
  runGit(dir, "commit", "-q", "-m", "leak");

  const result = runCli(["--diff", "HEAD~1...HEAD"], dir);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /aws-access-key-id/);
});

test("diff: an empty staged diff exits 0", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  initRepo(dir);
  await writeFile(path.join(dir, "app.txt"), "clean\n");
  runGit(dir, "add", ".");
  runGit(dir, "commit", "-q", "-m", "init");
  const result = runCli(["--staged"], dir);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /No findings/);
});

test("diff: outside a git repository the error is actionable", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  const result = runCli(["--staged"], dir);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /git diff failed/);
  assert.match(result.stderr, /git repository/);
});
