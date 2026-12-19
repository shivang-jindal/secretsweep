import assert from "node:assert/strict";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { collectFiles, isLockfile } from "../src/walk.ts";
import { cleanup, makeTempDir } from "./helpers.ts";

async function put(root: string, rel: string, content: string | Buffer): Promise<void> {
  const target = path.join(root, rel);
  await mkdir(path.dirname(target), { recursive: true });
  await writeFile(target, content);
}

test("walk: skips .git, lockfiles and binary files", async (t) => {
  const root = await makeTempDir();
  t.after(() => cleanup(root));
  await put(root, ".git/config", "[core]\n");
  await put(root, "package-lock.json", "{}\n");
  await put(root, "image.bin", Buffer.from([0x89, 0x50, 0x00, 0x01]));
  await put(root, "app.ts", "export const x = 1;\n");
  const result = await collectFiles({ root });
  assert.deepEqual(result.files, ["app.ts"]);
  assert.equal(result.skipped, 2);
});

test("walk: respects .gitignore globs and negation", async (t) => {
  const root = await makeTempDir();
  t.after(() => cleanup(root));
  await put(root, ".gitignore", "*.log\nbuild/\n!keep.log\n");
  await put(root, "debug.log", "x\n");
  await put(root, "keep.log", "x\n");
  await put(root, "build/out.js", "x\n");
  await put(root, "src/app.ts", "x\n");
  const result = await collectFiles({ root });
  assert.deepEqual(result.files, [".gitignore", "keep.log", "src/app.ts"]);
});

test("walk: a nested .gitignore applies to its own subtree", async (t) => {
  const root = await makeTempDir();
  t.after(() => cleanup(root));
  await put(root, ".gitignore", "*.tmp\n");
  await put(root, "sub/.gitignore", "!important.tmp\n");
  await put(root, "sub/important.tmp", "x\n");
  await put(root, "sub/other.tmp", "x\n");
  await put(root, "root.tmp", "x\n");
  const result = await collectFiles({ root });
  assert.deepEqual(result.files, [".gitignore", "sub/.gitignore", "sub/important.tmp"]);
});

test("walk: an ignored directory is pruned with everything below it", async (t) => {
  const root = await makeTempDir();
  t.after(() => cleanup(root));
  await put(root, ".gitignore", "vendor/\n");
  await put(root, "vendor/lib.js", "x\n");
  await put(root, "app.js", "x\n");
  const result = await collectFiles({ root });
  assert.deepEqual(result.files, [".gitignore", "app.js"]);
});

test("walk: a missing root is reported as a warning, not a crash", async () => {
  const warnings: string[] = [];
  const result = await collectFiles({
    root: path.join(await makeTempDir(), "does-not-exist"),
    onWarning: (message) => warnings.push(message),
  });
  assert.deepEqual(result.files, []);
  assert.equal(warnings.length, 1);
});

test("walk: isLockfile recognizes common lockfiles", () => {
  assert.equal(isLockfile("package-lock.json"), true);
  assert.equal(isLockfile("yarn.lock"), true);
  assert.equal(isLockfile("uv.lock"), true);
  assert.equal(isLockfile("app.ts"), false);
});
