import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { applyBaseline, fingerprint, loadBaseline, writeBaseline } from "../src/baseline.ts";
import type { Finding } from "../src/types.ts";
import { cleanup, makeTempDir } from "./helpers.ts";

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    rule: "github-token",
    severity: "high",
    file: "src/a.ts",
    line: 3,
    column: 5,
    masked: "ghp_********abcd",
    fix: "rotate",
    ...overrides,
  };
}

test("baseline: fingerprint is rule, file and masked text, not the line number", () => {
  assert.equal(fingerprint(finding()), "github-token|src/a.ts|ghp_********abcd");
  assert.equal(fingerprint(finding({ line: 99 })), fingerprint(finding()));
  assert.notEqual(fingerprint(finding({ file: "src/b.ts" })), fingerprint(finding()));
});

test("baseline: write then load round-trips", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  const file = path.join(dir, "baseline.json");
  const written = await writeBaseline(file, [finding()]);
  assert.equal(written, 1);
  assert.deepEqual([...(await loadBaseline(file))], ["github-token|src/a.ts|ghp_********abcd"]);
  const raw = JSON.parse(await readFile(file, "utf8"));
  assert.equal(raw.version, 1);
});

test("baseline: updating merges with existing fingerprints", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  const file = path.join(dir, "baseline.json");
  await writeBaseline(file, [finding()]);
  const written = await writeBaseline(file, [finding({ rule: "aws-access-key-id" })], await loadBaseline(file));
  assert.equal(written, 2);
});

test("baseline: a missing file gives an actionable error", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  await assert.rejects(loadBaseline(path.join(dir, "nope.json")), /--update-baseline/);
});

test("baseline: corrupt JSON is reported and never overwritten", async (t) => {
  const dir = await makeTempDir();
  t.after(() => cleanup(dir));
  const file = path.join(dir, "baseline.json");
  await writeFile(file, "not json");
  await assert.rejects(loadBaseline(file), /not valid JSON/);
  assert.equal(await readFile(file, "utf8"), "not json");
});

test("baseline: applyBaseline suppresses known findings only", () => {
  const known = finding();
  const fresh = finding({ rule: "jwt", masked: "eyJ********abcd" });
  const applied = applyBaseline([known, fresh], new Set([fingerprint(known)]));
  assert.equal(applied.suppressed, 1);
  assert.deepEqual(applied.findings.map((entry) => entry.rule), ["jwt"]);
});
