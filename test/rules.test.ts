import assert from "node:assert/strict";
import { readdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { RULES } from "../src/rules.ts";
import { scanFile } from "../src/scan.ts";
import type { Finding } from "../src/types.ts";
import { cleanup, makeTempDir, rulesFixtures } from "./helpers.ts";

const entries = (await readdir(rulesFixtures)).sort();
const ruleIds = [...new Set(entries.map((entry) => entry.split(".")[0] as string))].sort();

/**
 * Fixtures may contain {{zeros:N}} markers. They are expanded before scanning
 * so the committed files never hold secret-shaped literals (GitHub push
 * protection blocks those, even in a scanner's own fixtures).
 */
function expandFixture(content: string): string {
  return content.replace(/\{\{zeros:(\d+)\}\}/g, (_marker, count: string) => "0".repeat(Number(count)));
}

async function scanFixture(name: string): Promise<Finding[]> {
  const content = await readFile(path.join(rulesFixtures, name), "utf8");
  const expanded = expandFixture(content);
  if (expanded === content) return scanFile(rulesFixtures, name);
  const dir = await makeTempDir();
  try {
    await writeFile(path.join(dir, name), expanded);
    return await scanFile(dir, name);
  } finally {
    await cleanup(dir);
  }
}

test("rules: every rule has a positive and a clean fixture", () => {
  assert.deepEqual(ruleIds, RULES.map((rule) => rule.id).sort());
  for (const id of ruleIds) {
    assert.ok(entries.some((entry) => entry.startsWith(`${id}.positive.`)), `missing positive fixture for ${id}`);
    assert.ok(entries.some((entry) => entry.startsWith(`${id}.clean.`)), `missing clean fixture for ${id}`);
  }
});

for (const id of ruleIds) {
  const positive = entries.find((entry) => entry.startsWith(`${id}.positive.`)) as string;
  const clean = entries.find((entry) => entry.startsWith(`${id}.clean.`)) as string;

  test(`rules: ${id} detects its positive fixture`, async () => {
    const findings = await scanFixture(positive);
    assert.ok(
      findings.some((finding) => finding.rule === id),
      `expected ${id}, got [${findings.map((finding) => finding.rule).join(", ")}]`,
    );
  });

  test(`rules: ${id} stays quiet on its clean fixture`, async () => {
    const findings = await scanFixture(clean);
    assert.deepEqual(findings, []);
  });
}
