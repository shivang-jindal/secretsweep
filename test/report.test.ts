import assert from "node:assert/strict";
import test from "node:test";
import { formatJson, formatSarif, formatText } from "../src/report.ts";
import type { Finding, ScanResult } from "../src/types.ts";

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    rule: "github-token",
    severity: "high",
    file: "src/a.ts",
    line: 3,
    column: 5,
    masked: "ghp_********abcd",
    fix: "Revoke the token.",
    ...overrides,
  };
}

function result(findings: Finding[], overrides: Partial<ScanResult> = {}): ScanResult {
  return { findings, filesScanned: 3, filesSkipped: 1, suppressed: 0, ignored: 0, ...overrides };
}

test("report: SARIF envelope is 2.1.0 with one descriptor per used rule", () => {
  const sarif = JSON.parse(formatSarif(result([finding(), finding({ rule: "jwt", severity: "medium" })])));
  assert.equal(sarif.version, "2.1.0");
  assert.match(sarif.$schema, /sarif-2\.1\.0/);
  const run = sarif.runs[0];
  assert.equal(run.tool.driver.name, "secretsweep");
  assert.deepEqual(
    run.tool.driver.rules.map((rule: { id: string }) => rule.id),
    ["github-token", "jwt"],
  );
  assert.equal(run.results.length, 2);
  assert.equal(run.results[0].ruleId, "github-token");
  assert.equal(run.results[0].level, "error");
  assert.equal(run.results[1].level, "warning");
  const location = run.results[0].locations[0].physicalLocation;
  assert.equal(location.artifactLocation.uri, "src/a.ts");
  assert.equal(location.region.startLine, 3);
  assert.equal(location.region.startColumn, 5);
});

test("report: SARIF maps low severity to note", () => {
  const sarif = JSON.parse(formatSarif(result([finding({ severity: "low" })])));
  assert.equal(sarif.runs[0].results[0].level, "note");
});

test("report: JSON output carries findings and a severity summary", () => {
  const json = JSON.parse(formatJson(result([finding(), finding({ severity: "critical" })])));
  assert.equal(json.tool, "secretsweep");
  assert.equal(json.findings.length, 2);
  assert.equal(json.summary.findings, 2);
  assert.equal(json.summary.filesScanned, 3);
  assert.equal(json.summary.bySeverity.high, 1);
  assert.equal(json.summary.bySeverity.critical, 1);
  assert.equal(json.summary.bySeverity.low, 0);
});

test("report: text output shows location, rule, masked snippet and fix", () => {
  const text = formatText(result([finding()]));
  assert.match(text, /src\/a\.ts:3:5/);
  assert.match(text, /github-token/);
  assert.match(text, /ghp_\*+abcd/);
  assert.match(text, /fix: Revoke the token\./);
  assert.match(text, /1 finding\(s\)/);
});

test("report: text output mentions baseline suppressions and the empty case", () => {
  assert.match(formatText(result([], { suppressed: 4 })), /No findings in 3 files scanned, 4 suppressed by baseline\./);
});

test("report: ignored findings are counted apart from baseline suppressions", () => {
  const text = formatText(result([], { suppressed: 4, ignored: 2 }));
  assert.match(text, /4 suppressed by baseline, 2 ignored by ignore file\./);
  const json = JSON.parse(formatJson(result([], { suppressed: 4, ignored: 2 })));
  assert.equal(json.summary.suppressed, 4);
  assert.equal(json.summary.ignored, 2);
  const sarif = JSON.parse(formatSarif(result([], { ignored: 2 })));
  assert.equal(sarif.runs[0].properties.ignored, 2);
});
