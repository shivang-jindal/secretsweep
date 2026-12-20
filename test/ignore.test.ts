import assert from "node:assert/strict";
import test from "node:test";
import { applyIgnoreRules, findingIsIgnored, parseIgnoreFile } from "../src/ignore.ts";
import type { Finding } from "../src/types.ts";

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    rule: "generic-assignment",
    severity: "medium",
    file: "src/config.ts",
    line: 1,
    column: 1,
    masked: "api_********abcd",
    fix: "Rotate it.",
    ...overrides,
  };
}

function matches(pattern: string, file: string, rule = "generic-assignment"): boolean {
  const rules = parseIgnoreFile(pattern, "ignore");
  return findingIsIgnored(rules, finding({ file, rule }));
}

test("ignore: comments and blank lines are skipped", () => {
  assert.deepEqual(parseIgnoreFile("# a comment\n\n   \n", "ignore"), []);
});

test("ignore: a bare path matches at any depth", () => {
  assert.equal(matches("*.env", "config/.env"), true);
  assert.equal(matches("*.env", ".env"), true);
  assert.equal(matches("*.env", "config/.env.local"), false);
});

test("ignore: a slash anchors the pattern to the scan root", () => {
  assert.equal(matches("test/fixtures/**", "test/fixtures/a/b.png"), true);
  assert.equal(matches("test/fixtures/**", "app/test/fixtures/a.png"), false);
  assert.equal(matches("test/fixtures/**", "test/fixtures.png"), false);
});

test("ignore: a leading slash anchors a single-segment pattern", () => {
  assert.equal(matches("/package.json", "package.json"), true);
  assert.equal(matches("/package.json", "sub/package.json"), false);
});

test("ignore: ** crosses directories and ? is one character", () => {
  assert.equal(matches("**/*.pem", "keys/prod/a.pem"), true);
  assert.equal(matches("**/*.pem", "a.pem"), true);
  assert.equal(matches("key-?.txt", "nested/key-a.txt"), true);
  assert.equal(matches("key-?.txt", "nested/key-ab.txt"), false);
});

test("ignore: a directory pattern covers everything inside it", () => {
  assert.equal(matches("generated/", "generated/a/b.ts"), true);
  assert.equal(matches("vendor", "vendor/lib.js"), true);
  assert.equal(matches("vendor", "src/vendor.ts"), false);
});

test("ignore: rule tokens limit a line to one rule", () => {
  assert.equal(matches("rule:jwt", "anything.ts", "jwt"), true);
  assert.equal(matches("rule:jwt", "anything.ts", "github-token"), false);
  assert.equal(matches("rule:jwt src/**", "src/a.ts", "jwt"), true);
  assert.equal(matches("rule:jwt src/**", "lib/a.ts", "jwt"), false);
  assert.equal(matches("rule:jwt src/**", "src/a.ts", "github-token"), false);
});

test("ignore: lines are OR-ed together", () => {
  const rules = parseIgnoreFile("test/**\nrule:jwt", "ignore");
  assert.equal(findingIsIgnored(rules, finding({ file: "test/a.ts", rule: "jwt" })), true);
  assert.equal(findingIsIgnored(rules, finding({ file: "src/a.ts", rule: "jwt" })), true);
  assert.equal(findingIsIgnored(rules, finding({ file: "src/a.ts", rule: "github-token" })), false);
});

test("ignore: malformed lines name the file and line", () => {
  const cases: Array<[string, RegExp]> = [
    ["!keep-me", /ignore:1: negation \("!"\) is not supported/],
    ["rule:", /ignore:1: "rule:" needs a rule id/],
    ["rule:nope", /ignore:1: unknown rule "nope"/],
    ["rule:jwt rule:jwt", /ignore:1: only one rule: token per line/],
    ["a/** b/**", /ignore:1: only one path pattern per line/],
    ["/", /ignore:1: empty path pattern/],
  ];
  for (const [content, expected] of cases) {
    assert.throws(() => parseIgnoreFile(content, "ignore"), expected, content);
  }
});

test("ignore: reports keep the count separate from the kept findings", () => {
  const rules = parseIgnoreFile("test/**\nrule:jwt", "ignore");
  const findings = [
    finding({ file: "test/a.ts" }),
    finding({ file: "src/a.ts", rule: "jwt" }),
    finding({ file: "src/a.ts", rule: "github-token" }),
  ];
  const applied = applyIgnoreRules(findings, rules);
  assert.equal(applied.ignored, 2);
  assert.deepEqual(
    applied.findings.map((entry) => entry.rule),
    ["github-token"],
  );
});
