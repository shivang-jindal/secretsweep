import assert from "node:assert/strict";
import test from "node:test";
import { maskSecret } from "../src/mask.ts";

test("mask: keeps four characters on each side of long secrets", () => {
  assert.equal(maskSecret("AKIAIOSFODNN7EXAMPLE"), "AKIA********MPLE");
});

test("mask: never contains the middle of the secret", () => {
  const secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
  const masked = maskSecret(secret);
  assert.ok(!masked.includes("XUtnFEMI"));
  assert.ok(masked.startsWith("wJal"));
  assert.ok(masked.endsWith("EKEY"));
});

test("mask: short values are fully hidden", () => {
  assert.equal(maskSecret("abc"), "********");
  assert.equal(maskSecret("12345678"), "********");
});

test("mask: the mask width does not reveal the secret length", () => {
  const short = maskSecret("abcdefghijklmnop");
  const long = maskSecret("abcdefghijklmnopqrstuvwxyz012345");
  assert.equal(short.length, long.length);
  assert.equal(short, "abcd********mnop");
});
