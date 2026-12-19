import assert from "node:assert/strict";
import test from "node:test";
import { shannonEntropy } from "../src/entropy.ts";

test("entropy: empty string has zero entropy", () => {
  assert.equal(shannonEntropy(""), 0);
});

test("entropy: a repeated character has zero entropy", () => {
  assert.equal(shannonEntropy("aaaaaaaa"), 0);
});

test("entropy: two equally likely characters give one bit", () => {
  assert.equal(shannonEntropy("abababab"), 1);
});

test("entropy: a four-symbol alphabet gives two bits", () => {
  assert.equal(shannonEntropy("abcd"), 2);
});

test("entropy: random-looking values score above four bits", () => {
  assert.ok(shannonEntropy("v9Kq2mZx7Lp4Rt8WnQ1") > 4);
  assert.ok(shannonEntropy("correcthorsebatterystaple") < 4);
});

test("entropy: unicode is counted per code point", () => {
  assert.equal(shannonEntropy("éé"), 0);
  assert.equal(shannonEntropy("éa"), 1);
});
