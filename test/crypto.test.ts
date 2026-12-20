import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { convertBaseline, loadBaseline, writeBaseline } from "../src/baseline.ts";
import { main } from "../src/cli.ts";
import { decryptText, encryptText, isEncrypted } from "../src/crypto.ts";
import { PASSPHRASE_ENV } from "../src/passphrase.ts";
import { cleanup, makeTempDir } from "./helpers.ts";
import type { Finding } from "../src/types.ts";

const PASSPHRASE = "correct horse battery staple";

function finding(): Finding {
  return {
    rule: "github-token",
    severity: "high",
    file: "src/a.ts",
    line: 3,
    column: 5,
    masked: "ghp_********abcd",
    fix: "rotate",
  };
}

function withPassphrase(value: string | undefined): () => void {
  const saved = process.env[PASSPHRASE_ENV];
  if (value === undefined) delete process.env[PASSPHRASE_ENV];
  else process.env[PASSPHRASE_ENV] = value;
  return () => {
    if (saved === undefined) delete process.env[PASSPHRASE_ENV];
    else process.env[PASSPHRASE_ENV] = saved;
  };
}

test("crypto: encrypt then decrypt round-trips", () => {
  const data = encryptText('{"version":1}', PASSPHRASE);
  assert.equal(isEncrypted(data), true);
  assert.equal(decryptText(data, PASSPHRASE), '{"version":1}');
});

test("crypto: a wrong passphrase fails closed", () => {
  assert.throws(() => decryptText(encryptText("secret", PASSPHRASE), "wrong"), /decryption failed: wrong passphrase/);
});

test("crypto: tampered ciphertext fails authentication", () => {
  const tampered = Buffer.from(encryptText("secret", PASSPHRASE));
  const last = tampered.length - 1;
  tampered.writeUInt8(tampered.readUInt8(last) ^ 0xff, last);
  assert.throws(() => decryptText(tampered, PASSPHRASE), /decryption failed/);
});

test("baseline: without a passphrase the file stays plain JSON", async (t) => {
  const restore = withPassphrase(undefined);
  const dir = await makeTempDir();
  t.after(() => {
    restore();
    return cleanup(dir);
  });
  const file = path.join(dir, "baseline.json");
  await writeBaseline(file, [finding()]);
  const raw = await readFile(file, "utf8");
  assert.match(raw, /^\{\n  "version": 1/);
  assert.equal((await loadBaseline(file)).size, 1);
});

test("baseline: with a passphrase reads and writes are encrypted", async (t) => {
  const restore = withPassphrase(PASSPHRASE);
  const dir = await makeTempDir();
  t.after(() => {
    restore();
    return cleanup(dir);
  });
  const file = path.join(dir, "baseline.json");
  await writeBaseline(file, [finding()]);
  const data = await readFile(file);
  assert.equal(isEncrypted(data), true);
  assert.ok(!data.toString("utf8").includes("github-token"));
  assert.deepEqual([...(await loadBaseline(file))], ["github-token|src/a.ts|ghp_********abcd"]);
});

test("baseline: an encrypted file without a passphrase is an error", async (t) => {
  const restore = withPassphrase(PASSPHRASE);
  const dir = await makeTempDir();
  const file = path.join(dir, "baseline.json");
  await writeBaseline(file, [finding()]);
  restore();
  t.after(() => cleanup(dir));
  await assert.rejects(loadBaseline(file), /no passphrase: set NEX_SECRETSWEEP_PASSPHRASE/);
});

test("baseline: a plaintext file is refused while a passphrase is set", async (t) => {
  const restore = withPassphrase(undefined);
  const dir = await makeTempDir();
  const file = path.join(dir, "baseline.json");
  await writeBaseline(file, [finding()]);
  restore();
  const restoreSet = withPassphrase(PASSPHRASE);
  t.after(() => {
    restoreSet();
    return cleanup(dir);
  });
  await assert.rejects(loadBaseline(file), /is not encrypted but NEX_SECRETSWEEP_PASSPHRASE is set/);
});

test("baseline: a wrong passphrase never falls back to plaintext", async (t) => {
  const restore = withPassphrase(PASSPHRASE);
  const dir = await makeTempDir();
  const file = path.join(dir, "baseline.json");
  await writeBaseline(file, [finding()]);
  restore();
  const restoreWrong = withPassphrase("wrong");
  t.after(() => {
    restoreWrong();
    return cleanup(dir);
  });
  await assert.rejects(loadBaseline(file), /decryption failed/);
});

test("baseline: convert encrypts and decrypts, keeping .bak originals", async (t) => {
  const restore = withPassphrase(undefined);
  const dir = await makeTempDir();
  t.after(() => {
    restore();
    return cleanup(dir);
  });
  const file = path.join(dir, "baseline.json");
  await writeBaseline(file, [finding()]);

  assert.equal(await convertBaseline(file, "encrypt", PASSPHRASE), "converted");
  assert.equal(isEncrypted(await readFile(file)), true);
  assert.match(await readFile(`${file}.bak`, "utf8"), /github-token/);
  assert.equal(await convertBaseline(file, "encrypt", PASSPHRASE), "already");

  await rm(`${file}.bak`);
  assert.equal(await convertBaseline(file, "decrypt", PASSPHRASE), "converted");
  assert.match(await readFile(file, "utf8"), /github-token/);
  assert.equal(isEncrypted(await readFile(`${file}.bak`)), true);
});

test("baseline: convert refuses to overwrite an existing .bak", async (t) => {
  const restore = withPassphrase(undefined);
  const dir = await makeTempDir();
  t.after(() => {
    restore();
    return cleanup(dir);
  });
  const file = path.join(dir, "baseline.json");
  await writeBaseline(file, [finding()]);
  await writeFile(`${file}.bak`, "keep me");
  await assert.rejects(convertBaseline(file, "encrypt", PASSPHRASE), /backup already exists/);
  assert.equal(await readFile(`${file}.bak`, "utf8"), "keep me");
});

test("cli: encrypt --yes converts the baseline and decrypt --yes restores it", async (t) => {
  const restore = withPassphrase(undefined);
  const dir = await makeTempDir();
  const file = path.join(dir, "baseline.json");
  await writeBaseline(file, [finding()]);
  const restoreSet = withPassphrase(PASSPHRASE);
  t.after(() => {
    restoreSet();
    restore();
    return cleanup(dir);
  });

  assert.equal(await main(["node", "secretsweep", "encrypt", "--baseline", file, "--yes"]), 0);
  assert.equal(isEncrypted(await readFile(file)), true);
  assert.equal(existsSync(`${file}.bak`), true);

  await rm(`${file}.bak`);
  assert.equal(await main(["node", "secretsweep", "decrypt", "--baseline", file, "--yes"]), 0);
  assert.match(await readFile(file, "utf8"), /github-token/);
});
