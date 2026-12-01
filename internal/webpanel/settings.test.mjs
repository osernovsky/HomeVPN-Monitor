import assert from "node:assert/strict";
import test from "node:test";
import { copyFrom, validHTTPS } from "./assets/settings.mjs";

test("HTTPS validation rejects credentials, fragments and non-HTTPS locations", () => {
  for (const value of ["https://example.invalid/", "https://example.invalid/path?query=escaped", "https://[::1]:444/"]) {
    assert.equal(validHTTPS(value), true);
  }
  for (const value of ["", "http://example.invalid", "https://user:pass@example.invalid/", "https://example.invalid/#",
    "https://example.invalid/with spaces", "https:/example.invalid/", "javascript:alert(1)"]) {
    assert.equal(validHTTPS(value), false);
  }
});

test("ClipboardItem is written synchronously with a promise for the original URI", async () => {
  const uri = "vless://synthetic@node.example.invalid:443?path=%2Fa#Example";
  class ClipboardItem {
    constructor(formats) { this.formats = formats; }
  }
  let fetchStarted = false, writeStarted = false;
  const done = copyFrom(async () => {
    fetchStarted = true;
    return uri;
  }, {
    async write([item]) {
      assert.equal(fetchStarted, false);
      writeStarted = true;
      assert.equal(await (await item.formats["text/plain"]).text(), uri);
    },
  }, ClipboardItem);
  assert.equal(writeStarted, true);
  assert.equal(await done, null);
});

test("clipboard unavailable or denied returns only the original URI for manual copy", async () => {
  const uri = "vless://synthetic@node.example.invalid:443?order=1&order=2";
  assert.equal(await copyFrom(() => uri, undefined), uri);
  assert.equal(await copyFrom(() => uri, { writeText: async () => { throw new Error("denied"); } }), uri);
  assert.equal(await copyFrom(() => uri, { write: async () => { throw new Error("denied"); } }, class {}), uri);
  const fetched = new Error("node_not_found");
  await assert.rejects(copyFrom(() => { throw fetched; }, undefined), fetched);
});
