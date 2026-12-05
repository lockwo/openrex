import { test } from "node:test";
import assert from "node:assert/strict";
import { lines, newDeviceKey, parsePairingLink } from "../src/pairing.js";

test("a pairing link is read in Rex's form, with the server's tunnel address", () => {
  const link = "rex://pair?a=rxAQEg-l1UeC48Uk1vUCZyXfaRzDc__sUZ1eBbLQdQFWVu2X0CIJxtCxNLwVhVIkFnM3GWMLYbe-R2LNaJOI5C3uyimhNcAyA5KGetTAIPdTO9ipGrbgtGTnb-FijZkIy56DTS9jZ-XQQEA4UDhg&n=Jack%27s%20Studio&t=abc_-1";
  assert.deepEqual(parsePairingLink(` ${link} `), { token: "abc_-1", name: "Jack's Studio" });
  for (const bad of ["rex://pair?a=rxAQ", "rex://pair?a=https%3A%2F%2Fx&t=1", "https://x/?a=rxAQ&t=1", "rex://other?a=rxAQ&t=1", "not a link"])
    assert.throws(() => parsePairingLink(bad), /not a pairing link/);
});

test("a device key is 32 random bytes in unpadded base64url", () => {
  const key = newDeviceKey();
  assert.match(key, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(key, newDeviceKey());
});

test("streamed answers are read line by line across chunks", async () => {
  const chunks = ['{"state":"wait', 'ing","code":"012345"}\n\n', '{"state":"paired"}'];
  const body = new ReadableStream({ start(c) { for (const s of chunks) c.enqueue(new TextEncoder().encode(s)); c.close(); } });
  const got = [];
  for await (const line of lines(body)) got.push(JSON.parse(line).state);
  assert.deepEqual(got, ["waiting", "paired"]);
});
