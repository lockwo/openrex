import test from "node:test";
import assert from "node:assert/strict";
import { classifyLink, isLoopbackHost, viewType } from "../src/links.js";

test("loopback hosts are the ones Rex forwards", () => {
  for (const h of ["localhost", "LOCALHOST.", "app.localhost", "127.0.0.1", "127.8.9.10", "[::1]", "0.0.0.0", "[::]", "[::ffff:7f00:1]", "[::ffff:0:0]"])
    assert.equal(isLoopbackHost(h), true, h);
  for (const h of ["example.com", "localhost.example.com", "10.0.0.1", "[::2]", "[::ffff:a00:1]", "128.0.0.1"])
    assert.equal(isLoopbackHost(h), false, h);
});

test("links are sorted as Rex's apps open them", () => {
  assert.deepEqual(classifyLink("http://localhost:5173/x?q=1"), {kind:"local", url:"http://localhost:5173/x?q=1"});
  assert.equal(classifyLink("http://[::ffff:127.0.0.1]:8080/").kind, "local");
  assert.equal(classifyLink("https://example.com/").kind, "web");
  assert.equal(classifyLink("mailto:a@b").kind, "web");
  assert.deepEqual(classifyLink("vscode://file/x"), {kind:"app", url:"vscode://file/x", scheme:"vscode"});
  assert.equal(classifyLink("javascript:alert(1)").kind, "unsafe");
  assert.match(classifyLink("example.com").message, /^example\.com isn't a URL OpenRex can open/);
});

test("a file link needs a full path after three slashes", () => {
  assert.deepEqual(classifyLink("file:///tmp/a%20b.txt"), {kind:"file", path:"/tmp/a b.txt"});
  assert.deepEqual(classifyLink("file://localhost/tmp/x"), {kind:"file", path:"/tmp/x"});
  assert.deepEqual(classifyLink("file:///C:/x"), {kind:"file", path:"/C:/x"});
  assert.match(classifyLink("file://server/x").message, /Write the full path after three slashes/);
  assert.match(classifyLink("file:/x").message, /Write the full path after three slashes/);
  assert.equal(classifyLink("file:///").message, "The file link's path is empty or has hidden characters.");
  assert.equal(classifyLink("file:///a%0Ab").message, "The file link's path is empty or has hidden characters.");
});

test("only files that run nothing open in a page", () => {
  assert.equal(viewType("report.TXT"), "text/plain");
  assert.equal(viewType("page.html"), "");
  assert.equal(viewType("image.svg"), "");
  assert.equal(viewType("noext"), "");
});
