import assert from "node:assert/strict";
import test from "node:test";
import { fragmentCredential, selection, paneTree, encodeBytes, outputChunk, launchOptions } from "../src/model.js";
import { inputQueue } from "../src/input.js";

test("fragment tokens preserve encoded reserved characters and an empty token overrides storage", () => {
  assert.equal(fragmentCredential("#token=a%2Bb%2Fc%3D%23x"), "a+b/c=#x");
  assert.equal(fragmentCredential("#token="), "");
  assert.equal(fragmentCredential("#unrelated"), null);
});

test("a closed pane falls back inside the selected window, not to the first session", () => {
  const state = [
    { session_id:"one",windows:[] },
    { session_id:"two",windows:[{window_id:"w1",blocks:[]},{window_id:"w2",blocks:[{block_id:"b2"}]}] }
  ];
  assert.deepEqual(selection(state,{session_id:"two",window_id:"w2",block_id:"gone"}), {
    session_id:"two",window_id:"w2",block_id:"b2"
  });
  assert.deepEqual(selection([]), {session_id:null,window_id:null,block_id:null});
});

test("mixed split directions preserve server order", () => {
  assert.deepEqual(paneTree([
    {block_id:"editor"}, {block_id:"shell",direction:"right"}, {block_id:"logs",direction:"below"}
  ]), {
    direction:"right",first:{block_id:"editor"},
    second:{direction:"below",first:{block_id:"shell"},second:{block_id:"logs"}}
  });
});

test("replay decodes binary output and detects an expired history interval", () => {
  const bytes = Uint8Array.of(0,27,128,255);
  const result = outputChunk(9,{start:24,next:28,data:encodeBytes(bytes),exit_code:0});
  assert.deepEqual(result,{bytes,next:28,truncated:true,exit:0});
  assert.throws(() => outputChunk(9,{start:8,next:12,data:encodeBytes(bytes),exit_code:null}));
  assert.throws(() => outputChunk(9,{start:9,next:14,data:encodeBytes(bytes),exit_code:null}));
});

test("an empty long poll does not advance the offset or report an exit", () => {
  assert.deepEqual(outputChunk(12,{start:12,next:12,data:"",exit_code:null}),{
    bytes:new Uint8Array(),next:12,truncated:false,exit:null
  });
});

test("a restored shell replays from zero even if its history is longer", () => {
  const newer = {stream_id:"new",start:10,next:14,data:"YWJjZA==",exit_code:null};
  assert.equal(outputChunk(10,newer,"old"),null);
  assert.equal(outputChunk(32,{start:2,next:2,data:"",exit_code:null}),null);
});

test("launch options preserve argv boundaries and omit blank defaults", () => {
  assert.deepEqual(launchOptions("  ","","  "), {});
  assert.deepEqual(launchOptions(" shell "," C:\\work ",'["pwsh","-c","echo hello world",""]'),{
    label:"shell",cwd:"C:\\work",argv:["pwsh","-c","echo hello world",""]
  });
  for (const args of ["bad","[]",'["", "arg"]','["ok", 12]']) {
    assert.throws(() => launchOptions("","",args));
  }
});

test("queued keystrokes follow a paste even if another block accepts input first", async () => {
  const calls = [];
  let resume;
  const gate = new Promise(resolve => { resume = resolve; });
  const send = inputQueue(async (id, bytes) => {
    calls.push([id, bytes.length, bytes[0]]);
    if (calls.length === 1) await gate;
  }, assert.fail);
  const paste = send("a", new Uint8Array(17000).fill(9));
  const enter = send("a", Uint8Array.of(13));
  await send("b", Uint8Array.of(27));
  resume();
  await Promise.all([paste, enter]);
  assert.deepEqual(calls, [["a",16384,9],["b",1,27],["a",616,9],["a",1,13]]);
});

test("a transport failure discards unconfirmed input rather than replaying it", async () => {
  const sent = [], errors = [];
  const send = inputQueue(async (_, bytes) => {
    sent.push(bytes[0]);
    if (bytes[0] === 1) throw Error("offline");
  }, message => errors.push(message));
  const failed = send("a", Uint8Array.of(1));
  send("a", Uint8Array.of(2));
  await failed;
  await send("a", Uint8Array.of(3));
  assert.deepEqual(sent, [1,3]);
  assert.match(errors[0], /not replayed/);
});
