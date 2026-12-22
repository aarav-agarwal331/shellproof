import { readFileSync } from "node:fs";

const { instance } = await WebAssembly.instantiate(readFileSync(new URL("./shellproof.wasm", import.meta.url)));
const wasm = instance.exports;

/** Tells you what a bash command will do before you run it. */
export function check(command) {
  if (typeof command !== "string") throw new TypeError("command must be a string");
  const input = new TextEncoder().encode(command);
  const ptr = wasm.alloc(input.length);
  new Uint8Array(wasm.memory.buffer).set(input, ptr);
  const packed = BigInt.asUintN(64, wasm.check(ptr, input.length));
  const out = Number(packed & 0xffffffffn);
  const len = Number(packed >> 32n);
  const text = new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, out, len));
  wasm.free(ptr, input.length);
  wasm.free(out, len);
  return JSON.parse(text);
}
