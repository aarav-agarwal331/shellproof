import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { check } from "../index.js";

const cases = JSON.parse(readFileSync(new URL("../../../tests/cases.json", import.meta.url), "utf8"));
for (const c of cases) {
  test(JSON.stringify(c.command), () => {
    const r = check(c.command);
    assert.equal(r.verdict, c.verdict, JSON.stringify(r));
    if (c.kinds) assert.deepEqual([...new Set(r.effects.map((e) => e.kind))].sort(), c.kinds);
  });
}
test("memory is given back", () => {
  for (let i = 0; i < 20000; i++) check("cat " + "x".repeat(5000));
});
test("empty and non-string input", () => {
  assert.equal(check("").verdict, "read_only");
  assert.throws(() => check(null), TypeError);
});
