import { test } from "node:test";
import assert from "node:assert";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);

test("dependencies load", () => {
  assert.ok(require("lodash"));
  assert.ok(require("minimist"));
});

test("needs minimist 1.2.5 exactly", () => {
  // Stands in for code that breaks on a newer minimist.
  assert.strictEqual(require("minimist/package.json").version, "1.2.5");
});
