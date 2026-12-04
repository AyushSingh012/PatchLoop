import { test } from "node:test";
import assert from "node:assert";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);

test("dependencies load", () => {
  assert.ok(require("lodash"));
  assert.ok(require("minimist"));
});
