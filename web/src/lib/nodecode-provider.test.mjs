import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");

const provider = read("agent/provider.go");
const nodecode = read("agent/nodecode.go");
const schema = read("db/schema.sql");
const types = read("web/src/lib/types.ts");
const page = read("web/src/app/(main)/system/llm/page.tsx");
const ko = JSON.parse(read("web/messages/ko.json"));
const zh = JSON.parse(read("web/messages/zh.json"));

test("the Go Nodecode provider is registered as a first-class named format", () => {
  assert.match(nodecode, /NodecodeProviderID\s+=\s+"nodecode"/);
  assert.match(nodecode, /NodecodeDisplayName\s+=\s+"Nodecode \(Cyber v1\)"/);
  assert.match(nodecode, /NodecodeAPIBase\s+=\s+"https:\/\/api\.nodecode\.ai\/v1"/);
  assert.match(nodecode, /NodecodeDefaultModel\s+=\s+"nodecode-cyber-v1"/);
  assert.match(nodecode, /NodecodeAPIKeyEnv\s+=\s+"NODECODE_API_KEY"/);
  assert.equal((provider.match(/case "nodecode":/g) ?? []).length, 2);
  assert.match(provider, /func \(c Config\) IsNodecode\(\) bool/);
});

test("the persisted profile schema and TS union accept nodecode alongside existing formats", () => {
  const checks = (schema.match(/format IN \([^)]*\)/g) ?? []).filter((check) => check.includes("'openai'"));
  assert.ok(checks.length >= 2, "expected both llm_profiles format constraints");
  for (const check of checks) assert.ok(check.includes("'nodecode'"), check);
  for (const format of ["'openai'", "'anthropic'", "'ollama'", "'bedrock'", "'orcarouter'"]) {
    assert.ok(checks[0].includes(format), `lost existing format ${format}`);
  }
  assert.match(types, /"nodecode"/);
  assert.match(types, /format:\s*(?:\n\s*\|)?\s*"openai"/);
});

test("the LLM UI offers Nodecode with its default endpoint, model, and docs links", () => {
  assert.match(page, /<SelectItem value="nodecode">/);
  assert.match(page, /const isNodecode = format === "nodecode"/);
  assert.match(page, /setBaseUrl\(NODECODE_API_BASE\)/);
  assert.match(page, /setModel\(NODECODE_DEFAULT_MODEL\)/);
  assert.match(page, /"sk-nc-\.\.\."/);
  assert.match(page, /t\("profile\.format\.nodecode"\)/);
});

test("both ko and zh locales name Nodecode and preserve exact key parity", () => {
  assert.equal(ko.llmPage.profile.format.nodecode, "Nodecode (Cyber v1)");
  assert.equal(zh.llmPage.profile.format.nodecode, "Nodecode (Cyber v1)");
  const flat = (value, prefix = "") =>
    Object.entries(value).flatMap(([key, item]) =>
      item && typeof item === "object" ? flat(item, `${prefix}${key}.`) : [`${prefix}${key}`],
    );
  assert.deepEqual(flat(ko).sort(), flat(zh).sort());
});
