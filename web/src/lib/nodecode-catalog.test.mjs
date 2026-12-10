import {
  catalogFromNodecodePayload,
  fallbackNodecodeCatalog,
  filterNodecodeChatModels,
  NODECODE_API_BASE,
  NODECODE_DEFAULT_MODEL,
  NODECODE_DISPLAY_NAME,
  NODECODE_DOCS_URL,
  NODECODE_KEYS_URL,
  NODECODE_PROVIDER_ID,
  NODECODE_SEED_MODELS,
  nodecodeModelsURL,
  nodecodeRequestHeaders,
  parseNodecodeCatalog,
  redactNodecodeAPIKey,
} from "./nodecode-catalog.ts";
import assert from "node:assert/strict";
import test from "node:test";

const SAMPLE_CATALOG = {
  object: "list",
  data: [
    {
      id: "nodecode-cyber-v1",
      name: "Cyber v1 (security model)",
      kind: "chat",
      context_length: 1048576,
      max_output_tokens: 131072,
    },
    {
      id: "nodecode-decide-v1",
      name: "Decide v1 (classifier model)",
      kind: "chat",
      context_length: 32768,
      max_output_tokens: 8192,
    },
    {
      id: "nodecode-image-v1",
      name: "Image v1 (image model)",
      kind: "image",
      context_length: null,
      max_output_tokens: null,
    },
    { id: "nodecode-cyber-v1", kind: "chat" },
    { id: "missing-kind-model" },
    { id: "invalid id", kind: "chat" },
  ],
};

test("nodecode provider constants identify the official endpoints and default model", () => {
  assert.equal(NODECODE_PROVIDER_ID, "nodecode");
  assert.equal(NODECODE_DISPLAY_NAME, "Nodecode (Cyber v1)");
  assert.equal(NODECODE_API_BASE, "https://api.nodecode.ai/v1");
  assert.equal(NODECODE_DOCS_URL, "https://nodecode.ai/docs/cyber");
  assert.equal(NODECODE_KEYS_URL, "https://nodecode.ai/account/keys");
  assert.equal(NODECODE_DEFAULT_MODEL, "nodecode-cyber-v1");
});

test("nodecodeModelsURL normalizes trailing slashes and /chat/completions suffixes", () => {
  assert.equal(nodecodeModelsURL(), "https://api.nodecode.ai/v1/models");
  assert.equal(nodecodeModelsURL("https://api.nodecode.ai/v1/"), "https://api.nodecode.ai/v1/models");
  assert.equal(nodecodeModelsURL("https://api.nodecode.ai/v1/chat/completions"), "https://api.nodecode.ai/v1/models");
  assert.equal(nodecodeModelsURL("https://proxy.example/v1/chat/completions/"), "https://proxy.example/v1/models");
});

test("nodecodeRequestHeaders rejects header-breaking keys and redactNodecodeAPIKey masks secrets", () => {
  assert.deepEqual(nodecodeRequestHeaders("sk-nc-live-1234"), {
    Accept: "application/json",
    Authorization: "Bearer sk-nc-live-1234",
  });
  assert.deepEqual(nodecodeRequestHeaders("sk-nc-bad\r\nX-Injected: 1"), {
    Accept: "application/json",
  });
  assert.deepEqual(nodecodeRequestHeaders(""), { Accept: "application/json" });
  assert.equal(redactNodecodeAPIKey("sk-nc-1234567890abcd"), "...abcd");
  assert.equal(redactNodecodeAPIKey("short"), "...");
  assert.equal(redactNodecodeAPIKey(""), "");
});

test("catalog parsing and chat filtering exclude image models and malformed rows", () => {
  const parsed = parseNodecodeCatalog(SAMPLE_CATALOG);
  assert.equal(parsed.length, 4);

  const chat = filterNodecodeChatModels(parsed);
  assert.deepEqual(
    chat.map((m) => m.id),
    ["nodecode-cyber-v1", "nodecode-decide-v1"],
  );
  assert.equal(chat[0].contextLength, 1048576);
  assert.equal(chat[0].maxOutputTokens, 131072);
});

test("catalogFromNodecodePayload uses live chat models or degrades cleanly to verified seed", () => {
  const live = catalogFromNodecodePayload(SAMPLE_CATALOG);
  assert.equal(live.source, "live");
  assert.equal(live.degraded, false);
  assert.deepEqual(
    live.models.map((m) => m.id),
    ["nodecode-cyber-v1", "nodecode-decide-v1"],
  );

  const empty = catalogFromNodecodePayload({ data: [] });
  assert.equal(empty.source, "seed");
  assert.equal(empty.degraded, true);
  assert.deepEqual(empty.models, NODECODE_SEED_MODELS);

  const fallback = fallbackNodecodeCatalog("network down");
  assert.equal(fallback.source, "seed");
  assert.equal(fallback.degraded, true);
  assert.equal(fallback.error, "network down");
});
