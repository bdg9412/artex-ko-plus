import {
  NODECODE_CLIENT_API_BASE,
  nodecodeCatalogEndpoint,
  requestNodecodeCatalog,
  requestNodecodeCompletion,
} from "./nodecode-client.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("nodecodeCatalogEndpoint targets the Nodecode /v1/models origin", () => {
  assert.equal(nodecodeCatalogEndpoint(), `${NODECODE_CLIENT_API_BASE}/models`);
  assert.equal(
    nodecodeCatalogEndpoint("https://api.nodecode.ai/v1/chat/completions"),
    "https://api.nodecode.ai/v1/models",
  );
});

test("requestNodecodeCatalog sends GET with optional Bearer auth header and fails closed", async () => {
  let seenUrl = "";
  let seenInit = null;
  const mockFetch = async (url, init) => {
    seenUrl = String(url);
    seenInit = init;
    return new Response(JSON.stringify({ data: [{ id: "nodecode-cyber-v1", kind: "chat" }] }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  const payload = await requestNodecodeCatalog("sk-nc-test-key", undefined, mockFetch);
  assert.equal(seenUrl, "https://api.nodecode.ai/v1/models");
  assert.equal(seenInit.method, "GET");
  assert.equal(seenInit.headers.Authorization, "Bearer sk-nc-test-key");
  assert.equal(payload.data[0].id, "nodecode-cyber-v1");

  await assert.rejects(
    requestNodecodeCatalog("sk-nc-bad", undefined, async () => new Response("unauthorized", { status: 401 })),
    /401/,
  );
});

test("requestNodecodeCompletion uses the OpenAI chat-completions wire format", async () => {
  let seenUrl = "";
  let seenBody = null;
  let seenHeaders = null;
  const mockFetch = async (url, init) => {
    seenUrl = String(url);
    seenHeaders = init.headers;
    seenBody = JSON.parse(init.body);
    return new Response(
      JSON.stringify({
        model: "nodecode-cyber-v1",
        choices: [{ message: { content: "OK" } }],
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };

  const result = await requestNodecodeCompletion(
    "sk-nc-test-key",
    "nodecode-cyber-v1",
    "Reply with OK",
    undefined,
    mockFetch,
  );
  assert.equal(seenUrl, "https://api.nodecode.ai/v1/chat/completions");
  assert.equal(seenHeaders.Authorization, "Bearer sk-nc-test-key");
  assert.equal(seenBody.model, "nodecode-cyber-v1");
  assert.deepEqual(result, { model: "nodecode-cyber-v1", content: "OK" });

  // Header-breaking API keys are never forwarded.
  await requestNodecodeCompletion("sk-nc-bad\nEvil: 1", "nodecode-cyber-v1", "hi", undefined, mockFetch);
  assert.equal(seenHeaders.Authorization, undefined);
});
