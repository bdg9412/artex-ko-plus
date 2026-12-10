// Nodecode (Cyber v1) OpenAI-compatible wire client.
//
// Kept dependency-free (no relative imports) so Node's type-stripping test
// runner can import this module directly.

export const NODECODE_CLIENT_API_BASE = "https://api.nodecode.ai/v1";

export interface NodecodeCompletionResult {
  model: string;
  content: string;
}

function normalizeBase(baseURL?: string): string {
  const raw = (baseURL?.trim() || NODECODE_CLIENT_API_BASE).replace(/\/+$/, "");
  return raw.replace(/\/chat\/completions$/, "").replace(/\/+$/, "") || NODECODE_CLIENT_API_BASE;
}

function authHeaders(apiKey?: string): Record<string, string> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const key = apiKey?.trim();
  if (key && !/[\r\n]/.test(key)) headers.Authorization = `Bearer ${key}`;
  return headers;
}

export function nodecodeCatalogEndpoint(baseURL?: string): string {
  return `${normalizeBase(baseURL)}/models`;
}

export async function requestNodecodeCatalog(
  apiKey?: string,
  baseURL: string = NODECODE_CLIENT_API_BASE,
  fetchImpl: typeof fetch = fetch,
): Promise<unknown> {
  const response = await fetchImpl(nodecodeCatalogEndpoint(baseURL), {
    method: "GET",
    headers: authHeaders(apiKey),
  });
  if (!response.ok) {
    throw new Error(`nodecode catalog request failed: ${response.status}`);
  }
  return response.json();
}

export async function requestNodecodeCompletion(
  apiKey: string,
  model: string,
  prompt: string,
  baseURL: string = NODECODE_CLIENT_API_BASE,
  fetchImpl: typeof fetch = fetch,
): Promise<NodecodeCompletionResult> {
  const response = await fetchImpl(`${normalizeBase(baseURL)}/chat/completions`, {
    method: "POST",
    headers: { ...authHeaders(apiKey), "Content-Type": "application/json" },
    body: JSON.stringify({
      model,
      messages: [{ role: "user", content: prompt }],
      max_tokens: 32,
    }),
  });
  if (!response.ok) {
    throw new Error(`nodecode completion failed: ${response.status}`);
  }
  const body = (await response.json()) as {
    model?: string;
    choices?: { message?: { content?: string } }[];
  };
  return {
    model: body.model ?? model,
    content: body.choices?.[0]?.message?.content ?? "",
  };
}
