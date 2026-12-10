// Nodecode (Cyber v1) catalog constants and filtering helpers.
//
// Kept dependency-free (no relative imports) so Node's type-stripping test
// runner can import this module directly.

export const NODECODE_PROVIDER_ID = "nodecode";
export const NODECODE_DISPLAY_NAME = "Nodecode (Cyber v1)";
export const NODECODE_API_BASE = "https://api.nodecode.ai/v1";
export const NODECODE_DOCS_URL = "https://nodecode.ai/docs/cyber";
export const NODECODE_KEYS_URL = "https://nodecode.ai/account/keys";
export const NODECODE_DEFAULT_MODEL = "nodecode-cyber-v1";

export interface NodecodeCatalogModel {
  id: string;
  name?: string;
  kind: string;
  contextLength?: number;
  maxOutputTokens?: number;
}

export type NodecodeCatalogSource = "live" | "seed";

export interface NodecodeCatalogResult {
  models: NodecodeCatalogModel[];
  source: NodecodeCatalogSource;
  degraded: boolean;
  error?: string;
}

export const NODECODE_SEED_MODELS: NodecodeCatalogModel[] = [
  {
    id: NODECODE_DEFAULT_MODEL,
    name: "Cyber v1 (security model)",
    kind: "chat",
    contextLength: 1048576,
    maxOutputTokens: 131072,
  },
];

// nodecodeModelsURL returns the /models discovery URL for a Nodecode API base,
// tolerating trailing slashes or a full /chat/completions endpoint URL.
export function nodecodeModelsURL(baseURL?: string): string {
  const raw = (baseURL?.trim() || NODECODE_API_BASE).replace(/\/+$/, "");
  const base = raw.replace(/\/chat\/completions$/, "").replace(/\/+$/, "");
  return `${base || NODECODE_API_BASE}/models`;
}

// nodecodeRequestHeaders builds safe headers for Nodecode API requests.
// Keys containing CR/LF are dropped rather than forwarded.
export function nodecodeRequestHeaders(apiKey?: string): Record<string, string> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const key = apiKey?.trim();
  if (key && !/[\r\n]/.test(key)) headers.Authorization = `Bearer ${key}`;
  return headers;
}

export function isNodecodeChatModel(model: NodecodeCatalogModel): boolean {
  const id = model.id.trim();
  if (!id || /\s/.test(id)) return false;
  return model.kind.trim().toLowerCase() === "chat";
}

// parseNodecodeCatalog extracts well-formed records from a /v1/models payload.
export function parseNodecodeCatalog(payload: unknown): NodecodeCatalogModel[] {
  if (!payload || typeof payload !== "object") return [];
  const data = (payload as { data?: unknown }).data;
  if (!Array.isArray(data)) return [];

  const seen = new Set<string>();
  const out: NodecodeCatalogModel[] = [];
  for (const item of data) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const id = typeof rec.id === "string" ? rec.id.trim() : "";
    const kind = typeof rec.kind === "string" ? rec.kind.trim() : "";
    if (!id || /\s/.test(id) || seen.has(id)) continue;
    seen.add(id);
    out.push({
      id,
      name: typeof rec.name === "string" ? rec.name.trim() : undefined,
      kind,
      contextLength: typeof rec.context_length === "number" ? rec.context_length : undefined,
      maxOutputTokens: typeof rec.max_output_tokens === "number" ? rec.max_output_tokens : undefined,
    });
  }
  return out;
}

export function filterNodecodeChatModels(models: NodecodeCatalogModel[]): NodecodeCatalogModel[] {
  return models.filter(isNodecodeChatModel);
}

export function catalogFromNodecodePayload(payload: unknown): NodecodeCatalogResult {
  const chatModels = filterNodecodeChatModels(parseNodecodeCatalog(payload));
  if (chatModels.length === 0) {
    return {
      models: NODECODE_SEED_MODELS,
      source: "seed",
      degraded: true,
      error: "empty catalog",
    };
  }
  return { models: chatModels, source: "live", degraded: false };
}

export function fallbackNodecodeCatalog(error: string): NodecodeCatalogResult {
  return {
    models: NODECODE_SEED_MODELS,
    source: "seed",
    degraded: true,
    error,
  };
}

export function redactNodecodeAPIKey(key: string): string {
  const trimmed = key.trim();
  if (trimmed.length < 8) return trimmed ? "..." : "";
  return `...${trimmed.slice(-4)}`;
}
