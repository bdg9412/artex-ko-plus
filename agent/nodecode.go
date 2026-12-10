package agent

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Nodecode is a named, first-class provider speaking the OpenAI
// chat-completions wire format against api.nodecode.ai/v1, defaulting to
// Cyber v1 (nodecode-cyber-v1) for authorized security workflows.
const (
	NodecodeProviderID   = "nodecode"
	NodecodeDisplayName  = "Nodecode (Cyber v1)"
	NodecodeAPIBase      = "https://api.nodecode.ai/v1"
	NodecodeDocsURL      = "https://nodecode.ai/docs/cyber"
	NodecodeKeysURL      = "https://nodecode.ai/account/keys"
	NodecodeAPIKeyEnv    = "NODECODE_API_KEY"
	NodecodeDefaultModel = "nodecode-cyber-v1"
)

// NodecodeModelsURL returns the model discovery endpoint for one Nodecode API
// base URL, tolerating trailing slashes or a full /chat/completions suffix.
func NodecodeModelsURL(baseURL string) string {
	base := openAIChatBaseURL(strings.TrimRight(strings.TrimSpace(baseURL), "/"))
	if base == "" {
		base = NodecodeAPIBase
	}
	return base + "/models"
}

// nodecodeCatalogRecord is the subset of GET /v1/models needed for chat model
// discovery. Non-chat records (such as image models) and undeclared kinds fail
// closed so only chat-capable models appear in the profile selector.
type nodecodeCatalogRecord struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	ContextLength   int    `json:"context_length"`
	MaxOutputTokens int    `json:"max_output_tokens"`
}

// ParseNodecodeCatalog returns chat-capable model IDs from a Nodecode /v1/models
// response in catalog order, with duplicates removed.
func ParseNodecodeCatalog(payload []byte) ([]string, error) {
	var envelope struct {
		Data []nodecodeCatalogRecord `json:"data"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return nil, fmt.Errorf("nodecode: invalid model catalog JSON: %w", err)
	}
	seen := make(map[string]bool, len(envelope.Data))
	out := make([]string, 0, len(envelope.Data))
	for _, record := range envelope.Data {
		if !nodecodeChatModel(record) {
			continue
		}
		id := strings.TrimSpace(record.ID)
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

func nodecodeChatModel(record nodecodeCatalogRecord) bool {
	id := strings.TrimSpace(record.ID)
	if id == "" || strings.ContainsAny(id, " \t\r\n") {
		return false
	}
	return strings.ToLower(strings.TrimSpace(record.Kind)) == "chat"
}
