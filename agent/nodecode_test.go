package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestParseNodecodeCatalogFiltersToChatModels(t *testing.T) {
	payload := []byte(`{
		"object": "list",
		"data": [
			{"id": "nodecode-cyber-v1", "name": "Cyber v1 (security model)", "kind": "chat", "context_length": 1048576, "max_output_tokens": 131072},
			{"id": "nodecode-decide-v1", "name": "Decide v1 (classifier model)", "kind": "chat", "context_length": 32768, "max_output_tokens": 8192},
			{"id": "nodecode-image-v1", "name": "Image v1 (image model)", "kind": "image", "context_length": null, "max_output_tokens": null},
			{"id": "nodecode-unknown-v1", "name": "Missing kind"},
			{"id": "nodecode-cyber-v1", "kind": "chat"},
			{"id": "bad id with spaces", "kind": "chat"},
			{"id": "", "kind": "chat"}
		]
	}`)
	ids, err := ParseNodecodeCatalog(payload)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"nodecode-cyber-v1", "nodecode-decide-v1"}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Fatalf("chat model IDs = %v, want %v", ids, want)
	}
}

func TestParseNodecodeCatalogRejectsMalformedEnvelope(t *testing.T) {
	if _, err := ParseNodecodeCatalog([]byte(`{"data":`)); err == nil {
		t.Fatal("expected an error for a truncated catalog envelope")
	}
}

func TestParseNodecodeCatalogEmptyIsNotAnError(t *testing.T) {
	ids, err := ParseNodecodeCatalog([]byte(`{"data":[]}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ids) != 0 {
		t.Fatalf("expected no IDs, got %v", ids)
	}
}

func TestNodecodeModelsURL(t *testing.T) {
	cases := []struct{ base, want string }{
		{"", "https://api.nodecode.ai/v1/models"},
		{"https://api.nodecode.ai/v1/", "https://api.nodecode.ai/v1/models"},
		{"https://api.nodecode.ai/v1/chat/completions", "https://api.nodecode.ai/v1/models"},
		{" https://self-hosted.example/v1 ", "https://self-hosted.example/v1/models"},
	}
	for _, tc := range cases {
		if got := NodecodeModelsURL(tc.base); got != tc.want {
			t.Errorf("NodecodeModelsURL(%q) = %q, want %q", tc.base, got, tc.want)
		}
	}
}

func TestNodecodeConfigDefaults(t *testing.T) {
	setEnvForTest(t, NodecodeAPIKeyEnv, "sk-nc-test-value")

	cfg := ConfigFrom(NodecodeProviderID, "", "", "", "")
	if cfg.ProviderID != NodecodeProviderID {
		t.Fatalf("ProviderID = %q, want %q", cfg.ProviderID, NodecodeProviderID)
	}
	if cfg.BaseURL != NodecodeAPIBase {
		t.Fatalf("BaseURL = %q, want %q", cfg.BaseURL, NodecodeAPIBase)
	}
	if cfg.Model != NodecodeDefaultModel {
		t.Fatalf("Model = %q, want %q", cfg.Model, NodecodeDefaultModel)
	}
	if !cfg.IsNodecode() {
		t.Fatal("IsNodecode() = false for the nodecode provider")
	}
	if cfg.Provider() != NodecodeProviderID {
		t.Fatalf("Provider() = %q, want %q", cfg.Provider(), NodecodeProviderID)
	}
	if cfg.Format != llm.FormatOpenAI {
		t.Fatalf("Format = %q, want %q", cfg.Format, llm.FormatOpenAI)
	}

	custom := ConfigFrom(NodecodeProviderID, "nodecode-decide-v1", "https://self-hosted.example/v1/chat/completions", "sk-nc-explicit", "")
	if custom.BaseURL != "https://self-hosted.example/v1" {
		t.Fatalf("explicit BaseURL was not honoured: %q", custom.BaseURL)
	}
	if custom.Model != "nodecode-decide-v1" {
		t.Fatalf("explicit Model was not honoured: %q", custom.Model)
	}
	if custom.APIKey != "sk-nc-explicit" {
		t.Fatal("explicit API key was not honoured")
	}
}

func TestNodecodeConfigReadsDedicatedEnvKey(t *testing.T) {
	setEnvForTest(t, NodecodeAPIKeyEnv, "sk-nc-from-env")
	setEnvForTest(t, "ARTEX_LLM_PROVIDER", NodecodeProviderID)

	cfg, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv reported no configuration for the nodecode provider")
	}
	if cfg.APIKey != "sk-nc-from-env" {
		t.Fatal("API key was not read from NODECODE_API_KEY")
	}
	if cfg.BaseURL != NodecodeAPIBase || cfg.Model != NodecodeDefaultModel {
		t.Fatalf("unexpected defaults: base=%q model=%q", cfg.BaseURL, cfg.Model)
	}
	if cfg.Format != llm.FormatOpenAI {
		t.Fatalf("Format = %q, want OpenAI chat wire format", cfg.Format)
	}
}

func TestNodecodeConfigDoesNotAffectOtherProviders(t *testing.T) {
	setEnvForTest(t, NodecodeAPIKeyEnv, "sk-nc-test-value")

	openai := ConfigFrom("openai", "", "", "sk-openai-value", "")
	if openai.IsNodecode() {
		t.Fatal("openai config reports itself as Nodecode")
	}
	if openai.Provider() == NodecodeProviderID {
		t.Fatal("openai config resolved to the nodecode provider id")
	}
	if openai.APIKey != "sk-openai-value" {
		t.Fatalf("openai config API key = %q, want its own key", openai.APIKey)
	}
	if openai.BaseURL == NodecodeAPIBase || openai.Model == NodecodeDefaultModel {
		t.Fatal("openai config inherited Nodecode defaults")
	}
}

func TestNodecodeDisplayNameAndMetadata(t *testing.T) {
	if NodecodeDisplayName != "Nodecode (Cyber v1)" {
		t.Fatalf("display name = %q", NodecodeDisplayName)
	}
	if NodecodeProviderID != "nodecode" {
		t.Fatalf("provider id = %q", NodecodeProviderID)
	}
	payload, err := json.Marshal(map[string]string{
		"provider": NodecodeProviderID,
		"name":     NodecodeDisplayName,
		"base_url": NodecodeAPIBase,
		"docs_url": NodecodeDocsURL,
	})
	if err != nil || !strings.Contains(string(payload), "api.nodecode.ai") {
		t.Fatalf("serialized provider metadata lost Nodecode origin: %s (%v)", payload, err)
	}
}
