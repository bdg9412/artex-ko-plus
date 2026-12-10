package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNodecodeListModelsFiltersChatCatalog(t *testing.T) {
	var seenPath, seenAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"object": "list",
			"data": [
				{"id": "nodecode-cyber-v1", "kind": "chat"},
				{"id": "nodecode-decide-v1", "kind": "chat"},
				{"id": "nodecode-image-v1", "kind": "image"}
			]
		}`))
	}))
	defer upstream.Close()

	// Public discovery works without an API key and strips non-chat models.
	rec := httptest.NewRecorder()
	body := `{"provider":"nodecode","base_url":"` + upstream.URL + `/v1"}`
	(&Server{}).pgListModels(rec, httptest.NewRequest(http.MethodPost, "/api/llm/models", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if seenPath != "/v1/models" {
		t.Fatalf("upstream path = %q, want /v1/models", seenPath)
	}
	if seenAuth != "" {
		t.Fatalf("unexpected auth header without key: %q", seenAuth)
	}
	var resp struct {
		OK     bool     `json:"ok"`
		Models []string `json:"models"`
		Error  string   `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || strings.Join(resp.Models, ",") != "nodecode-cyber-v1,nodecode-decide-v1" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	// Supplied API key is forwarded as Bearer auth.
	rec = httptest.NewRecorder()
	bodyWithKey := `{"provider":"nodecode","base_url":"` + upstream.URL + `/v1/chat/completions","api_key":"sk-nc-test-key"}`
	(&Server{}).pgListModels(rec, httptest.NewRequest(http.MethodPost, "/api/llm/models", strings.NewReader(bodyWithKey)))
	if seenAuth != "Bearer sk-nc-test-key" {
		t.Fatalf("expected Bearer auth header, got %q", seenAuth)
	}
}

func TestNodecodeTestLLMWiresOpenAIChatCompletions(t *testing.T) {
	var seenPath, seenAuth, seenModel string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenAuth = r.Header.Get("Authorization")
		var payload struct {
			Model string `json:"model"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		seenModel = payload.Model
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": "chatcmpl-nodecode-test",
			"object": "chat.completion",
			"model": "nodecode-cyber-v1",
			"choices": [{"index": 0, "message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"}],
			"usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
		}`))
	}))
	defer upstream.Close()

	rec := httptest.NewRecorder()
	body := `{"provider":"nodecode","base_url":"` + upstream.URL + `/v1","api_key":"sk-nc-test-key","streaming":false}`
	(&Server{}).testLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm/test", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK    bool   `json:"ok"`
		Model string `json:"model"`
		Reply string `json:"reply"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK {
		t.Fatalf("testLLM failed: %+v", resp)
	}
	if seenPath != "/v1/chat/completions" {
		t.Fatalf("upstream path = %q, want /v1/chat/completions", seenPath)
	}
	if seenAuth != "Bearer sk-nc-test-key" {
		t.Fatalf("upstream auth = %q", seenAuth)
	}
	if seenModel != "nodecode-cyber-v1" {
		t.Fatalf("default model = %q, want nodecode-cyber-v1", seenModel)
	}
}
