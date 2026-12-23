package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Embedded MCP server (Streamable HTTP, JSON-RPC subset: initialize,
// notifications/*, ping, tools/list, tools/call) at POST /mcp. Auth is the UI
// account (HTTP Basic); read tools work for any role, operator+ for the rest.

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func emptySchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{}}`)
}

func mcpTools() []mcpTool {
	return []mcpTool{
		{Name: "list_models", Description: "List models exposed by Model Router with availability and offering providers.", InputSchema: emptySchema()},
		{Name: "get_stats", Description: "Dashboard statistics: total/today tokens and requests, 14-day usage, most-used models, tokens by provider, recent requests.", InputSchema: emptySchema()},
		{Name: "list_providers", Description: "List built-in and custom provider definitions (ids, labels, base URLs, System One support) usable with add_provider_key.", InputSchema: emptySchema()},
		{Name: "list_provider_keys", Description: "List configured upstream provider keys (masked; secrets are never returned) with status, model counts and usage.", InputSchema: emptySchema()},
		{Name: "list_router_keys", Description: "List router keys (prefix only) with limits, usage and expiry.", InputSchema: emptySchema()},
		{Name: "add_provider_key", Description: "Add an upstream provider API key (encrypted at rest; probed and its models verified automatically in the background). api_key is optional — leave it empty for keyless providers such as OVHcloud free models. The secret is never returned.", InputSchema: json.RawMessage(`{"type":"object","properties":{"provider":{"type":"string","description":"Provider id from list_providers (built-in or custom)"},"label":{"type":"string"},"api_key":{"type":"string","description":"Optional; empty means send no Authorization header"},"base_url":{"type":"string","description":"Optional base URL override"},"token_limit":{"type":"integer","minimum":0},"request_limit":{"type":"integer","minimum":0},"enabled":{"type":"boolean"}},"required":["provider"]}`)},
		{Name: "add_router_key", Description: "Create a new Model Router API key with optional limits/expiry. The full key is returned once in the result; store it securely.", InputSchema: json.RawMessage(`{"type":"object","properties":{"label":{"type":"string"},"token_limit":{"type":"integer","minimum":0},"request_limit":{"type":"integer","minimum":0},"expires_at":{"type":"integer","description":"Unix seconds; 0 means never expires"}},"required":[]}`)},
		{Name: "chat_completion", Description: "Send a chat completion through Model Router (model \"model-router\" auto-selects the best available model; \"model-router-free\" auto-selects the best available free model; \"model-router-uncensored\" auto-selects the best available uncensored/heretic model). Counts against provider quota.", InputSchema: json.RawMessage(`{"type":"object","properties":{"model":{"type":"string","description":"Model id, \"(x/y)\" suffix accepted; default model-router; model-router-free for free models only; model-router-uncensored for models with uncensored or heretic in the name"},"messages":{"type":"array","items":{"type":"object","properties":{"role":{"type":"string"},"content":{"type":"string"}},"required":["role","content"]}},"temperature":{"type":"number"},"max_tokens":{"type":"integer"}},"required":["messages"]}`)},
		{Name: "rename_provider_key", Description: "Rename an upstream provider key (change its label) by id from list_provider_keys.", InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"},"label":{"type":"string"}},"required":["id","label"]}`)},
		{Name: "delete_provider_key", Description: "Delete an upstream provider key by id (from list_provider_keys).", InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}`)},
		{Name: "delete_router_key", Description: "Delete a router key by id (from list_router_keys). Apps using it stop working.", InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}`)},
		{Name: "set_model_hidden", Description: "Hide or unhide a model. Hidden models disappear from /v1/models, routing, the playground and stats (still shown grayed on the Models page).", InputSchema: json.RawMessage(`{"type":"object","properties":{"model":{"type":"string","description":"Model id, canonical name, or \"(x/y)\" suffixed id"},"hidden":{"type":"boolean"}},"required":["model","hidden"]}`)},
		{Name: "probe_all_keys", Description: "Start re-probing all provider keys (/models) in the background to refresh their status and model lists.", InputSchema: emptySchema()},
		{Name: "probe_provider_key", Description: "Probe one provider key immediately by id (from list_provider_keys): GET its /models list to refresh status and available models, returning the updated key.", InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"Provider key id from list_provider_keys"}},"required":["id"]}`)},
		{Name: "verify_provider_key_models", Description: "Verify all probed models of one provider key by id: re-checks every model with a minimal request in the background and updates model access checks so working models are exposed/routed.", InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"Provider key id from list_provider_keys"}},"required":["id"]}`)},
	}
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any) {
	if id == nil {
		id = json.RawMessage("null")
	}
	writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if id == nil {
		id = json.RawMessage("null")
	}
	writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request, p *principal) {
	if r.Method != http.MethodPost {
		w.WriteHeader(405)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	body, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		writeRPCError(w, nil, -32700, "parse error or request too large")
		return
	}
	var env rpcEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		writeRPCError(w, nil, -32700, "parse error")
		return
	}
	if env.JSONRPC != "2.0" || env.Method == "" {
		writeRPCError(w, nil, -32600, "invalid request (jsonrpc must be 2.0)")
		return
	}
	if strings.HasPrefix(env.Method, "notifications/") {
		if len(env.ID) == 0 || string(env.ID) == "null" {
			w.WriteHeader(202)
			return
		}
		writeRPCError(w, env.ID, -32600, "notifications must not have an id")
		return
	}
	if len(env.ID) == 0 || string(env.ID) == "null" {
		writeRPCError(w, nil, -32600, "id is required")
		return
	}
	switch env.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(env.Params, &params)
		if params.ProtocolVersion == "" {
			params.ProtocolVersion = "2025-06-18"
		}
		w.Header().Set("Mcp-Session-Id", newID())
		writeRPC(w, env.ID, map[string]any{
			"protocolVersion": params.ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "model-router", "version": "1.0.1"},
		})
	case "ping":
		writeRPC(w, env.ID, map[string]any{})
	case "tools/list":
		writeRPC(w, env.ID, map[string]any{"tools": mcpTools()})
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(env.Params, &params); err != nil {
			writeRPCError(w, env.ID, -32602, "invalid params")
			return
		}
		structured, isErr := s.callMCPTool(r, p, params.Name, params.Arguments)
		if isErr != nil {
			writeRPC(w, env.ID, map[string]any{
				"content": []map[string]any{{"type": "text", "text": isErr.Error()}},
				"isError": true,
			})
			return
		}
		text, _ := json.Marshal(structured)
		writeRPC(w, env.ID, map[string]any{
			"content":           []map[string]any{{"type": "text", "text": string(text)}},
			"structuredContent": structured,
			"isError":           false,
		})
	default:
		writeRPCError(w, env.ID, -32601, "method not found: "+env.Method)
	}
}

// callMCPTool returns (structured result, error). A non-nil error becomes an
// MCP tool result with isError=true.
func (s *Server) callMCPTool(r *http.Request, p *principal, name string, args json.RawMessage) (any, error) {
	readTool := true
	switch name {
	case "list_models", "get_stats", "list_providers", "list_provider_keys", "list_router_keys":
	case "chat_completion", "probe_all_keys", "probe_provider_key", "verify_provider_key_models", "add_provider_key", "add_router_key", "delete_provider_key", "delete_router_key", "rename_provider_key", "set_model_hidden":
		readTool = false
	default:
		return nil, errors.New("unknown tool: " + name)
	}
	if !readTool && !canWrite(p) {
		return nil, fmt.Errorf("forbidden: %s requires operator or admin role", name)
	}

	switch name {
	case "list_models":
		models := s.store.ModelsDetail()
		for i := range models { // API/MCP model ids carry no "(x/y)" counter; counts stay in the web UI
			models[i].DisplayID = models[i].Canonical
		}
		return map[string]any{"models": models}, nil
	case "get_stats":
		st := s.store.Stats()
		st.DisplayHost = displayHost(s.cfg)
		st.Port = s.cfg.Port
		return st, nil
	case "list_providers":
		return map[string]any{"providers": s.store.AllProviders()}, nil
	case "list_provider_keys":
		out := []upstreamJSON{}
		now := time.Now().Unix()
		for _, k := range s.store.UpstreamList() {
			out = append(out, s.toUpstreamJSON(k, now))
		}
		return map[string]any{"provider_keys": out}, nil
	case "list_router_keys":
		out := []routerJSON{}
		now := time.Now().Unix()
		for _, k := range s.store.RouterList() {
			out = append(out, toRouterJSON(k, now))
		}
		return map[string]any{"router_keys": out}, nil
	case "set_model_hidden":
		var in struct {
			Model  string `json:"model"`
			Hidden *bool  `json:"hidden"`
		}
		if err := json.Unmarshal(args, &in); err != nil || in.Hidden == nil {
			return nil, errors.New("model and hidden (boolean) are required")
		}
		canon := CanonicalModel(in.Model)
		found := false
		for _, m := range s.store.ModelsDetailAll() {
			if m.Canonical == canon {
				found = true
				break
			}
		}
		if !found {
			return nil, errors.New("model not found: " + in.Model)
		}
		hidden := *in.Hidden
		s.store.SetModelHidden(canon, hidden)
		if err := s.store.Flush(); err != nil {
			return nil, errors.New("could not save configuration")
		}
		return map[string]any{"model": canon, "hidden": hidden}, nil
	case "probe_all_keys":
		go s.probeAll(false)
		return map[string]any{"started": true}, nil
	case "probe_provider_key":
		var in struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, fmt.Errorf("invalid arguments: %v", err)
		}
		if strings.TrimSpace(in.ID) == "" {
			return nil, errors.New("id is required")
		}
		found := false
		for _, uk := range s.store.UpstreamList() {
			if uk.ID == in.ID {
				found = true
				break
			}
		}
		if !found {
			return nil, errors.New("key not found: " + in.ID)
		}
		s.probeOne(in.ID)
		for _, uk := range s.store.UpstreamList() {
			if uk.ID == in.ID {
				return s.toUpstreamJSON(uk, time.Now().Unix()), nil
			}
		}
		return nil, errors.New("key not found: " + in.ID)
	case "verify_provider_key_models":
		var in struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, fmt.Errorf("invalid arguments: %v", err)
		}
		if strings.TrimSpace(in.ID) == "" {
			return nil, errors.New("id is required")
		}
		var target *UpstreamKey
		for _, uk := range s.store.UpstreamList() {
			if uk.ID == in.ID {
				target = uk
				break
			}
		}
		if target == nil {
			return nil, errors.New("key not found: " + in.ID)
		}
		if len(target.Models) == 0 {
			return nil, errors.New("key has no probed models yet — probe it first")
		}
		s.restartVerify(in.ID)
		return map[string]any{"started": true, "models": len(target.Models), "id": in.ID}, nil
	case "add_provider_key":
		var in struct {
			Provider     string `json:"provider"`
			Label        string `json:"label"`
			APIKey       string `json:"api_key"`
			BaseURL      string `json:"base_url"`
			TokenLimit   int64  `json:"token_limit"`
			RequestLimit int64  `json:"request_limit"`
			Enabled      *bool  `json:"enabled"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, fmt.Errorf("invalid arguments: %v", err)
		}
		if !s.store.KnowsProvider(in.Provider) {
			return nil, errors.New("unknown provider: " + in.Provider)
		}
		// API key optional: empty means a keyless provider (no Authorization header).
		in.APIKey = strings.TrimSpace(in.APIKey)
		if in.Label == "" {
			in.Label = in.Provider
		}
		if len(in.Label) > 120 || in.TokenLimit < 0 || in.RequestLimit < 0 {
			return nil, errors.New("label too long or negative limit")
		}
		if in.BaseURL != "" && !validBaseURL(in.BaseURL) {
			return nil, errInvalidBaseURL
		}
		k, err := s.store.AddUpstream(in.Label, in.Provider, in.APIKey, in.BaseURL, in.TokenLimit, in.RequestLimit)
		if err != nil {
			return nil, err
		}
		if in.Enabled != nil && !*in.Enabled {
			s.store.SetUpstreamEnabled(k.ID, false)
		}
		if err := s.store.Flush(); err != nil {
			return nil, errors.New("could not save configuration")
		}
		go s.probeAndVerify(k.ID)
		for _, uk := range s.store.UpstreamList() {
			if uk.ID == k.ID {
				return s.toUpstreamJSON(uk, time.Now().Unix()), nil
			}
		}
		return s.toUpstreamJSON(k, time.Now().Unix()), nil
	case "add_router_key":
		var in struct {
			Label        string `json:"label"`
			TokenLimit   int64  `json:"token_limit"`
			RequestLimit int64  `json:"request_limit"`
			ExpiresAt    int64  `json:"expires_at"`
		}
		if len(args) > 0 {
			if err := json.Unmarshal(args, &in); err != nil {
				return nil, fmt.Errorf("invalid arguments: %v", err)
			}
		}
		if in.Label == "" {
			in.Label = "router key"
		}
		if len(in.Label) > 120 || in.TokenLimit < 0 || in.RequestLimit < 0 || in.ExpiresAt < 0 {
			return nil, errors.New("label too long or negative limit/expiry")
		}
		k, full, err := s.store.AddRouter(in.Label, in.TokenLimit, in.RequestLimit, in.ExpiresAt)
		if err != nil {
			return nil, err
		}
		if err := s.store.Flush(); err != nil {
			return nil, errors.New("could not save configuration")
		}
		return map[string]any{"key": full, "router_key": toRouterJSON(k, time.Now().Unix())}, nil
	case "rename_provider_key":
		var in struct {
			ID    string `json:"id"`
			Label string `json:"label"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, fmt.Errorf("invalid arguments: %v", err)
		}
		if in.ID == "" {
			return nil, errors.New("id is required")
		}
		label := strings.TrimSpace(in.Label)
		if label == "" || len(label) > 120 {
			return nil, errors.New("label is required (1–120 characters)")
		}
		if !s.store.RenameUpstream(in.ID, label) {
			return nil, errors.New("key not found: " + in.ID)
		}
		if err := s.store.Flush(); err != nil {
			return nil, errors.New("could not save configuration")
		}
		for _, uk := range s.store.UpstreamList() {
			if uk.ID == in.ID {
				return s.toUpstreamJSON(uk, time.Now().Unix()), nil
			}
		}
		return map[string]any{"id": in.ID, "label": label}, nil
	case "delete_provider_key":
		var in struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, fmt.Errorf("invalid arguments: %v", err)
		}
		if in.ID == "" {
			return nil, errors.New("id is required")
		}
		if !s.store.DeleteUpstream(in.ID) {
			return nil, errors.New("key not found: " + in.ID)
		}
		if err := s.store.Flush(); err != nil {
			return nil, errors.New("could not save configuration")
		}
		return map[string]any{"deleted": true, "id": in.ID}, nil
	case "delete_router_key":
		var in struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, fmt.Errorf("invalid arguments: %v", err)
		}
		if in.ID == "" {
			return nil, errors.New("id is required")
		}
		if !s.store.DeleteRouter(in.ID) {
			return nil, errors.New("key not found: " + in.ID)
		}
		if err := s.store.Flush(); err != nil {
			return nil, errors.New("could not save configuration")
		}
		return map[string]any{"deleted": true, "id": in.ID}, nil
	case "chat_completion":
		var in struct {
			Model       string            `json:"model"`
			Messages    []json.RawMessage `json:"messages"`
			Temperature *float64          `json:"temperature"`
			MaxTokens   *int64            `json:"max_tokens"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, fmt.Errorf("invalid arguments: %v", err)
		}
		if len(in.Messages) == 0 {
			return nil, errors.New("messages is required and must not be empty")
		}
		if in.Model == "" {
			in.Model = "model-router"
		}
		return s.mcpChat(r, in.Model, in.Messages, in.Temperature, in.MaxTokens)
	}
	return nil, errors.New("unknown tool: " + name)
}

func (s *Server) mcpChat(r *http.Request, model string, messages []json.RawMessage, temperature *float64, maxTokens *int64) (any, error) {
	start := time.Now()
	req := map[string]any{"model": model, "messages": messages}
	if temperature != nil {
		req["temperature"] = *temperature
	}
	if maxTokens != nil {
		req["max_tokens"] = *maxTokens
	}
	bodyMap := openAIMapToRaw(req)
	promptEst := estimatePrompt(bodyMap)
	attempts, auto, canon := s.planAttempts(model)
	if len(attempts) == 0 {
		s.recordChatEvent(start, canon, auto, "error", nil, usage{}, "")
		return nil, fmt.Errorf("no available provider key for model %q", canon)
	}
	winA, u, respBytes, fail := s.executeChat(r.Context(), start, bodyMap, "/chat/completions", promptEst, attempts, auto)
	if fail != nil {
		if fail.passthrough {
			a := fail.attempt
			s.recordChatEvent(start, canon, auto, "error", &a, usage{}, "")
			return nil, fmt.Errorf("upstream error %d: %s", fail.status, truncate(extractErrorMessage(fail.body), 200))
		}
		s.recordChatEvent(start, canon, auto, "error", nil, usage{}, "")
		code := fail.status
		if code == 0 {
			code = 502
		}
		return nil, fmt.Errorf("all providers failed (last: %d %s)", code, truncate(fail.errMsg, 200))
	}
	s.recordChatEvent(start, canon, auto, "ok", &winA, u, "")
	var resp struct {
		Choices []struct {
			Message struct {
				Content   json.RawMessage `json:"content"`
				ToolCalls json.RawMessage `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	_ = json.Unmarshal(respBytes, &resp)
	text := ""
	var cv any
	if len(resp.Choices) > 0 && len(resp.Choices[0].Message.Content) > 0 {
		_ = json.Unmarshal(resp.Choices[0].Message.Content, &cv)
		text = deltaText(cv)
	}
	out := map[string]any{
		"text": text, "actual_model": winA.Canonical, "provider": winA.Snap.Provider,
		"usage": map[string]any{"prompt_tokens": u.PromptTokens, "completion_tokens": u.CompletionTokens, "total_tokens": u.TotalTokens},
	}
	if len(resp.Choices) > 0 && len(resp.Choices[0].Message.ToolCalls) > 0 && string(resp.Choices[0].Message.ToolCalls) != "null" {
		var tc any
		if json.Unmarshal(resp.Choices[0].Message.ToolCalls, &tc) == nil {
			out["tool_calls"] = tc
		}
	}
	return out, nil
}
