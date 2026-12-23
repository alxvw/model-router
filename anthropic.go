package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Anthropic Messages endpoint: JSON in, OpenAI Chat body out to the shared
// routing core, then back to Anthropic shape (non-stream) or generated
// Anthropic SSE events (stream). Thinking/document/server-tool blocks are
// dropped (documented shortcut).

type anthropicRequest struct {
	Model     string          `json:"model"`
	MaxTokens *int64          `json:"max_tokens"`
	System    json.RawMessage `json:"system"`
	Messages  []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"messages"`
	Tools []struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		InputSchema json.RawMessage `json:"input_schema"`
		Type        string          `json:"type"`
	} `json:"tools"`
	ToolChoice *struct {
		Type                   string `json:"type"`
		Name                   string `json:"name"`
		DisableParallelToolUse bool   `json:"disable_parallel_tool_use"`
	} `json:"tool_choice"`
	Stream        bool            `json:"stream"`
	Temperature   *float64        `json:"temperature"`
	TopP          *float64        `json:"top_p"`
	StopSequences []string        `json:"stop_sequences"`
	Thinking      json.RawMessage `json:"thinking"`
}

type anthropicBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Source    *anthropicImage `json:"source"`
	ID        string          `json:"id"`
	ToolUseID string          `json:"tool_use_id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	Content   json.RawMessage `json:"content"`
	IsError   bool            `json:"is_error"`
}

type anthropicImage struct {
	Type      string `json:"type"`
	MediaType string `json:"media_type"`
	Data      string `json:"data"`
	URL       string `json:"url"`
}

func systemText(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &blocks) == nil {
		var parts []string
		for _, b := range blocks {
			if b.Text != "" {
				parts = append(parts, b.Text)
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func convertAnthropicMessage(role string, raw json.RawMessage) []any {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []any{map[string]any{"role": role, "content": s}}
	}
	var blocks []anthropicBlock
	if json.Unmarshal(raw, &blocks) != nil {
		return nil
	}
	var out []any
	var text strings.Builder
	var parts []any
	var toolCalls []any
	for _, b := range blocks {
		switch b.Type {
		case "text":
			if b.Text == "" {
				continue
			}
			text.WriteString(b.Text)
			parts = append(parts, map[string]any{"type": "text", "text": b.Text})
		case "image":
			if b.Source == nil {
				continue
			}
			url := b.Source.URL
			if b.Source.Type == "base64" || b.Source.Data != "" {
				url = "data:" + b.Source.MediaType + ";base64," + b.Source.Data
			}
			if url != "" {
				parts = append(parts, map[string]any{"type": "image_url", "image_url": map[string]any{"url": url}})
			}
		case "tool_use":
			args := "{}"
			if len(b.Input) > 0 && string(b.Input) != "null" {
				args = string(b.Input)
			}
			toolCalls = append(toolCalls, map[string]any{
				"id": b.ID, "type": "function",
				"function": map[string]any{"name": b.Name, "arguments": args},
			})
		case "tool_result":
			content := ""
			if json.Unmarshal(b.Content, &content) != nil {
				var cblocks []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				}
				if json.Unmarshal(b.Content, &cblocks) == nil {
					var tb strings.Builder
					for _, cb := range cblocks {
						if cb.Text != "" {
							tb.WriteString(cb.Text)
						}
					}
					content = tb.String()
				}
			}
			if b.IsError {
				content = "[tool error] " + content
			}
			out = append(out, map[string]any{"role": "tool", "tool_call_id": b.ToolUseID, "content": content})
		}
	}
	if role == "assistant" {
		if len(toolCalls) > 0 {
			msg := map[string]any{"role": "assistant", "content": nil, "tool_calls": toolCalls}
			if text.Len() > 0 {
				msg["content"] = text.String()
			}
			out = append(out, msg)
		} else if text.Len() > 0 {
			out = append(out, map[string]any{"role": "assistant", "content": text.String()})
		}
		return out
	}
	if len(parts) == 0 {
		return out
	}
	hasImage := false
	for _, p := range parts {
		if p.(map[string]any)["type"] == "image_url" {
			hasImage = true
			break
		}
	}
	if !hasImage {
		out = append(out, map[string]any{"role": "user", "content": text.String()})
	} else {
		out = append(out, map[string]any{"role": "user", "content": parts})
	}
	return out
}

func jsonValue(raw json.RawMessage, def any) any {
	if len(raw) == 0 || string(raw) == "null" {
		return def
	}
	var v any
	if json.Unmarshal(raw, &v) != nil || v == nil {
		return def
	}
	return v
}

func anthropicToOpenAI(req *anthropicRequest) map[string]any {
	out := map[string]any{}
	msgs := []any{}
	if sys := systemText(req.System); sys != "" {
		msgs = append(msgs, map[string]any{"role": "system", "content": sys})
	}
	for _, m := range req.Messages {
		msgs = append(msgs, convertAnthropicMessage(m.Role, m.Content)...)
	}
	out["messages"] = msgs

	maxTok := int64(4096) // Anthropic requires max_tokens
	if req.MaxTokens != nil {
		maxTok = *req.MaxTokens
	}
	out["max_tokens"] = maxTok
	if req.Temperature != nil {
		out["temperature"] = *req.Temperature
	}
	if req.TopP != nil {
		out["top_p"] = *req.TopP
	}
	if len(req.StopSequences) == 1 {
		out["stop"] = req.StopSequences[0]
	} else if len(req.StopSequences) > 1 {
		out["stop"] = req.StopSequences
	}

	if len(req.Tools) > 0 {
		var tools []any
		for _, t := range req.Tools {
			if t.Name == "" || (t.Type != "" && t.Type != "custom" && t.Type != "function") {
				continue // server tools etc. are not translated
			}
			fn := map[string]any{
				"name":       t.Name,
				"parameters": jsonValue(t.InputSchema, map[string]any{"type": "object", "properties": map[string]any{}}),
			}
			if t.Description != "" {
				fn["description"] = t.Description
			}
			tools = append(tools, map[string]any{"type": "function", "function": fn})
		}
		if len(tools) > 0 {
			out["tools"] = tools
		}
	}
	if req.ToolChoice != nil {
		switch req.ToolChoice.Type {
		case "auto":
			out["tool_choice"] = "auto"
		case "any":
			out["tool_choice"] = "required"
		case "none":
			out["tool_choice"] = "none"
		case "tool":
			out["tool_choice"] = map[string]any{"type": "function", "function": map[string]any{"name": req.ToolChoice.Name}}
		}
		if req.ToolChoice.DisableParallelToolUse {
			out["parallel_tool_calls"] = false
		}
	}
	if len(req.Thinking) > 0 && string(req.Thinking) != "null" {
		var th struct {
			Type         string `json:"type"`
			BudgetTokens int64  `json:"budget_tokens"`
		}
		if json.Unmarshal(req.Thinking, &th) == nil && th.Type != "disabled" && (th.Type != "" || th.BudgetTokens > 0) {
			mode := "high"
			if th.BudgetTokens > 0 && th.BudgetTokens <= 2048 {
				mode = "low"
			} else if th.BudgetTokens > 8192 {
				mode = "max"
			}
			out["thinking_mode"] = mode
		}
	}
	if req.Stream {
		out["stream"] = true
		out["stream_options"] = map[string]any{"include_usage": true}
	}
	return out
}

func openAIMapToRaw(m map[string]any) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(m))
	for k, v := range m {
		b, err := json.Marshal(v)
		if err != nil {
			continue
		}
		out[k] = b
	}
	return out
}

// deltaText extracts text from an OpenAI message/delta content value (string
// or array of {type:"text",text} parts).
func deltaText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var b strings.Builder
		for _, e := range t {
			if m, ok := e.(map[string]any); ok && m["type"] == "text" {
				if s, ok := m["text"].(string); ok {
					b.WriteString(s)
				}
			}
		}
		return b.String()
	}
	return ""
}

func mapFinishReason(f string) string {
	switch f {
	case "length":
		return "max_tokens"
	case "tool_calls":
		return "tool_use"
	case "content_filter":
		return "refusal"
	}
	return "end_turn"
}

// extractErrorMessage pulls a human message out of an upstream error body.
func extractErrorMessage(body []byte) string {
	var v struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &v) == nil && v.Error.Message != "" {
		return v.Error.Message
	}
	var w struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &w) == nil && w.Message != "" {
		return w.Message
	}
	if s := truncate(string(body), 200); s != "" {
		return s
	}
	return "upstream error"
}

func openAIToAnthropic(body []byte, displayModel string, stopSeqs []string) map[string]any {
	var resp struct {
		ID      string `json:"id"`
		Choices []struct {
			Message struct {
				Content   json.RawMessage `json:"content"`
				ToolCalls []struct {
					ID       string `json:"id"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	_ = json.Unmarshal(body, &resp)
	id := resp.ID
	if !strings.HasPrefix(id, "msg_") {
		id = "msg_" + newID()
	}
	content := []any{}
	finish := ""
	text := ""
	if len(resp.Choices) > 0 {
		ch := resp.Choices[0]
		finish = ch.FinishReason
		var cv any
		if len(ch.Message.Content) > 0 {
			_ = json.Unmarshal(ch.Message.Content, &cv)
		}
		text = deltaText(cv)
		for _, tc := range ch.Message.ToolCalls {
			tid := tc.ID
			if tid == "" {
				tid = "toolu_" + newID()
			}
			var input any
			if err := json.Unmarshal([]byte(tc.Function.Arguments), &input); err != nil || input == nil {
				input = map[string]any{}
			}
			content = append(content, map[string]any{"type": "tool_use", "id": tid, "name": tc.Function.Name, "input": input})
		}
		if text != "" || len(content) == 0 {
			content = append([]any{map[string]any{"type": "text", "text": text}}, content...)
		}
	}
	stopReason := mapFinishReason(finish)
	var stopSeq any
	if stopReason == "end_turn" {
		for _, s := range stopSeqs {
			if s != "" && strings.HasSuffix(text, s) {
				stopSeq = s
				break
			}
		}
	}
	return map[string]any{
		"id": id, "type": "message", "role": "assistant", "model": displayModel,
		"content":       content,
		"stop_reason":   stopReason,
		"stop_sequence": stopSeq,
		"usage":         map[string]any{"input_tokens": 0, "output_tokens": 0},
	}
}

// ---------- handlers ----------

func (s *Server) anthropicMessages(w http.ResponseWriter, r *http.Request, rk *RouterKey) {
	start := time.Now()
	bodyBytes, err := readBody(r, maxV1BodyBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeAnthropicErr(w, 413, "request body too large")
		} else {
			writeAnthropicErr(w, 400, "could not read request body")
		}
		return
	}
	var req anthropicRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeAnthropicErr(w, 400, "invalid JSON body")
		return
	}
	if strings.TrimSpace(req.Model) == "" {
		writeAnthropicErr(w, 400, "model is required")
		return
	}
	if len(req.Messages) == 0 {
		writeAnthropicErr(w, 400, "messages is required and must not be empty")
		return
	}
	bodyMap := openAIMapToRaw(anthropicToOpenAI(&req))
	promptEst := estimatePrompt(bodyMap)
	routerID := ""
	if rk != nil {
		routerID = rk.ID
	}
	attempts, auto, canon := s.planAttempts(req.Model)
	if len(attempts) == 0 {
		s.recordChatEvent(start, canon, auto, "error", nil, usage{}, routerID)
		if auto == "model-router-free" {
			writeAnthropicErr(w, 503, "no free model available: add a provider key offering a free model or verify its models")
		} else if auto == "model-router-uncensored" {
			writeAnthropicErr(w, 503, "no uncensored model available: add a provider key offering an uncensored or heretic model or verify its models")
		} else if auto != "" {
			writeAnthropicErr(w, 503, "no model available: add a provider key in the web UI and wait for its probe to finish")
		} else {
			writeAnthropicErr(w, 503, fmt.Sprintf("no available provider key for model %q (add/probe a key that offers it)", canon))
		}
		return
	}
	if req.Stream {
		s.anthropicStream(w, r, bodyMap, promptEst, req, attempts, auto, canon, routerID, start)
		return
	}
	winA, u, respBytes, fail := s.executeChat(r.Context(), start, bodyMap, "/chat/completions", promptEst, attempts, auto)
	if fail != nil {
		if fail.passthrough {
			a := fail.attempt
			s.recordChatEvent(start, canon, auto, "error", &a, usage{}, routerID)
			writeAnthropicErr(w, fail.status, truncate(extractErrorMessage(fail.body), 1000))
			return
		}
		s.recordChatEvent(start, canon, auto, "error", nil, usage{}, routerID)
		code := fail.status
		if code == 0 {
			code = 502
		}
		writeAnthropicErr(w, 502, fmt.Sprintf("all providers failed (last: %d %s)", code, truncate(fail.errMsg, 200)))
		return
	}
	display := winA.Canonical
	if auto != "" {
		display = auto // echo the virtual model the client asked for
	}
	out := openAIToAnthropic(respBytes, display, req.StopSequences)
	out["usage"] = map[string]any{"input_tokens": u.PromptTokens, "output_tokens": u.CompletionTokens}
	w.Header().Set("X-Model-Router-Actual-Model", winA.Canonical)
	w.Header().Set("X-Model-Router-Provider", winA.Snap.Provider)
	w.Header().Set("X-Model-Router-Upstream-Key", winA.Snap.Label)
	writeJSON(w, 200, out)
	s.recordChatEvent(start, canon, auto, "ok", &winA, u, routerID)
}

func (s *Server) anthropicCountTokens(w http.ResponseWriter, r *http.Request) {
	bodyBytes, err := readBody(r, maxV1BodyBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeAnthropicErr(w, 413, "request body too large")
		} else {
			writeAnthropicErr(w, 400, "could not read request body")
		}
		return
	}
	var req anthropicRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeAnthropicErr(w, 400, "invalid JSON body")
		return
	}
	if len(req.Messages) == 0 {
		writeAnthropicErr(w, 400, "messages is required and must not be empty")
		return
	}
	writeJSON(w, 200, map[string]any{"input_tokens": estimatePrompt(openAIMapToRaw(anthropicToOpenAI(&req)))})
}

func (s *Server) anthropicStream(w http.ResponseWriter, r *http.Request, bodyMap map[string]json.RawMessage, promptEst int64, req anthropicRequest, attempts []Attempt, auto string, canon, routerID string, start time.Time) {
	var lastErr string
	var lastStatus int
	tried := map[string]bool{}
	total := 0
	batch := attempts
	for {
		for i := range batch {
			a := &batch[i]
			tk := a.Snap.ID + "/" + a.RawModel
			if tried[tk] {
				continue
			}
			tried[tk] = true
			total++
			upBytes := rebuildBody(bodyMap, a.RawModel)
			display := a.Canonical
			if auto != "" {
				display = auto
			}
			stopSeqs := req.StopSequences
			factory := func(w http.ResponseWriter, fl http.Flusher, _ Attempt, promptEst int64) streamSink {
				wr := newAnthropicStreamWriter(w, fl, display, promptEst, stopSeqs)
				wr.start()
				return wr
			}
			attemptStart := time.Now()
			done, u, failStatus, cooldown, errMsg, status, retryable := s.tryStream(w, r, a, "/chat/completions", upBytes, promptEst, start, factory)
			if !done && (status == 400 || status == 422) && hasThinkingInjection(bodyMap, a.RawModel) {
				upBytes = rebuildBodyPlain(bodyMap, a.RawModel)
				attemptStart = time.Now()
				done, u, failStatus, cooldown, errMsg, status, retryable = s.tryStream(w, r, a, "/chat/completions", upBytes, promptEst, start, factory)
			}
			lat := time.Since(attemptStart).Milliseconds()
			if done {
				if failStatus != "" {
					s.recordChatEvent(start, canon, auto, "error", a, u, routerID)
					return
				}
				s.store.RecordAttempt(a.Snap.ID, true, "", 0, lat, u.TotalTokens, "")
				s.store.RecordThroughput(a.Snap.ID, a.RawModel, u.CompletionTokens, lat)
				s.recordChatEvent(start, canon, auto, "ok", a, u, routerID)
				return
			}
			if r.Context().Err() != nil {
				return // client canceled: never punish healthy keys
			}
			if auto != "" && status == 400 {
				retryable = true
			}
			if retryable && failStatus != "" {
				s.store.RecordAttempt(a.Snap.ID, false, failStatus, cooldown, lat, 0, errMsg)
			}
			lastErr, lastStatus = errMsg, status
			if !retryable {
				cur := *a
				s.recordChatEvent(start, canon, auto, "error", &cur, usage{}, routerID)
				writeAnthropicErr(w, status, extractErrorMessage([]byte(errMsg)))
				return
			}
		}
		if auto == "" || total >= maxAutoAttempts {
			break
		}
		batch = s.planAutoAttempts(tried, 6, auto)
		if len(batch) == 0 {
			break
		}
	}
	s.recordChatEvent(start, canon, auto, "error", nil, usage{}, routerID)
	code := lastStatus
	if code == 0 {
		code = 502
	}
	writeAnthropicErr(w, 502, fmt.Sprintf("all providers failed (last: %d %s)", code, truncate(lastErr, 200)))
}

// ---------- Anthropic SSE writer ----------

type anthropicStreamWriter struct {
	w            http.ResponseWriter
	fl           http.Flusher
	model        string
	promptEst    int64
	stopSeqs     []string
	pending      []byte
	started      bool
	finished     bool
	dead         bool
	err          error
	nextBlock    int
	openIndex    int
	openKind     string      // "", "text", "tool:<tool_call_index>"
	toolBlocks   map[int]int // tool_call index -> block index
	contentLen   int64
	text         strings.Builder
	finishReason string
	usage        usage
}

func newAnthropicStreamWriter(w http.ResponseWriter, fl http.Flusher, model string, promptEst int64, stopSeqs []string) *anthropicStreamWriter {
	return &anthropicStreamWriter{w: w, fl: fl, model: model, promptEst: promptEst, stopSeqs: stopSeqs, openIndex: -1, toolBlocks: map[int]int{}}
}

func (wr *anthropicStreamWriter) event(name string, payload map[string]any) {
	if wr.dead || wr.err != nil {
		return
	}
	payload["type"] = name
	b, _ := json.Marshal(payload)
	setResponseWriteDeadline(wr.w, responseWriteTimeout)
	if _, err := fmt.Fprintf(wr.w, "event: %s\ndata: %s\n\n", name, b); err != nil {
		wr.err, wr.dead = &clientStreamError{err: err}, true
		return
	}
	if wr.fl != nil {
		wr.fl.Flush()
	}
}

func (wr *anthropicStreamWriter) start() {
	if wr.started {
		return
	}
	wr.started = true
	inTok := wr.promptEst
	if inTok < 1 {
		inTok = 1
	}
	wr.event("message_start", map[string]any{
		"message": map[string]any{
			"id": "msg_" + newID(), "type": "message", "role": "assistant", "model": wr.model,
			"content": []any{}, "stop_reason": nil, "stop_sequence": nil,
			"usage": map[string]any{"input_tokens": inTok, "output_tokens": 1},
		},
	})
}

func (wr *anthropicStreamWriter) closeBlock() {
	if wr.openIndex < 0 {
		return
	}
	wr.event("content_block_stop", map[string]any{"index": wr.openIndex})
	wr.openIndex = -1
	wr.openKind = ""
}

func (wr *anthropicStreamWriter) ensureTextBlock() int {
	if wr.openKind == "text" {
		return wr.openIndex
	}
	wr.closeBlock()
	idx := wr.nextBlock
	wr.nextBlock++
	wr.openIndex, wr.openKind = idx, "text"
	wr.event("content_block_start", map[string]any{"index": idx, "content_block": map[string]any{"type": "text", "text": ""}})
	return idx
}

func (wr *anthropicStreamWriter) ensureToolBlock(callIndex int, id, name string) int {
	if idx, ok := wr.toolBlocks[callIndex]; ok {
		return idx // already started
	}
	wr.closeBlock()
	idx := wr.nextBlock
	wr.nextBlock++
	if id == "" {
		id = "toolu_" + newID()
	}
	wr.toolBlocks[callIndex] = idx
	wr.openIndex, wr.openKind = idx, fmt.Sprintf("tool:%d", callIndex)
	wr.event("content_block_start", map[string]any{"index": idx, "content_block": map[string]any{"type": "tool_use", "id": id, "name": name, "input": map[string]any{}}})
	return idx
}

func (wr *anthropicStreamWriter) Write(p []byte) (int, error) {
	if wr.err != nil {
		return 0, wr.err
	}
	if wr.dead || wr.finished {
		return len(p), nil
	}
	if !wr.started {
		wr.start()
	}
	wr.pending = append(wr.pending, p...)
	for {
		i := bytes.IndexByte(wr.pending, '\n')
		if i < 0 {
			break
		}
		line := wr.pending[:i]
		wr.pending = wr.pending[i+1:]
		wr.processLine(line)
		if wr.err != nil {
			return 0, wr.err
		}
	}
	if len(wr.pending) > 1<<20 {
		wr.pending = nil
	}
	return len(p), nil
}

func (wr *anthropicStreamWriter) processLine(line []byte) {
	if wr.dead || wr.finished {
		return
	}
	s := strings.TrimSpace(string(line))
	if !strings.HasPrefix(s, "data:") {
		return
	}
	s = strings.TrimSpace(strings.TrimPrefix(s, "data:"))
	if s == "" || s == "[DONE]" {
		return
	}
	var chunk struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
		Usage   *usage `json:"usage"`
		Choices []struct {
			Delta struct {
				Content   json.RawMessage `json:"content"`
				ToolCalls []struct {
					Index    int    `json:"index"`
					ID       string `json:"id"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"delta"`
			FinishReason *string `json:"finish_reason"`
		} `json:"choices"`
	}
	if json.Unmarshal([]byte(s), &chunk) != nil {
		return
	}
	if chunk.Error != nil {
		msg := chunk.Error.Message
		if msg == "" {
			msg = "upstream error"
		}
		wr.event("error", map[string]any{"error": map[string]any{"type": "api_error", "message": msg}})
		wr.dead, wr.finished = true, true
		return
	}
	mergeUsage(&wr.usage, chunk.Usage)
	for _, ch := range chunk.Choices {
		if len(ch.Delta.Content) > 0 {
			var cv any
			if json.Unmarshal(ch.Delta.Content, &cv) == nil {
				if text := deltaText(cv); text != "" {
					idx := wr.ensureTextBlock()
					wr.text.WriteString(text)
					wr.contentLen += int64(len(text))
					wr.event("content_block_delta", map[string]any{"index": idx, "delta": map[string]any{"type": "text_delta", "text": text}})
				}
			}
		}
		for _, tc := range ch.Delta.ToolCalls {
			idx := wr.ensureToolBlock(tc.Index, tc.ID, tc.Function.Name)
			if tc.Function.Arguments != "" {
				wr.contentLen += int64(len(tc.Function.Arguments))
				wr.event("content_block_delta", map[string]any{"index": idx, "delta": map[string]any{"type": "input_json_delta", "partial_json": tc.Function.Arguments}})
			}
		}
		if ch.FinishReason != nil && *ch.FinishReason != "" {
			wr.finishReason = *ch.FinishReason
		}
	}
}

func (wr *anthropicStreamWriter) stopReason() (string, any) {
	reason := mapFinishReason(wr.finishReason)
	var seq any
	if reason == "end_turn" {
		text := wr.text.String()
		for _, s := range wr.stopSeqs {
			if s != "" && strings.HasSuffix(text, s) {
				return "stop_sequence", s
			}
		}
	}
	return reason, seq
}

func (wr *anthropicStreamWriter) failed() bool { return wr.dead || wr.err != nil }

func (wr *anthropicStreamWriter) finish() {
	if wr.finished || wr.dead {
		return
	}
	wr.finished = true
	wr.closeBlock()
	u := wr.Usage()
	reason, seq := wr.stopReason()
	wr.event("message_delta", map[string]any{
		"delta": map[string]any{"stop_reason": reason, "stop_sequence": seq},
		"usage": map[string]any{"output_tokens": u.CompletionTokens},
	})
	wr.event("message_stop", map[string]any{})
}

func (wr *anthropicStreamWriter) Usage() usage {
	return normalizeUsage(wr.usage, wr.promptEst, (wr.contentLen+3)/4)
}
