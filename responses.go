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

// OpenAI Responses API and Embeddings, both translated onto the shared chat
// routing core. Reasoning items and non-function tools are dropped
// (documented shortcut).

type responsesRequest struct {
	Model           string          `json:"model"`
	Instructions    string          `json:"instructions"`
	Input           json.RawMessage `json:"input"`
	Tools           []responsesTool `json:"tools"`
	ToolChoice      json.RawMessage `json:"tool_choice"`
	Stream          bool            `json:"stream"`
	Temperature     *float64        `json:"temperature"`
	TopP            *float64        `json:"top_p"`
	MaxOutputTokens *int64          `json:"max_output_tokens"`
	Reasoning       json.RawMessage `json:"reasoning"`
}

type responsesTool struct {
	Type        string          `json:"type"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

type responsesInputItem struct {
	Type      string          `json:"type"`
	Role      string          `json:"role"`
	Content   json.RawMessage `json:"content"`
	CallID    string          `json:"call_id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
	Output    json.RawMessage `json:"output"`
}

// convertResponsesContent returns either a plain string (all text parts) or
// an array of OpenAI content parts (images present).
func convertResponsesContent(raw json.RawMessage) any {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Type     string `json:"type"`
		Text     string `json:"text"`
		ImageURL string `json:"image_url"`
	}
	if json.Unmarshal(raw, &parts) != nil {
		return ""
	}
	var out []any
	var text strings.Builder
	allText := true
	for _, p := range parts {
		switch p.Type {
		case "input_text", "text", "output_text":
			text.WriteString(p.Text)
			out = append(out, map[string]any{"type": "text", "text": p.Text})
		case "input_image", "image_url":
			allText = false
			out = append(out, map[string]any{"type": "image_url", "image_url": map[string]any{"url": p.ImageURL}})
		}
	}
	if allText {
		return text.String()
	}
	return out
}

func rawTextValue(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return string(raw)
}

func responsesToOpenAI(req *responsesRequest) map[string]any {
	out := map[string]any{}
	msgs := []any{}
	if req.Instructions != "" {
		msgs = append(msgs, map[string]any{"role": "system", "content": req.Instructions})
	}
	var pendingCalls []any
	flushCalls := func() {
		if len(pendingCalls) > 0 {
			msgs = append(msgs, map[string]any{"role": "assistant", "content": nil, "tool_calls": pendingCalls})
			pendingCalls = nil
		}
	}

	var s string
	if json.Unmarshal(req.Input, &s) == nil {
		msgs = append(msgs, map[string]any{"role": "user", "content": s})
	} else {
		var items []responsesInputItem
		_ = json.Unmarshal(req.Input, &items)
		for _, it := range items {
			switch it.Type {
			case "function_call":
				args := "{}"
				if len(it.Arguments) > 0 && string(it.Arguments) != "null" {
					args = rawTextValue(it.Arguments)
				}
				pendingCalls = append(pendingCalls, map[string]any{
					"id": it.CallID, "type": "function",
					"function": map[string]any{"name": it.Name, "arguments": args},
				})
			case "function_call_output":
				flushCalls()
				msgs = append(msgs, map[string]any{"role": "tool", "tool_call_id": it.CallID, "content": rawTextValue(it.Output)})
			case "reasoning":
				// dropped: provider-specific reasoning items are not translated
			default:
				flushCalls()
				role := it.Role
				if role == "" {
					role = "user"
				}
				msgs = append(msgs, map[string]any{"role": role, "content": convertResponsesContent(it.Content)})
			}
		}
	}
	flushCalls()
	if len(msgs) == 0 {
		msgs = append(msgs, map[string]any{"role": "user", "content": ""})
	}
	out["messages"] = msgs

	if len(req.Tools) > 0 {
		var tools []any
		for _, t := range req.Tools {
			if t.Type != "function" || t.Name == "" {
				continue
			}
			fn := map[string]any{"name": t.Name, "parameters": jsonValue(t.Parameters, map[string]any{"type": "object", "properties": map[string]any{}})}
			if t.Description != "" {
				fn["description"] = t.Description
			}
			tools = append(tools, map[string]any{"type": "function", "function": fn})
		}
		if len(tools) > 0 {
			out["tools"] = tools
		}
	}
	if len(req.ToolChoice) > 0 && string(req.ToolChoice) != "null" {
		var s string
		if json.Unmarshal(req.ToolChoice, &s) == nil {
			switch s {
			case "any":
				out["tool_choice"] = "required"
			default:
				out["tool_choice"] = s
			}
		} else {
			var obj struct {
				Type string `json:"type"`
				Name string `json:"name"`
			}
			if json.Unmarshal(req.ToolChoice, &obj) == nil && obj.Type == "function" && obj.Name != "" {
				out["tool_choice"] = map[string]any{"type": "function", "function": map[string]any{"name": obj.Name}}
			}
		}
	}
	if req.MaxOutputTokens != nil {
		out["max_tokens"] = *req.MaxOutputTokens
	}
	if req.Temperature != nil {
		out["temperature"] = *req.Temperature
	}
	if req.TopP != nil {
		out["top_p"] = *req.TopP
	}
	if len(req.Reasoning) > 0 && string(req.Reasoning) != "null" {
		var r struct {
			Effort string `json:"effort"`
		}
		if json.Unmarshal(req.Reasoning, &r) == nil {
			if mode := thinkingModeNormalize(r.Effort); mode != "" {
				out["thinking_mode"] = mode
			}
		}
	}
	if req.Stream {
		out["stream"] = true
		out["stream_options"] = map[string]any{"include_usage": true}
	}
	return out
}

// auto is "" for named requests or the virtual model name ("model-router" /
// "model-router-free" / "model-router-uncensored") echoed back to the client.
func responsesDisplay(auto, canon string) string {
	if auto != "" {
		return auto
	}
	return canon
}

func responsesStatus(finish string) (string, any) {
	switch finish {
	case "length":
		return "incomplete", "max_output_tokens"
	case "content_filter":
		return "incomplete", "content_filter"
	}
	return "completed", nil
}

func responsesSkeleton(id, display, status string, output []any, u *usage, incomplete any, errObj any) map[string]any {
	now := time.Now().Unix()
	completedAt := any(nil)
	if status == "completed" || status == "incomplete" {
		completedAt = now
	}
	var uu any
	if u != nil {
		uu = map[string]any{"input_tokens": u.PromptTokens, "output_tokens": u.CompletionTokens, "total_tokens": u.TotalTokens}
	}
	if output == nil {
		output = []any{}
	}
	return map[string]any{
		"id": id, "object": "response", "created_at": now, "status": status, "model": display,
		"output": output, "usage": uu, "incomplete_details": incomplete, "error": errObj,
		"instructions": nil, "max_output_tokens": nil, "parallel_tool_calls": true,
		"previous_response_id": nil, "reasoning": map[string]any{"effort": nil, "summary": nil},
		"store": true, "temperature": nil, "text": map[string]any{"format": map[string]any{"type": "text"}},
		"tool_choice": "auto", "tools": []any{}, "top_p": nil, "truncation": "disabled",
		"metadata": map[string]any{}, "background": false, "completed_at": completedAt,
	}
}

func chatToResponses(respBytes []byte, display string, u usage) map[string]any {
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
		Usage *usage `json:"usage"`
	}
	_ = json.Unmarshal(respBytes, &resp)
	id := resp.ID
	if !strings.HasPrefix(id, "resp_") {
		id = "resp_" + newID()
	}
	output := []any{}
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
		if text != "" || len(ch.Message.ToolCalls) == 0 {
			output = append(output, map[string]any{
				"type": "message", "id": "msg_" + newID(), "role": "assistant", "status": "completed",
				"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}},
			})
		}
		for _, tc := range ch.Message.ToolCalls {
			callID := tc.ID
			if callID == "" {
				callID = "call_" + newID()
			}
			output = append(output, map[string]any{
				"type": "function_call", "id": "fc_" + newID(), "call_id": callID,
				"name": tc.Function.Name, "arguments": tc.Function.Arguments, "status": "completed",
			})
		}
	}
	status, incomplete := responsesStatus(finish)
	if resp.Usage != nil {
		u = normalizeUsage(*resp.Usage, u.PromptTokens, u.CompletionTokens)
	}
	return responsesSkeleton(id, display, status, output, &u, incomplete, nil)
}

func (s *Server) responsesAPI(w http.ResponseWriter, r *http.Request, rk *RouterKey) {
	start := time.Now()
	bodyBytes, err := readBody(r, maxV1BodyBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeErr(w, 413, "request body too large", "request_too_large")
		} else {
			writeErr(w, 400, "could not read request body", "invalid_request")
		}
		return
	}
	var req responsesRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeErr(w, 400, "invalid JSON body", "invalid_request")
		return
	}
	if strings.TrimSpace(req.Model) == "" {
		writeErr(w, 400, "model is required", "invalid_request")
		return
	}
	if len(req.Input) == 0 || string(req.Input) == "null" {
		writeErr(w, 400, "input is required", "invalid_request")
		return
	}
	bodyMap := openAIMapToRaw(responsesToOpenAI(&req))
	promptEst := estimatePrompt(bodyMap)
	routerID := ""
	if rk != nil {
		routerID = rk.ID
	}
	attempts, auto, canon := s.planAttempts(req.Model)
	display := responsesDisplay(auto, canon)
	if len(attempts) == 0 {
		s.recordChatEvent(start, canon, auto, "error", nil, usage{}, routerID)
		switch auto {
		case "model-router-free":
			writeErr(w, 503, "no free model available: add a provider key offering a free model or verify its models", "no_available_provider")
		case "model-router-uncensored":
			writeErr(w, 503, "no uncensored model available: add a provider key offering an uncensored or heretic model or verify its models", "no_available_provider")
		case "model-router":
			writeErr(w, 503, "no model available: add a provider key in the web UI and wait for its probe to finish", "no_available_provider")
		default:
			writeErr(w, 503, fmt.Sprintf("no available provider key for model %q (add/probe a key that offers it)", canon), "model_not_available")
		}
		return
	}
	if req.Stream {
		s.responsesStream(w, r, bodyMap, promptEst, display, attempts, auto, canon, routerID, start)
		return
	}
	winA, u, respBytes, fail := s.executeChat(r.Context(), start, bodyMap, "/chat/completions", promptEst, attempts, auto)
	if fail != nil {
		if fail.passthrough {
			a := fail.attempt
			s.recordChatEvent(start, canon, auto, "error", &a, usage{}, routerID)
			// Pass the sanitized upstream (OpenAI-shaped) error through untouched.
			writeRawJSON(w, fail.status, fail.body)
			return
		}
		s.recordChatEvent(start, canon, auto, "error", nil, usage{}, routerID)
		code := fail.status
		if code == 0 {
			code = 502
		}
		writeErr(w, 502, fmt.Sprintf("all providers failed (last: %d %s)", code, truncate(fail.errMsg, 200)), "all_providers_failed")
		return
	}
	out := chatToResponses(respBytes, display, u)
	w.Header().Set("X-Model-Router-Actual-Model", winA.Canonical)
	w.Header().Set("X-Model-Router-Provider", winA.Snap.Provider)
	w.Header().Set("X-Model-Router-Upstream-Key", winA.Snap.Label)
	writeJSON(w, 200, out)
	s.recordChatEvent(start, canon, auto, "ok", &winA, u, routerID)
}

func (s *Server) responsesStream(w http.ResponseWriter, r *http.Request, bodyMap map[string]json.RawMessage, promptEst int64, display string, attempts []Attempt, auto string, canon, routerID string, start time.Time) {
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
			factory := func(w http.ResponseWriter, fl http.Flusher, _ Attempt, promptEst int64) streamSink {
				wr := newResponsesStreamWriter(w, fl, display, promptEst)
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
				writeErr(w, status, truncate(extractErrorMessage([]byte(errMsg)), 1000), "invalid_request")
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
	writeErr(w, 502, fmt.Sprintf("all providers failed (last: %d %s)", code, truncate(lastErr, 200)), "all_providers_failed")
}

// ---------- Responses SSE writer ----------

type responsesStreamWriter struct {
	w            http.ResponseWriter
	fl           http.Flusher
	id           string
	display      string
	promptEst    int64
	pending      []byte
	started      bool
	finished     bool
	dead         bool
	err          error
	createdAt    int64
	nextOutput   int
	textItemID   string
	textOutput   int
	textOpen     bool
	text         strings.Builder
	contentLen   int64
	toolItems    map[int]*respToolItem
	finishReason string
	usage        usage
	completed    []any
}

type respToolItem struct {
	itemID    string
	outputIdx int
	name      string
	arguments strings.Builder
}

func newResponsesStreamWriter(w http.ResponseWriter, fl http.Flusher, display string, promptEst int64) *responsesStreamWriter {
	return &responsesStreamWriter{w: w, fl: fl, id: "resp_" + newID(), display: display, promptEst: promptEst, createdAt: time.Now().Unix(), toolItems: map[int]*respToolItem{}}
}

func (wr *responsesStreamWriter) event(name string, payload map[string]any) {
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

func (wr *responsesStreamWriter) start() {
	if wr.started {
		return
	}
	wr.started = true
	wr.event("response.created", map[string]any{"response": responsesSkeleton(wr.id, wr.display, "in_progress", nil, nil, nil, nil)})
	wr.event("response.in_progress", map[string]any{"response": responsesSkeleton(wr.id, wr.display, "in_progress", nil, nil, nil, nil)})
}

func (wr *responsesStreamWriter) closeText() {
	if !wr.textOpen {
		return
	}
	wr.textOpen = false
	itemID := wr.textItemID
	text := wr.text.String()
	wr.event("response.output_text.done", map[string]any{"item_id": itemID, "output_index": wr.textOutput, "content_index": 0, "text": text})
	wr.event("response.content_part.done", map[string]any{"item_id": itemID, "output_index": wr.textOutput, "content_index": 0, "part": map[string]any{"type": "output_text", "text": text, "annotations": []any{}}})
	wr.event("response.output_item.done", map[string]any{"output_index": wr.textOutput, "item": map[string]any{
		"type": "message", "id": itemID, "role": "assistant", "status": "completed",
		"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}},
	}})
	wr.completed = append(wr.completed, map[string]any{
		"type": "message", "id": itemID, "role": "assistant", "status": "completed",
		"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}},
	})
	wr.text.Reset()
}

func (wr *responsesStreamWriter) closeTools() {
	for _, idx := range sortedIntKeys(wr.toolItems) {
		ti := wr.toolItems[idx]
		item := map[string]any{
			"type": "function_call", "id": ti.itemID, "call_id": "call_" + ti.itemID, "name": ti.name,
			"arguments": ti.arguments.String(), "status": "completed",
		}
		wr.event("response.function_call_arguments.done", map[string]any{"item_id": ti.itemID, "output_index": ti.outputIdx, "arguments": ti.arguments.String()})
		wr.event("response.output_item.done", map[string]any{"output_index": ti.outputIdx, "item": item})
		wr.completed = append(wr.completed, item)
	}
	wr.toolItems = map[int]*respToolItem{}
}

func sortedIntKeys(m map[int]*respToolItem) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

func (wr *responsesStreamWriter) Write(p []byte) (int, error) {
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

func (wr *responsesStreamWriter) processLine(line []byte) {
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
		wr.event("error", map[string]any{"code": "api_error", "message": msg})
		wr.event("response.failed", map[string]any{"response": responsesSkeleton(wr.id, wr.display, "failed", wr.completed, nil, nil, map[string]any{"code": "api_error", "message": msg})})
		wr.dead, wr.finished = true, true
		return
	}
	mergeUsage(&wr.usage, chunk.Usage)
	for _, ch := range chunk.Choices {
		if len(ch.Delta.Content) > 0 {
			var cv any
			if json.Unmarshal(ch.Delta.Content, &cv) == nil {
				if text := deltaText(cv); text != "" {
					if !wr.textOpen {
						wr.textOpen = true
						wr.textItemID = "msg_" + newID()
						wr.textOutput = wr.nextOutput
						wr.nextOutput++
						wr.event("response.output_item.added", map[string]any{"output_index": wr.textOutput, "item": map[string]any{
							"type": "message", "id": wr.textItemID, "role": "assistant", "status": "in_progress", "content": []any{},
						}})
						wr.event("response.content_part.added", map[string]any{"item_id": wr.textItemID, "output_index": wr.textOutput, "content_index": 0,
							"part": map[string]any{"type": "output_text", "text": "", "annotations": []any{}}})
					}
					wr.text.WriteString(text)
					wr.contentLen += int64(len(text))
					wr.event("response.output_text.delta", map[string]any{"item_id": wr.textItemID, "output_index": wr.textOutput, "content_index": 0, "delta": text})
				}
			}
		}
		for _, tc := range ch.Delta.ToolCalls {
			ti := wr.toolItems[tc.Index]
			if ti == nil {
				wr.closeText()
				ti = &respToolItem{itemID: "fc_" + newID(), outputIdx: wr.nextOutput, name: tc.Function.Name}
				wr.nextOutput++
				wr.toolItems[tc.Index] = ti
				wr.event("response.output_item.added", map[string]any{"output_index": ti.outputIdx, "item": map[string]any{
					"type": "function_call", "id": ti.itemID, "call_id": "call_" + ti.itemID, "name": ti.name, "arguments": "", "status": "in_progress",
				}})
			}
			if tc.Function.Arguments != "" {
				ti.arguments.WriteString(tc.Function.Arguments)
				wr.contentLen += int64(len(tc.Function.Arguments))
				wr.event("response.function_call_arguments.delta", map[string]any{"item_id": ti.itemID, "output_index": ti.outputIdx, "delta": tc.Function.Arguments})
			}
		}
		if ch.FinishReason != nil && *ch.FinishReason != "" {
			wr.finishReason = *ch.FinishReason
		}
	}
}

func (wr *responsesStreamWriter) failed() bool { return wr.dead || wr.err != nil }

func (wr *responsesStreamWriter) finish() {
	if wr.finished || wr.dead {
		return
	}
	wr.finished = true
	wr.closeText()
	wr.closeTools()
	status, incomplete := responsesStatus(wr.finishReason)
	u := wr.Usage()
	wr.event("response.completed", map[string]any{"response": responsesSkeleton(wr.id, wr.display, status, wr.completed, &u, incomplete, nil)})
}

func (wr *responsesStreamWriter) Usage() usage {
	return normalizeUsage(wr.usage, wr.promptEst, (wr.contentLen+3)/4)
}

// ---------- embeddings ----------

func (s *Server) embeddingsAPI(w http.ResponseWriter, r *http.Request, rk *RouterKey) {
	start := time.Now()
	bodyBytes, err := readBody(r, maxV1BodyBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeErr(w, 413, "request body too large", "request_too_large")
		} else {
			writeErr(w, 400, "could not read request body", "invalid_request")
		}
		return
	}
	var bodyMap map[string]json.RawMessage
	if err := json.Unmarshal(bodyBytes, &bodyMap); err != nil {
		writeErr(w, 400, "invalid JSON body", "invalid_request")
		return
	}
	var meta struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(bodyBytes, &meta)
	if strings.TrimSpace(meta.Model) == "" {
		writeErr(w, 400, "model is required", "invalid_request")
		return
	}
	rawInput, hasInput := bodyMap["input"]
	if !hasInput || len(rawInput) == 0 || string(rawInput) == "null" {
		writeErr(w, 400, "input is required", "invalid_request")
		return
	}
	var inputVal any
	_ = json.Unmarshal(rawInput, &inputVal)
	var inputText strings.Builder
	collectStrings(inputVal, &inputText)
	promptEst := estimateTokensFromText(inputText.String())
	routerID := ""
	if rk != nil {
		routerID = rk.ID
	}
	attempts, auto, canon := s.planAttempts(meta.Model)
	if len(attempts) == 0 {
		s.recordChatEvent(start, canon, auto, "error", nil, usage{}, routerID)
		// No auto-specific message on /v1/embeddings (parity with the old API).
		writeErr(w, 503, fmt.Sprintf("no available provider key for model %q (add/probe a key that offers it)", canon), "model_not_available")
		return
	}
	winA, u, respBytes, fail := s.executeChat(r.Context(), start, bodyMap, "/embeddings", promptEst, attempts, auto)
	if fail != nil {
		if fail.passthrough {
			a := fail.attempt
			s.recordChatEvent(start, canon, auto, "error", &a, usage{}, routerID)
			writeRawJSON(w, fail.status, fail.body)
			return
		}
		s.recordChatEvent(start, canon, auto, "error", nil, usage{}, routerID)
		code := fail.status
		if code == 0 {
			code = 502
		}
		writeErr(w, 502, fmt.Sprintf("all providers failed (last: %d %s)", code, truncate(fail.errMsg, 200)), "all_providers_failed")
		return
	}
	out := respBytes
	var respMap map[string]json.RawMessage
	if json.Unmarshal(respBytes, &respMap) == nil {
		if respMap == nil {
			writeErr(w, 502, "upstream returned an invalid JSON object", "all_providers_failed")
			return
		}
		mb, _ := json.Marshal(responsesDisplay(auto, canon))
		respMap["model"] = mb
		if b2, err := json.Marshal(respMap); err == nil {
			out = b2
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Model-Router-Actual-Model", winA.Canonical)
	w.Header().Set("X-Model-Router-Provider", winA.Snap.Provider)
	w.Header().Set("X-Model-Router-Upstream-Key", winA.Snap.Label)
	w.WriteHeader(200)
	_, _ = w.Write(out)
	s.recordChatEvent(start, canon, auto, "ok", &winA, u, routerID)
}
