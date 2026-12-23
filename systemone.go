package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// SystemOne (typed questions -> probability answers) is forwarded verbatim to
// keys whose provider serves POST /systemone (Kilo Code built-in or a custom
// provider flagged system_one), with the same failover/accounting as chat.
func (s *Server) systemOne(w http.ResponseWriter, r *http.Request, rk *RouterKey) {
	start := time.Now()
	bodyBytes, err := readBody(r, maxV1BodyBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeSystemOneErr(w, 413, "request body too large")
		} else {
			writeSystemOneErr(w, 400, "could not read request body")
		}
		return
	}
	var probe struct {
		State     json.RawMessage `json:"state"`
		Questions json.RawMessage `json:"questions"`
		Model     string          `json:"model"`
	}
	if err := json.Unmarshal(bodyBytes, &probe); err != nil {
		writeSystemOneErr(w, 400, "invalid JSON body")
		return
	}
	if len(probe.State) == 0 || string(probe.State) == "null" {
		writeSystemOneErr(w, 400, "state is required")
		return
	}
	var questions map[string]json.RawMessage
	if json.Unmarshal(probe.Questions, &questions) != nil || len(questions) == 0 {
		writeSystemOneErr(w, 400, "questions with at least one question is required")
		return
	}
	routerID := ""
	if rk != nil {
		routerID = rk.ID
	}
	record := func(status, actual string, a *Attempt, u usage) {
		ev := &Event{
			TS: time.Now().Unix(), Model: "systemone", ActualModel: actual, Status: status,
			PromptTokens: u.PromptTokens, CompTokens: u.CompletionTokens,
			LatencyMS: time.Since(start).Milliseconds(), RouterID: routerID,
		}
		if a != nil {
			ev.Provider = a.Snap.Provider
			ev.UpstreamID = a.Snap.ID
			if ev.ActualModel == "" {
				ev.ActualModel = a.Canonical
			}
		}
		s.store.RecordEvent(ev, routerID, u.TotalTokens)
	}

	attempts := s.store.SystemOneCandidates(probe.Model)
	if len(attempts) == 0 {
		record("error", "", nil, usage{})
		writeSystemOneErr(w, 503, "no System One provider key available: add a Kilo Code key (or a custom provider with System One enabled) in the web UI")
		return
	}

	var lastErr string
	var lastStatus int
	for i := range attempts {
		a := &attempts[i]
		u, status, respBytes, retryAfter, errMsg := s.tryOnce(r.Context(), a, "/systemone", bodyBytes)
		if r.Context().Err() != nil {
			return // client canceled: never punish healthy keys
		}
		lat := time.Since(start).Milliseconds()
		if status == 200 {
			var resp struct {
				Model string `json:"model"`
				Usage struct {
					InputTokens  int64 `json:"input_tokens"`
					OutputTokens int64 `json:"output_tokens"`
				} `json:"usage"`
			}
			_ = json.Unmarshal(respBytes, &resp)
			if resp.Usage.InputTokens > 0 || resp.Usage.OutputTokens > 0 {
				u = usage{PromptTokens: resp.Usage.InputTokens, CompletionTokens: resp.Usage.OutputTokens}
				u.TotalTokens = u.PromptTokens + u.CompletionTokens
			}
			actual := resp.Model
			if actual == "" {
				actual = a.Canonical
			}
			s.store.RecordAttempt(a.Snap.ID, true, "", 0, lat, u.TotalTokens, "")
			w.Header().Set("X-Model-Router-Actual-Model", actual)
			w.Header().Set("X-Model-Router-Provider", a.Snap.Provider)
			w.Header().Set("X-Model-Router-Upstream-Key", a.Snap.Label)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write(respBytes)
			record("ok", actual, a, u)
			return
		}
		if retryHintApplies(status, errMsg) && !(status == 429 && retryAfter > 0) {
			// Busy upstream ("please retry"): no key cooldown, just try next key.
			lastErr, lastStatus = errMsg, status
			continue
		}
		failStatus, cooldown, retryable := classify(status, errMsg, retryAfter)
		if status == 0 {
			failStatus, cooldown, retryable = "error", 0, true
		}
		if retryable && status != 400 && status != 422 {
			s.store.RecordAttempt(a.Snap.ID, false, failStatus, cooldown, lat, 0, errMsg)
		}
		lastErr, lastStatus = errMsg, status
		if !retryable {
			record("error", "", a, usage{})
			writeRawJSON(w, status, respBytes)
			return
		}
	}
	record("error", "", nil, usage{})
	code := lastStatus
	if code == 0 {
		code = 502
	}
	writeSystemOneErr(w, 502, fmt.Sprintf("all providers failed (last: %d %s)", code, truncate(strings.TrimSpace(lastErr), 200)))
}
