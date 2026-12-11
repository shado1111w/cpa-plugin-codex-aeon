package aeon

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func setupTestServiceWithCred(t *testing.T, fh *fakeHost, extraYAML string) (*Service, Credential) {
	t.Helper()
	dir := t.TempDir()
	at := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-p0-1",
			"chatgpt_plan_type":  "pro",
		},
		"https://api.openai.com/profile": map[string]any{
			"email": "p0@example.com",
		},
	})
	svc := NewService()
	svc.SetHost(fh.call)
	svc.addRetryDelays = []time.Duration{time.Millisecond, 2 * time.Millisecond}
	cfgYAML := "data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\nwarm_pool: false\n" + extraYAML
	if _, err := svc.Handle("plugin.register", mustJSON(map[string]any{"config_yaml": []byte(cfgYAML)})); err != nil {
		t.Fatal(err)
	}
	cred := Credential{Type: ProviderID, ID: "cred-p0", AccessToken: at, AccountID: "acct-p0-1", Email: "p0@example.com"}
	if _, err := svc.Handle("auth.parse", mustJSON(map[string]any{
		"Provider": ProviderID, "FileName": "cred-p0.json", "RawJSON": mustJSON(cred),
	})); err != nil {
		t.Fatal(err)
	}
	return svc, cred
}

func TestP0AttachReconnectBeforeOutputAnd502AfterPartialOutput(t *testing.T) {
	t.Run("reconnect_once_when_no_visible_output", func(t *testing.T) {
		fh := newFakeHost()
		var mu sync.Mutex
		attachCalls := 0
		interruptCalls := 0

		fh.httpDo = func(_, _ string, _ http.Header, body []byte) (hostHTTPResponse, error) {
			var rpc struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(body, &rpc)
			switch rpc.Method {
			case RPCPrewarm:
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"thread": map[string]any{"id": "thr-reattach"}})}, nil
			case RPCAddUserMessage:
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
					"admissionOutcome": "ADMISSION_OUTCOME_STARTED",
					"turn":             map[string]any{"id": "turn-reattach"},
				})}, nil
			case RPCInterruptTurn:
				mu.Lock()
				interruptCalls++
				mu.Unlock()
				return hostHTTPResponse{StatusCode: 200, Body: []byte(`{}`)}, nil
			}
			return hostHTTPResponse{StatusCode: 404}, nil
		}

		fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
			mu.Lock()
			attachCalls++
			n := attachCalls
			mu.Unlock()
			if n == 1 {
				// First Attach drops right after turnStarted with zero visible output.
				line := string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnStarted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn-reattach"}}}}}}))
				return "st-1", [][]byte{[]byte(line + "\n")}, nil
			}
			// Second Attach delivers the actual output and completes cleanly.
			lines := []string{
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn-reattach", "itemId": "m1", "delta": "Recovered OK"}}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn-reattach", "status": "TURN_STATUS_COMPLETED"}}}}}})),
			}
			return "st-2", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
		}

		svc, cred := setupTestServiceWithCred(t, fh, "")
		res, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
			AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
			Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}),
			StorageJSON: mustJSON(cred),
		}))
		if err != nil {
			t.Fatalf("expected clean recovery after 1x reattach, got error: %v", err)
		}
		var out map[string]any
		_ = json.Unmarshal(res.(ExecutorResponse).Payload, &out)
		got := asString(asMap(asMap(out["choices"].([]any)[0])["message"])["content"])
		if got != "Recovered OK" {
			t.Fatalf("expected 'Recovered OK', got %q", got)
		}
		mu.Lock()
		if attachCalls != 2 || interruptCalls != 0 {
			mu.Unlock()
			t.Fatalf("expected attachCalls=2 interruptCalls=0, got %d / %d", attachCalls, interruptCalls)
		}
		mu.Unlock()
	})

	t.Run("partial_output_truncation_returns_502_stream_lost_and_interrupts", func(t *testing.T) {
		fh := newFakeHost()
		var mu sync.Mutex
		attachCalls := 0
		interruptCh := make(chan string, 1)

		fh.httpDo = func(_, _ string, _ http.Header, body []byte) (hostHTTPResponse, error) {
			var rpc struct {
				Method  string         `json:"method"`
				Request map[string]any `json:"request"`
			}
			_ = json.Unmarshal(body, &rpc)
			switch rpc.Method {
			case RPCPrewarm:
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"thread": map[string]any{"id": "thr-partial"}})}, nil
			case RPCAddUserMessage:
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
					"admissionOutcome": "ADMISSION_OUTCOME_STARTED",
					"turn":             map[string]any{"id": "turn-partial"},
				})}, nil
			case RPCInterruptTurn:
				select {
				case interruptCh <- asString(rpc.Request["turnId"]):
				default:
				}
				return hostHTTPResponse{StatusCode: 200, Body: []byte(`{}`)}, nil
			}
			return hostHTTPResponse{StatusCode: 404}, nil
		}

		fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
			mu.Lock()
			attachCalls++
			mu.Unlock()
			// Emits partial delta, then EOF WITHOUT turnCompleted.
			line := string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn-partial", "itemId": "m1", "delta": "Half-baked"}}}}}))
			return "st-partial", [][]byte{[]byte(line + "\n")}, nil
		}

		svc, cred := setupTestServiceWithCred(t, fh, "")
		_, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
			AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
			Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}),
			StorageJSON: mustJSON(cred),
		}))
		apiErr, ok := err.(*APIError)
		if !ok || apiErr.Status != 502 || apiErr.Code != "stream_lost" {
			t.Fatalf("expected 502 stream_lost, got %#v", err)
		}
		mu.Lock()
		if attachCalls != 1 {
			mu.Unlock()
			t.Fatalf("must NOT reattach after partial visible output, attachCalls=%d", attachCalls)
		}
		mu.Unlock()
		select {
		case tid := <-interruptCh:
			if tid != "turn-partial" {
				t.Fatalf("expected InterruptTurn for turn-partial, got %q", tid)
			}
		case <-time.After(time.Second):
			t.Fatalf("expected InterruptTurn to be called on truncated stream")
		}
	})
}

func TestP0StartIfIdleIdempotentRetryAndBusyFallback(t *testing.T) {
	fh := newFakeHost()
	var mu sync.Mutex
	prewarmSeq := 0
	var addReqs []map[string]any
	addAttemptsOnThread1 := 0

	fh.httpDo = func(_, _ string, _ http.Header, body []byte) (hostHTTPResponse, error) {
		var rpc struct {
			Method  string         `json:"method"`
			Request map[string]any `json:"request"`
		}
		_ = json.Unmarshal(body, &rpc)
		switch rpc.Method {
		case RPCPrewarm:
			mu.Lock()
			prewarmSeq++
			tid := "thr-p0-" + string(rune('0'+prewarmSeq))
			mu.Unlock()
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"thread": map[string]any{"id": tid}})}, nil
		case RPCResume:
			return hostHTTPResponse{StatusCode: 200, Body: []byte(`{}`)}, nil
		case RPCAddUserMessage:
			mu.Lock()
			addReqs = append(addReqs, rpc.Request)
			tid := asString(rpc.Request["threadId"])
			if tid == "thr-p0-1" {
				addAttemptsOnThread1++
				att := addAttemptsOnThread1
				mu.Unlock()
				// Turn 1 attempt 1: transient 503 -> must retry with SAME clientUserMessageId.
				if att == 1 {
					return hostHTTPResponse{StatusCode: 503, Body: []byte(`{"message":"transient backend hiccup"}`)}, nil
				}
				// Turn 1 attempt 2: ADMISSION_OUTCOME_DUPLICATE -> treated as accepted!
				if att == 2 {
					return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
						"admissionOutcome": "ADMISSION_OUTCOME_DUPLICATE",
						"turn":             map[string]any{"id": "turn-1"},
					})}, nil
				}
				// Turn 2 on reused thr-p0-1: THREAD_BUSY -> classified 409 and falls back to fresh thr-p0-2!
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
					"admissionOutcome": "ADMISSION_OUTCOME_THREAD_BUSY",
				})}, nil
			}
			mu.Unlock()
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"admissionOutcome": "ADMISSION_OUTCOME_STARTED",
				"turn":             map[string]any{"id": "turn-2"},
			})}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}

	fh.streamOpen = func(_, _ string, _ http.Header, body []byte) (string, [][]byte, error) {
		var rpc struct {
			Request map[string]any `json:"request"`
		}
		_ = json.Unmarshal(body, &rpc)
		tid := asString(rpc.Request["threadId"])
		turnID := "turn-1"
		reply := "First reply"
		if tid == "thr-p0-2" {
			turnID = "turn-2"
			reply = "Fallback reply"
		}
		lines := []string{
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": turnID, "itemId": "m", "delta": reply}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": turnID, "status": "TURN_STATUS_COMPLETED"}}}}}})),
		}
		return "st-" + tid, [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
	}

	svc, cred := setupTestServiceWithCred(t, fh, "")

	// Turn 1: transient 503 then ADMISSION_OUTCOME_DUPLICATE on thr-p0-1
	res1, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
		Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "messages": []any{map[string]any{"role": "user", "content": "msg1"}}}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatalf("turn 1 failed: %v", err)
	}
	var out1 map[string]any
	_ = json.Unmarshal(res1.(ExecutorResponse).Payload, &out1)
	if asString(asMap(asMap(out1["choices"].([]any)[0])["message"])["content"]) != "First reply" {
		t.Fatalf("unexpected turn 1 output: %+v", out1)
	}

	mu.Lock()
	if len(addReqs) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 AddUserMessage attempts on turn 1, got %d", len(addReqs))
	}
	if int(asFloat(addReqs[0]["mode"])) != 3 || int(asFloat(addReqs[1]["mode"])) != 3 {
		mu.Unlock()
		t.Fatalf("expected mode=3 (StartIfIdle) on all AddUserMessage calls, got %v / %v", addReqs[0]["mode"], addReqs[1]["mode"])
	}
	if asString(addReqs[0]["clientUserMessageId"]) == "" || asString(addReqs[0]["clientUserMessageId"]) != asString(addReqs[1]["clientUserMessageId"]) {
		mu.Unlock()
		t.Fatalf("expected identical clientUserMessageId across retries, got %q vs %q", addReqs[0]["clientUserMessageId"], addReqs[1]["clientUserMessageId"])
	}
	mu.Unlock()

	// Turn 2: reuses thr-p0-1, gets THREAD_BUSY (409) -> must fall back to fresh thr-p0-2 with full history!
	res2, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
		Payload: mustJSON(map[string]any{
			"model": "gpt-6.2-sol",
			"messages": []any{
				map[string]any{"role": "user", "content": "msg1"},
				map[string]any{"role": "assistant", "content": "First reply"},
				map[string]any{"role": "user", "content": "msg2"},
			},
		}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatalf("turn 2 fallback failed: %v", err)
	}
	var out2 map[string]any
	_ = json.Unmarshal(res2.(ExecutorResponse).Payload, &out2)
	if asString(asMap(asMap(out2["choices"].([]any)[0])["message"])["content"]) != "Fallback reply" {
		t.Fatalf("unexpected turn 2 output: %+v", out2)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(addReqs) != 4 {
		t.Fatalf("expected 4 total AddUserMessage calls (2 on turn1 + 1 busy + 1 fallback), got %d", len(addReqs))
	}
	fallbackAdd := addReqs[3]
	if asString(fallbackAdd["threadId"]) != "thr-p0-2" {
		t.Fatalf("expected fallback on fresh thread thr-p0-2, got %v", fallbackAdd["threadId"])
	}
	vals := asMap(fallbackAdd["input"])["values"].([]any)
	fullTxt := asString(asMap(asMap(vals[0])["text"])["text"])
	if !strings.Contains(fullTxt, "msg1") || !strings.Contains(fullTxt, "First reply") || !strings.Contains(fullTxt, "msg2") {
		t.Fatalf("expected full history replay after THREAD_BUSY fallback, got %q", fullTxt)
	}
}

func TestP0UnknownThreadFallbackAndServiceTierNullReset(t *testing.T) {
	fh := newFakeHost()
	var mu sync.Mutex
	prewarmSeq := 0
	var addReqs []map[string]any
	failChain404 := false

	fh.httpDo = func(_, _ string, _ http.Header, body []byte) (hostHTTPResponse, error) {
		var rpc struct {
			Method  string         `json:"method"`
			Request map[string]any `json:"request"`
		}
		_ = json.Unmarshal(body, &rpc)
		switch rpc.Method {
		case RPCPrewarm:
			mu.Lock()
			prewarmSeq++
			tid := "thr-chain-" + string(rune('0'+prewarmSeq))
			mu.Unlock()
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"thread":      map[string]any{"id": tid},
				"serviceTier": rpc.Request["serviceTier"],
			})}, nil
		case RPCResume:
			mu.Lock()
			shouldFail := failChain404 && asString(rpc.Request["threadId"]) == "thr-chain-1"
			mu.Unlock()
			if shouldFail {
				return hostHTTPResponse{StatusCode: 404, Body: []byte(`{"message":"unknown thread thr-chain-1"}`)}, nil
			}
			return hostHTTPResponse{StatusCode: 200, Body: []byte(`{}`)}, nil
		case RPCAddUserMessage:
			mu.Lock()
			addReqs = append(addReqs, rpc.Request)
			tid := asString(rpc.Request["threadId"])
			n := len(addReqs)
			mu.Unlock()
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"admissionOutcome": "ADMISSION_OUTCOME_STARTED",
				"turn":             map[string]any{"id": "turn-" + tid + "-" + string(rune('0'+n))},
			})}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}

	fh.streamOpen = func(_, _ string, _ http.Header, body []byte) (string, [][]byte, error) {
		lines := []string{
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"itemId": "m", "delta": "OK"}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"status": "TURN_STATUS_COMPLETED"}}}}}})),
		}
		return "st-ok", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
	}

	svc, cred := setupTestServiceWithCred(t, fh, "")

	// Turn 1 (openai-response with service_tier="fast"): establishes previous_response_id chain on thr-chain-1.
	res1, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai-response",
		Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "service_tier": "fast", "input": "step 1"}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	var obj1 map[string]any
	_ = json.Unmarshal(res1.(ExecutorResponse).Payload, &obj1)
	respID1 := asString(obj1["id"])
	if respID1 == "" {
		t.Fatalf("missing response id in turn 1: %+v", obj1)
	}

	// Turn 2: reuses thr-chain-1 via previous_response_id WITHOUT service_tier -> MUST send serviceTier: {"null": {}}.
	res2, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai-response",
		Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "previous_response_id": respID1, "input": "step 2"}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	var obj2 map[string]any
	_ = json.Unmarshal(res2.(ExecutorResponse).Payload, &obj2)
	if asString(obj2["service_tier"]) != "default" {
		t.Fatalf("expected service_tier cleared to 'default', got %q", obj2["service_tier"])
	}
	mu.Lock()
	stField := asMap(addReqs[1]["serviceTier"])
	mu.Unlock()
	if stField == nil {
		t.Fatalf("expected explicit serviceTier null object on reused thread, got nil")
	}
	if _, hasNull := stField["null"]; !hasNull {
		t.Fatalf("expected serviceTier.null on reused thread, got %+v", stField)
	}

	// Turn 3: thr-chain-1 expires (HTTP 404 unknown thread) -> must evict chain and transparently prewarm thr-chain-2!
	mu.Lock()
	failChain404 = true
	mu.Unlock()
	_, err = svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai-response",
		Payload: mustJSON(map[string]any{
			"model":                "gpt-6.2-sol",
			"previous_response_id": respID1,
			"input": []any{
				map[string]any{"role": "user", "content": "old context"},
				map[string]any{"role": "user", "content": "step 3"},
			},
		}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatalf("expected transparent 404 fallback, got error: %v", err)
	}
	mu.Lock()
	thirdAdd := addReqs[2]
	mu.Unlock()
	if asString(thirdAdd["threadId"]) != "thr-chain-2" {
		t.Fatalf("expected fallback to thr-chain-2, got %v", thirdAdd["threadId"])
	}
	if _, stillCached := svc.sessions.getChain(respID1); stillCached {
		t.Fatalf("expected stale chain %s to be deleted after 404", respID1)
	}
}

func TestP0CodexErrorInfoClassificationAndModelReroutedHeaders(t *testing.T) {
	cases := []struct {
		name           string
		codexErrorInfo any
		willRetry      bool
		wantStatus     int
		wantRetryable  bool
		wantCredScoped bool
	}{
		{
			name:           "server_overloaded_string",
			codexErrorInfo: "SERVER_OVERLOADED",
			willRetry:      true,
			wantStatus:     503,
			wantRetryable:  true,
			wantCredScoped: false,
		},
		{
			name:           "usage_limit_object",
			codexErrorInfo: map[string]any{"string": "USAGE_LIMIT_EXCEEDED"},
			willRetry:      true,
			wantStatus:     429,
			wantRetryable:  true,
			wantCredScoped: true,
		},
		{
			name:           "unauthorized",
			codexErrorInfo: "UNAUTHORIZED",
			willRetry:      false,
			wantStatus:     401,
			wantRetryable:  false,
			wantCredScoped: true,
		},
		{
			name:           "context_window",
			codexErrorInfo: "CONTEXT_WINDOW_EXCEEDED",
			willRetry:      false,
			wantStatus:     400,
			wantRetryable:  false,
			wantCredScoped: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fh := newFakeHost()
			interruptCh := make(chan bool, 1)
			fh.httpDo = func(_, _ string, _ http.Header, body []byte) (hostHTTPResponse, error) {
				var rpc struct {
					Method string `json:"method"`
				}
				_ = json.Unmarshal(body, &rpc)
				switch rpc.Method {
				case RPCPrewarm:
					return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"thread": map[string]any{"id": "thr-err"}})}, nil
				case RPCAddUserMessage:
					return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"turn": map[string]any{"id": "turn-err"}})}, nil
				case RPCInterruptTurn:
					select {
					case interruptCh <- true:
					default:
					}
					return hostHTTPResponse{StatusCode: 200, Body: []byte(`{}`)}, nil
				}
				return hostHTTPResponse{StatusCode: 404}, nil
			}
			fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
				line := string(mustJSON(map[string]any{
					"result": map[string]any{
						"notification": map[string]any{
							"error": map[string]any{
								"params": map[string]any{
									"willRetry": tc.willRetry,
									"error": map[string]any{
										"message":           "upstream failed",
										"codexErrorInfo":    tc.codexErrorInfo,
										"additionalDetails": "detail-info",
									},
								},
							},
						},
					},
				}))
				return "st-err", [][]byte{[]byte(line + "\n")}, nil
			}

			svc, cred := setupTestServiceWithCred(t, fh, "")
			_, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
				AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
				Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}),
				StorageJSON: mustJSON(cred),
			}))
			apiErr, ok := err.(*APIError)
			if !ok {
				t.Fatalf("expected *APIError, got %#v", err)
			}
			if apiErr.Status != tc.wantStatus || apiErr.Retryable != tc.wantRetryable || apiErr.CredentialScoped != tc.wantCredScoped {
				t.Fatalf("got status=%d retryable=%v credScoped=%v, want %d %v %v (msg=%q)",
					apiErr.Status, apiErr.Retryable, apiErr.CredentialScoped,
					tc.wantStatus, tc.wantRetryable, tc.wantCredScoped, apiErr.Message)
			}
			if !strings.Contains(apiErr.Message, "detail-info") {
				t.Fatalf("expected additionalDetails in message, got %q", apiErr.Message)
			}
			select {
			case <-interruptCh:
			case <-time.After(time.Second):
				t.Fatalf("expected InterruptTurn fast-fail on %s", tc.name)
			}
		})
	}

	t.Run("two_consecutive_willRetry_errors_fast_fail", func(t *testing.T) {
		fh := newFakeHost()
		fh.httpDo = func(_, _ string, _ http.Header, body []byte) (hostHTTPResponse, error) {
			var rpc struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(body, &rpc)
			switch rpc.Method {
			case RPCPrewarm:
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"thread": map[string]any{"id": "thr-wr"}})}, nil
			case RPCAddUserMessage:
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"turn": map[string]any{"id": "turn-wr"}})}, nil
			case RPCInterruptTurn:
				return hostHTTPResponse{StatusCode: 200, Body: []byte(`{}`)}, nil
			}
			return hostHTTPResponse{StatusCode: 404}, nil
		}
		fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
			errLine := string(mustJSON(map[string]any{
				"result": map[string]any{
					"notification": map[string]any{
						"error": map[string]any{
							"params": map[string]any{
								"willRetry": true,
								"error":     map[string]any{"message": "flaky internal blip"},
							},
						},
					},
				},
			}))
			okLine := string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn-wr", "status": "TURN_STATUS_COMPLETED"}}}}}}))
			return "st-wr", [][]byte{[]byte(errLine + "\n" + errLine + "\n" + okLine + "\n")}, nil
		}
		svc, cred := setupTestServiceWithCred(t, fh, "")
		_, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
			AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
			Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}),
			StorageJSON: mustJSON(cred),
		}))
		apiErr, ok := err.(*APIError)
		if !ok || apiErr.Status != 502 {
			t.Fatalf("expected 502 after 2 consecutive willRetry errors, got %#v", err)
		}
	})

	t.Run("model_rerouted_populates_headers_and_metadata", func(t *testing.T) {
		fh := newFakeHost()
		fh.httpDo = func(_, _ string, _ http.Header, body []byte) (hostHTTPResponse, error) {
			var rpc struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(body, &rpc)
			switch rpc.Method {
			case RPCPrewarm:
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"thread": map[string]any{"id": "thr-rr"}})}, nil
			case RPCAddUserMessage:
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"turn": map[string]any{"id": "turn-rr"}})}, nil
			}
			return hostHTTPResponse{StatusCode: 404}, nil
		}
		fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
			lines := []string{
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"modelRerouted": map[string]any{"params": map[string]any{"turnId": "turn-rr", "fromModel": "gpt-6.2-astra", "toModel": "gpt-6.2-sol", "reason": "high_load"}}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn-rr", "itemId": "m", "delta": "rerouted ok"}}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn-rr", "status": "TURN_STATUS_COMPLETED"}}}}}})),
			}
			return "st-rr", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
		}
		svc, cred := setupTestServiceWithCred(t, fh, "")
		resAny, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
			AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-astra", Format: "openai",
			Payload:     mustJSON(map[string]any{"model": "gpt-6.2-astra", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}),
			StorageJSON: mustJSON(cred),
		}))
		if err != nil {
			t.Fatal(err)
		}
		res := resAny.(ExecutorResponse)
		if res.Headers.Get("X-Codex-Rerouted-From") != "gpt-6.2-astra" ||
			res.Headers.Get("X-Codex-Rerouted-To") != "gpt-6.2-sol" ||
			res.Headers.Get("X-Codex-Rerouted-Reason") != "high_load" {
			t.Fatalf("missing reroute headers: %+v", res.Headers)
		}
		if res.Metadata["rerouted_to"] != "gpt-6.2-sol" || res.Metadata["rerouted_reason"] != "high_load" {
			t.Fatalf("missing reroute metadata: %+v", res.Metadata)
		}
	})
}
