package aeon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestP2FourMiBImageTrimmingAnd413SingleImageOverflow(t *testing.T) {
	// 2.2 MiB each -> 2 images = ~4.4 MiB (> 3.75 MiB limit), 1 newest image = ~2.2 MiB (<= 3.75 MiB limit).
	imgOld := "data:image/png;base64," + strings.Repeat("A", 2*1024*1024+200*1024)
	imgNew := "data:image/png;base64," + strings.Repeat("B", 2*1024*1024+200*1024)
	imgHuge := "data:image/png;base64," + strings.Repeat("C", 4*1024*1024)

	t.Run("drops_oldest_images_and_preserves_newest", func(t *testing.T) {
		fh := newFakeHost()
		var capturedAdd map[string]any
		fh.httpDo = func(_, _ string, _ http.Header, body []byte) (hostHTTPResponse, error) {
			var rpc struct {
				Method  string         `json:"method"`
				Request map[string]any `json:"request"`
			}
			_ = json.Unmarshal(body, &rpc)
			switch rpc.Method {
			case RPCPrewarm:
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"thread": map[string]any{"id": "thr-img"}})}, nil
			case RPCAddUserMessage:
				capturedAdd = rpc.Request
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
					"admissionOutcome": "ADMISSION_OUTCOME_STARTED",
					"turn":             map[string]any{"id": "turn-img"},
				})}, nil
			}
			return hostHTTPResponse{StatusCode: 404}, nil
		}
		fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
			lines := []string{
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn-img", "itemId": "m", "delta": "saw newest"}}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn-img", "status": "TURN_STATUS_COMPLETED"}}}}}})),
			}
			return "st-img", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
		}

		svc, cred := setupTestServiceWithCred(t, fh, "")
		_, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
			AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
			Payload: mustJSON(map[string]any{
				"model": "gpt-6.2-sol",
				"messages": []any{
					map[string]any{
						"role": "user",
						"content": []any{
							map[string]any{"type": "text", "text": "compare these"},
							map[string]any{"type": "image_url", "image_url": map[string]any{"url": imgOld}},
							map[string]any{"type": "image_url", "image_url": map[string]any{"url": imgNew}},
						},
					},
				},
			}),
			StorageJSON: mustJSON(cred),
		}))
		if err != nil {
			t.Fatalf("expected oldest image to be trimmed cleanly, got error: %v", err)
		}
		vals, _ := asMap(capturedAdd["input"])["values"].([]any)
		if len(vals) != 3 {
			t.Fatalf("expected 3 input items (text + omitted placeholder + newest image), got %d", len(vals))
		}
		omittedTxt := asString(asMap(asMap(vals[1])["text"])["text"])
		if omittedTxt != imageOmittedPlaceholder {
			t.Fatalf("expected oldest image replaced by %q, got %q", imageOmittedPlaceholder, omittedTxt)
		}
		keptURL := asString(asMap(asMap(asMap(vals[2])["image"])["image"])["url"])
		if keptURL != imgNew {
			t.Fatalf("expected newest image to be preserved verbatim")
		}
	})

	t.Run("single_oversized_image_returns_413_without_calling_upstream", func(t *testing.T) {
		fh := newFakeHost()
		addCalled := false
		fh.httpDo = func(_, _ string, _ http.Header, body []byte) (hostHTTPResponse, error) {
			var rpc struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(body, &rpc)
			switch rpc.Method {
			case RPCPrewarm:
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"thread": map[string]any{"id": "thr-413"}})}, nil
			case RPCAddUserMessage:
				addCalled = true
				return hostHTTPResponse{StatusCode: 200, Body: []byte(`{}`)}, nil
			}
			return hostHTTPResponse{StatusCode: 404}, nil
		}
		fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
			return "st-413", nil, nil
		}

		svc, cred := setupTestServiceWithCred(t, fh, "")
		_, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
			AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
			Payload: mustJSON(map[string]any{
				"model": "gpt-6.2-sol",
				"messages": []any{
					map[string]any{
						"role": "user",
						"content": []any{
							map[string]any{"type": "image_url", "image_url": map[string]any{"url": imgHuge}},
						},
					},
				},
			}),
			StorageJSON: mustJSON(cred),
		}))
		apiErr, ok := err.(*APIError)
		if !ok || apiErr.Status != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected HTTP 413 payload_too_large, got %#v", err)
		}
		if addCalled {
			t.Fatalf("must NOT send oversized AddUserMessage to upstream")
		}
	})
}

func TestP2ImageGenerationPassthroughAllProtocolsAndHistoryPlaceholder(t *testing.T) {
	sampleB64 := "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
	revised := "A crisp minimalist pelican riding a bicycle"

	makeImageGenHost := func() *fakeHost {
		fh := newFakeHost()
		fh.httpDo = func(_, _ string, _ http.Header, body []byte) (hostHTTPResponse, error) {
			var rpc struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(body, &rpc)
			switch rpc.Method {
			case RPCPrewarm:
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"thread": map[string]any{"id": "thr-ig"}})}, nil
			case RPCAddUserMessage:
				return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
					"admissionOutcome": "ADMISSION_OUTCOME_STARTED",
					"turn":             map[string]any{"id": "turn-ig"},
				})}, nil
			}
			return hostHTTPResponse{StatusCode: 404}, nil
		}
		fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
			lines := []string{
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemCompleted": map[string]any{"params": map[string]any{
					"turnId": "turn-ig",
					"item": map[string]any{
						"imageGeneration": map[string]any{
							"id":            "ig_pelican_1",
							"result":        sampleB64,
							"revisedPrompt": revised,
						},
					},
				}}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn-ig", "itemId": "m1", "delta": "Here is your image."}}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn-ig", "status": "TURN_STATUS_COMPLETED"}}}}}})),
			}
			return "st-ig", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
		}
		return fh
	}

	// 1. Non-streaming: openai, openai-response, claude
	t.Run("non_stream_all_three_protocols", func(t *testing.T) {
		svc, cred := setupTestServiceWithCred(t, makeImageGenHost(), "")

		// OpenAI Chat Completions
		resOpenAI, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
			AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
			Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "messages": []any{map[string]any{"role": "user", "content": "draw pelican"}}}),
			StorageJSON: mustJSON(cred),
		}))
		if err != nil {
			t.Fatal(err)
		}
		var oai map[string]any
		_ = json.Unmarshal(resOpenAI.(ExecutorResponse).Payload, &oai)
		msg := asMap(asMap(oai["choices"].([]any)[0])["message"])
		imgs, _ := msg["images"].([]any)
		if len(imgs) != 1 || asString(asMap(asMap(imgs[0])["image_url"])["url"]) != "data:image/png;base64,"+sampleB64 {
			t.Fatalf("unexpected openai message.images: %+v", msg["images"])
		}

		// OpenAI Responses
		resResp, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
			AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai-response",
			Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "input": "draw pelican"}),
			StorageJSON: mustJSON(cred),
		}))
		if err != nil {
			t.Fatal(err)
		}
		var ro map[string]any
		_ = json.Unmarshal(resResp.(ExecutorResponse).Payload, &ro)
		foundIG := false
		for _, item := range ro["output"].([]any) {
			m := asMap(item)
			if asString(m["type"]) == "image_generation_call" && asString(m["result"]) == sampleB64 && asString(m["revised_prompt"]) == revised {
				foundIG = true
			}
		}
		if !foundIG {
			t.Fatalf("expected image_generation_call in responses output, got %+v", ro["output"])
		}

		// Claude Messages
		resClaude, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
			AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "claude",
			Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "messages": []any{map[string]any{"role": "user", "content": "draw pelican"}}}),
			StorageJSON: mustJSON(cred),
		}))
		if err != nil {
			t.Fatal(err)
		}
		var co map[string]any
		_ = json.Unmarshal(resClaude.(ExecutorResponse).Payload, &co)
		foundClaudeImg := false
		for _, blk := range co["content"].([]any) {
			m := asMap(blk)
			src := asMap(m["source"])
			if asString(m["type"]) == "image" && asString(src["type"]) == "base64" && asString(src["media_type"]) == "image/png" && asString(src["data"]) == sampleB64 {
				foundClaudeImg = true
			}
		}
		if !foundClaudeImg {
			t.Fatalf("expected image content block in claude response, got %+v", co["content"])
		}
	})

	// 2. Streaming: openai, openai-response, claude
	t.Run("stream_all_three_protocols", func(t *testing.T) {
		for _, proto := range []string{"openai", "openai-response", "claude"} {
			fh := makeImageGenHost()
			svc, cred := setupTestServiceWithCred(t, fh, "")
			sid := "down-" + proto
			var payload []byte
			switch proto {
			case "openai-response":
				payload = mustJSON(map[string]any{"model": "gpt-6.2-sol", "stream": true, "input": "draw"})
			default:
				payload = mustJSON(map[string]any{"model": "gpt-6.2-sol", "stream": true, "messages": []any{map[string]any{"role": "user", "content": "draw"}}})
			}
			_, err := svc.Handle("executor.execute_stream", mustJSON(ExecutorRequest{
				AuthID: cred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: proto, Stream: true, StreamID: sid,
				Payload:     payload,
				StorageJSON: mustJSON(cred),
			}))
			if err != nil {
				t.Fatalf("stream %s failed: %v", proto, err)
			}
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				fh.mu.Lock()
				_, closed := fh.closed[sid]
				fh.mu.Unlock()
				if closed {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			fh.mu.Lock()
			var combined strings.Builder
			for _, c := range fh.emitted[sid] {
				combined.Write(c)
				combined.WriteByte('\n')
			}
			fh.mu.Unlock()
			all := combined.String()
			if !strings.Contains(all, sampleB64) {
				t.Fatalf("protocol %s stream did not emit generated image base64: %s", proto, all)
			}
			switch proto {
			case "openai":
				if !strings.Contains(all, `"images"`) {
					t.Fatalf("openai stream missing delta.images: %s", all)
				}
			case "openai-response":
				if !strings.Contains(all, `"image_generation_call"`) {
					t.Fatalf("openai-response stream missing image_generation_call: %s", all)
				}
			case "claude":
				if !strings.Contains(all, `"type":"image"`) {
					t.Fatalf("claude stream missing image content_block: %s", all)
				}
			}
		}
	})

	// 3. Subsequent multi-turn context replaces historical generated image bytes with lightweight placeholder.
	t.Run("multiturn_history_replaces_generated_images_with_placeholder", func(t *testing.T) {
		cfg := DefaultConfig()
		hugeB64 := strings.Repeat("Z", 50000)

		// Responses history with image_generation_call
		pResp, err := ParseRequest("openai-response", "gpt-6.2-sol", mustJSON(map[string]any{
			"model": "gpt-6.2-sol",
			"input": []any{
				map[string]any{"role": "user", "content": "draw a cat"},
				map[string]any{"type": "image_generation_call", "id": "ig_1", "status": "completed", "result": hugeB64, "revised_prompt": "fluffy cat"},
				map[string]any{"role": "user", "content": "now make it blue"},
			},
		}), cfg, "")
		if err != nil {
			t.Fatal(err)
		}
		serializedResp := string(mustJSON(pResp.InputItems))
		if strings.Contains(serializedResp, hugeB64) || !strings.Contains(serializedResp, "[Generated Image: fluffy cat]") {
			t.Fatalf("expected lightweight placeholder without base64 bytes, got: %s", serializedResp)
		}

		// OpenAI Chat history with assistant message.images
		pChat, err := ParseRequest("openai", "gpt-6.2-sol", mustJSON(map[string]any{
			"model": "gpt-6.2-sol",
			"messages": []any{
				map[string]any{"role": "user", "content": "draw a dog"},
				map[string]any{
					"role":    "assistant",
					"content": "Done!",
					"images":  []any{map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:image/png;base64," + hugeB64}}},
				},
				map[string]any{"role": "user", "content": "add a hat"},
			},
		}), cfg, "")
		if err != nil {
			t.Fatal(err)
		}
		serializedChat := string(mustJSON(pChat.InputItems))
		if strings.Contains(serializedChat, hugeB64) || !strings.Contains(serializedChat, "[Generated Image]") {
			t.Fatalf("expected lightweight placeholder in chat history, got: %s", serializedChat)
		}

		// Claude history with assistant base64 image block
		pClaude, err := ParseRequest("claude", "gpt-6.2-sol", mustJSON(map[string]any{
			"model": "gpt-6.2-sol",
			"messages": []any{
				map[string]any{"role": "user", "content": "draw a tree"},
				map[string]any{
					"role": "assistant",
					"content": []any{
						map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/png", "data": hugeB64}},
						map[string]any{"type": "text", "text": "Here you go"},
					},
				},
				map[string]any{"role": "user", "content": "make it autumn"},
			},
		}), cfg, "")
		if err != nil {
			t.Fatal(err)
		}
		serializedClaude := string(mustJSON(pClaude.InputItems))
		if strings.Contains(serializedClaude, hugeB64) || !strings.Contains(serializedClaude, "[Generated Image]") {
			t.Fatalf("expected lightweight placeholder in claude history, got: %s", serializedClaude)
		}
	})
}

func TestP2RedactedErrorRingBufferAndHTTPTestServerE2E(t *testing.T) {
	// 1. Verify ring buffer capacity (100), secret redaction, and GET/DELETE /errors management endpoints.
	fh := newFakeHost()
	svc, cred := setupTestServiceWithCred(t, fh, "")

	fakeJWT := makeFakeJWT(map[string]any{"sub": "user-secret-1234567890"})
	rawErrMsg := "upstream rejected Authorization: Bearer supersecret_bearer_token_999 jwt=" + fakeJWT + " rt=rt_secret_refresh_999 key=sk-proj-secretkey1234567890"
	for i := 0; i < 120; i++ {
		svc.recordErrorLog(cred, fmt.Sprintf("gpt-6.2-sol-%d", i), ExecMeta{
			ReroutedFrom:   "gpt-6.2-astra",
			ReroutedTo:     "gpt-6.2-sol",
			ReroutedReason: "capacity",
		}, fail(503, "server_overloaded", rawErrMsg))
	}

	respAny, err := svc.Handle("management.handle", mustJSON(ManagementRequest{
		Method: http.MethodGet,
		Path:   managementAPIBase + "/errors",
	}))
	if err != nil {
		t.Fatal(err)
	}
	resp := respAny.(ManagementResponse)
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 on GET /errors, got %d", resp.StatusCode)
	}
	var out struct {
		Items    []UpstreamErrorLog `json:"items"`
		Count    int                `json:"count"`
		Capacity int                `json:"capacity"`
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatal(err)
	}
	if out.Count != 100 || len(out.Items) != 100 || out.Capacity != 100 {
		t.Fatalf("expected ring buffer capped at 100, got count=%d len=%d cap=%d", out.Count, len(out.Items), out.Capacity)
	}
	// Newest entry first (i=119)
	newest := out.Items[0]
	if newest.Model != "gpt-6.2-sol-119" || !newest.Rerouted || newest.ReroutedTo != "gpt-6.2-sol" || newest.HTTPStatus != 503 {
		t.Fatalf("unexpected newest error log entry: %+v", newest)
	}
	// Verify complete secret redaction
	for _, leak := range []string{"supersecret_bearer_token_999", fakeJWT, "rt_secret_refresh_999", "sk-proj-secretkey1234567890", cred.AccessToken} {
		if strings.Contains(newest.Message, leak) {
			t.Fatalf("secret %q leaked into error log: %q", leak, newest.Message)
		}
	}

	// Clear logs via DELETE /errors
	delAny, err := svc.Handle("management.handle", mustJSON(ManagementRequest{
		Method: http.MethodDelete,
		Path:   managementAPIBase + "/errors",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if delAny.(ManagementResponse).StatusCode != 200 {
		t.Fatalf("expected 200 on DELETE /errors")
	}
	if got := len(svc.errorLogs.listNewestFirst()); got != 0 {
		t.Fatalf("expected 0 logs after DELETE /errors, got %d", got)
	}

	// 2. End-to-end httptest.Server verifying direct HTTP transport + cooldown on 429 + redacted error recording.
	var srvMu sync.Mutex
	var seenAccountHeader string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvMu.Lock()
		seenAccountHeader = r.Header.Get("ChatGPT-Account-Id")
		srvMu.Unlock()
		var rpc struct {
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&rpc)
		switch rpc.Method {
		case RPCPrewarm:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(mustJSON(map[string]any{"thread": map[string]any{"id": "thr-http"}}))
		case RPCAddUserMessage:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(mustJSON(map[string]any{"admissionOutcome": "ADMISSION_OUTCOME_STARTED", "turn": map[string]any{"id": "turn-http"}}))
		case RPCAttach:
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = w.Write(mustJSON(map[string]any{
				"result": map[string]any{
					"notification": map[string]any{
						"error": map[string]any{
							"params": map[string]any{
								"willRetry": true,
								"error": map[string]any{
									"message":        "rate limited Bearer secret_token_xyz_123456",
									"codexErrorInfo": "USAGE_LIMIT_EXCEEDED",
								},
							},
						},
					},
				},
			}))
			_, _ = w.Write([]byte("\n"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer ts.Close()

	dir := t.TempDir()
	e2eSvc := NewService()
	e2eSvc.SetHost(newFakeHost().call)
	cfgYAML := "data_dir: " + filepath.Join(dir, "data") + "\nasb_grpc_url: " + ts.URL + "\ndirect_utls: true\nwarm_pool: false\ncooldown_seconds: 90\n"
	if _, err := e2eSvc.Handle("plugin.register", mustJSON(map[string]any{"config_yaml": []byte(cfgYAML)})); err != nil {
		t.Fatal(err)
	}
	e2eAT := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-jwt-real-999",
		},
	})
	// Deliberately pass email as AccountID to confirm JWT takes priority over the wire!
	e2eCred := Credential{Type: ProviderID, ID: "cred-e2e", Label: "e2e-acct", AccessToken: e2eAT, AccountID: "wrong-email@example.com"}
	_, _ = e2eSvc.Handle("auth.parse", mustJSON(map[string]any{"Provider": ProviderID, "FileName": "e2e.json", "RawJSON": mustJSON(e2eCred)}))

	_, execErr := e2eSvc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: e2eCred.ID, AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
		Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}),
		StorageJSON: mustJSON(e2eCred),
	}))
	apiErr, ok := execErr.(*APIError)
	if !ok || apiErr.Status != 429 {
		t.Fatalf("expected 429 from in-stream USAGE_LIMIT_EXCEEDED, got %#v", execErr)
	}
	srvMu.Lock()
	gotHdr := seenAccountHeader
	srvMu.Unlock()
	if gotHdr != "acct-jwt-real-999" {
		t.Fatalf("expected ChatGPT-Account-Id=acct-jwt-real-999 on wire, got %q", gotHdr)
	}
	if rem := e2eSvc.scheduler.cooldownRemainingSec(e2eCred.ID); rem <= 0 {
		t.Fatalf("expected credential %s to enter cooldown after 429", e2eCred.ID)
	}
	logs := e2eSvc.errorLogs.listNewestFirst()
	if len(logs) != 1 || logs[0].HTTPStatus != 429 || strings.Contains(logs[0].Message, "secret_token_xyz_123456") {
		t.Fatalf("expected 1 redacted 429 error log, got %+v", logs)
	}
}
