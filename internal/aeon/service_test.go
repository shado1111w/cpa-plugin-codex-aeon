package aeon

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func makeFakeJWT(claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString(mustJSON(claims))
	return hdr + "." + pay + ".sig"
}

type fakeHost struct {
	mu           sync.Mutex
	savedAuths   map[string][]byte
	cpaCodexAuth map[string][]byte
	httpDo       func(method, url string, headers http.Header, body []byte) (hostHTTPResponse, error)
	streamOpen   func(method, url string, headers http.Header, body []byte) (string, [][]byte, error)
	streams      map[string][][]byte
	emitted      map[string][][]byte
	closed       map[string]string
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		savedAuths:   map[string][]byte{},
		cpaCodexAuth: map[string][]byte{},
		streams:      map[string][][]byte{},
		emitted:      map[string][][]byte{},
		closed:       map[string]string{},
	}
}

func (f *fakeHost) call(method string, in, out any) error {
	rawIn := mustJSON(in)
	var m map[string]any
	_ = json.Unmarshal(rawIn, &m)

	switch method {
	case "host.auth.save":
		name := asString(m["name"])
		rawJSON, _ := json.Marshal(m["json"])
		f.mu.Lock()
		f.savedAuths[name] = rawJSON
		f.mu.Unlock()
		if out != nil {
			_ = json.Unmarshal(mustJSON(map[string]any{"name": name, "path": "/tmp/auths/" + name}), out)
		}
		return nil

	case "host.auth.list":
		f.mu.Lock()
		var files []map[string]any
		for idx := range f.cpaCodexAuth {
			files = append(files, map[string]any{
				"id":         idx,
				"auth_index": idx,
				"name":       idx + ".json",
				"provider":   "codex",
				"type":       "codex",
			})
		}
		f.mu.Unlock()
		if out != nil {
			_ = json.Unmarshal(mustJSON(map[string]any{"files": files}), out)
		}
		return nil

	case "host.auth.get":
		idx := asString(m["auth_index"])
		f.mu.Lock()
		raw := f.cpaCodexAuth[idx]
		f.mu.Unlock()
		if out != nil {
			_ = json.Unmarshal(mustJSON(map[string]any{"auth_index": idx, "json": json.RawMessage(raw)}), out)
		}
		return nil

	case "host.http.do":
		var req struct {
			Method  string      `json:"method"`
			URL     string      `json:"url"`
			Headers http.Header `json:"headers"`
			Body    []byte      `json:"body"`
		}
		_ = json.Unmarshal(rawIn, &req)
		resp, err := f.httpDo(req.Method, req.URL, req.Headers, req.Body)
		if err != nil {
			return err
		}
		if out != nil {
			_ = json.Unmarshal(mustJSON(resp), out)
		}
		return nil

	case "host.http.do_stream":
		var req struct {
			Method  string      `json:"method"`
			URL     string      `json:"url"`
			Headers http.Header `json:"headers"`
			Body    []byte      `json:"body"`
		}
		_ = json.Unmarshal(rawIn, &req)
		sid, chunks, err := f.streamOpen(req.Method, req.URL, req.Headers, req.Body)
		if err != nil {
			return err
		}
		f.mu.Lock()
		f.streams[sid] = chunks
		f.mu.Unlock()
		if out != nil {
			_ = json.Unmarshal(mustJSON(hostHTTPStreamOpen{
				StatusCode: 200,
				Headers:    http.Header{"Content-Type": []string{"application/x-ndjson"}},
				StreamID:   sid,
			}), out)
		}
		return nil

	case "host.http.stream_read":
		sid := asString(m["stream_id"])
		f.mu.Lock()
		chunks := f.streams[sid]
		var res hostHTTPStreamRead
		if len(chunks) == 0 {
			res.Done = true
		} else {
			res.Payload = chunks[0]
			f.streams[sid] = chunks[1:]
		}
		f.mu.Unlock()
		if out != nil {
			_ = json.Unmarshal(mustJSON(res), out)
		}
		return nil

	case "host.http.stream_close":
		return nil

	case "host.stream.emit":
		var req struct {
			StreamID string `json:"stream_id"`
			Payload  []byte `json:"payload"`
		}
		_ = json.Unmarshal(rawIn, &req)
		f.mu.Lock()
		f.emitted[req.StreamID] = append(f.emitted[req.StreamID], append([]byte(nil), req.Payload...))
		f.mu.Unlock()
		return nil

	case "host.stream.close":
		sid := asString(m["stream_id"])
		f.mu.Lock()
		f.closed[sid] = asString(m["error"])
		f.mu.Unlock()
		return nil
	}
	return nil
}

func TestAutoImportCPACodexAndRTExchange(t *testing.T) {
	dir := t.TempDir()
	atCPA := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(2 * time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-cpa-2",
			"chatgpt_plan_type":  "pro",
		},
		"https://api.openai.com/profile": map[string]any{
			"email": "cpa@example.com",
		},
	})
	atFromRT := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(3 * time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-rt-3",
			"chatgpt_plan_type":  "team",
		},
		"https://api.openai.com/profile": map[string]any{
			"email": "rt-only@example.com",
		},
	})

	fh := newFakeHost()
	fh.cpaCodexAuth["codex-idx-1"] = mustJSON(map[string]any{
		"access_token":  atCPA,
		"refresh_token": "rt_cpa_secret",
		"email":         "cpa@example.com",
		"account_id":    "acct-cpa-2",
	})
	fh.httpDo = func(method, url string, _ http.Header, _ []byte) (hostHTTPResponse, error) {
		if url == OAuthTokenURL {
			return hostHTTPResponse{
				StatusCode: 200,
				Body: mustJSON(map[string]any{
					"access_token":  atFromRT,
					"refresh_token": "rt_rotated_3",
				}),
			}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}

	svc := NewService()
	svc.SetHost(fh.call)
	cfgYAML := "data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\n"
	if _, err := svc.Handle("plugin.register", mustJSON(map[string]any{"config_yaml": []byte(cfgYAML)})); err != nil {
		t.Fatal(err)
	}

	// 1. CPA Codex import
	imp, skip, errs := svc.ImportFromCPACodex("")
	if imp != 1 || skip != 0 || len(errs) != 0 {
		t.Fatalf("cpa codex import got imp=%d skip=%d errs=%v", imp, skip, errs)
	}

	// 2. RT-only manual import via Management API
	respAny, err := svc.Handle("management.handle", mustJSON(ManagementRequest{
		Method: http.MethodPost,
		Path:   managementAPIBase + "/credentials",
		Body:   mustJSON(map[string]any{"raw": "rt_only_input_token_123456"}),
	}))
	if err != nil {
		t.Fatal(err)
	}
	resp := respAny.(ManagementResponse)
	if resp.StatusCode != 201 {
		t.Fatalf("expected 201, got %d: %s", resp.StatusCode, string(resp.Body))
	}

	if got := len(svc.listCredentialsSorted()); got != 2 {
		t.Fatalf("expected 2 credentials, got %d", got)
	}

	// 3. ChatGPT /api/auth/session camelCase JSON (WARNING_BANNER + accessToken)
	sessionJSON := mustJSON(map[string]any{
		"WARNING_BANNER": "do not share",
		"user":           map[string]any{"email": "session@example.com"},
		"accessToken":    atCPA,
	})
	parsedSession, err := ParseFlexibleImport(string(sessionJSON), "", "", "")
	if err != nil || len(parsedSession) != 1 || parsedSession[0].AccessToken != atCPA {
		t.Fatalf("failed to parse ChatGPT session JSON: creds=%+v err=%v", parsedSession, err)
	}

	// 4. Dot-style refresh token (rt.1....)
	parsedRT, err := ParseFlexibleImport("rt.1.AbCdEfGhIjKlMnOpQrStUvWxYz", "", "", "")
	if err != nil || len(parsedRT) != 1 || parsedRT[0].RefreshToken != "rt.1.AbCdEfGhIjKlMnOpQrStUvWxYz" || parsedRT[0].AccessToken != "" {
		t.Fatalf("failed to parse rt.1 refresh token: creds=%+v err=%v", parsedRT, err)
	}

	// 5. Broken JSON must fail clearly rather than producing garbage tokens
	if _, err := ParseFlexibleImport(`{"WARNING_BANNER": "broken`, "", "", ""); err == nil {
		t.Fatalf("expected error for broken JSON")
	}

	// 6. Tolerate JSON pasted into explicitAT box, single-backtick wrapped JSON, Bearer prefix, and raw prioritized over stray explicitAT
	if creds, err := ParseFlexibleImport("", string(sessionJSON), "", "box-json"); err != nil || len(creds) != 1 || creds[0].AccessToken != atCPA {
		t.Fatalf("failed when JSON pasted in AT box: creds=%+v err=%v", creds, err)
	}
	if creds, err := ParseFlexibleImport("`"+string(sessionJSON)+"`", "", "", ""); err != nil || len(creds) != 1 || creds[0].AccessToken != atCPA {
		t.Fatalf("failed on single-backtick wrapped JSON: creds=%+v err=%v", creds, err)
	}
	if creds, err := ParseFlexibleImport("", `"Bearer `+atCPA+`"`, "", ""); err != nil || len(creds) != 1 || creds[0].AccessToken != atCPA {
		t.Fatalf("failed on quoted Bearer AT: creds=%+v err=%v", creds, err)
	}
	if creds, err := ParseFlexibleImport(string(sessionJSON), "autofill-junk", "", ""); err != nil || len(creds) != 1 || creds[0].AccessToken != atCPA {
		t.Fatalf("expected raw JSON to take precedence over stray autofill AT: creds=%+v err=%v", creds, err)
	}
}

func TestThinkingEffortAndMultiProtocolExecution(t *testing.T) {
	dir := t.TempDir()
	at := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-exec-1",
		},
	})

	fh := newFakeHost()
	var seenAddReq map[string]any
	fh.httpDo = func(method, reqURL string, _ http.Header, body []byte) (hostHTTPResponse, error) {
		var rpc struct {
			Method  string         `json:"method"`
			Request map[string]any `json:"request"`
		}
		_ = json.Unmarshal(body, &rpc)
		switch rpc.Method {
		case RPCPrewarm:
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"thread":      map[string]any{"id": "thr_test_1"},
				"serviceTier": map[string]any{"string": "fast"},
			})}, nil
		case RPCAddUserMessage:
			seenAddReq = rpc.Request
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"turn": map[string]any{"id": "turn_1"},
			})}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}
	fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
		lines := []string{
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemReasoningSummaryTextDelta": map[string]any{"params": map[string]any{"turnId": "turn_1", "delta": "thinking..."}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn_1", "itemId": "it_1", "delta": "Hello"}}}}})),
			// itemCompleted includes tail " world" to verify codex-sub2api style tail slicing without duplication.
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemCompleted": map[string]any{"params": map[string]any{"turnId": "turn_1", "item": map[string]any{"agentMessage": map[string]any{"id": "it_1", "text": "Hello world"}}}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"threadTokenUsageUpdated": map[string]any{"params": map[string]any{"tokenUsage": map[string]any{"last": map[string]any{"inputTokens": 12, "outputTokens": 5, "totalTokens": 17}}}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn_1", "status": "TURN_STATUS_COMPLETED"}}}}}})),
		}
		return "up_stream_1", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
	}

	svc := NewService()
	svc.SetHost(fh.call)
	_, err := svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\n"),
	}))
	if err != nil {
		t.Fatal(err)
	}

	// Register credential via auth.parse
	cred := Credential{Type: ProviderID, ID: "cred-1", AccessToken: at, AccountID: "acct-exec-1"}
	parseRes, err := svc.Handle("auth.parse", mustJSON(map[string]any{
		"Provider": ProviderID,
		"FileName": "cred-1.json",
		"RawJSON":  mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if handled, _ := parseRes.(map[string]any)["Handled"].(bool); !handled {
		t.Fatalf("expected Handled=true")
	}

	// Verify thinking.apply rewrites reasoning_effort
	thinkRes, err := svc.Handle("thinking.apply", mustJSON(map[string]any{
		"Provider": ProviderID,
		"Model":    map[string]any{"ID": "gpt-6.2-sol", "Thinking": map[string]any{"Levels": []string{"low", "medium", "high", "xhigh", "max", "ultra"}}},
		"Config":   map[string]any{"Mode": "level", "Level": "ultra"},
		"Body":     []byte(`{"model":"gpt-6.2-sol","messages":[{"role":"user","content":"hi"}]}`),
	}))
	if err != nil {
		t.Fatal(err)
	}
	var thinkOut map[string]any
	_ = json.Unmarshal(thinkRes.(map[string]any)["Body"].([]byte), &thinkOut)
	if thinkOut["reasoning_effort"] != "ultra" {
		t.Fatalf("expected reasoning_effort=ultra, got %v", thinkOut["reasoning_effort"])
	}

	// 1. Execute non-stream OpenAI Chat with model(xhigh) suffix
	execRes, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID:       "cred-1",
		AuthProvider: ProviderID,
		Model:        "gpt-6.2-sol(xhigh)",
		Format:       "openai",
		Payload:      mustJSON(map[string]any{"model": "gpt-6.2-sol(xhigh)", "messages": []any{map[string]any{"role": "user", "content": "Say hi"}}}),
		StorageJSON:  mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if seenAddReq["effort"] != "xhigh" || seenAddReq["model"] != "gpt-6.2-sol" {
		t.Fatalf("unexpected AddUserMessage request: %+v", seenAddReq)
	}
	var chatOut map[string]any
	_ = json.Unmarshal(execRes.(ExecutorResponse).Payload, &chatOut)
	msg := asMap(asMap(chatOut["choices"].([]any)[0])["message"])
	if msg["content"] != "Hello world" || msg["reasoning_content"] != "thinking..." {
		t.Fatalf("unexpected chat output: %+v", msg)
	}

	// 2. Execute streaming OpenAI Responses
	_, err = svc.Handle("executor.execute_stream", mustJSON(ExecutorRequest{
		AuthID:       "cred-1",
		AuthProvider: ProviderID,
		Model:        "gpt-6.2-sol",
		Format:       "openai-response",
		Stream:       true,
		StreamID:     "down_1",
		Payload:      mustJSON(map[string]any{"model": "gpt-6.2-sol", "input": "hi", "reasoning": map[string]any{"effort": "ultra"}, "stream": true}),
		StorageJSON:  mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	// Wait briefly for goroutine to emit & close.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		fh.mu.Lock()
		_, isClosed := fh.closed["down_1"]
		fh.mu.Unlock()
		if isClosed {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	fh.mu.Lock()
	var joined strings.Builder
	for _, c := range fh.emitted["down_1"] {
		joined.Write(c)
	}
	closeErr := fh.closed["down_1"]
	fh.mu.Unlock()
	if closeErr != "" {
		t.Fatalf("unexpected stream close error: %s", closeErr)
	}
	streamText := joined.String()
	if !strings.Contains(streamText, "event: response.reasoning_summary_text.delta") ||
		!strings.Contains(streamText, "event: response.output_text.delta") ||
		!strings.Contains(streamText, `"Hello world"`) ||
		!strings.Contains(streamText, "event: response.completed") {
		t.Fatalf("unexpected responses SSE output:\n%s", streamText)
	}

	// 3. Verify CPAMC Console UI route serves HTML
	regRes, err := svc.Handle("management.register", mustJSON(map[string]any{
		"BasePath":         "/v0/management",
		"ResourceBasePath": "/v0/resource/plugins/codex-aeon",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(regRes.(map[string]any)["resources"].([]map[string]string)) != 1 {
		t.Fatalf("expected 1 CPAMC resource route")
	}
	uiRes, err := svc.Handle("management.handle", mustJSON(ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/resource/plugins/codex-aeon/console",
		Query:  url.Values{},
	}))
	if err != nil {
		t.Fatal(err)
	}
	uiResp := uiRes.(ManagementResponse)
	if uiResp.StatusCode != 200 || !strings.Contains(string(uiResp.Body), "Codex Aeon") || !strings.Contains(string(uiResp.Body), managementAPIBase) {
		t.Fatalf("unexpected console response: status=%d", uiResp.StatusCode)
	}
}

func TestClaudeProtocolAndDynamicToolCallContinuation(t *testing.T) {
	dir := t.TempDir()
	at := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-tool-1",
		},
	})

	fh := newFakeHost()
	var respondedToolOutput string
	callRound := 0
	fh.httpDo = func(method, reqURL string, _ http.Header, body []byte) (hostHTTPResponse, error) {
		var rpc struct {
			Method  string         `json:"method"`
			Request map[string]any `json:"request"`
		}
		_ = json.Unmarshal(body, &rpc)
		switch rpc.Method {
		case RPCPrewarm:
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"thread": map[string]any{"id": "thr_tool_1"},
			})}, nil
		case RPCAddUserMessage:
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"turn": map[string]any{"id": "turn_tool_1"},
			})}, nil
		case RPCRespondServerRequest:
			respondedToolOutput = string(mustJSON(rpc.Request))
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{})}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}
	fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
		callRound++
		if callRound == 1 {
			lines := []string{
				string(mustJSON(map[string]any{"result": map[string]any{"serverRequest": map[string]any{"itemToolCall": map[string]any{
					"id": map[string]any{"string": "req_42"},
					"params": map[string]any{
						"turnId":    "turn_tool_1",
						"callId":    "call_weather_1",
						"tool":      "get_weather",
						"arguments": map[string]any{"city": "Tokyo"},
					},
				}}}})),
			}
			return "up_tool_1", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
		}
		lines := []string{
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn_tool_1", "itemId": "it_2", "delta": "Sunny 24C"}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn_tool_1", "status": "TURN_STATUS_COMPLETED"}}}}}})),
		}
		return "up_tool_2", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
	}

	svc := NewService()
	svc.SetHost(fh.call)
	_, _ = svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\n"),
	}))
	cred := Credential{Type: ProviderID, ID: "cred-tool", AccessToken: at, AccountID: "acct-tool-1"}
	_, _ = svc.Handle("auth.parse", mustJSON(map[string]any{
		"Provider": ProviderID, "FileName": "cred-tool.json", "RawJSON": mustJSON(cred),
	}))

	// Round 1: Anthropic Messages request with tool -> expects tool_use response
	res1, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-tool", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "claude",
		Payload: mustJSON(map[string]any{
			"model": "gpt-6.2-sol",
			"tools": []any{map[string]any{"name": "get_weather", "input_schema": map[string]any{"type": "object"}}},
			"messages": []any{map[string]any{"role": "user", "content": "Weather in Tokyo?"}},
		}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	var claude1 map[string]any
	_ = json.Unmarshal(res1.(ExecutorResponse).Payload, &claude1)
	if claude1["stop_reason"] != "tool_use" {
		t.Fatalf("expected stop_reason=tool_use, got %+v", claude1)
	}

	// Round 2: Follow-up with tool_result -> resumes parked turn via RespondServerRequest
	res2, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-tool", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "claude",
		Payload: mustJSON(map[string]any{
			"model": "gpt-6.2-sol",
			"messages": []any{
				map[string]any{"role": "user", "content": "Weather in Tokyo?"},
				map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": "call_weather_1", "name": "get_weather", "input": map[string]any{"city": "Tokyo"}}}},
				map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "call_weather_1", "content": "24C sunny"}}},
			},
		}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(respondedToolOutput, "req_42") || !strings.Contains(respondedToolOutput, "24C sunny") {
		t.Fatalf("expected RespondServerRequest with req_42 and tool output, got %s", respondedToolOutput)
	}
	var claude2 map[string]any
	_ = json.Unmarshal(res2.(ExecutorResponse).Payload, &claude2)
	if claude2["stop_reason"] != "end_turn" {
		t.Fatalf("expected stop_reason=end_turn, got %+v", claude2)
	}
}

func TestDynamicModelsAndEffortCeilingClamping(t *testing.T) {
	// 1. Empty model list falls back to built-in catalog (8 text models + 1 virtual image model).
	emptyCfg := DefaultConfig()
	emptyCfg.Models = nil
	emptyCfg.Normalize()
	if len(emptyCfg.Models) != len(DefaultModels()) {
		t.Fatalf("expected %d fallback models when empty, got %d", len(DefaultModels()), len(emptyCfg.Models))
	}

	// 2. Saved/discovered custom models are preserved and efforts clamped to max_effort ceiling.
	cfg := DefaultConfig()
	cfg.Models = []ModelConfig{
		{ID: "gpt-6-luna", Enabled: true, DefaultEffort: "max", MaxEffort: "high"},
		{ID: "gpt-5.6-luna", Enabled: true, DefaultEffort: "low"},
		{ID: "gpt-6.3-nova", DisplayName: "GPT-6.3-Nova", Enabled: true, Efforts: []string{"low", "medium", "high", "ultra"}, DefaultEffort: "ultra", MaxEffort: "high"},
	}
	cfg.Normalize()

	if len(cfg.Models) != 3 {
		t.Fatalf("expected 3 preserved models, got %d", len(cfg.Models))
	}
	luna := findModelConfig(cfg.Models, "gpt-6-luna")
	if luna == nil || luna.DefaultEffort != "high" {
		t.Fatalf("expected gpt-6-luna default_effort clamped to high, got %+v", luna)
	}
	if got := ClampEffort("ultra", luna.EffectiveEfforts(), luna.DefaultEffort); got != "high" {
		t.Fatalf("expected ultra clamped to high under max_effort=high, got %s", got)
	}
	// gpt-5.6-luna natively supports up to max (no ultra) -> ultra must clamp down to max.
	luna56 := findModelConfig(cfg.Models, "gpt-5.6-luna")
	if got := ClampEffort("ultra", luna56.EffectiveEfforts(), luna56.DefaultEffort); got != "max" {
		t.Fatalf("expected gpt-5.6-luna ultra clamped to max, got %s", got)
	}
	nova := findModelConfig(cfg.Models, "gpt-6.3-nova")
	if nova == nil || nova.DefaultEffort != "high" {
		t.Fatalf("expected custom model gpt-6.3-nova preserved and clamped to high, got %+v", nova)
	}

	// 3. Dynamic sync via DiscoveryService/ListModels via model.for_auth & POST /models/sync preserves user overrides.
	dir := t.TempDir()
	at := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-sync-1",
		},
	})
	fh := newFakeHost()
	fh.httpDo = func(method, reqURL string, _ http.Header, body []byte) (hostHTTPResponse, error) {
		var rpc struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &rpc)
		if rpc.Method == RPCListModels {
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"data": map[string]any{
					"values": []any{
						map[string]any{
							"id":                     "gpt-6.2-sol",
							"displayName":            "GPT-6.2-Sol",
							"defaultReasoningEffort": "medium",
							"supportedReasoningEfforts": map[string]any{
								"values": []any{
									map[string]any{"reasoningEffort": "low"},
									map[string]any{"reasoningEffort": "medium"},
									map[string]any{"reasoningEffort": "high"},
									map[string]any{"reasoningEffort": "ultra"},
								},
							},
						},
						map[string]any{
							"id":                     "gpt-6.3-nova",
							"displayName":            "GPT-6.3-Nova",
							"defaultReasoningEffort": "high",
							"supportedReasoningEfforts": map[string]any{
								"values": []any{
									map[string]any{"reasoningEffort": "low"},
									map[string]any{"reasoningEffort": "medium"},
									map[string]any{"reasoningEffort": "high"},
									map[string]any{"reasoningEffort": "max"},
								},
							},
						},
						map[string]any{
							"id":     "hidden-internal",
							"hidden": true,
						},
					},
				},
			})}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}

	svc := NewService()
	svc.SetHost(fh.call)
	_, _ = svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\n"),
	}))
	// User customizes gpt-6.2-sol (disabled + max_effort=high) before sync.
	curCfg := svc.getConfig()
	for i := range curCfg.Models {
		if curCfg.Models[i].ID == "gpt-6.2-sol" {
			curCfg.Models[i].Enabled = false
			curCfg.Models[i].MaxEffort = "high"
		}
	}
	_ = svc.saveConfig(curCfg)

	cred := Credential{Type: ProviderID, ID: "cred-sync", AccessToken: at, AccountID: "acct-sync-1"}
	_, _ = svc.Handle("auth.parse", mustJSON(map[string]any{
		"Provider": ProviderID, "FileName": "cred-sync.json", "RawJSON": mustJSON(cred),
	}))

	// model.for_auth triggers initial live DiscoveryService/ListModels sync.
	regAny, err := svc.Handle("model.for_auth", mustJSON(map[string]any{
		"AuthID":      "cred-sync",
		"StorageJSON": mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	// Only gpt-6.3-nova (+ -fast/-ultrafast) and virtual gpt-image-2 are enabled (gpt-6.2-sol preserved disabled=true, hidden-internal skipped).
	pubModels := regAny.(map[string]any)["Models"].([]map[string]any)
	if len(pubModels) != 4 || pubModels[0]["ID"] != "gpt-6.3-nova" || pubModels[3]["ID"] != "gpt-image-2" {
		t.Fatalf("unexpected published models after live sync: %+v", pubModels)
	}
	afterCfg := svc.getConfig()
	sol := findModelConfig(afterCfg.Models, "gpt-6.2-sol")
	if sol == nil || sol.Enabled || sol.MaxEffort != "high" {
		t.Fatalf("expected user overrides on gpt-6.2-sol preserved after sync, got %+v", sol)
	}

	// Explicit POST /models/sync also succeeds.
	syncAny, err := svc.Handle("management.handle", mustJSON(ManagementRequest{
		Method: http.MethodPost,
		Path:   managementAPIBase + "/models/sync",
		Body:   []byte(`{}`),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if syncResp := syncAny.(ManagementResponse); syncResp.StatusCode != 200 {
		t.Fatalf("POST /models/sync returned %d: %s", syncResp.StatusCode, string(syncResp.Body))
	}
}

func TestMultiAccountSchedulingAndTestNo401(t *testing.T) {
	dir := t.TempDir()
	svc := NewService()
	fh := newFakeHost()
	svc.SetHost(fh.call)
	_, err := svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\n"),
	}))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Test endpoint without credentials must return 400 (NOT 401, so CPAMC UI won't mistake it for CPA auth failure).
	resAny, err := svc.Handle("management.handle", mustJSON(ManagementRequest{
		Method: http.MethodPost,
		Path:   managementAPIBase + "/models/test",
		Body:   mustJSON(map[string]any{"model": "gpt-6.2-sol"}),
	}))
	if err != nil {
		t.Fatal(err)
	}
	res := resAny.(ManagementResponse)
	if res.StatusCode != 400 {
		t.Fatalf("expected 400 when no credentials exist, got %d: %s", res.StatusCode, string(res.Body))
	}

	// 2. Non-codex-aeon candidates must be ignored (handled: false).
	otherPick, err := svc.Handle("scheduler.pick", mustJSON(map[string]any{
		"Provider": "claude",
		"Candidates": []map[string]any{
			{"ID": "claude-1", "Provider": "claude", "Priority": 0},
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if otherPick.(map[string]any)["handled"] != false {
		t.Fatalf("expected handled=false for non-codex-aeon provider")
	}

	pick := func(cands []map[string]any) string {
		t.Helper()
		out, err := svc.Handle("scheduler.pick", mustJSON(map[string]any{
			"Provider":   ProviderID,
			"Candidates": cands,
		}))
		if err != nil {
			t.Fatal(err)
		}
		m := out.(map[string]any)
		if m["handled"] != true {
			t.Fatalf("expected handled=true, got %+v", m)
		}
		return asString(m["auth_id"])
	}

	cands := []map[string]any{
		{"ID": "acct-a", "Provider": ProviderID, "Priority": 0},
		{"ID": "acct-b", "Provider": ProviderID, "Priority": 0},
		{"ID": "acct-c", "Provider": ProviderID, "Priority": -1},
	}

	// 3. Round-robin rotates top-priority tier (acct-a, acct-b) and excludes lower tier (acct-c).
	seq := []string{pick(cands), pick(cands), pick(cands), pick(cands)}
	if seq[0] != "acct-a" || seq[1] != "acct-b" || seq[2] != "acct-a" || seq[3] != "acct-b" {
		t.Fatalf("unexpected round-robin sequence: %v", seq)
	}

	// 4. Fill-first always picks acct-a while available.
	cfg := svc.getConfig()
	cfg.SchedulingStrategy = StrategyFillFirst
	_ = svc.saveConfig(cfg)
	if p1, p2 := pick(cands), pick(cands); p1 != "acct-a" || p2 != "acct-a" {
		t.Fatalf("expected fill-first acct-a, got %s, %s", p1, p2)
	}

	// 5. Pinned picks acct-c even across priority tiers, and falls back when acct-c is absent.
	cfg.SchedulingStrategy = StrategyPinned
	cfg.PinnedCredentialID = "acct-c"
	_ = svc.saveConfig(cfg)
	if got := pick(cands); got != "acct-c" {
		t.Fatalf("expected pinned acct-c, got %s", got)
	}
	if got := pick(cands[:2]); got != "acct-a" {
		t.Fatalf("expected pinned fallback acct-a, got %s", got)
	}

	// 6. Least-used picks acct-b when acct-a has higher usage count.
	cfg.SchedulingStrategy = StrategyLeastUsed
	_ = svc.saveConfig(cfg)
	if got := pick(cands[:2]); got != "acct-b" {
		t.Fatalf("expected least-used acct-b, got %s", got)
	}
}

func TestOAuthPKCEAndSessionTokenRefresh(t *testing.T) {
	dir := t.TempDir()
	atOAuth := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(2 * time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-oauth-1",
			"chatgpt_plan_type":  "pro",
		},
		"https://api.openai.com/profile": map[string]any{
			"email": "oauth@example.com",
		},
	})
	atRefreshed := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(4 * time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-st-1",
			"chatgpt_plan_type":  "business",
		},
		"https://api.openai.com/profile": map[string]any{
			"email": "st@example.com",
		},
	})

	fh := newFakeHost()
	var seenExchangeBody string
	var seenSessionCookie string
	fh.httpDo = func(method, reqURL string, headers http.Header, body []byte) (hostHTTPResponse, error) {
		switch reqURL {
		case OAuthTokenURL:
			seenExchangeBody = string(body)
			return hostHTTPResponse{
				StatusCode: 200,
				Body: mustJSON(map[string]any{
					"access_token":  atOAuth,
					"refresh_token": "rt_pkce_new_123456",
					"expires_in":    7200,
				}),
			}, nil
		case ChatGPTSessionURL:
			seenSessionCookie = headers.Get("Cookie")
			return hostHTTPResponse{
				StatusCode: 200,
				Body: mustJSON(map[string]any{
					"accessToken":  atRefreshed,
					"sessionToken": "st_rotated_999999999999",
				}),
			}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}

	svc := NewService()
	svc.SetHost(fh.call)
	if _, err := svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\n"),
	})); err != nil {
		t.Fatal(err)
	}

	// 1. OAuth PKCE start
	startAny, err := svc.Handle("management.handle", mustJSON(ManagementRequest{
		Method: http.MethodPost,
		Path:   managementAPIBase + "/oauth/start",
		Body:   []byte(`{}`),
	}))
	if err != nil {
		t.Fatal(err)
	}
	startResp := startAny.(ManagementResponse)
	if startResp.StatusCode != 200 {
		t.Fatalf("oauth/start got %d: %s", startResp.StatusCode, string(startResp.Body))
	}
	var startData map[string]any
	_ = json.Unmarshal(startResp.Body, &startData)
	authURL := asString(startData["url"])
	state := asString(startData["state"])
	if !strings.Contains(authURL, "code_challenge_method=S256") || !strings.Contains(authURL, "offline_access") || state == "" {
		t.Fatalf("unexpected oauth start payload: %+v", startData)
	}

	// 2. OAuth PKCE exchange via pasted localhost callback URL
	exchAny, err := svc.Handle("management.handle", mustJSON(ManagementRequest{
		Method: http.MethodPost,
		Path:   managementAPIBase + "/oauth/exchange",
		Body: mustJSON(map[string]any{
			"callback_url": "http://localhost:1455/auth/callback?code=authcode_xyz&state=" + state,
			"label":        "my-oauth",
		}),
	}))
	if err != nil {
		t.Fatal(err)
	}
	exchResp := exchAny.(ManagementResponse)
	if exchResp.StatusCode != 201 {
		t.Fatalf("oauth/exchange got %d: %s", exchResp.StatusCode, string(exchResp.Body))
	}
	if !strings.Contains(seenExchangeBody, "grant_type=authorization_code") || !strings.Contains(seenExchangeBody, "code=authcode_xyz") || !strings.Contains(seenExchangeBody, "code_verifier=") {
		t.Fatalf("unexpected token exchange form body: %s", seenExchangeBody)
	}

	// 3. Import ChatGPT session JSON with sessionToken, then refresh via sessionToken cookie
	impAny, err := svc.Handle("management.handle", mustJSON(ManagementRequest{
		Method: http.MethodPost,
		Path:   managementAPIBase + "/credentials",
		Body: mustJSON(map[string]any{
			"raw": string(mustJSON(map[string]any{
				"WARNING_BANNER": "sensitive",
				"accessToken":    atOAuth,
				"sessionToken":   "st_initial_1234567890",
				"account":        map[string]any{"id": "acct-st-1", "planType": "business"},
				"user":           map[string]any{"email": "st@example.com"},
			})),
		}),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if impResp := impAny.(ManagementResponse); impResp.StatusCode != 201 {
		t.Fatalf("session import got %d: %s", impResp.StatusCode, string(impResp.Body))
	}

	var stCredID string
	for _, c := range svc.listCredentialsSorted() {
		if c.SessionToken == "st_initial_1234567890" {
			stCredID = c.ID
		}
	}
	if stCredID == "" {
		t.Fatalf("expected imported credential to retain session_token")
	}

	refAny, err := svc.Handle("management.handle", mustJSON(ManagementRequest{
		Method: http.MethodPost,
		Path:   managementAPIBase + "/credentials/refresh",
		Query:  url.Values{"id": {stCredID}},
		Body:   mustJSON(map[string]any{"id": stCredID}),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if refResp := refAny.(ManagementResponse); refResp.StatusCode != 200 {
		t.Fatalf("session refresh got %d: %s", refResp.StatusCode, string(refResp.Body))
	}
	if seenSessionCookie != "__Secure-next-auth.session-token=st_initial_1234567890" {
		t.Fatalf("unexpected session cookie header: %q", seenSessionCookie)
	}
}

func TestFastAndUltraFastModelVariants(t *testing.T) {
	// 1. ParseModelSpec handles -fast, -ultrafast, -ultra-fast, -flex and composes with (effort) & provider prefix.
	cases := []struct {
		in     string
		model  string
		effort string
		tier   string
	}{
		{"gpt-6.2-sol-fast", "gpt-6.2-sol", "", "fast"},
		{"gpt-6.2-sol-ultrafast", "gpt-6.2-sol", "", "ultrafast"},
		{"gpt-6.2-sol-ultra-fast", "gpt-6.2-sol", "", "ultrafast"},
		{"gpt-6.2-sol-fast(xhigh)", "gpt-6.2-sol", "xhigh", "fast"},
		{"codex-aeon/gpt-6-luna-ultrafast(max)", "gpt-6-luna", "max", "ultrafast"},
		{"gpt-6.2-astra-flex(low)", "gpt-6.2-astra", "low", "flex"},
	}
	for _, tc := range cases {
		m, eff, tier := ParseModelSpec(tc.in)
		if m != tc.model || eff != tc.effort || tier != tc.tier {
			t.Fatalf("ParseModelSpec(%q) = (%q,%q,%q), want (%q,%q,%q)", tc.in, m, eff, tier, tc.model, tc.effort, tc.tier)
		}
	}

	// 2. model.static publishes 24 models (8 * 3) by default, and 8 when expose_speed_models=false.
	dir := t.TempDir()
	at := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-speed-1",
		},
	})

	fh := newFakeHost()
	var seenPrewarmTier, seenAddTier, seenAddModel, seenAddEffort string
	fh.httpDo = func(method, reqURL string, _ http.Header, body []byte) (hostHTTPResponse, error) {
		var rpc struct {
			Method  string         `json:"method"`
			Request map[string]any `json:"request"`
		}
		_ = json.Unmarshal(body, &rpc)
		switch rpc.Method {
		case RPCPrewarm:
			seenPrewarmTier = asString(asMap(rpc.Request["serviceTier"])["string"])
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"thread":      map[string]any{"id": "thr_speed_1"},
				"serviceTier": map[string]any{"string": seenPrewarmTier},
			})}, nil
		case RPCAddUserMessage:
			seenAddModel = asString(rpc.Request["model"])
			seenAddEffort = asString(rpc.Request["effort"])
			seenAddTier = asString(asMap(rpc.Request["serviceTier"])["string"])
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"turn": map[string]any{"id": "turn_speed_1"},
			})}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}
	fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
		lines := []string{
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn_speed_1", "itemId": "it_s1", "delta": "FAST_OK"}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn_speed_1", "status": "TURN_STATUS_COMPLETED"}}}}}})),
		}
		return "up_speed_1", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
	}

	svc := NewService()
	svc.SetHost(fh.call)
	if _, err := svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\n"),
	})); err != nil {
		t.Fatal(err)
	}

	regAny, err := svc.Handle("model.static", nil)
	if err != nil {
		t.Fatal(err)
	}
	models := regAny.(map[string]any)["Models"].([]map[string]any)
	if len(models) != 25 {
		t.Fatalf("expected 25 published models (8 text * 3 speed variants + 1 virtual gpt-image-2), got %d", len(models))
	}
	hasFast, hasUltraFast := false, false
	for _, m := range models {
		switch m["ID"] {
		case "gpt-6.2-sol-fast":
			hasFast = true
		case "gpt-6.2-sol-ultrafast":
			hasUltraFast = true
		}
	}
	if !hasFast || !hasUltraFast {
		t.Fatalf("expected gpt-6.2-sol-fast and gpt-6.2-sol-ultrafast in model list")
	}

	// 3. Execute request using gpt-6.2-sol-ultrafast(high) -> sends base model + serviceTier="ultrafast" + effort="high".
	cred := Credential{Type: ProviderID, ID: "cred-speed", AccessToken: at, AccountID: "acct-speed-1"}
	_, err = svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID:       "cred-speed",
		AuthProvider: ProviderID,
		Model:        "gpt-6.2-sol-ultrafast(high)",
		Format:       "openai",
		Payload:      mustJSON(map[string]any{"model": "gpt-6.2-sol-ultrafast(high)", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}),
		StorageJSON:  mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if seenPrewarmTier != "ultrafast" || seenAddTier != "ultrafast" || seenAddModel != "gpt-6.2-sol" || seenAddEffort != "high" {
		t.Fatalf("unexpected upstream speed routing: prewarmTier=%q addTier=%q model=%q effort=%q", seenPrewarmTier, seenAddTier, seenAddModel, seenAddEffort)
	}

	// 4. Disabling expose_speed_models reduces model.static back to 8 base models.
	cfg := svc.getConfig()
	cfg.ExposeSpeedModels = boolPtr(false)
	if err := svc.saveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	regAny2, err := svc.Handle("model.static", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(regAny2.(map[string]any)["Models"].([]map[string]any)); got != len(DefaultModels()) {
		t.Fatalf("expected %d models when expose_speed_models=false, got %d", len(DefaultModels()), got)
	}
}

func TestMultiTurnConvReuseAndWarmPool(t *testing.T) {
	dir := t.TempDir()
	at := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-reuse-1",
			"chatgpt_plan_type":  "pro",
		},
	})

	fh := newFakeHost()
	var mu sync.Mutex
	prewarmCount := 0
	resumeThreads := []string{}
	addHistory := []map[string]any{}

	fh.httpDo = func(method, reqURL string, _ http.Header, body []byte) (hostHTTPResponse, error) {
		var rpc struct {
			Method  string         `json:"method"`
			Request map[string]any `json:"request"`
		}
		_ = json.Unmarshal(body, &rpc)
		switch rpc.Method {
		case RPCPrewarm:
			mu.Lock()
			prewarmCount++
			tid := "thr_pre_" + string(rune('0'+prewarmCount))
			mu.Unlock()
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"thread": map[string]any{"id": tid},
			})}, nil
		case RPCResume:
			mu.Lock()
			resumeThreads = append(resumeThreads, asString(rpc.Request["threadId"]))
			mu.Unlock()
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{})}, nil
		case RPCAddUserMessage:
			mu.Lock()
			addHistory = append(addHistory, rpc.Request)
			n := len(addHistory)
			mu.Unlock()
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"turn": map[string]any{"id": "turn_conv_" + string(rune('0'+n))},
			})}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}

	streamSeq := 0
	fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
		mu.Lock()
		streamSeq++
		n := streamSeq
		mu.Unlock()
		reply := "Answer-1"
		if n == 2 {
			reply = "Answer-2"
		} else if n == 3 {
			reply = "Answer-3"
		}
		turnID := "turn_conv_" + string(rune('0'+n))
		lines := []string{
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemReasoningSummaryTextDelta": map[string]any{"params": map[string]any{"turnId": turnID, "delta": "PartA"}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemReasoningSummaryPartAdded": map[string]any{"params": map[string]any{"turnId": turnID, "summaryIndex": 1}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemReasoningSummaryTextDelta": map[string]any{"params": map[string]any{"turnId": turnID, "delta": "PartB"}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": turnID, "itemId": "it_c", "delta": reply}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": turnID, "status": "TURN_STATUS_COMPLETED"}}}}}})),
		}
		return "up_conv_" + string(rune('0'+n)), [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
	}

	svc := NewService()
	svc.SetHost(fh.call)
	if _, err := svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\nwarm_pool: true\ndirect_utls: false\n"),
	})); err != nil {
		t.Fatal(err)
	}
	cred := Credential{Type: ProviderID, ID: "cred-reuse", AccessToken: at, AccountID: "acct-reuse-1"}
	_, _ = svc.Handle("auth.parse", mustJSON(map[string]any{
		"Provider": ProviderID, "FileName": "cred-reuse.json", "RawJSON": mustJSON(cred),
	}))

	// 1. Turn 1: fresh prewarm (thr_pre_1) + async standby replenish (thr_pre_2) + multi-part reasoning summary check
	res1, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-reuse", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
		Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "messages": []any{map[string]any{"role": "user", "content": "Hello turn 1"}}}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	var out1 map[string]any
	_ = json.Unmarshal(res1.(ExecutorResponse).Payload, &out1)
	msg1 := asMap(asMap(out1["choices"].([]any)[0])["message"])
	if msg1["reasoning_content"] != "PartA\n\nPartB" {
		t.Fatalf("expected multi-part reasoning separator, got %q", msg1["reasoning_content"])
	}

	// Wait briefly for async standby replenish to populate the standby pool.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		c := prewarmCount
		mu.Unlock()
		if c >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if prewarmCount < 2 {
		mu.Unlock()
		t.Fatalf("expected background standby replenish prewarm, count=%d", prewarmCount)
	}
	mu.Unlock()

	// 2. Turn 2 (stateless multi-turn continuation): must reuse thr_pre_1 via Resume and send ONLY "Follow-up 2"
	_, err = svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-reuse", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
		Payload: mustJSON(map[string]any{
			"model": "gpt-6.2-sol",
			"messages": []any{
				map[string]any{"role": "user", "content": "Hello turn 1"},
				map[string]any{"role": "assistant", "content": "Answer-1"},
				map[string]any{"role": "user", "content": "Follow-up 2"},
			},
		}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(resumeThreads) != 1 || resumeThreads[0] != "thr_pre_1" {
		mu.Unlock()
		t.Fatalf("expected Resume on thr_pre_1, got %v", resumeThreads)
	}
	secondAdd := addHistory[1]
	mu.Unlock()
	if asString(secondAdd["threadId"]) != "thr_pre_1" {
		t.Fatalf("expected turn 2 on reused thread thr_pre_1, got %v", secondAdd["threadId"])
	}
	vals := asMap(secondAdd["input"])["values"].([]any)
	gotText := asString(asMap(asMap(vals[0])["text"])["text"])
	if gotText != "Follow-up 2" {
		t.Fatalf("expected turn 2 to send only latest turn text 'Follow-up 2', got %q", gotText)
	}

	// 3. Unrelated Turn 3: must pop prewarmed standby thread thr_pre_2
	_, err = svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-reuse", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
		Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "messages": []any{map[string]any{"role": "user", "content": "Brand new topic"}}}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	thirdThread := asString(addHistory[2]["threadId"])
	mu.Unlock()
	if thirdThread != "thr_pre_2" {
		t.Fatalf("expected turn 3 to pop standby thread thr_pre_2, got %q", thirdThread)
	}

	// Clean shutdown waits for any background replenish goroutine.
	_, _ = svc.Handle("plugin.shutdown", nil)
}

func TestAutoForceRefreshAndRetryOn401(t *testing.T) {
	dir := t.TempDir()
	revokedAT := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(24 * time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-401-1",
		},
	})
	freshAT := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(48 * time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-401-1",
		},
	})

	fh := newFakeHost()
	prewarmCalls := 0
	fh.httpDo = func(method, reqURL string, headers http.Header, body []byte) (hostHTTPResponse, error) {
		if reqURL == OAuthTokenURL {
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"access_token":  freshAT,
				"refresh_token": "rt_new_401",
			})}, nil
		}
		var rpc struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &rpc)
		switch rpc.Method {
		case RPCPrewarm:
			prewarmCalls++
			if headers.Get("Authorization") == "Bearer "+revokedAT {
				return hostHTTPResponse{StatusCode: 401, Body: mustJSON(map[string]any{
					"error": map[string]any{"message": "Encountered invalidated oauth token for user, failing request", "code": "token_revoked"},
				})}, nil
			}
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"thread": map[string]any{"id": "thr_retry_ok"},
			})}, nil
		case RPCAddUserMessage:
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"turn": map[string]any{"id": "turn_retry_ok"},
			})}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}
	fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
		lines := []string{
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn_retry_ok", "itemId": "it_r", "delta": "RECOVERED"}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn_retry_ok", "status": "TURN_STATUS_COMPLETED"}}}}}})),
		}
		return "up_retry_ok", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
	}

	svc := NewService()
	svc.SetHost(fh.call)
	_, _ = svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\nwarm_pool: false\ndirect_utls: false\n"),
	}))
	cred := Credential{Type: ProviderID, ID: "cred-401", AccessToken: revokedAT, RefreshToken: "rt_old_401", AccountID: "acct-401-1"}
	_, _ = svc.Handle("auth.parse", mustJSON(map[string]any{
		"Provider": ProviderID, "FileName": "cred-401.json", "RawJSON": mustJSON(cred),
	}))

	res, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-401", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
		Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatalf("expected 401 auto-refresh retry to succeed, got err: %v", err)
	}
	if prewarmCalls != 2 {
		t.Fatalf("expected 2 Prewarm calls (401 + retried 200), got %d", prewarmCalls)
	}
	var out map[string]any
	_ = json.Unmarshal(res.(ExecutorResponse).Payload, &out)
	if asString(asMap(asMap(out["choices"].([]any)[0])["message"])["content"]) != "RECOVERED" {
		t.Fatalf("unexpected retry output: %+v", out)
	}
}

func TestUTLSTransportAndDesktopOAuthHeaders(t *testing.T) {
	// 1. Real TLS + HTTP/2 server exercised via uTLS (HelloChrome_Auto) for both unary and streaming requests.
	var mu sync.Mutex
	var seenProto, seenUA, seenOriginator, seenSKU string

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenProto = r.Proto
		seenUA = r.Header.Get("User-Agent")
		seenOriginator = r.Header.Get("originator")
		seenSKU = r.Header.Get("X-OpenAI-Product-Sku")
		mu.Unlock()

		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("{\"line\":1}\n{\"line\":2}\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	svc := NewService()
	svc.utls.insecureTest = true

	hdrs := buildASBHeaders(Credential{AccessToken: "tok_demo", AccountID: "acct_1"}, "application/json")
	resp, err := svc.hostHTTPDo("", http.MethodPost, srv.URL+"/grpc", hdrs, []byte(`{"ping":true}`))
	if err != nil {
		t.Fatalf("uTLS unary failed: %v", err)
	}
	if resp.StatusCode != 200 || !strings.Contains(string(resp.Body), `"ok":true`) {
		t.Fatalf("unexpected uTLS unary response: %d %s", resp.StatusCode, string(resp.Body))
	}
	mu.Lock()
	if seenProto != "HTTP/2.0" || seenUA != CodexUserAgent || seenOriginator != CodexOriginator || seenSKU != CodexProductSKU {
		mu.Unlock()
		t.Fatalf("unexpected uTLS wire headers: proto=%q ua=%q orig=%q sku=%q", seenProto, seenUA, seenOriginator, seenSKU)
	}
	mu.Unlock()

	// Verify uTLS streaming + clean close
	openRes, err := svc.hostHTTPDoStream("", http.MethodPost, srv.URL+"/stream", hdrs, []byte(`{}`))
	if err != nil {
		t.Fatalf("uTLS stream open failed: %v", err)
	}
	if !strings.HasPrefix(openRes.StreamID, "utls-") || openRes.StatusCode != 200 {
		t.Fatalf("unexpected uTLS stream open: %+v", openRes)
	}
	var streamed strings.Builder
	for {
		ch, rerr := svc.hostHTTPStreamRead(openRes.StreamID)
		if len(ch.Payload) > 0 {
			streamed.Write(ch.Payload)
		}
		if rerr != nil {
			t.Fatalf("uTLS stream read error: %v", rerr)
		}
		if ch.Done {
			break
		}
	}
	svc.hostHTTPStreamClose(openRes.StreamID)
	if !strings.Contains(streamed.String(), `"line":2`) {
		t.Fatalf("unexpected uTLS streamed body: %q", streamed.String())
	}

	// 2. Verify OAuth RefreshOAuthToken and ExchangeOAuthCode send Codex Desktop UA + originator (never Go-http-client).
	dir := t.TempDir()
	fh := newFakeHost()
	var oauthHeaders []http.Header
	fh.httpDo = func(method, reqURL string, headers http.Header, body []byte) (hostHTTPResponse, error) {
		oauthHeaders = append(oauthHeaders, headers.Clone())
		at := makeFakeJWT(map[string]any{"exp": float64(time.Now().Add(time.Hour).Unix())})
		return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"access_token": at, "refresh_token": "rt_next"})}, nil
	}
	svc2 := NewService()
	svc2.SetHost(fh.call)
	_, _ = svc2.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\n"),
	}))
	if _, err := svc2.RefreshOAuthToken("rt_old", ""); err != nil {
		t.Fatal(err)
	}
	sess, _, err := svc2.oauth.start()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc2.ExchangeOAuthCode("http://localhost:1455/auth/callback?code=c1&state="+sess.state, "", "", ""); err != nil {
		t.Fatal(err)
	}
	if len(oauthHeaders) != 2 {
		t.Fatalf("expected 2 OAuth HTTP calls, got %d", len(oauthHeaders))
	}
	for i, h := range oauthHeaders {
		if h.Get("User-Agent") != CodexUserAgent || h.Get("originator") != CodexOriginator {
			t.Fatalf("OAuth call %d missing Codex Desktop headers: ua=%q orig=%q", i, h.Get("User-Agent"), h.Get("originator"))
		}
	}
}

func TestCodexCLIToolAliasingCustomApplyPatchAndStickyPinning(t *testing.T) {
	dir := t.TempDir()
	atA := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-cli-A",
		},
	})
	atB := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-cli-B",
		},
	})

	fh := newFakeHost()
	var seenPrewarm map[string]any
	var seenResumeCount int
	var seenRespondAuth string
	var seenRespondBodies []string
	round := 0

	fh.httpDo = func(method, reqURL string, headers http.Header, body []byte) (hostHTTPResponse, error) {
		var rpc struct {
			Method  string         `json:"method"`
			Request map[string]any `json:"request"`
		}
		_ = json.Unmarshal(body, &rpc)
		switch rpc.Method {
		case RPCPrewarm:
			seenPrewarm = rpc.Request
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"thread": map[string]any{"id": "thr_cli_1"},
			})}, nil
		case RPCResume:
			seenResumeCount++
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{})}, nil
		case RPCAddUserMessage:
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{
				"turn": map[string]any{"id": "turn_cli_1"},
			})}, nil
		case RPCRespondServerRequest:
			seenRespondAuth = headers.Get("Authorization")
			seenRespondBodies = append(seenRespondBodies, string(mustJSON(rpc.Request)))
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{})}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}
	fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
		round++
		if round == 1 {
			lines := []string{
				string(mustJSON(map[string]any{"result": map[string]any{"serverRequest": map[string]any{"itemToolCall": map[string]any{
					"id": map[string]any{"string": "req_exec_1"},
					"params": map[string]any{
						"turnId":    "turn_cli_1",
						"callId":    "call_exec_1",
						"tool":      "client_exec_command",
						"arguments": map[string]any{"cmd": "ls -la"},
					},
				}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"serverRequest": map[string]any{"itemToolCall": map[string]any{
					"id": map[string]any{"string": "req_patch_2"},
					"params": map[string]any{
						"turnId":    "turn_cli_1",
						"callId":    "call_patch_2",
						"tool":      "client_apply_patch",
						"arguments": map[string]any{"input": "*** Begin Patch\n*** End Patch"},
					},
				}}}})),
			}
			return "up_cli_1", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
		}
		lines := []string{
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn_cli_1", "itemId": "it_done", "delta": "Patched and verified."}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn_cli_1", "status": "TURN_STATUS_COMPLETED"}}}}}})),
		}
		return "up_cli_2", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
	}

	svc := NewService()
	svc.SetHost(fh.call)
	_, _ = svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\n"),
	}))
	credA := Credential{Type: ProviderID, ID: "cred-cli-A", AccessToken: atA, AccountID: "acct-cli-A"}
	credB := Credential{Type: ProviderID, ID: "cred-cli-B", AccessToken: atB, AccountID: "acct-cli-B"}
	_, _ = svc.Handle("auth.parse", mustJSON(map[string]any{"Provider": ProviderID, "FileName": "a.json", "RawJSON": mustJSON(credA)}))
	_, _ = svc.Handle("auth.parse", mustJSON(map[string]any{"Provider": ProviderID, "FileName": "b.json", "RawJSON": mustJSON(credB)}))

	codexTools := []any{
		map[string]any{
			"type": "function",
			"name": "exec_command",
			"description": "Run shell command",
			"parameters": map[string]any{
				"$schema":    "http://json-schema.org/draft-07/schema#",
				"type":       "object",
				"properties": map[string]any{"cmd": map[string]any{"type": "string"}},
				"required":   []any{"cmd", "nonexistent_field"},
			},
		},
		map[string]any{
			"type":        "custom",
			"name":        "apply_patch",
			"description": "Apply a file patch",
			"format": map[string]any{
				"type":       "grammar",
				"syntax":     "lark",
				"definition": "start: begin_patch",
			},
		},
	}

	// Round 1 on Account A (Responses API)
	res1, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-cli-A", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai-response",
		Payload: mustJSON(map[string]any{
			"model": "gpt-6.2-sol",
			"tools": codexTools,
			"input": "List files and apply patch",
		}),
		StorageJSON: mustJSON(credA),
	}))
	if err != nil {
		t.Fatal(err)
	}

	// Verify Prewarm stays DANGER_FULL_ACCESS + NEVER (so cloud doesn't inject read-only prompt
	// forcing sandbox_permissions="require_escalated"), while aliasing and schema sanitization apply.
	if seenPrewarm["sandbox"] != "SANDBOX_MODE_DANGER_FULL_ACCESS" || asString(asMap(seenPrewarm["approvalPolicy"])["string"]) != "ASK_FOR_APPROVAL_STRING_NEVER" {
		t.Fatalf("expected DANGER_FULL_ACCESS + NEVER to avoid read-only escalation poisoning, got sandbox=%v approval=%v", seenPrewarm["sandbox"], seenPrewarm["approvalPolicy"])
	}
	dVals := asMap(seenPrewarm["dynamicTools"])["values"].([]any)
	fn0 := asMap(asMap(dVals[0])["function"])
	fn1 := asMap(asMap(dVals[1])["function"])
	if fn0["name"] != "client_exec_command" || fn1["name"] != "client_apply_patch" {
		t.Fatalf("expected aliased wire tool names, got %v and %v", fn0["name"], fn1["name"])
	}
	schema0 := asMap(fn0["inputSchema"])
	if _, hasDollar := schema0["$schema"]; hasDollar {
		t.Fatalf("expected $schema stripped from inputSchema")
	}
	if reqs := schema0["required"].([]any); len(reqs) != 1 || reqs[0] != "cmd" {
		t.Fatalf("expected invalid required key filtered out, got %v", reqs)
	}
	if !strings.Contains(asString(fn1["description"]), "start: begin_patch") {
		t.Fatalf("expected custom tool grammar appended to description, got %q", fn1["description"])
	}

	// Verify Round 1 Responses output restored original names and emitted custom_tool_call for apply_patch!
	var r1Obj map[string]any
	_ = json.Unmarshal(res1.(ExecutorResponse).Payload, &r1Obj)
	outs := r1Obj["output"].([]any)
	if len(outs) != 2 {
		t.Fatalf("expected 2 output items (function_call + custom_tool_call), got %+v", outs)
	}
	o0, o1 := asMap(outs[0]), asMap(outs[1])
	if o0["type"] != "function_call" || o0["name"] != "exec_command" {
		t.Fatalf("expected restored function_call exec_command, got %+v", o0)
	}
	if o1["type"] != "custom_tool_call" || o1["name"] != "apply_patch" || o1["input"] != "*** Begin Patch\n*** End Patch" {
		t.Fatalf("expected custom_tool_call apply_patch with raw input, got %+v", o1)
	}

	// Round 2: CPA scheduler picks Account B, BUT sticky pinning MUST route back to Account A!
	// Also tests both function_call_output + custom_tool_call_output + trailing user reminder!
	res2, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-cli-B", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai-response",
		Payload: mustJSON(map[string]any{
			"model": "gpt-6.2-sol",
			"tools": codexTools,
			"input": []any{
				map[string]any{"type": "function_call_output", "call_id": "call_exec_1", "output": "README.md\nmain.go"},
				map[string]any{"type": "custom_tool_call_output", "call_id": "call_patch_2", "output": "Success. Updated 1 file."},
				map[string]any{"role": "user", "content": "<system-reminder>keep it brief</system-reminder>"},
			},
		}),
		StorageJSON: mustJSON(credB),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if seenResumeCount == 0 {
		t.Fatalf("expected ThreadService/Resume before Attach in runResumedToolTurn")
	}
	if seenRespondAuth != "Bearer "+atA {
		t.Fatalf("expected sticky pinning back to Account A on RespondServerRequest, got wrong auth header")
	}
	joinedResp := strings.Join(seenRespondBodies, "\n")
	if !strings.Contains(joinedResp, "README.md") || !strings.Contains(joinedResp, "Success. Updated 1 file.") || !strings.Contains(joinedResp, "keep it brief") {
		t.Fatalf("expected both tool outputs and trailing reminder in RespondServerRequest, got: %s", joinedResp)
	}
	var r2Obj map[string]any
	_ = json.Unmarshal(res2.(ExecutorResponse).Payload, &r2Obj)
	if r2Obj["output_text"] != "Patched and verified." {
		t.Fatalf("unexpected Round 2 output: %+v", r2Obj)
	}
}

func TestPromptPollutionSuppressionAndCommentaryFiltering(t *testing.T) {
	dir := t.TempDir()
	at := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-clean",
			"chatgpt_plan_type":  "plus",
		},
		"https://api.openai.com/profile": map[string]any{
			"email": "clean@example.com",
		},
	})

	fh := newFakeHost()
	var seenPrewarm map[string]any
	callCount := 0
	fh.httpDo = func(method, reqURL string, headers http.Header, body []byte) (hostHTTPResponse, error) {
		var rpc struct {
			Method  string         `json:"method"`
			Request map[string]any `json:"request"`
		}
		_ = json.Unmarshal(body, &rpc)
		switch rpc.Method {
		case RPCPrewarm:
			seenPrewarm = rpc.Request
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"thread": map[string]any{"id": "thr-clean"}})}, nil
		case RPCAddUserMessage:
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"turn": map[string]any{"id": "turn-clean"}})}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}
	fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
		callCount++
		if callCount == 1 {
			lines := []string{
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemStarted": map[string]any{"params": map[string]any{"turnId": "turn-clean", "item": map[string]any{"agentMessage": map[string]any{"id": "msg_c", "phase": map[string]any{"string": "MESSAGE_PHASE_STRING_COMMENTARY"}}}}}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn-clean", "itemId": "msg_c", "delta": "当前会话未连接本地工作区，文件写入失败。"}}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemCompleted": map[string]any{"params": map[string]any{"turnId": "turn-clean", "item": map[string]any{"agentMessage": map[string]any{"id": "msg_c", "phase": map[string]any{"string": "MESSAGE_PHASE_STRING_COMMENTARY"}, "text": "当前会话未连接本地工作区，文件写入失败。"}}}}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemStarted": map[string]any{"params": map[string]any{"turnId": "turn-clean", "item": map[string]any{"agentMessage": map[string]any{"id": "msg_f", "phase": map[string]any{"string2": "MESSAGE_PHASE_STRING2_FINAL_ANSWER"}}}}}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn-clean", "itemId": "msg_f", "delta": "<svg>pelican</svg>"}}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemCompleted": map[string]any{"params": map[string]any{"turnId": "turn-clean", "item": map[string]any{"agentMessage": map[string]any{"id": "msg_f", "phase": map[string]any{"string2": "MESSAGE_PHASE_STRING2_FINAL_ANSWER"}, "text": "<svg>pelican</svg>"}}}}}}})),
				string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn-clean", "status": "TURN_STATUS_COMPLETED"}}}}}})),
			}
			return "st-clean-1", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
		}
		lines := []string{
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemStarted": map[string]any{"params": map[string]any{"turnId": "turn-clean", "item": map[string]any{"agentMessage": map[string]any{"id": "msg_only_c", "phase": map[string]any{"string": "MESSAGE_PHASE_STRING_COMMENTARY"}}}}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemCompleted": map[string]any{"params": map[string]any{"turnId": "turn-clean", "item": map[string]any{"agentMessage": map[string]any{"id": "msg_only_c", "phase": map[string]any{"string": "MESSAGE_PHASE_STRING_COMMENTARY"}, "text": "fallback text"}}}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn-clean", "status": "TURN_STATUS_COMPLETED"}}}}}})),
		}
		return "st-clean-2", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
	}

	svc := NewService()
	svc.SetHost(fh.call)
	_, _ = svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\nwarm_pool: false\n"),
	}))
	cred := Credential{Type: ProviderID, ID: "cred-clean", AccessToken: at, AccountID: "acct-clean"}
	_, _ = svc.Handle("auth.parse", mustJSON(map[string]any{"Provider": ProviderID, "FileName": "c.json", "RawJSON": mustJSON(cred)}))

	// Case 1: plain chat with no system prompt and no tools -> clean baseInstructions + no-tools dev hint + commentary stripped
	res1, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-clean", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
		Payload: mustJSON(map[string]any{
			"model":    "gpt-6.2-sol",
			"messages": []any{map[string]any{"role": "user", "content": "生成一个 SVG 写html文件"}},
		}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if seenPrewarm["baseInstructions"] != defaultBaseInstructions {
		t.Fatalf("expected neutral defaultBaseInstructions, got %q", seenPrewarm["baseInstructions"])
	}
	if !strings.Contains(asString(seenPrewarm["developerInstructions"]), "no tools, shell, or local workspace") {
		t.Fatalf("expected no-tools developerInstructions guard, got %q", seenPrewarm["developerInstructions"])
	}
	flags := asMap(asMap(asMap(seenPrewarm["config"])["features"])["flags"])
	if flags["apps"] != false || flags["multi_agent"] != false || flags["collab"] != false {
		t.Fatalf("expected apps/multi_agent/collab disabled in Prewarm flags, got %+v", flags)
	}
	var chat1 map[string]any
	_ = json.Unmarshal(res1.(ExecutorResponse).Payload, &chat1)
	content1 := asString(asMap(asMap(chat1["choices"].([]any)[0])["message"])["content"])
	if content1 != "<svg>pelican</svg>" {
		t.Fatalf("expected commentary stripped and only final answer returned, got %q", content1)
	}

	// Case 2: commentary-only turn falls back gracefully instead of returning empty text
	res2, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-clean", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai",
		Payload: mustJSON(map[string]any{
			"model":    "gpt-6.2-sol",
			"messages": []any{map[string]any{"role": "user", "content": "hi"}},
		}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	var chat2 map[string]any
	_ = json.Unmarshal(res2.(ExecutorResponse).Payload, &chat2)
	content2 := asString(asMap(asMap(chat2["choices"].([]any)[0])["message"])["content"])
	if content2 != "fallback text" {
		t.Fatalf("expected commentary-only fallback text, got %q", content2)
	}
}

func TestAdditionalToolsNamespaceAndTrailingSkip(t *testing.T) {
	dir := t.TempDir()
	at := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-ns",
		},
	})
	fh := newFakeHost()
	var seenPrewarm map[string]any
	round := 0
	fh.httpDo = func(method, reqURL string, headers http.Header, body []byte) (hostHTTPResponse, error) {
		var rpc struct {
			Method  string         `json:"method"`
			Request map[string]any `json:"request"`
		}
		_ = json.Unmarshal(body, &rpc)
		switch rpc.Method {
		case RPCPrewarm:
			seenPrewarm = rpc.Request
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"thread": map[string]any{"id": "thr-ns"}})}, nil
		case RPCResume:
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{})}, nil
		case RPCAddUserMessage:
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"turn": map[string]any{"id": "turn-ns"}})}, nil
		case RPCRespondServerRequest:
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{})}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}
	fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
		round++
		if round == 1 {
			lines := []string{
				string(mustJSON(map[string]any{"result": map[string]any{"serverRequest": map[string]any{"itemToolCall": map[string]any{
					"id": map[string]any{"string": "req-ns-1"},
					"params": map[string]any{
						"turnId":    "turn-ns",
						"callId":    "call-ns-1",
						"tool":      "client_collaboration__send_message",
						"arguments": map[string]any{"target": "/root", "message": "hello"},
					},
				}}}})),
			}
			return "st-ns-1", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
		}
		lines := []string{
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn-ns", "itemId": "msg-ns", "delta": "NS_DONE"}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn-ns", "status": "TURN_STATUS_COMPLETED"}}}}}})),
		}
		return "st-ns-2", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
	}

	svc := NewService()
	svc.SetHost(fh.call)
	_, _ = svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\nwarm_pool: false\n"),
	}))
	cred := Credential{Type: ProviderID, ID: "cred-ns", AccessToken: at, AccountID: "acct-ns"}
	_, _ = svc.Handle("auth.parse", mustJSON(map[string]any{"Provider": ProviderID, "FileName": "ns.json", "RawJSON": mustJSON(cred)}))

	addToolsItem := map[string]any{
		"type": "additional_tools",
		"tools": []any{
			map[string]any{
				"type": "namespace",
				"name": "functions",
				"tools": []any{
					map[string]any{"type": "custom", "name": "exec", "description": "Run JS code", "format": map[string]any{"type": "grammar", "syntax": "lark"}},
					map[string]any{"type": "function", "name": "read", "description": "Read plain tool", "parameters": map[string]any{"type": "object", "properties": map[string]any{}}},
				},
			},
			map[string]any{
				"type": "namespace",
				"name": "collaboration",
				"tools": []any{
					map[string]any{"type": "function", "name": "send_message", "description": "Send message", "parameters": map[string]any{"type": "object", "properties": map[string]any{"target": map[string]any{"type": "string"}, "message": map[string]any{"type": "string"}}}},
				},
			},
		},
	}

	// Round 1: additional_tools + namespaces
	res1, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-ns", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai-response",
		Payload: mustJSON(map[string]any{
			"model":        "gpt-6.2-sol",
			"instructions": "Codex system prompt",
			"tool_choice":  map[string]any{"type": "function", "name": "collaboration.send_message"},
			"input":        []any{addToolsItem, map[string]any{"type": "world_state", "state": "ok"}, map[string]any{"role": "user", "content": "Send hello"}},
		}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	dVals := asMap(seenPrewarm["dynamicTools"])["values"].([]any)
	var wireNames []string
	for _, raw := range dVals {
		wireNames = append(wireNames, asString(asMap(asMap(raw)["function"])["name"]))
	}
	if strings.Join(wireNames, ",") != "client_exec,read,client_collaboration__send_message" {
		t.Fatalf("unexpected flattened wire names: %v", wireNames)
	}
	if !strings.Contains(asString(seenPrewarm["baseInstructions"]), "tools.client_*") {
		t.Fatalf("expected top-of-system bridge notice, got %q", seenPrewarm["baseInstructions"])
	}
	if !strings.Contains(asString(seenPrewarm["developerInstructions"]), "client_collaboration__send_message") {
		t.Fatalf("expected tool_choice + bridge hint in developerInstructions, got %q", seenPrewarm["developerInstructions"])
	}
	var r1Obj map[string]any
	_ = json.Unmarshal(res1.(ExecutorResponse).Payload, &r1Obj)
	o0 := asMap(r1Obj["output"].([]any)[0])
	if o0["type"] != "function_call" || o0["name"] != "send_message" || o0["namespace"] != "collaboration" {
		t.Fatalf("expected restored namespaced function_call, got %+v", o0)
	}

	// Round 2: trailing world_state & compaction after function_call_output MUST be skipped so live continuation matches!
	res2, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-ns", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai-response",
		Payload: mustJSON(map[string]any{
			"model": "gpt-6.2-sol",
			"input": []any{
				addToolsItem,
				map[string]any{"role": "user", "content": "Send hello"},
				map[string]any{"type": "function_call", "call_id": "call-ns-1", "name": "send_message", "namespace": "collaboration", "arguments": "{\"target\":\"/root\"}"},
				map[string]any{"type": "function_call_output", "call_id": "call-ns-1", "output": []any{map[string]any{"type": "input_text", "text": "sent"}}},
				map[string]any{"type": "world_state", "cwd": "/tmp"},
				map[string]any{"type": "compaction", "summary": "ok"},
			},
		}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	var r2Obj map[string]any
	_ = json.Unmarshal(res2.(ExecutorResponse).Payload, &r2Obj)
	if r2Obj["output_text"] != "NS_DONE" {
		t.Fatalf("expected live resumed NS_DONE after skipping trailing world_state/compaction, got %+v", r2Obj)
	}
}

func TestProto3StringTokenUsageParsing(t *testing.T) {
	dir := t.TempDir()
	at := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-tok",
		},
	})
	fh := newFakeHost()
	fh.httpDo = func(method, reqURL string, headers http.Header, body []byte) (hostHTTPResponse, error) {
		var rpc struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &rpc)
		switch rpc.Method {
		case RPCPrewarm:
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"thread": map[string]any{"id": "thr-tok"}})}, nil
		case RPCAddUserMessage:
			return hostHTTPResponse{StatusCode: 200, Body: mustJSON(map[string]any{"turn": map[string]any{"id": "turn-tok"}})}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}
	fh.streamOpen = func(_, _ string, _ http.Header, _ []byte) (string, [][]byte, error) {
		lines := []string{
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"itemAgentMessageDelta": map[string]any{"params": map[string]any{"turnId": "turn-tok", "itemId": "msg-tok", "delta": "Hello world"}}}}})),
			// Exact Proto3 JSON encoding from Codex Cloud where int64 values are strings.
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"threadTokenUsageUpdated": map[string]any{"params": map[string]any{
				"threadId": "thr-tok",
				"turnId":   "turn-tok",
				"tokenUsage": map[string]any{
					"last": map[string]any{
						"inputTokens":           "5860",
						"cachedInputTokens":     "4992",
						"cacheWriteInputTokens": "0",
						"outputTokens":          "48",
						"reasoningOutputTokens": "12",
						"totalTokens":           "5908",
					},
				},
			}}}}})),
			string(mustJSON(map[string]any{"result": map[string]any{"notification": map[string]any{"turnCompleted": map[string]any{"params": map[string]any{"turn": map[string]any{"id": "turn-tok", "status": "TURN_STATUS_COMPLETED"}}}}}})),
		}
		return "st-tok", [][]byte{[]byte(strings.Join(lines, "\n") + "\n")}, nil
	}

	svc := NewService()
	svc.SetHost(fh.call)
	_, _ = svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\ndirect_utls: false\nwarm_pool: false\n"),
	}))
	cred := Credential{Type: ProviderID, ID: "cred-tok", AccessToken: at, AccountID: "acct-tok"}
	_, _ = svc.Handle("auth.parse", mustJSON(map[string]any{"Provider": ProviderID, "FileName": "tok.json", "RawJSON": mustJSON(cred)}))

	res, err := svc.Handle("executor.execute", mustJSON(ExecutorRequest{
		AuthID: "cred-tok", AuthProvider: ProviderID, Model: "gpt-6.2-sol", Format: "openai-response",
		Payload:     mustJSON(map[string]any{"model": "gpt-6.2-sol", "input": "hi"}),
		StorageJSON: mustJSON(cred),
	}))
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	_ = json.Unmarshal(res.(ExecutorResponse).Payload, &obj)
	u := asMap(obj["usage"])
	if int(asFloat(u["input_tokens"])) != 5860 || int(asFloat(u["output_tokens"])) != 48 || int(asFloat(u["total_tokens"])) != 5908 {
		t.Fatalf("expected parsed proto3 string token usage, got %+v", u)
	}
	if int(asFloat(asMap(u["input_tokens_details"])["cached_tokens"])) != 4992 {
		t.Fatalf("expected cached_tokens=4992, got %+v", u)
	}
	if int(asFloat(asMap(u["output_tokens_details"])["reasoning_tokens"])) != 12 {
		t.Fatalf("expected reasoning_tokens=12, got %+v", u)
	}
}
