package aeon

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestP1ReadAccountRateLimitsAndNoAutoDisableAt100Pct(t *testing.T) {
	fh := newFakeHost()
	fh.httpDo = func(_, _ string, _ http.Header, body []byte) (hostHTTPResponse, error) {
		var rpc struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &rpc)
		if rpc.Method == RPCReadRateLimits {
			return hostHTTPResponse{
				StatusCode: 200,
				Body: mustJSON(map[string]any{
					"rateLimitsByLimitId": map[string]any{
						"values": map[string]any{
							"codex": map[string]any{
								"limitId":              "codex",
								"planType":             map[string]any{"string": "pro"},
								"rateLimitReachedType": map[string]any{"string": "WEEKLY_LIMIT"},
								"primary": map[string]any{
									"usedPercent":        64,
									"resetsAt":           "1797000000",
									"windowDurationMins": 300,
								},
								"secondary": map[string]any{
									"usedPercent":        100,
									"resetsAt":           "1797500000",
									"windowDurationMins": 10080,
								},
								"credits": map[string]any{
									"hasCredits": true,
									"unlimited":  false,
									"balance":    "42.50",
								},
							},
						},
					},
				}),
			}, nil
		}
		return hostHTTPResponse{StatusCode: 404}, nil
	}

	svc, cred := setupTestServiceWithCred(t, fh, "")

	respAny, err := svc.Handle("management.handle", mustJSON(ManagementRequest{
		Method: http.MethodPost,
		Path:   managementAPIBase + "/credentials/rate-limits",
		Body:   mustJSON(map[string]any{"id": cred.ID}),
	}))
	if err != nil {
		t.Fatal(err)
	}
	resp := respAny.(ManagementResponse)
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(resp.Body))
	}

	var out map[string]any
	_ = json.Unmarshal(resp.Body, &out)
	items, _ := out["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("expected 1 credential item, got %d", len(items))
	}
	item := asMap(items[0])
	if enabled, _ := item["enabled"].(bool); !enabled {
		t.Fatalf("7d=100%% must NEVER auto-disable aeon_child credential!")
	}
	rl := asMap(item["rate_limits"])
	if rl == nil {
		t.Fatalf("expected rate_limits attached to sanitized credential")
	}
	if adv, _ := rl["advisory_only"].(bool); !adv {
		t.Fatalf("expected advisory_only=true")
	}
	if asString(rl["plan_type"]) != "pro" || asString(rl["rate_limit_reached_type"]) != "WEEKLY_LIMIT" {
		t.Fatalf("unexpected rate limit metadata: %+v", rl)
	}
	if int(asFloat(asMap(rl["primary"])["used_percent"])) != 64 || int(asFloat(asMap(rl["secondary"])["used_percent"])) != 100 {
		t.Fatalf("unexpected window percentages: %+v", rl)
	}
	if int64(asFloat(asMap(rl["secondary"])["reset_at"])) != 1797500000 {
		t.Fatalf("expected proto3 string resetsAt parsed, got %+v", rl["secondary"])
	}
	if asString(asMap(rl["credits"])["balance"]) != "42.50" {
		t.Fatalf("expected credits balance 42.50, got %+v", rl["credits"])
	}
}

func TestP1SchedulerCooldownSkipFallbackAndSoftConcurrency(t *testing.T) {
	sched := newAccountScheduler()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	sched.nowFunc = func() time.Time { return now }

	cands := []schedCandidate{
		{ID: "a1", Priority: 10},
		{ID: "a2", Priority: 10},
		{ID: "a3", Priority: 10},
	}

	// 1. Single 503 does not cool down yet; second consecutive 503 cools down a1 for 60s.
	sched.recordError("a1", fail(503, "server_overloaded", "busy"), 60)
	if rem := sched.cooldownRemainingSec("a1"); rem != 0 {
		t.Fatalf("single 503 should not trigger cooldown, got %ds", rem)
	}
	sched.recordError("a1", fail(503, "server_overloaded", "busy again"), 60)
	if rem := sched.cooldownRemainingSec("a1"); rem <= 0 {
		t.Fatalf("two consecutive 503s should trigger cooldown")
	}

	// 2. Single 429 immediately cools down a2 for 120s.
	sched.recordError("a2", fail(429, "rate_limit_exceeded", "limit"), 120)
	if rem := sched.cooldownRemainingSec("a2"); rem < 119 {
		t.Fatalf("expected ~120s cooldown for a2, got %ds", rem)
	}

	// 3. Only a3 is active -> pick must choose a3 even under round-robin.
	for i := 0; i < 3; i++ {
		got, ok := sched.pickWithOptions(cands, StrategyRoundRobin, "", 0)
		if !ok || got != "a3" {
			t.Fatalf("expected active candidate a3 while a1/a2 cooled down, got %q", got)
		}
	}

	// 4. Cool down a3 for 180s -> ALL candidates cooled down; must degrade to soonest-expiring (a1 @ +60s).
	sched.recordError("a3", fail(429, "rate_limit_exceeded", "limit"), 180)
	got, ok := sched.pickWithOptions(cands, StrategyRoundRobin, "", 0)
	if !ok || got != "a1" {
		t.Fatalf("when all cooled down, expected soonest-expiring a1, got %q", got)
	}

	// 5. Advance time past all cooldowns and verify soft concurrency & inflight balancing.
	now = now.Add(5 * time.Minute)
	sched.acquireInflight("a1")
	sched.acquireInflight("a1")
	sched.acquireInflight("a2")
	// a3 has 0 inflight, a2 has 1, a1 has 2 -> round-robin & least-used must prefer a3!
	got, ok = sched.pickWithOptions(cands, StrategyRoundRobin, "", 2)
	if !ok || got != "a3" {
		t.Fatalf("expected least-busy a3 (0 inflight), got %q", got)
	}
	sched.acquireInflight("a3")
	sched.acquireInflight("a3")
	// Now a1=2, a3=2, a2=1 -> with maxInflight=2, a2 is under cap & least busy!
	got, ok = sched.pickWithOptions(cands, StrategyLeastUsed, "", 2)
	if !ok || got != "a2" {
		t.Fatalf("expected under-cap least-busy a2, got %q", got)
	}
	sched.releaseInflight("a1")
	sched.releaseInflight("a1")
	sched.releaseInflight("a2")
	sched.releaseInflight("a3")
	sched.releaseInflight("a3")
	if sched.inflightOf("a1") != 0 || sched.inflightOf("a2") != 0 || sched.inflightOf("a3") != 0 {
		t.Fatalf("expected all inflight counts back to 0")
	}
}

func TestP1ChatGPTAccountIDExtractionPriority(t *testing.T) {
	at := makeFakeJWT(map[string]any{
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "6e2f5693-4e10-42e9-bb06-af25cc8db3b3",
			"chatgpt_plan_type":  "pro",
		},
		"https://api.openai.com/profile": map[string]any{
			"email": "user@example.com",
		},
	})

	// Even when explicitAccountID is mistakenly set to an email or stale label, JWT chatgpt_account_id MUST win.
	meta := ExtractTokenMeta(at, "", "user@example.com")
	if meta.AccountID != "6e2f5693-4e10-42e9-bb06-af25cc8db3b3" {
		t.Fatalf("expected JWT chatgpt_account_id to override email explicitAccountID, got %q", meta.AccountID)
	}
	meta2 := ExtractTokenMeta(at, "", "wrong-explicit-acct")
	if meta2.AccountID != "6e2f5693-4e10-42e9-bb06-af25cc8db3b3" {
		t.Fatalf("expected JWT chatgpt_account_id to take priority over explicitAccountID, got %q", meta2.AccountID)
	}

	// Non-JWT token with email in AccountID must NOT emit ChatGPT-Account-Id header.
	hEmail := buildASBHeaders(Credential{AccessToken: "opaque-token", AccountID: "bad@example.com"}, "application/json")
	if got := hEmail.Get("ChatGPT-Account-Id"); got != "" {
		t.Fatalf("email must NEVER be sent in ChatGPT-Account-Id header, got %q", got)
	}

	// Saved credential with corrupted email in AccountID still sends true JWT chatgpt_account_id in headers.
	hJWT := buildASBHeaders(Credential{AccessToken: at, AccountID: "user@example.com"}, "application/json")
	if got := hJWT.Get("ChatGPT-Account-Id"); got != "6e2f5693-4e10-42e9-bb06-af25cc8db3b3" {
		t.Fatalf("expected true JWT chatgpt_account_id header, got %q", got)
	}

	// Config backward compatibility: old config.json without cooldown_seconds defaults to 60s.
	dir := t.TempDir()
	svc := NewService()
	svc.SetHost(newFakeHost().call)
	_, err := svc.Handle("plugin.register", mustJSON(map[string]any{
		"config_yaml": []byte("data_dir: " + filepath.Join(dir, "data") + "\n"),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got := svc.getConfig().EffectiveCooldownSeconds(); got != 60 {
		t.Fatalf("expected default cooldown_seconds=60, got %d", got)
	}
}
