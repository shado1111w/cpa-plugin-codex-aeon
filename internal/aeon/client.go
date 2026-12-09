package aeon

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

type hostHTTPResponse struct {
	StatusCode int         `json:"StatusCode"`
	Headers    http.Header `json:"Headers"`
	Body       []byte      `json:"Body"`
}

type hostHTTPStreamOpen struct {
	StatusCode int         `json:"status_code"`
	Headers    http.Header `json:"headers"`
	StreamID   string      `json:"stream_id"`
	Error      string      `json:"error,omitempty"`
}

type hostHTTPStreamRead struct {
	Payload []byte `json:"payload"`
	Error   string `json:"error,omitempty"`
	Done    bool   `json:"done"`
}

func (s *Service) httpTimeout() time.Duration {
	sec := s.getConfig().TimeoutSeconds
	if sec <= 0 {
		sec = 300
	}
	return time.Duration(sec) * time.Second
}

func (s *Service) hostHTTPDo(callbackID, method, rawURL string, headers http.Header, body []byte) (hostHTTPResponse, error) {
	return s.hostHTTPDoWithProxy(callbackID, method, rawURL, headers, body, "")
}

func (s *Service) hostHTTPDoWithProxy(callbackID, method, rawURL string, headers http.Header, body []byte, proxyURL string) (hostHTTPResponse, error) {
	if s.getConfig().DirectUTLSEnabled() && s.utls != nil {
		ctx, cancel := context.WithTimeout(context.Background(), s.httpTimeout())
		defer cancel()
		return s.utls.doUnary(ctx, method, rawURL, headers, body, proxyURL)
	}
	req := map[string]any{
		"method":  method,
		"url":     rawURL,
		"headers": headers,
		"body":    body,
	}
	if callbackID != "" {
		req["host_callback_id"] = callbackID
	}
	var resp hostHTTPResponse
	if err := s.call("host.http.do", req, &resp); err != nil {
		return hostHTTPResponse{}, err
	}
	return resp, nil
}

func (s *Service) hostHTTPDoStream(callbackID, method, rawURL string, headers http.Header, body []byte) (hostHTTPStreamOpen, error) {
	return s.hostHTTPDoStreamWithProxy(callbackID, method, rawURL, headers, body, "")
}

func (s *Service) hostHTTPDoStreamWithProxy(callbackID, method, rawURL string, headers http.Header, body []byte, proxyURL string) (hostHTTPStreamOpen, error) {
	if s.getConfig().DirectUTLSEnabled() && s.utls != nil {
		ctx, cancel := context.WithTimeout(context.Background(), s.httpTimeout())
		status, hdrs, handle, err := s.utls.openStream(ctx, method, rawURL, headers, body, proxyURL)
		if err != nil {
			cancel()
			return hostHTTPStreamOpen{}, err
		}
		origCancel := handle.cancel
		handle.cancel = func() {
			origCancel()
			cancel()
		}
		sid := "utls-" + randHex(8)
		s.utlsStreamsMu.Lock()
		s.utlsStreams[sid] = handle
		s.utlsStreamsMu.Unlock()
		return hostHTTPStreamOpen{
			StatusCode: status,
			Headers:    hdrs,
			StreamID:   sid,
		}, nil
	}
	req := map[string]any{
		"method":  method,
		"url":     rawURL,
		"headers": headers,
		"body":    body,
	}
	if callbackID != "" {
		req["host_callback_id"] = callbackID
	}
	var resp hostHTTPStreamOpen
	if err := s.call("host.http.do_stream", req, &resp); err != nil {
		return hostHTTPStreamOpen{}, err
	}
	if resp.Error != "" {
		return resp, fmt.Errorf("%s", resp.Error)
	}
	return resp, nil
}

func (s *Service) hostHTTPStreamRead(streamID string) (hostHTTPStreamRead, error) {
	if strings.HasPrefix(streamID, "utls-") {
		s.utlsStreamsMu.Lock()
		h := s.utlsStreams[streamID]
		s.utlsStreamsMu.Unlock()
		if h == nil {
			return hostHTTPStreamRead{Done: true}, nil
		}
		buf := make([]byte, 32*1024)
		n, err := h.body.Read(buf)
		if n > 0 {
			return hostHTTPStreamRead{Payload: buf[:n]}, nil
		}
		if err == io.EOF {
			return hostHTTPStreamRead{Done: true}, nil
		}
		if err != nil {
			return hostHTTPStreamRead{Error: err.Error()}, err
		}
		return hostHTTPStreamRead{}, nil
	}
	var chunk hostHTTPStreamRead
	if err := s.call("host.http.stream_read", map[string]any{"stream_id": streamID}, &chunk); err != nil {
		return hostHTTPStreamRead{}, err
	}
	return chunk, nil
}

func (s *Service) hostHTTPStreamClose(streamID string) {
	if streamID == "" {
		return
	}
	if strings.HasPrefix(streamID, "utls-") {
		s.utlsStreamsMu.Lock()
		h := s.utlsStreams[streamID]
		delete(s.utlsStreams, streamID)
		s.utlsStreamsMu.Unlock()
		if h != nil {
			h.cancel()
			_ = h.body.Close()
		}
		return
	}
	_ = s.call("host.http.stream_close", map[string]any{"stream_id": streamID}, nil)
}

func (s *Service) closeAllUTLSStreams() {
	s.utlsStreamsMu.Lock()
	handles := make([]*utlsStreamHandle, 0, len(s.utlsStreams))
	for k, h := range s.utlsStreams {
		handles = append(handles, h)
		delete(s.utlsStreams, k)
	}
	s.utlsStreamsMu.Unlock()
	for _, h := range handles {
		if h != nil {
			h.cancel()
			_ = h.body.Close()
		}
	}
}

func buildASBHeaders(cred Credential, accept string) http.Header {
	h := http.Header{
		"Content-Type":         []string{"application/json"},
		"Accept":               []string{accept},
		"Authorization":        []string{"Bearer " + cred.AccessToken},
		"X-OpenAI-Product-Sku": []string{CodexProductSKU},
		"Originator":           []string{CodexOriginator},
		"User-Agent":           []string{CodexUserAgent},
	}
	if cred.AccountID != "" {
		h.Set("ChatGPT-Account-Id", cred.AccountID)
	}
	return h
}

func (s *Service) asbGrpcURL() string {
	cfg := s.getConfig()
	if strings.TrimSpace(cfg.ASBGrpcURL) != "" {
		return strings.TrimSpace(cfg.ASBGrpcURL)
	}
	return DefaultASBGrpcURL
}

// CallASBUnary sends one unary JSON-gRPC request to Codex Cloud App Server Backend.
func (s *Service) CallASBUnary(callbackID, method string, request any, cred Credential) (map[string]any, error) {
	if cred.AccessToken == "" {
		return nil, fail(401, "auth_expired", "Codex Aeon is not signed in (missing access_token)")
	}
	if request == nil {
		request = map[string]any{}
	}
	payload := mustJSON(map[string]any{
		"method":  method,
		"request": request,
	})
	resp, err := s.hostHTTPDoWithProxy(callbackID, http.MethodPost, s.asbGrpcURL(), buildASBHeaders(cred, "application/json"), payload, cred.ProxyURL)
	if err != nil {
		return nil, fail(502, "transient_transport", fmt.Sprintf("ASB %s transport error: %v", method, err))
	}
	var parsed map[string]any
	if len(resp.Body) > 0 {
		_ = json.Unmarshal(resp.Body, &parsed)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := firstNonEmpty(
			asString(parsed["message"]),
			asString(parsed["detail"]),
			asString(asMap(parsed["error"])["message"]),
			truncateStr(string(resp.Body), 300),
			fmt.Sprintf("HTTP %d", resp.StatusCode),
		)
		code := "upstream_error"
		retryable := resp.StatusCode == 429 || resp.StatusCode >= 500
		credScoped := resp.StatusCode == 401 || resp.StatusCode == 429
		if resp.StatusCode == 429 {
			code = "transient_rate_limit"
		} else if resp.StatusCode == 401 {
			code = "auth_expired"
		}
		return nil, &APIError{
			Status:           resp.StatusCode,
			Code:             code,
			Message:          fmt.Sprintf("ASB %s failed (HTTP %d): %s", method, resp.StatusCode, msg),
			Retryable:        retryable,
			CredentialScoped: credScoped,
		}
	}
	if parsed != nil {
		_, hasCode := parsed["code"]
		_, hasMsg := parsed["message"]
		_, hasThread := parsed["thread"]
		_, hasData := parsed["data"]
		if hasCode && hasMsg && !hasThread && !hasData {
			return nil, fail(502, "upstream_rpc_error", fmt.Sprintf("ASB %s RPC error (%v): %s", method, parsed["code"], asString(parsed["message"])))
		}
	}
	if parsed == nil {
		parsed = map[string]any{}
	}
	return parsed, nil
}

// --- Session Manager (standby prewarm pool + responseId chains + pending dynamic tool calls) ---

type standbyEntry struct {
	key                string
	threadID           string
	appliedServiceTier string
	createdAt          time.Time
}

type chainEntry struct {
	threadID  string
	credID    string
	model     string
	updatedAt time.Time
}

type pendingCall struct {
	callID    string
	requestID string
	name      string
	answered  bool
}

type pendingTurn struct {
	threadID           string
	turnID             string
	model              string
	appliedServiceTier string
	accountID          string
	credID             string
	toolAliasReverse   map[string]string
	customTools        map[string]bool
	calls              map[string]*pendingCall
	answeredReqIDs     map[string]bool
	inFlight           bool
	updatedAt          time.Time
}

type convThreadEntry struct {
	threadID           string
	accountID          string
	credID             string
	model              string
	appliedServiceTier string
	updatedAt          time.Time
	inFlight           bool
}

type sessionManager struct {
	mu              sync.Mutex
	standby         []standbyEntry
	replenishing    map[string]bool
	chains          map[string]chainEntry
	pendingTurns    map[string]*pendingTurn
	pendingByCallID map[string]*pendingTurn
	convThreads     map[string]*convThreadEntry
}

func newSessionManager() *sessionManager {
	return &sessionManager{
		replenishing:    map[string]bool{},
		chains:          map[string]chainEntry{},
		pendingTurns:    map[string]*pendingTurn{},
		pendingByCallID: map[string]*pendingTurn{},
		convThreads:     map[string]*convThreadEntry{},
	}
}

func standbyKey(accountID, model, baseInstr, devInstr, tier string) string {
	sum := sha256.Sum256([]byte(accountID + "\x00" + model + "\x00" + tier + "\x00" + baseInstr + "\x00" + devInstr))
	return hex.EncodeToString(sum[:8])
}

func isStandbyEligibleBase(baseInstr string) bool {
	return baseInstr == "" || baseInstr == defaultBaseInstructions
}

func (sm *sessionManager) pruneLocked() {
	now := time.Now()
	kept := sm.standby[:0]
	for _, e := range sm.standby {
		if now.Sub(e.createdAt) < 4*time.Minute {
			kept = append(kept, e)
		}
	}
	sm.standby = kept

	if len(sm.chains) > 200 {
		for k, v := range sm.chains {
			if now.Sub(v.updatedAt) > 20*time.Minute {
				delete(sm.chains, k)
			}
		}
	}
	for tid, p := range sm.pendingTurns {
		if !p.inFlight && now.Sub(p.updatedAt) > 10*time.Minute {
			sm.clearPendingLocked(tid)
		}
	}
	for hash, entry := range sm.convThreads {
		if !entry.inFlight && now.Sub(entry.updatedAt) > 15*time.Minute {
			delete(sm.convThreads, hash)
		}
	}
	for len(sm.convThreads) > 100 {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range sm.convThreads {
			if v.inFlight {
				continue
			}
			if oldestKey == "" || v.updatedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.updatedAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(sm.convThreads, oldestKey)
	}
}

func (sm *sessionManager) clearPendingLocked(threadID string) {
	p, ok := sm.pendingTurns[threadID]
	if !ok {
		return
	}
	for cid := range p.calls {
		if sm.pendingByCallID[cid] == p {
			delete(sm.pendingByCallID, cid)
		}
	}
	delete(sm.pendingTurns, threadID)
}

func (sm *sessionManager) clearPending(threadID string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.clearPendingLocked(threadID)
}

func (sm *sessionManager) saveChain(respID, threadID, credID, model string) {
	if respID == "" || threadID == "" {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.chains[respID] = chainEntry{threadID: threadID, credID: credID, model: model, updatedAt: time.Now()}
	sm.pruneLocked()
}

func (sm *sessionManager) getChain(respID string) (chainEntry, bool) {
	if respID == "" {
		return chainEntry{}, false
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	e, ok := sm.chains[respID]
	return e, ok
}

func (sm *sessionManager) popStandby(key string) (standbyEntry, bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.pruneLocked()
	for i, e := range sm.standby {
		if e.key == key {
			sm.standby = append(sm.standby[:i], sm.standby[i+1:]...)
			return e, true
		}
	}
	return standbyEntry{}, false
}

func (sm *sessionManager) beginReplenish(key string) bool {
	const maxStandby = 2
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.pruneLocked()
	if sm.replenishing[key] || len(sm.standby) >= maxStandby {
		return false
	}
	for _, e := range sm.standby {
		if e.key == key {
			return false
		}
	}
	sm.replenishing[key] = true
	return true
}

func (sm *sessionManager) finishReplenish(key, threadID, appliedTier string) {
	const maxStandby = 2
	sm.mu.Lock()
	defer sm.mu.Unlock()
	delete(sm.replenishing, key)
	sm.pruneLocked()
	if threadID != "" && len(sm.standby) < maxStandby {
		sm.standby = append(sm.standby, standbyEntry{
			key:                key,
			threadID:           threadID,
			appliedServiceTier: appliedTier,
			createdAt:          time.Now(),
		})
	}
}

func (sm *sessionManager) checkoutConversationThread(accountID, prefixHash string) (*convThreadEntry, bool) {
	if prefixHash == "" {
		return nil, false
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.pruneLocked()
	entry := sm.convThreads[prefixHash]
	if entry == nil || entry.inFlight {
		return nil, false
	}
	if entry.accountID != "" && accountID != "" && entry.accountID != accountID {
		return nil, false
	}
	entry.inFlight = true
	entry.updatedAt = time.Now()
	cp := *entry
	return &cp, true
}

func (sm *sessionManager) saveConversationThread(hash, threadID, accountID, credID, model, appliedTier string) {
	if hash == "" || threadID == "" {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.convThreads[hash] = &convThreadEntry{
		threadID:           threadID,
		accountID:          accountID,
		credID:             credID,
		model:              model,
		appliedServiceTier: appliedTier,
		updatedAt:          time.Now(),
		inFlight:           false,
	}
	sm.pruneLocked()
}

// findOwnerCredID returns the credential ID that owns an active parked tool turn,
// previous_response_id chain, or conversation prefix thread so multi-account scheduling stays sticky.
func (sm *sessionManager) findOwnerCredID(results []ToolResultItem, prevRespID, convHash string) string {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.pruneLocked()
	for i := len(results) - 1; i >= 0; i-- {
		cid := results[i].CallID
		if cid == "" {
			continue
		}
		if p := sm.pendingByCallID[cid]; p != nil && !p.inFlight && p.credID != "" {
			if c := p.calls[cid]; c != nil && !c.answered {
				return p.credID
			}
		}
	}
	if prevRespID != "" {
		if ch, ok := sm.chains[prevRespID]; ok && ch.credID != "" {
			return ch.credID
		}
	}
	if convHash != "" {
		if entry := sm.convThreads[convHash]; entry != nil && !entry.inFlight && entry.credID != "" {
			return entry.credID
		}
	}
	return ""
}

func (sm *sessionManager) releaseConversationThread(hash string, drop bool) {
	if hash == "" {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	entry := sm.convThreads[hash]
	if entry == nil {
		return
	}
	if drop {
		delete(sm.convThreads, hash)
		return
	}
	entry.inFlight = false
	entry.updatedAt = time.Now()
}

func (sm *sessionManager) matchPendingToolResults(accountID string, results []ToolResultItem) *pendingTurn {
	if len(results) == 0 {
		return nil
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.pruneLocked()
	for i := len(results) - 1; i >= 0; i-- {
		cid := results[i].CallID
		if cid == "" {
			continue
		}
		p := sm.pendingByCallID[cid]
		if p == nil || p.inFlight {
			continue
		}
		if p.accountID != "" && accountID != "" && p.accountID != accountID {
			continue
		}
		if c := p.calls[cid]; c != nil && !c.answered {
			p.inFlight = true
			return p
		}
	}
	return nil
}

func (sm *sessionManager) registerPendingToolCalls(
	accountID, credID, threadID, turnID, model, tier string,
	calls []AeonToolCall,
	answeredReqIDs map[string]bool,
	toolAliasReverse map[string]string,
	customTools map[string]bool,
) {
	if threadID == "" || len(calls) == 0 {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	p := sm.pendingTurns[threadID]
	if p == nil {
		p = &pendingTurn{
			threadID:           threadID,
			turnID:             turnID,
			model:              model,
			appliedServiceTier: tier,
			accountID:          accountID,
			credID:             credID,
			toolAliasReverse:   map[string]string{},
			customTools:        map[string]bool{},
			calls:              map[string]*pendingCall{},
			answeredReqIDs:     map[string]bool{},
		}
		sm.pendingTurns[threadID] = p
	}
	if turnID != "" {
		p.turnID = turnID
	}
	if model != "" {
		p.model = model
	}
	if credID != "" {
		p.credID = credID
	}
	for k, v := range toolAliasReverse {
		p.toolAliasReverse[k] = v
	}
	for k, v := range customTools {
		if v {
			p.customTools[k] = true
		}
	}
	p.appliedServiceTier = tier
	p.inFlight = false
	p.updatedAt = time.Now()
	for rid := range answeredReqIDs {
		p.answeredReqIDs[rid] = true
	}
	for _, c := range calls {
		p.calls[c.CallID] = &pendingCall{
			callID:    c.CallID,
			requestID: c.RequestID,
			name:      c.Name,
			answered:  false,
		}
		sm.pendingByCallID[c.CallID] = p
	}
	sm.pruneLocked()
}

// --- Normalized Aeon Stream Events ---

type AeonUsage struct {
	InputTokens           int64
	CachedInputTokens     int64
	CacheWriteInputTokens int64
	OutputTokens          int64
	ReasoningOutputTokens int64
	TotalTokens           int64
}

type AeonToolCall struct {
	Index         int
	CallID        string
	RequestID     string
	Name          string
	ArgumentsObj  map[string]any
	ArgumentsJSON string
	IsCustom      bool
	CustomInput   string
	ItemID        string
}

type AeonEvent struct {
	Type           string // "thread_ready", "reasoning_delta", "text_delta", "tool_call", "agent_message_completed", "token_usage", "turn_completed"
	ThreadID       string
	TurnID         string
	ItemID         string
	Delta          string
	Text           string
	ToolCall       *AeonToolCall
	Usage          *AeonUsage
	EffectiveModel string
	ServiceTier    string
	StopReason     string
	Error          string
}

type AeonExecOptions struct {
	CallbackID             string
	Model                  string
	Effort                 string
	ServiceTier            string
	InputItems             []map[string]any
	LatestInputItems       []map[string]any
	ConversationPrefixHash string
	BaseInstructions       string
	DeveloperInstructions  string
	DynamicTools           []map[string]any
	ToolAliasReverse       map[string]string
	CustomTools            map[string]bool
	ToolResults            []ToolResultItem
	OutputSchema           map[string]any
	ReasoningSummary       bool
	WarmPool               bool
	PreviousResponseID     string
}

var nonCallIDChars = regexp.MustCompile(`[^a-zA-Z0-9_-]`)

func sanitizeToolCallID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "call_" + randHex(12)
	}
	s = nonCallIDChars.ReplaceAllString(s, "_")
	if len(s) > 128 {
		s = s[:128]
	}
	if s == "" {
		return "call_" + randHex(12)
	}
	return s
}

func extractServerRequestID(idObj any) string {
	switch v := idObj.(type) {
	case string:
		return v
	case map[string]any:
		if s := asString(v["string"]); s != "" {
			return s
		}
		if iv, ok := v["integer"]; ok && iv != nil {
			return fmt.Sprint(iv)
		}
	}
	return ""
}

func normalizeToolOutputItems(content any) []map[string]any {
	var items []map[string]any
	switch v := content.(type) {
	case string:
		items = append(items, map[string]any{"inputText": map[string]any{"text": v}})
	case []any:
		var texts []string
		for _, part := range v {
			switch p := part.(type) {
			case string:
				texts = append(texts, p)
			case map[string]any:
				pt := asString(p["type"])
				if txt, ok := p["text"].(string); ok && (pt == "" || pt == "text" || pt == "input_text" || pt == "output_text") {
					texts = append(texts, txt)
				} else if pt == "image_url" || pt == "input_image" {
					u := extractImageURL(p["image_url"])
					if u != "" {
						items = append(items, map[string]any{"inputImage": map[string]any{"imageUrl": u}})
					}
				} else if pt == "image" {
					src := asMap(p["source"])
					if asString(src["type"]) == "base64" && asString(src["data"]) != "" {
						mt := firstNonEmpty(asString(src["media_type"]), "image/png")
						items = append(items, map[string]any{"inputImage": map[string]any{"imageUrl": "data:" + mt + ";base64," + asString(src["data"])}})
					}
				} else {
					texts = append(texts, string(mustJSON(p)))
				}
			}
		}
		if len(texts) > 0 {
			items = append([]map[string]any{{"inputText": map[string]any{"text": strings.Join(texts, "\n")}}}, items...)
		}
	default:
		if content != nil {
			items = append(items, map[string]any{"inputText": map[string]any{"text": string(mustJSON(content))}})
		}
	}
	if len(items) == 0 {
		items = append(items, map[string]any{"inputText": map[string]any{"text": ""}})
	}
	return items
}

func (s *Service) prewarmAeonChild(cred Credential, opts AeonExecOptions) (threadID, appliedTier string, err error) {
	tier := NormalizeServiceTier(opts.ServiceTier, "")
	sandbox := "SANDBOX_MODE_DANGER_FULL_ACCESS"
	approval := "ASK_FOR_APPROVAL_STRING_NEVER"
	if len(opts.DynamicTools) > 0 {
		// Force built-in cloud sandbox tools to ask for approval (which our proxy rejects)
		// so the model always uses the client's dynamicTools instead of OpenAI's empty cloud container.
		sandbox = "SANDBOX_MODE_READ_ONLY"
		approval = "ASK_FOR_APPROVAL_STRING_ON_REQUEST"
	}
	req := map[string]any{
		"ephemeral":                  true,
		"threadSource":               "aeon_child",
		"model":                      opts.Model,
		"deferredEnvironment":        true,
		"enableTokenUsageProjection": true,
		"sandbox":                    sandbox,
		"approvalPolicy":             map[string]any{"string": approval},
		"config": map[string]any{
			"features": map[string]any{
				"flags": map[string]any{
					"apps":        false,
					"multi_agent": false,
					"collab":      false,
				},
			},
		},
	}
	if tier != "" {
		req["serviceTier"] = map[string]any{"string": tier}
	}
	if len(opts.DynamicTools) > 0 {
		req["dynamicTools"] = map[string]any{"values": opts.DynamicTools}
	}
	if opts.DeveloperInstructions != "" {
		req["developerInstructions"] = opts.DeveloperInstructions
	}
	if opts.BaseInstructions != "" {
		req["baseInstructions"] = opts.BaseInstructions
	}

	res, err := s.CallASBUnary(opts.CallbackID, RPCPrewarm, req, cred)
	if err != nil {
		return "", "", err
	}
	tid := asString(asMap(res["thread"])["id"])
	if tid == "" {
		return "", "", fail(502, "upstream_error", "ASB ThreadService/Prewarm returned no thread.id")
	}
	applied := tier
	if st := asMap(res["serviceTier"]); st != nil {
		if strVal := asString(st["string"]); strVal != "" {
			applied = NormalizeServiceTier(strVal, "")
		} else if _, hasNull := st["null"]; hasNull {
			applied = ""
		}
	}
	return tid, applied, nil
}

func (s *Service) replenishStandbyAsync(cred Credential, opts AeonExecOptions) {
	if !opts.WarmPool || !isStandbyEligibleBase(opts.BaseInstructions) || len(opts.DynamicTools) > 0 {
		return
	}
	tier := NormalizeServiceTier(opts.ServiceTier, "")
	key := standbyKey(cred.AccountID, opts.Model, opts.BaseInstructions, opts.DeveloperInstructions, tier)
	if !s.sessions.beginReplenish(key) {
		return
	}
	if err := s.begin(); err != nil {
		s.sessions.finishReplenish(key, "", "")
		return
	}
	bgOpts := AeonExecOptions{
		Model:                 opts.Model,
		ServiceTier:           tier,
		BaseInstructions:      opts.BaseInstructions,
		DeveloperInstructions: opts.DeveloperInstructions,
	}
	go func() {
		defer s.active.Done()
		tid, applied, err := s.prewarmAeonChild(cred, bgOpts)
		if err != nil {
			s.sessions.finishReplenish(key, "", "")
			return
		}
		s.sessions.finishReplenish(key, tid, applied)
	}()
}

func (s *Service) interruptTurnBestEffort(cred Credential, threadID, turnID string) {
	if threadID == "" || turnID == "" {
		return
	}
	if err := s.begin(); err != nil {
		return
	}
	go func() {
		defer s.active.Done()
		_, _ = s.CallASBUnary("", RPCInterruptTurn, map[string]any{
			"threadId": threadID,
			"turnId":   turnID,
		}, cred)
	}()
}

// ListLiveModels queries Codex Cloud DiscoveryService/ListModels for the live model catalog.
func (s *Service) ListLiveModels(cred Credential, callbackID string) ([]ModelConfig, error) {
	res, err := s.CallASBUnary(callbackID, RPCListModels, map[string]any{"limit": 100}, cred)
	if err != nil {
		return nil, err
	}
	rawValues, _ := asMap(res["data"])["values"].([]any)
	if len(rawValues) == 0 {
		return nil, fail(502, "upstream_error", "DiscoveryService/ListModels 未返回任何模型")
	}

	defaultsByID := make(map[string]ModelConfig, len(DefaultModels()))
	for _, dm := range DefaultModels() {
		defaultsByID[strings.ToLower(dm.ID)] = dm
	}

	models := make([]ModelConfig, 0, len(rawValues))
	seen := map[string]bool{}
	for _, item := range rawValues {
		m := asMap(item)
		if m == nil {
			continue
		}
		if hidden, _ := m["hidden"].(bool); hidden {
			continue
		}
		id := firstNonEmpty(asString(m["id"]), asString(m["model"]))
		if id == "" || seen[strings.ToLower(id)] {
			continue
		}
		seen[strings.ToLower(id)] = true

		dm, isKnown := defaultsByID[strings.ToLower(id)]

		var efforts []string
		if rawEffs, ok := asMap(m["supportedReasoningEfforts"])["values"].([]any); ok {
			for _, re := range rawEffs {
				if ev := NormalizeEffort(asString(asMap(re)["reasoningEffort"]), ""); ev != "" {
					if !containsStr(efforts, ev) {
						efforts = append(efforts, ev)
					}
				}
			}
		}
		if len(efforts) == 0 {
			if isKnown && len(dm.Efforts) > 0 {
				efforts = append([]string(nil), dm.Efforts...)
			} else {
				efforts = []string{"low", "medium", "high", "xhigh", "max"}
			}
		}

		imageCap := true
		if isKnown {
			imageCap = dm.Image
		}
		if mods, ok := asMap(m["inputModalities"])["values"].([]any); ok && len(mods) > 0 {
			imageCap = false
			for _, mv := range mods {
				if strings.Contains(strings.ToUpper(asString(mv)), "IMAGE") {
					imageCap = true
					break
				}
			}
		}

		ctxLen := int64(272000)
		maxOut := int64(128000)
		if isKnown {
			if dm.ContextLength > 0 {
				ctxLen = dm.ContextLength
			}
			if dm.MaxOutput > 0 {
				maxOut = dm.MaxOutput
			}
		}

		fallbackEff := "medium"
		if isKnown && dm.DefaultEffort != "" {
			fallbackEff = dm.DefaultEffort
		}
		defEff := ClampEffort(asString(m["defaultReasoningEffort"]), efforts, fallbackEff)
		maxEff := efforts[len(efforts)-1]

		disp := firstNonEmpty(asString(m["displayName"]), dm.DisplayName, id)
		models = append(models, ModelConfig{
			ID:            id,
			DisplayName:   disp,
			Description:   asString(m["description"]),
			ContextLength: ctxLen,
			MaxOutput:     maxOut,
			Efforts:       efforts,
			DefaultEffort: defEff,
			MaxEffort:     maxEff,
			Image:         imageCap,
			Enabled:       true,
		})
	}
	if len(models) == 0 {
		return nil, fail(502, "upstream_error", "DiscoveryService/ListModels 未返回可用非隐藏模型")
	}
	return models, nil
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// ExecuteAeonTurn runs a full Codex Aeon turn (Prewarm/Resume -> Attach NDJSON -> AddUserMessage or RespondServerRequest),
// invoking onEvent for every normalized event.
func (s *Service) ExecuteAeonTurn(cred Credential, opts AeonExecOptions, onEvent func(AeonEvent) error) error {
	if len(opts.InputItems) == 0 && len(opts.ToolResults) == 0 {
		return fail(400, "invalid_request", "AddUserMessage requires at least one input item")
	}

	requestedTier := NormalizeServiceTier(opts.ServiceTier, "")

	// Path 1: Resume parked turn with client dynamic tool results via RespondServerRequest.
	if pending := s.sessions.matchPendingToolResults(cred.AccountID, opts.ToolResults); pending != nil {
		resumed, err := s.runResumedToolTurn(cred, opts, pending, onEvent)
		if err == nil {
			return nil
		}
		s.sessions.clearPending(pending.threadID)
		if resumed || len(opts.InputItems) == 0 {
			return err
		}
		// Fall through to stateless replay if Attach/RespondServerRequest failed before streaming began.
	}

	// Helper to run Attach -> AddUserMessage -> NDJSON pump on an acquired thread.
	runOnThread := func(threadID, appliedTier string, items []map[string]any, isConvReuse bool) (admitted bool, parked bool, err error) {
		attachBody := mustJSON(map[string]any{
			"method":  RPCAttach,
			"request": map[string]any{"threadId": threadID},
		})
		attachOpen, err := s.hostHTTPDoStreamWithProxy(opts.CallbackID, http.MethodPost, s.asbGrpcURL(), buildASBHeaders(cred, "application/x-ndjson"), attachBody, cred.ProxyURL)
		if err != nil {
			return false, false, fail(502, "transient_transport", "ASB ThreadService/Attach failed: "+err.Error())
		}
		defer s.hostHTTPStreamClose(attachOpen.StreamID)

		if attachOpen.StatusCode < 200 || attachOpen.StatusCode >= 300 {
			errText := s.readSmallStreamError(attachOpen.StreamID)
			code := "upstream_error"
			if attachOpen.StatusCode == 401 {
				code = "auth_expired"
			} else if attachOpen.StatusCode == 429 {
				code = "transient_rate_limit"
			}
			return false, false, &APIError{
				Status:    attachOpen.StatusCode,
				Code:      code,
				Message:   fmt.Sprintf("ASB ThreadService/Attach failed (HTTP %d): %s", attachOpen.StatusCode, truncateStr(errText, 300)),
				Retryable: attachOpen.StatusCode == 429 || attachOpen.StatusCode >= 500,
			}
		}

		addReq := map[string]any{
			"threadId":            threadID,
			"clientUserMessageId": randUUID(),
			"model":               opts.Model,
			"effort":              NormalizeEffort(opts.Effort, "medium"),
			"input":               map[string]any{"values": items},
		}
		if requestedTier != "" {
			addReq["serviceTier"] = map[string]any{"string": requestedTier}
		}
		if opts.ReasoningSummary {
			addReq["summary"] = map[string]any{"string": "REASONING_SUMMARY_STRING_AUTO"}
		}
		if opts.DeveloperInstructions != "" {
			addReq["developerInstructions"] = opts.DeveloperInstructions
		}
		if len(opts.OutputSchema) > 0 {
			addReq["outputSchema"] = opts.OutputSchema
		}

		addRes, err := s.CallASBUnary(opts.CallbackID, RPCAddUserMessage, addReq, cred)
		if err != nil {
			return false, false, err
		}
		admitted = true
		turnID := asString(asMap(addRes["turn"])["id"])

		if err := onEvent(AeonEvent{
			Type:        "thread_ready",
			ThreadID:    threadID,
			TurnID:      turnID,
			ServiceTier: appliedTier,
		}); err != nil {
			s.interruptTurnBestEffort(cred, threadID, turnID)
			return true, false, err
		}

		parked, err = s.pumpAttachNDJSON(cred, opts, attachOpen.StreamID, threadID, turnID, appliedTier, map[string]bool{}, onEvent)
		return admitted, parked, err
	}

	// Path 2A: Stateless multi-turn thread reuse via conversationPrefixHash (sends only latest user turn).
	if opts.PreviousResponseID == "" && opts.ConversationPrefixHash != "" && len(opts.LatestInputItems) > 0 {
		if conv, ok := s.sessions.checkoutConversationThread(cred.AccountID, opts.ConversationPrefixHash); ok {
			_, _ = s.CallASBUnary(opts.CallbackID, RPCResume, map[string]any{
				"threadId":     conv.threadID,
				"wait":         true,
				"sharedAccess": false,
			}, cred)
			admitted, parked, err := runOnThread(conv.threadID, conv.appliedServiceTier, opts.LatestInputItems, true)
			if err == nil {
				s.sessions.releaseConversationThread(opts.ConversationPrefixHash, parked)
				return nil
			}
			s.sessions.releaseConversationThread(opts.ConversationPrefixHash, true)
			if admitted {
				return err
			}
			// Cached thread expired server-side before admission: fall through cleanly to fresh Prewarm with full history.
		}
	}

	// Path 2B: Standard turn (chain via previousResponseId, standby pool, or fresh Prewarm).
	var threadID string
	appliedTier := requestedTier
	if opts.PreviousResponseID != "" {
		if ch, ok := s.sessions.getChain(opts.PreviousResponseID); ok {
			threadID = ch.threadID
			_, _ = s.CallASBUnary(opts.CallbackID, RPCResume, map[string]any{
				"threadId":     threadID,
				"wait":         true,
				"sharedAccess": false,
			}, cred)
		}
	}
	if threadID == "" {
		canStandby := opts.WarmPool && isStandbyEligibleBase(opts.BaseInstructions) && len(opts.DynamicTools) == 0
		key := standbyKey(cred.AccountID, opts.Model, opts.BaseInstructions, opts.DeveloperInstructions, requestedTier)
		if canStandby {
			if picked, ok := s.sessions.popStandby(key); ok {
				threadID = picked.threadID
				appliedTier = picked.appliedServiceTier
				s.replenishStandbyAsync(cred, opts)
			}
		}
		if threadID == "" {
			tid, tier, err := s.prewarmAeonChild(cred, opts)
			if err != nil {
				return err
			}
			threadID = tid
			appliedTier = tier
			if canStandby {
				s.replenishStandbyAsync(cred, opts)
			}
		}
	}

	_, _, err := runOnThread(threadID, appliedTier, opts.InputItems, false)
	return err
}

func (s *Service) runResumedToolTurn(cred Credential, opts AeonExecOptions, pending *pendingTurn, onEvent func(AeonEvent) error) (bool, error) {
	// Best-effort Resume before Attach so idle parked threads rehydrate cleanly after slow local tool execution.
	_, _ = s.CallASBUnary(opts.CallbackID, RPCResume, map[string]any{
		"threadId":     pending.threadID,
		"wait":         true,
		"sharedAccess": false,
	}, cred)

	// Merge alias/custom tool metadata recorded when the thread was created.
	if len(pending.toolAliasReverse) > 0 {
		merged := map[string]string{}
		for k, v := range pending.toolAliasReverse {
			merged[k] = v
		}
		for k, v := range opts.ToolAliasReverse {
			merged[k] = v
		}
		opts.ToolAliasReverse = merged
	}
	if len(pending.customTools) > 0 {
		merged := map[string]bool{}
		for k, v := range pending.customTools {
			merged[k] = v
		}
		for k, v := range opts.CustomTools {
			if v {
				merged[k] = true
			}
		}
		opts.CustomTools = merged
	}

	attachBody := mustJSON(map[string]any{
		"method":  RPCAttach,
		"request": map[string]any{"threadId": pending.threadID},
	})
	attachOpen, err := s.hostHTTPDoStreamWithProxy(opts.CallbackID, http.MethodPost, s.asbGrpcURL(), buildASBHeaders(cred, "application/x-ndjson"), attachBody, cred.ProxyURL)
	if err != nil {
		return false, err
	}
	defer s.hostHTTPStreamClose(attachOpen.StreamID)
	if attachOpen.StatusCode < 200 || attachOpen.StatusCode >= 300 {
		errText := s.readSmallStreamError(attachOpen.StreamID)
		return false, fail(attachOpen.StatusCode, "upstream_error", "ASB Attach resume failed: "+truncateStr(errText, 240))
	}

	byCallID := map[string]ToolResultItem{}
	for _, r := range opts.ToolResults {
		byCallID[r.CallID] = r
	}
	for _, call := range pending.calls {
		if call.answered {
			continue
		}
		call.answered = true
		pending.answeredReqIDs[call.requestID] = true
		resItem, found := byCallID[call.callID]
		var content any = "Tool call was not executed by the client."
		success := false
		if found {
			content = resItem.Content
			success = !resItem.IsError
		}
		_, err := s.CallASBUnary(opts.CallbackID, RPCRespondServerRequest, map[string]any{
			"threadId":  pending.threadID,
			"requestId": call.requestID,
			"result": map[string]any{
				"dynamicToolCallResponse": map[string]any{
					"contentItems": map[string]any{"values": normalizeToolOutputItems(content)},
					"success":      success,
				},
			},
		}, cred)
		if err != nil {
			return false, err
		}
	}

	if err := onEvent(AeonEvent{
		Type:        "thread_ready",
		ThreadID:    pending.threadID,
		TurnID:      pending.turnID,
		ServiceTier: pending.appliedServiceTier,
	}); err != nil {
		return true, err
	}

	parkedAgain, err := s.pumpAttachNDJSON(cred, opts, attachOpen.StreamID, pending.threadID, pending.turnID, pending.appliedServiceTier, pending.answeredReqIDs, onEvent)
	if !parkedAgain {
		s.sessions.clearPending(pending.threadID)
	}
	return true, err
}

func extractAgentMessagePhase(am map[string]any) string {
	if am == nil {
		return ""
	}
	var raw string
	switch p := am["phase"].(type) {
	case string:
		raw = p
	case map[string]any:
		raw = firstNonEmpty(asString(p["string"]), asString(p["string2"]))
	}
	upper := strings.ToUpper(strings.TrimSpace(raw))
	switch {
	case strings.Contains(upper, "COMMENTARY"):
		return "commentary"
	case strings.Contains(upper, "FINAL_ANSWER"):
		return "final_answer"
	default:
		return ""
	}
}

func (s *Service) pumpAttachNDJSON(
	cred Credential,
	opts AeonExecOptions,
	streamID, threadID, initialTurnID, appliedTier string,
	answeredReqIDs map[string]bool,
	onEvent func(AeonEvent) error,
) (parkedForTools bool, err error) {
	turnID := initialTurnID
	reroutedModel := ""
	var latestUsage *AeonUsage
	var collectedToolCalls []AeonToolCall
	seenNewReqIDs := map[string]bool{}
	completed := false
	suppressCommentary := len(opts.DynamicTools) == 0
	itemPhases := map[string]string{}
	emittedFinalText := false
	lastCommentaryItemID := ""
	lastCommentaryText := ""

	var buf bytes.Buffer
	const maxLineBytes = 4 * 1024 * 1024

	// When tool calls arrive, give parallel tool calls a settle window (650ms, reset per tool call) then close Attach.
	var settleTimer *time.Timer
	var settleMu sync.Mutex
	parked := false
	schedulePark := func() {
		settleMu.Lock()
		defer settleMu.Unlock()
		parked = true
		if settleTimer != nil {
			settleTimer.Stop()
		}
		settleTimer = time.AfterFunc(650*time.Millisecond, func() {
			s.hostHTTPStreamClose(streamID)
		})
	}
	clearSettle := func() {
		settleMu.Lock()
		defer settleMu.Unlock()
		if settleTimer != nil {
			settleTimer.Stop()
			settleTimer = nil
		}
	}
	defer clearSettle()

	processLine := func(line []byte) (done bool, err error) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			return false, nil
		}
		var env map[string]any
		if err := json.Unmarshal(line, &env); err != nil {
			return false, nil
		}
		if errObj := asMap(env["error"]); errObj != nil {
			msg := firstNonEmpty(asString(errObj["message"]), "ASB stream error")
			return true, fail(502, "upstream_error", msg)
		}

		res := asMap(env["result"])
		if res == nil {
			return false, nil
		}

		// Native ServerRequest handling (dynamicTools -> itemToolCall)
		if sr := asMap(res["serverRequest"]); sr != nil {
			if tc := asMap(sr["itemToolCall"]); tc != nil {
				reqID := extractServerRequestID(tc["id"])
				if reqID != "" && (answeredReqIDs[reqID] || seenNewReqIDs[reqID]) {
					return false, nil
				}
				if reqID != "" {
					seenNewReqIDs[reqID] = true
				}
				p := asMap(tc["params"])
				if pTurn := asString(p["turnId"]); pTurn != "" && turnID == "" {
					turnID = pTurn
				}
				callID := sanitizeToolCallID(firstNonEmpty(asString(p["callId"]), reqID))
				rawName := asString(p["tool"])
				name := restoreToolAlias(rawName, opts.ToolAliasReverse)
				argsObj, argsJSON := normalizeToolCallArguments(p["arguments"])
				isCustom := opts.CustomTools[name]
				customInput := ""
				if isCustom {
					customInput = extractCustomToolInput(argsObj, p["arguments"])
				}
				tcEv := AeonToolCall{
					Index:         len(collectedToolCalls),
					CallID:        callID,
					RequestID:     reqID,
					Name:          name,
					ArgumentsObj:  argsObj,
					ArgumentsJSON: argsJSON,
					IsCustom:      isCustom,
					CustomInput:   customInput,
					ItemID:        "fc_" + randHex(8),
				}
				collectedToolCalls = append(collectedToolCalls, tcEv)
				if err := onEvent(AeonEvent{Type: "tool_call", ToolCall: &tcEv}); err != nil {
					return true, err
				}
				schedulePark()
				return false, nil
			}
			// Reject unexpected built-in cloud sandbox approval requests so the turn never hangs.
			for _, v := range sr {
				otherID := extractServerRequestID(asMap(v)["id"])
				if otherID != "" && !answeredReqIDs[otherID] {
					answeredReqIDs[otherID] = true
					go func(rid string) {
						_, _ = s.CallASBUnary(opts.CallbackID, RPCRespondServerRequest, map[string]any{
							"threadId":  threadID,
							"requestId": rid,
							"error": map[string]any{
								"code":    -32601,
								"message": "Use the provided client dynamic tools instead of built-in cloud sandbox tools.",
							},
						}, cred)
					}(otherID)
				}
				break
			}
			return false, nil
		}

		notif := asMap(res["notification"])
		if notif == nil {
			return false, nil
		}

		if ep := asMap(asMap(notif["error"])["params"]); ep != nil {
			msg := firstNonEmpty(asString(asMap(ep["error"])["message"]), asString(ep["message"]), "Cloud turn error")
			willRetry, _ := ep["willRetry"].(bool)
			if !willRetry {
				return true, fail(502, "upstream_error", msg)
			}
			return false, nil
		}

		if p := asMap(asMap(notif["turnStarted"])["params"]); p != nil {
			tid := asString(asMap(p["turn"])["id"])
			if turnID == "" && tid != "" {
				turnID = tid
			}
			return false, nil
		}

		if p := asMap(asMap(notif["modelRerouted"])["params"]); p != nil {
			if pTurn := asString(p["turnId"]); turnID != "" && pTurn != "" && pTurn != turnID {
				return false, nil
			}
			if toM := asString(p["toModel"]); toM != "" {
				reroutedModel = toM
			}
			return false, nil
		}

		if p := asMap(asMap(notif["itemReasoningSummaryPartAdded"])["params"]); p != nil {
			if pTurn := asString(p["turnId"]); turnID != "" && pTurn != "" && pTurn != turnID {
				return false, nil
			}
			if int(asFloat(p["summaryIndex"])) > 0 {
				if err := onEvent(AeonEvent{Type: "reasoning_delta", Delta: "\n\n"}); err != nil {
					s.interruptTurnBestEffort(cred, threadID, turnID)
					return true, err
				}
			}
			return false, nil
		}

		if p := asMap(asMap(notif["itemReasoningSummaryTextDelta"])["params"]); p != nil {
			if pTurn := asString(p["turnId"]); turnID != "" && pTurn != "" && pTurn != turnID {
				return false, nil
			}
			if d, ok := p["delta"].(string); ok && d != "" {
				if err := onEvent(AeonEvent{Type: "reasoning_delta", Delta: d}); err != nil {
					s.interruptTurnBestEffort(cred, threadID, turnID)
					return true, err
				}
			}
			return false, nil
		}

		if p := asMap(asMap(notif["itemReasoningTextDelta"])["params"]); p != nil {
			if pTurn := asString(p["turnId"]); turnID != "" && pTurn != "" && pTurn != turnID {
				return false, nil
			}
			if d, ok := p["delta"].(string); ok && d != "" {
				if err := onEvent(AeonEvent{Type: "reasoning_delta", Delta: d}); err != nil {
					s.interruptTurnBestEffort(cred, threadID, turnID)
					return true, err
				}
			}
			return false, nil
		}

		if p := asMap(asMap(notif["itemStarted"])["params"]); p != nil {
			if pTurn := asString(p["turnId"]); turnID != "" && pTurn != "" && pTurn != turnID {
				return false, nil
			}
			if am := asMap(asMap(p["item"])["agentMessage"]); am != nil {
				if id := asString(am["id"]); id != "" {
					if ph := extractAgentMessagePhase(am); ph != "" {
						itemPhases[id] = ph
					}
				}
			}
			return false, nil
		}

		if p := asMap(asMap(notif["itemAgentMessageDelta"])["params"]); p != nil {
			if pTurn := asString(p["turnId"]); turnID != "" && pTurn != "" && pTurn != turnID {
				return false, nil
			}
			itemID := asString(p["itemId"])
			if suppressCommentary && itemID != "" && itemPhases[itemID] == "commentary" {
				return false, nil
			}
			if d, ok := p["delta"].(string); ok && d != "" {
				emittedFinalText = true
				if err := onEvent(AeonEvent{Type: "text_delta", ItemID: itemID, Delta: d}); err != nil {
					s.interruptTurnBestEffort(cred, threadID, turnID)
					return true, err
				}
			}
			return false, nil
		}

		if p := asMap(asMap(notif["itemCompleted"])["params"]); p != nil {
			if pTurn := asString(p["turnId"]); turnID != "" && pTurn != "" && pTurn != turnID {
				return false, nil
			}
			if am := asMap(asMap(p["item"])["agentMessage"]); am != nil {
				itemID := asString(am["id"])
				phase := extractAgentMessagePhase(am)
				if phase != "" && itemID != "" {
					itemPhases[itemID] = phase
				} else if itemID != "" {
					phase = itemPhases[itemID]
				}
				if txt, ok := am["text"].(string); ok && txt != "" {
					if suppressCommentary && phase == "commentary" {
						lastCommentaryItemID = itemID
						lastCommentaryText = txt
						return false, nil
					}
					emittedFinalText = true
					if err := onEvent(AeonEvent{Type: "agent_message_completed", ItemID: itemID, Text: txt}); err != nil {
						return true, err
					}
				}
			}
			return false, nil
		}

		if p := asMap(asMap(notif["threadTokenUsageUpdated"])["params"]); p != nil {
			if last := asMap(asMap(p["tokenUsage"])["last"]); last != nil {
				inTok := int64(asFloat(last["inputTokens"]))
				outTok := int64(asFloat(last["outputTokens"]))
				totTok := int64(asFloat(last["totalTokens"]))
				if totTok == 0 {
					totTok = inTok + outTok
				}
				latestUsage = &AeonUsage{
					InputTokens:           inTok,
					CachedInputTokens:     int64(asFloat(last["cachedInputTokens"])),
					CacheWriteInputTokens: int64(asFloat(last["cacheWriteInputTokens"])),
					OutputTokens:          outTok,
					ReasoningOutputTokens: int64(asFloat(last["reasoningOutputTokens"])),
					TotalTokens:           totTok,
				}
				if err := onEvent(AeonEvent{Type: "token_usage", Usage: latestUsage}); err != nil {
					return true, err
				}
			}
			return false, nil
		}

		if p := asMap(asMap(notif["turnCompleted"])["params"]); p != nil {
			turnObj := asMap(p["turn"])
			tid := asString(turnObj["id"])
			if turnID != "" && tid != "" && tid != turnID {
				return false, nil
			}
			completed = true
			clearSettle()
			effModel := opts.Model
			if reroutedModel != "" {
				effModel = reroutedModel
			}
			stopReason := "stop"
			if len(collectedToolCalls) > 0 {
				stopReason = "tool_calls"
			}
			if suppressCommentary && !emittedFinalText && len(collectedToolCalls) == 0 && lastCommentaryText != "" {
				emittedFinalText = true
				if err := onEvent(AeonEvent{Type: "agent_message_completed", ItemID: lastCommentaryItemID, Text: lastCommentaryText}); err != nil {
					return true, err
				}
			}
			turnErr := asString(asMap(turnObj["error"])["message"])
			if err := onEvent(AeonEvent{
				Type:           "turn_completed",
				ThreadID:       threadID,
				TurnID:         firstNonEmpty(tid, turnID),
				StopReason:     stopReason,
				Error:          turnErr,
				Usage:          latestUsage,
				EffectiveModel: effModel,
				ServiceTier:    appliedTier,
			}); err != nil {
				return true, err
			}
			return true, nil
		}

		return false, nil
	}

	for {
		chunk, readErr := s.hostHTTPStreamRead(streamID)
		if len(chunk.Payload) > 0 {
			buf.Write(chunk.Payload)
			if buf.Len() > maxLineBytes {
				return false, fail(502, "upstream_error", "ASB NDJSON line exceeded limit")
			}
			for {
				b := buf.Bytes()
				nl := bytes.IndexByte(b, '\n')
				if nl < 0 {
					break
				}
				line := append([]byte(nil), b[:nl]...)
				buf.Next(nl + 1)
				done, perr := processLine(line)
				if perr != nil {
					return false, perr
				}
				if done {
					return false, nil
				}
			}
		}

		settleMu.Lock()
		isParked := parked
		settleMu.Unlock()

		if readErr != nil || chunk.Error != "" {
			if isParked && len(collectedToolCalls) > 0 && !completed {
				break
			}
			if readErr != nil {
				return false, fail(502, "stream_truncated", "ASB stream read error: "+readErr.Error())
			}
			return false, fail(502, "stream_truncated", "ASB stream error: "+chunk.Error)
		}
		if chunk.Done {
			if tail := bytes.TrimSpace(buf.Bytes()); len(tail) > 0 {
				if done, perr := processLine(tail); perr != nil {
					return false, perr
				} else if done {
					return false, nil
				}
			}
			break
		}
	}

	effModel := opts.Model
	if reroutedModel != "" {
		effModel = reroutedModel
	}

	settleMu.Lock()
	isParked := parked
	settleMu.Unlock()

	if isParked && len(collectedToolCalls) > 0 && !completed {
		s.sessions.registerPendingToolCalls(cred.AccountID, cred.ID, threadID, turnID, effModel, appliedTier, collectedToolCalls, answeredReqIDs, opts.ToolAliasReverse, opts.CustomTools)
		if err := onEvent(AeonEvent{
			Type:           "turn_completed",
			ThreadID:       threadID,
			TurnID:         turnID,
			StopReason:     "tool_calls",
			Usage:          latestUsage,
			EffectiveModel: effModel,
			ServiceTier:    appliedTier,
		}); err != nil {
			return true, err
		}
		return true, nil
	}

	if !completed {
		if err := onEvent(AeonEvent{
			Type:           "turn_completed",
			ThreadID:       threadID,
			TurnID:         turnID,
			StopReason:     "stop",
			Usage:          latestUsage,
			EffectiveModel: effModel,
			ServiceTier:    appliedTier,
		}); err != nil {
			return false, err
		}
	}
	return false, nil
}

func (s *Service) readSmallStreamError(streamID string) string {
	if streamID == "" {
		return ""
	}
	var out bytes.Buffer
	for out.Len() < 4096 {
		chunk, err := s.hostHTTPStreamRead(streamID)
		if len(chunk.Payload) > 0 {
			out.Write(chunk.Payload)
		}
		if err != nil || chunk.Done || chunk.Error != "" {
			break
		}
	}
	return out.String()
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func truncateStr(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
