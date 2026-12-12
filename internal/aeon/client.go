package aeon

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	asbUnaryRPCTimeout       = 150 * time.Second
	asbListModelsTimeout     = 10 * time.Second
	asbListModelsMaxBytes    = 1 * 1024 * 1024 // 1 MiB cap for DiscoveryService/ListModels
	asbAttachOpenTimeout     = 30 * time.Second
	defaultAttachIdleTimeout = 120 * time.Second
	maxAttachNDJSONLineBytes = 64 * 1024 * 1024 // 64 MiB per NDJSON line (multi-MB base64 PNG envelopes)
	maxAddUserMessageBytes   = 4*1024*1024 - 256*1024
)

var (
	errStreamIdleTimeout = errors.New("ASB Attach stream idle read timeout")
	defaultAddRetryDelay = []time.Duration{300 * time.Millisecond, 900 * time.Millisecond}
)

type asbRPCOptions struct {
	Timeout      time.Duration
	MaxBodyBytes int
}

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
	return s.hostHTTPDoWithOptions(callbackID, method, rawURL, headers, body, proxyURL, 0, 0)
}

func (s *Service) hostHTTPDoWithOptions(callbackID, method, rawURL string, headers http.Header, body []byte, proxyURL string, timeout time.Duration, maxBytes int) (hostHTTPResponse, error) {
	if s.getConfig().DirectUTLSEnabled() && s.utls != nil {
		if timeout <= 0 {
			timeout = s.httpTimeout()
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return s.utls.doUnaryWithLimit(ctx, method, rawURL, headers, body, proxyURL, maxBytes)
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
	if maxBytes > 0 && len(resp.Body) > maxBytes {
		return hostHTTPResponse{}, fmt.Errorf("%w (%d bytes)", errResponseTooLarge, maxBytes)
	}
	return resp, nil
}

func (s *Service) hostHTTPDoStream(callbackID, method, rawURL string, headers http.Header, body []byte) (hostHTTPStreamOpen, error) {
	return s.hostHTTPDoStreamWithProxy(callbackID, method, rawURL, headers, body, "")
}

func (s *Service) attachOpenTimeoutDuration() time.Duration {
	s.mu.RLock()
	d := s.attachOpenTimeout
	s.mu.RUnlock()
	if d > 0 {
		return d
	}
	return asbAttachOpenTimeout
}

func (s *Service) unaryRPCTimeoutDuration(explicit time.Duration) time.Duration {
	if explicit > 0 {
		return explicit
	}
	s.mu.RLock()
	override := s.unaryRPCTimeout
	s.mu.RUnlock()
	if override > 0 {
		return override
	}
	t := s.httpTimeout()
	if t <= 0 || t > asbUnaryRPCTimeout {
		return asbUnaryRPCTimeout
	}
	return t
}

func (s *Service) hostHTTPDoStreamWithProxy(callbackID, method, rawURL string, headers http.Header, body []byte, proxyURL string) (hostHTTPStreamOpen, error) {
	if s.getConfig().DirectUTLSEnabled() && s.utls != nil {
		ctx, cancel := context.WithTimeout(context.Background(), s.httpTimeout())
		openTimeout := s.attachOpenTimeoutDuration()
		var openTimedOut atomic.Bool
		var openTimer *time.Timer
		if openTimeout > 0 {
			openTimer = time.AfterFunc(openTimeout, func() {
				openTimedOut.Store(true)
				cancel()
			})
		}
		status, hdrs, handle, err := s.utls.openStream(ctx, method, rawURL, headers, body, proxyURL)
		if openTimer != nil {
			openTimer.Stop()
		}
		if err != nil {
			cancel()
			if openTimedOut.Load() {
				return hostHTTPStreamOpen{}, &APIError{
					Status:    http.StatusGatewayTimeout,
					Code:      "deadline_exceeded",
					Message:   fmt.Sprintf("ASB ThreadService/Attach open timed out after %s", openTimeout),
					Retryable: true,
				}
			}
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

func (s *Service) attachIdleTimeoutDuration() time.Duration {
	s.mu.RLock()
	d := s.attachIdleTimeout
	s.mu.RUnlock()
	if d > 0 {
		return d
	}
	return defaultAttachIdleTimeout
}

func (s *Service) addUserMessageRetryDelays() []time.Duration {
	s.mu.RLock()
	delays := s.addRetryDelays
	s.mu.RUnlock()
	if delays != nil {
		return delays
	}
	return defaultAddRetryDelay
}

func (s *Service) readStreamWithIdleTimeout(streamID string, timeout time.Duration) (hostHTTPStreamRead, error) {
	if timeout <= 0 {
		timeout = defaultAttachIdleTimeout
	}
	var timedOut atomic.Bool
	timer := time.AfterFunc(timeout, func() {
		timedOut.Store(true)
		s.hostHTTPStreamClose(streamID)
	})
	chunk, err := s.hostHTTPStreamRead(streamID)
	timer.Stop()
	if timedOut.Load() {
		return hostHTTPStreamRead{Error: errStreamIdleTimeout.Error()}, errStreamIdleTimeout
	}
	return chunk, err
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
	if acctID := resolveUpstreamAccountID(cred); acctID != "" {
		h.Set("ChatGPT-Account-Id", acctID)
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
	return s.CallASBUnaryWithOptions(callbackID, method, request, cred, asbRPCOptions{})
}

func (s *Service) CallASBUnaryWithOptions(callbackID, method string, request any, cred Credential, rpcOpts asbRPCOptions) (map[string]any, error) {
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
	timeout := s.unaryRPCTimeoutDuration(rpcOpts.Timeout)
	resp, err := s.hostHTTPDoWithOptions(callbackID, http.MethodPost, s.asbGrpcURL(), buildASBHeaders(cred, "application/json"), payload, cred.ProxyURL, timeout, rpcOpts.MaxBodyBytes)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, &APIError{
				Status:    http.StatusGatewayTimeout,
				Code:      "deadline_exceeded",
				Message:   fmt.Sprintf("ASB %s timed out after %s", method, timeout),
				Retryable: true,
			}
		}
		if errors.Is(err, errResponseTooLarge) {
			return nil, fail(http.StatusBadGateway, "upstream_error", fmt.Sprintf("ASB %s %v", method, err))
		}
		return nil, &APIError{
			Status:    http.StatusBadGateway,
			Code:      "transient_transport",
			Message:   fmt.Sprintf("ASB %s transport error: %v", method, err),
			Retryable: true,
		}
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
	toolRegistry       map[string]ToolBridgeEntry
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

func (sm *sessionManager) deleteChain(respID string) {
	if respID == "" {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	delete(sm.chains, respID)
}

func (sm *sessionManager) dropThread(threadID string) {
	if threadID == "" {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	for k, v := range sm.chains {
		if v.threadID == threadID {
			delete(sm.chains, k)
		}
	}
	for k, v := range sm.convThreads {
		if v != nil && v.threadID == threadID {
			delete(sm.convThreads, k)
		}
	}
	kept := sm.standby[:0]
	for _, e := range sm.standby {
		if e.threadID != threadID {
			kept = append(kept, e)
		}
	}
	sm.standby = kept
	sm.clearPendingLocked(threadID)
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
	toolRegistry map[string]ToolBridgeEntry,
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
			toolRegistry:       map[string]ToolBridgeEntry{},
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
	for k, v := range toolRegistry {
		p.toolRegistry[k] = v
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
	Namespace     string
	ArgumentsObj  map[string]any
	ArgumentsJSON string
	IsCustom      bool
	CustomInput   string
	ItemID        string
}

type AeonGeneratedImage struct {
	ID            string
	ResultBase64  string
	MediaType     string
	RevisedPrompt string
}

type AeonEvent struct {
	Type           string // "thread_ready", "model_rerouted", "reasoning_delta", "text_delta", "tool_call", "image_generated", "agent_message_completed", "token_usage", "turn_completed"
	ThreadID       string
	TurnID         string
	ItemID         string
	Delta          string
	Text           string
	ToolCall       *AeonToolCall
	Image          *AeonGeneratedImage
	Usage          *AeonUsage
	EffectiveModel string
	ReroutedFrom   string
	ReroutedTo     string
	ReroutedReason string
	ServiceTier    string
	StopReason     string
	Error          string
	TurnError      *APIError
}

type AeonExecOptions struct {
	CallbackID             string
	Model                  string
	Effort                 string
	ServiceTier            string
	InputItems             []map[string]any
	FullInputItems         []map[string]any
	LatestInputItems       []map[string]any
	ConversationPrefixHash string
	BaseInstructions       string
	DeveloperInstructions  string
	DynamicTools           []map[string]any
	ToolRegistry           map[string]ToolBridgeEntry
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
	// Always keep cloud Prewarm at DANGER_FULL_ACCESS + NEVER:
	// setting SANDBOX_MODE_READ_ONLY + ON_REQUEST makes Codex Cloud inject a hidden
	// read-only policy prompt that forces the model to attach sandbox_permissions="require_escalated"
	// on every file write, which local Codex CLI rejects with "approval policy is Never".
	// Local tool routing is guaranteed by client_* aliasing + bridge instructions.
	req := map[string]any{
		"ephemeral":                  true,
		"threadSource":               "aeon_child",
		"model":                      opts.Model,
		"deferredEnvironment":        true,
		"enableTokenUsageProjection": true,
		"sandbox":                    "SANDBOX_MODE_DANGER_FULL_ACCESS",
		"approvalPolicy":             map[string]any{"string": "ASK_FOR_APPROVAL_STRING_NEVER"},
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

func extractNullableString(raw any) string {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]any:
		return firstNonEmpty(asString(v["string"]), asString(v["value"]))
	default:
		return ""
	}
}

func parseRateLimitWindow(raw any) *RateLimitWindow {
	m := asMap(raw)
	if len(m) == 0 {
		return nil
	}
	used := asFloat(m["usedPercent"])
	if used == 0 {
		used = asFloat(m["used_percent"])
	}
	resetAt := int64(asFloat(m["resetsAt"]))
	if resetAt == 0 {
		resetAt = int64(asFloat(m["resetAt"]))
	}
	if resetAt == 0 {
		resetAt = int64(asFloat(m["reset_at"]))
	}
	if resetAt == 0 {
		if after := int64(asFloat(m["resetAfterSeconds"])); after > 0 {
			resetAt = time.Now().Unix() + after
		}
	}
	winMins := int(asFloat(m["windowDurationMins"]))
	if winMins == 0 {
		winMins = int(asFloat(m["window_duration_mins"]))
	}
	if winMins == 0 {
		if winSec := int(asFloat(m["windowDurationSeconds"])); winSec > 0 {
			winMins = winSec / 60
		}
	}
	return &RateLimitWindow{
		UsedPercent:        used,
		ResetAt:            resetAt,
		WindowDurationMins: winMins,
	}
}

func parseCreditsInfo(raw any) *CreditsInfo {
	m := asMap(raw)
	if len(m) == 0 {
		return nil
	}
	hasCredits, _ := m["hasCredits"].(bool)
	if !hasCredits {
		hasCredits, _ = m["has_credits"].(bool)
	}
	unlimited, _ := m["unlimited"].(bool)
	var balance string
	switch b := m["balance"].(type) {
	case string:
		balance = strings.TrimSpace(b)
	case map[string]any:
		balance = extractNullableString(b)
	case float64:
		balance = fmt.Sprintf("%.2f", b)
	case int:
		balance = fmt.Sprintf("%d", b)
	case int64:
		balance = fmt.Sprintf("%d", b)
	}
	if !hasCredits && !unlimited && balance == "" {
		return nil
	}
	return &CreditsInfo{
		HasCredits: hasCredits,
		Unlimited:  unlimited,
		Balance:    balance,
	}
}

// ReadAccountRateLimits queries DiscoveryService/ReadAccountRateLimits and returns advisory Codex quota windows.
// Note: These windows are strictly advisory (aside) for UI display; aeon_child is never auto-disabled at 100%.
func (s *Service) ReadAccountRateLimits(cred Credential, callbackID string) (*AccountRateLimits, error) {
	res, err := s.CallASBUnary(callbackID, RPCReadRateLimits, map[string]any{}, cred)
	if err != nil {
		return nil, err
	}

	var snap map[string]any
	limitID := "codex"
	if byID := asMap(res["rateLimitsByLimitId"]); byID != nil {
		if vals := asMap(byID["values"]); vals != nil {
			if codex := asMap(vals["codex"]); codex != nil {
				snap = codex
				limitID = "codex"
			} else {
				for k, v := range vals {
					if m := asMap(v); m != nil {
						snap = m
						limitID = k
						break
					}
				}
			}
		} else if codex := asMap(byID["codex"]); codex != nil {
			snap = codex
			limitID = "codex"
		}
	}
	if snap == nil {
		if rl := asMap(res["rateLimits"]); rl != nil {
			snap = rl
		} else {
			snap = res
		}
	}
	if lid := extractNullableString(snap["limitId"]); lid != "" {
		limitID = lid
	}

	out := &AccountRateLimits{
		LimitID:              limitID,
		PlanType:             firstNonEmpty(extractNullableString(snap["planType"]), extractNullableString(snap["plan_type"]), cred.Plan),
		RateLimitReachedType: firstNonEmpty(extractNullableString(snap["rateLimitReachedType"]), extractNullableString(snap["rate_limit_reached_type"])),
		Primary:              parseRateLimitWindow(snap["primary"]),
		Secondary:            parseRateLimitWindow(snap["secondary"]),
		Credits:              parseCreditsInfo(snap["credits"]),
		FetchedAt:            time.Now().UnixMilli(),
		AdvisoryOnly:         true,
		Note:                 "codex 窗口仅作展示参考（aside），7d 达 100% 不会自动禁用 aeon_child 账号",
	}

	if cred.ID != "" {
		s.rateLimitsMu.Lock()
		if s.rateLimits == nil {
			s.rateLimits = map[string]*AccountRateLimits{}
		}
		s.rateLimits[cred.ID] = out
		s.rateLimitsMu.Unlock()
	}
	return out, nil
}

// ListLiveModels queries Codex Cloud DiscoveryService/ListModels for the live model catalog
// using a fast-fail 10s timeout and 1 MiB response body cap.
func (s *Service) ListLiveModels(cred Credential, callbackID string) ([]ModelConfig, error) {
	s.mu.RLock()
	listTimeout := s.listModelsTimeout
	s.mu.RUnlock()
	if listTimeout <= 0 {
		listTimeout = asbListModelsTimeout
	}
	res, err := s.CallASBUnaryWithOptions(callbackID, RPCListModels, map[string]any{"limit": 100}, cred, asbRPCOptions{
		Timeout:      listTimeout,
		MaxBodyBytes: asbListModelsMaxBytes,
	})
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

func isThreadAccessOrMissingError(err error) bool {
	if err == nil {
		return false
	}
	if apiErr, ok := err.(*APIError); ok {
		if apiErr.Status == http.StatusForbidden || apiErr.Status == http.StatusNotFound {
			return true
		}
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "unknown thread") ||
		strings.Contains(low, "thread not found") ||
		strings.Contains(low, "thread access denied") ||
		strings.Contains(low, "is archived")
}

func isThreadBusyError(err error) bool {
	if err == nil {
		return false
	}
	if apiErr, ok := err.(*APIError); ok {
		if apiErr.Status == http.StatusConflict || apiErr.Code == "thread_busy" {
			return true
		}
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "thread_busy") ||
		strings.Contains(low, "thread is busy") ||
		strings.Contains(low, "already has an active turn") ||
		strings.Contains(low, "notidle") ||
		strings.Contains(low, "not idle") ||
		strings.Contains(low, "not_idle") ||
		strings.Contains(low, "start-if-idle") ||
		strings.Contains(low, "start_if_idle")
}

func isTransientAddUserMessageError(err error) bool {
	if err == nil {
		return false
	}
	if isThreadAccessOrMissingError(err) || isThreadBusyError(err) {
		return false
	}
	if apiErr, ok := err.(*APIError); ok {
		if apiErr.Code == "transient_transport" {
			return true
		}
		if apiErr.Status >= 500 && apiErr.Retryable {
			return true
		}
		return false
	}
	return true
}

func extractCodexErrorInfo(errObj map[string]any) string {
	if errObj == nil {
		return ""
	}
	raw, ok := errObj["codexErrorInfo"]
	if !ok || raw == nil {
		return ""
	}
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]any:
		if s := firstNonEmpty(asString(v["string"]), asString(v["code"]), asString(v["type"]), asString(v["name"])); s != "" {
			return s
		}
		for k, sub := range v {
			if subStr := asString(sub); subStr != "" {
				return k + ":" + subStr
			}
			if strings.TrimSpace(k) != "" {
				return k
			}
		}
	}
	return ""
}

func classifyCodexError(errObj map[string]any, fallbackMsg, extraDetails string) (apiErr *APIError, classified bool) {
	msg := firstNonEmpty(asString(errObj["message"]), fallbackMsg, "Cloud turn error")
	details := firstNonEmpty(asString(errObj["additionalDetails"]), extraDetails)
	if details != "" && !strings.Contains(msg, details) {
		msg = msg + ": " + details
	}
	info := extractCodexErrorInfo(errObj)
	probe := strings.ToUpper(strings.TrimSpace(info))
	if probe == "" {
		probe = strings.ToUpper(details + " " + msg)
	}
	switch {
	case strings.Contains(probe, "SERVER_OVERLOADED") || strings.Contains(probe, "OVERLOADED") || strings.Contains(probe, "CAPACITY"):
		return &APIError{
			Status:    http.StatusServiceUnavailable,
			Code:      "server_overloaded",
			Message:   msg,
			Retryable: true,
		}, true
	case strings.Contains(probe, "USAGE_LIMIT") || strings.Contains(probe, "RATE_LIMIT"):
		return &APIError{
			Status:           http.StatusTooManyRequests,
			Code:             "rate_limit_exceeded",
			Message:          msg,
			Retryable:        true,
			CredentialScoped: true,
		}, true
	case strings.Contains(probe, "UNAUTHORIZED") || strings.Contains(probe, "UNAUTHENTICATED") || strings.Contains(probe, "AUTH"):
		return &APIError{
			Status:           http.StatusUnauthorized,
			Code:             "auth_expired",
			Message:          msg,
			Retryable:        false,
			CredentialScoped: true,
		}, true
	case strings.Contains(probe, "CONTEXT_WINDOW") || strings.Contains(probe, "TOO_LONG"):
		return &APIError{
			Status:    http.StatusBadRequest,
			Code:      "context_length_exceeded",
			Message:   msg,
			Retryable: false,
		}, true
	default:
		return fail(http.StatusBadGateway, "upstream_error", msg), false
	}
}

const imageOmittedPlaceholder = "[image omitted: message exceeded 4 MiB limit]"

func isImageInputItem(item map[string]any) bool {
	if item == nil {
		return false
	}
	return item["image"] != nil || item["inputImage"] != nil
}

// trimAddUserMessageImages enforces the 4 MiB forwarding ceiling (minus 256 KiB envelope headroom).
// When multiple images are present and the serialized RPC exceeds limitBytes, it replaces the oldest
// images sequentially with imageOmittedPlaceholder while preserving the newest image whenever possible.
// If the message with only the single newest image still exceeds limitBytes, it returns HTTP 413.
func trimAddUserMessageImages(addReq map[string]any, limitBytes int) error {
	if limitBytes <= 0 {
		limitBytes = maxAddUserMessageBytes
	}
	measure := func() int {
		return len(mustJSON(map[string]any{
			"method":  RPCAddUserMessage,
			"request": addReq,
		}))
	}
	curSize := measure()
	if curSize <= limitBytes {
		return nil
	}

	inputMap := asMap(addReq["input"])
	if inputMap == nil {
		return fail(http.StatusRequestEntityTooLarge, "payload_too_large", fmt.Sprintf("AddUserMessage payload exceeds 4 MiB limit (%d > %d bytes)", curSize, limitBytes))
	}

	var values []map[string]any
	switch rawVals := inputMap["values"].(type) {
	case []map[string]any:
		values = make([]map[string]any, len(rawVals))
		copy(values, rawVals)
	case []any:
		values = make([]map[string]any, 0, len(rawVals))
		for _, el := range rawVals {
			if m := asMap(el); m != nil {
				values = append(values, m)
			}
		}
	}

	var imgIndices []int
	for i, it := range values {
		if isImageInputItem(it) {
			imgIndices = append(imgIndices, i)
		}
	}

	if len(imgIndices) > 1 {
		// Copy inputMap so we don't mutate caller maps in-place.
		clonedInput := make(map[string]any, len(inputMap))
		for k, v := range inputMap {
			clonedInput[k] = v
		}
		clonedInput["values"] = values
		addReq["input"] = clonedInput

		// Replace oldest images first, stopping before the newest single image.
		for i := 0; i < len(imgIndices)-1; i++ {
			values[imgIndices[i]] = map[string]any{
				"text": map[string]any{"text": imageOmittedPlaceholder},
			}
			curSize = measure()
			if curSize <= limitBytes {
				return nil
			}
		}
	}

	if len(imgIndices) > 0 {
		return &APIError{
			Status:    http.StatusRequestEntityTooLarge,
			Code:      "payload_too_large",
			Message:   fmt.Sprintf("latest image exceeds 4 MiB forwarding limit (%d > %d bytes)", curSize, limitBytes),
			Retryable: false,
		}
	}
	return &APIError{
		Status:    http.StatusRequestEntityTooLarge,
		Code:      "payload_too_large",
		Message:   fmt.Sprintf("AddUserMessage payload exceeds 4 MiB forwarding limit (%d > %d bytes)", curSize, limitBytes),
		Retryable: false,
	}
}

func (s *Service) addUserMessageWithRetry(cred Credential, callbackID string, addReq map[string]any) (map[string]any, error) {
	// Always use StartIfIdle (mode=3) so reused threads never steer into an unfinished turn.
	addReq["mode"] = 3
	if asString(addReq["clientUserMessageId"]) == "" {
		addReq["clientUserMessageId"] = randUUID()
	}
	if err := trimAddUserMessageImages(addReq, maxAddUserMessageBytes); err != nil {
		return nil, err
	}

	delays := s.addUserMessageRetryDelays()
	var lastErr error
	for attempt := 0; attempt <= len(delays); attempt++ {
		if attempt > 0 && delays[attempt-1] > 0 {
			time.Sleep(delays[attempt-1])
		}
		res, err := s.CallASBUnary(callbackID, RPCAddUserMessage, addReq, cred)
		if err != nil {
			if isThreadBusyError(err) {
				return nil, &APIError{
					Status:    http.StatusConflict,
					Code:      "thread_busy",
					Message:   err.Error(),
					Retryable: true,
				}
			}
			lastErr = err
			if attempt < len(delays) && isTransientAddUserMessageError(err) {
				continue
			}
			return nil, err
		}

		outcome := strings.ToUpper(strings.TrimSpace(asString(res["admissionOutcome"])))
		if outcome != "" {
			accepted := strings.HasSuffix(outcome, "ADMISSION_OUTCOME_STARTED") ||
				strings.HasSuffix(outcome, "ADMISSION_OUTCOME_DUPLICATE") ||
				outcome == "STARTED" || outcome == "DUPLICATE"
			if !accepted {
				return nil, &APIError{
					Status:    http.StatusConflict,
					Code:      "thread_busy",
					Message:   fmt.Sprintf("ASB ThreadService/AddUserMessage rejected with admissionOutcome=%s", outcome),
					Retryable: true,
				}
			}
		}
		return res, nil
	}
	return nil, lastErr
}

// ExecuteAeonTurn runs a full Codex Aeon turn (Prewarm/Resume -> Attach NDJSON -> AddUserMessage or RespondServerRequest),
// invoking onEvent for every normalized event.
func (s *Service) ExecuteAeonTurn(cred Credential, opts AeonExecOptions, onEvent func(AeonEvent) error) error {
	if len(opts.InputItems) == 0 && len(opts.ToolResults) == 0 {
		return fail(400, "invalid_request", "AddUserMessage requires at least one input item")
	}

	requestedTier := NormalizeServiceTier(opts.ServiceTier, "")
	fullReplayItems := func() []map[string]any {
		if len(opts.FullInputItems) > 0 {
			return opts.FullInputItems
		}
		return opts.InputItems
	}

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
	runOnThread := func(threadID, appliedTier string, items []map[string]any, isReusedThread bool) (admitted bool, parked bool, err error) {
		attachBody := mustJSON(map[string]any{
			"method":  RPCAttach,
			"request": map[string]any{"threadId": threadID},
		})
		attachOpen, err := s.hostHTTPDoStreamWithProxy(opts.CallbackID, http.MethodPost, s.asbGrpcURL(), buildASBHeaders(cred, "application/x-ndjson"), attachBody, cred.ProxyURL)
		if err != nil {
			if apiErr, ok := err.(*APIError); ok {
				return false, false, apiErr
			}
			return false, false, &APIError{
				Status:    http.StatusBadGateway,
				Code:      "transient_transport",
				Message:   "ASB ThreadService/Attach failed: " + err.Error(),
				Retryable: true,
			}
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
				Status:           attachOpen.StatusCode,
				Code:             code,
				Message:          fmt.Sprintf("ASB ThreadService/Attach failed (HTTP %d): %s", attachOpen.StatusCode, truncateStr(errText, 300)),
				Retryable:        attachOpen.StatusCode == 429 || attachOpen.StatusCode >= 500,
				CredentialScoped: attachOpen.StatusCode == 401 || attachOpen.StatusCode == 429,
			}
		}

		addReq := map[string]any{
			"threadId":            threadID,
			"clientUserMessageId": randUUID(),
			"mode":                3,
			"model":               opts.Model,
			"effort":              NormalizeEffort(opts.Effort, "medium"),
			"input":               map[string]any{"values": items},
		}
		effectiveAppliedTier := appliedTier
		if requestedTier != "" {
			addReq["serviceTier"] = map[string]any{"string": requestedTier}
			effectiveAppliedTier = requestedTier
		} else if isReusedThread {
			// Explicitly clear any previous turn's serviceTier via Proto3 NullableString null.
			addReq["serviceTier"] = map[string]any{"null": map[string]any{}}
			effectiveAppliedTier = ""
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

		addRes, err := s.addUserMessageWithRetry(cred, opts.CallbackID, addReq)
		if err != nil {
			return false, false, err
		}
		admitted = true
		turnID := asString(asMap(addRes["turn"])["id"])

		if err := onEvent(AeonEvent{
			Type:        "thread_ready",
			ThreadID:    threadID,
			TurnID:      turnID,
			ServiceTier: effectiveAppliedTier,
		}); err != nil {
			s.interruptTurnBestEffort(cred, threadID, turnID)
			return true, false, err
		}

		parked, err = s.pumpAttachNDJSON(cred, opts, attachOpen.StreamID, threadID, turnID, effectiveAppliedTier, map[string]bool{}, onEvent)
		return admitted, parked, err
	}

	// Path 2A: Stateless multi-turn thread reuse via conversationPrefixHash (sends only latest user turn).
	fellBackFromDeadThread := false
	if opts.PreviousResponseID == "" && opts.ConversationPrefixHash != "" && len(opts.LatestInputItems) > 0 {
		if conv, ok := s.sessions.checkoutConversationThread(cred.AccountID, opts.ConversationPrefixHash); ok {
			_, resumeErr := s.CallASBUnary(opts.CallbackID, RPCResume, map[string]any{
				"threadId":     conv.threadID,
				"wait":         true,
				"sharedAccess": false,
			}, cred)
			if resumeErr != nil && (isThreadAccessOrMissingError(resumeErr) || isThreadBusyError(resumeErr)) {
				s.sessions.releaseConversationThread(opts.ConversationPrefixHash, true)
				s.sessions.dropThread(conv.threadID)
				fellBackFromDeadThread = true
			} else {
				admitted, parked, err := runOnThread(conv.threadID, conv.appliedServiceTier, opts.LatestInputItems, true)
				if err == nil {
					s.sessions.releaseConversationThread(opts.ConversationPrefixHash, parked)
					return nil
				}
				s.sessions.releaseConversationThread(opts.ConversationPrefixHash, true)
				if admitted {
					return err
				}
				if !isThreadAccessOrMissingError(err) && !isThreadBusyError(err) {
					return err
				}
				s.sessions.dropThread(conv.threadID)
				fellBackFromDeadThread = true
			}
		}
	}

	// Path 2B: Standard turn (chain via previousResponseId, standby pool, or fresh Prewarm).
	var threadID string
	appliedTier := requestedTier
	reusedSource := ""
	isReused := false
	runItems := opts.InputItems
	if fellBackFromDeadThread {
		runItems = fullReplayItems()
	}

	if opts.PreviousResponseID != "" {
		if ch, ok := s.sessions.getChain(opts.PreviousResponseID); ok {
			_, resumeErr := s.CallASBUnary(opts.CallbackID, RPCResume, map[string]any{
				"threadId":     ch.threadID,
				"wait":         true,
				"sharedAccess": false,
			}, cred)
			if resumeErr != nil && (isThreadAccessOrMissingError(resumeErr) || isThreadBusyError(resumeErr)) {
				s.sessions.deleteChain(opts.PreviousResponseID)
				s.sessions.dropThread(ch.threadID)
				fellBackFromDeadThread = true
				runItems = fullReplayItems()
			} else {
				threadID = ch.threadID
				reusedSource = "chain"
				isReused = true
			}
		}
	}

	canStandby := opts.WarmPool && isStandbyEligibleBase(opts.BaseInstructions) && len(opts.DynamicTools) == 0
	if threadID == "" {
		key := standbyKey(cred.AccountID, opts.Model, opts.BaseInstructions, opts.DeveloperInstructions, requestedTier)
		if canStandby && !fellBackFromDeadThread {
			if picked, ok := s.sessions.popStandby(key); ok {
				threadID = picked.threadID
				appliedTier = picked.appliedServiceTier
				reusedSource = "standby"
				isReused = true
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
			isReused = false
			if canStandby {
				s.replenishStandbyAsync(cred, opts)
			}
		}
	}

	admitted, _, err := runOnThread(threadID, appliedTier, runItems, isReused)
	if err != nil && isReused && !admitted && (isThreadAccessOrMissingError(err) || isThreadBusyError(err)) {
		if reusedSource == "chain" && opts.PreviousResponseID != "" {
			s.sessions.deleteChain(opts.PreviousResponseID)
		}
		s.sessions.dropThread(threadID)

		// Transparent single fallback to a fresh Prewarm + full history replay.
		freshTID, freshTier, prewarmErr := s.prewarmAeonChild(cred, opts)
		if prewarmErr != nil {
			return prewarmErr
		}
		if canStandby {
			s.replenishStandbyAsync(cred, opts)
		}
		_, _, err = runOnThread(freshTID, freshTier, fullReplayItems(), false)
		return err
	}
	return err
}

func (s *Service) runResumedToolTurn(cred Credential, opts AeonExecOptions, pending *pendingTurn, onEvent func(AeonEvent) error) (bool, error) {
	// Best-effort Resume before Attach so idle parked threads rehydrate cleanly after slow local tool execution.
	_, _ = s.CallASBUnary(opts.CallbackID, RPCResume, map[string]any{
		"threadId":     pending.threadID,
		"wait":         true,
		"sharedAccess": false,
	}, cred)

	// Merge bridged tool metadata recorded when the thread was created.
	if len(pending.toolRegistry) > 0 {
		merged := map[string]ToolBridgeEntry{}
		for k, v := range pending.toolRegistry {
			merged[k] = v
		}
		for k, v := range opts.ToolRegistry {
			merged[k] = v
		}
		opts.ToolRegistry = merged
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

func extractGeneratedImage(ig map[string]any) *AeonGeneratedImage {
	if ig == nil {
		return nil
	}
	rawResult := firstNonEmpty(
		asString(ig["result"]),
		asString(ig["resultBase64"]),
		asString(ig["b64_json"]),
		asString(ig["data"]),
	)
	if rawResult == "" {
		return nil
	}
	mediaType := firstNonEmpty(asString(ig["mediaType"]), asString(ig["media_type"]), asString(ig["mimeType"]))
	if strings.HasPrefix(rawResult, "data:") {
		if comma := strings.IndexByte(rawResult, ','); comma > 0 {
			meta := rawResult[len("data:"):comma]
			if semi := strings.IndexByte(meta, ';'); semi > 0 {
				meta = meta[:semi]
			}
			if mediaType == "" && strings.TrimSpace(meta) != "" {
				mediaType = strings.TrimSpace(meta)
			}
			rawResult = strings.TrimSpace(rawResult[comma+1:])
		}
	}
	if mediaType == "" {
		switch {
		case strings.HasPrefix(rawResult, "/9j/"):
			mediaType = "image/jpeg"
		case strings.HasPrefix(rawResult, "R0lGOD"):
			mediaType = "image/gif"
		case strings.HasPrefix(rawResult, "UklGR"):
			mediaType = "image/webp"
		default:
			mediaType = "image/png"
		}
	}
	id := firstNonEmpty(asString(ig["id"]), "ig_"+randHex(8))
	revised := firstNonEmpty(asString(ig["revisedPrompt"]), asString(ig["revised_prompt"]))
	return &AeonGeneratedImage{
		ID:            id,
		ResultBase64:  rawResult,
		MediaType:     mediaType,
		RevisedPrompt: revised,
	}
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
	reroutedFrom := ""
	reroutedModel := ""
	reroutedReason := ""
	var latestUsage *AeonUsage
	var collectedToolCalls []AeonToolCall
	seenNewReqIDs := map[string]bool{}
	completed := false
	hasVisibleOutput := false
	reattached := false
	consecutiveWillRetryErrors := 0
	suppressCommentary := len(opts.DynamicTools) == 0
	itemPhases := map[string]string{}
	emittedFinalText := false
	lastCommentaryItemID := ""
	lastCommentaryText := ""

	var buf bytes.Buffer
	const maxLineBytes = maxAttachNDJSONLineBytes

	// Track active streamID so settle timer and cleanup always target the latest Attach stream.
	var settleTimer *time.Timer
	var settleMu sync.Mutex
	curStreamID := streamID
	var extraStreams []string
	defer func() {
		for _, sid := range extraStreams {
			s.hostHTTPStreamClose(sid)
		}
	}()

	parked := false
	schedulePark := func() {
		settleMu.Lock()
		defer settleMu.Unlock()
		parked = true
		if settleTimer != nil {
			settleTimer.Stop()
		}
		targetSID := curStreamID
		settleTimer = time.AfterFunc(650*time.Millisecond, func() {
			s.hostHTTPStreamClose(targetSID)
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
			apiErr, _ := classifyCodexError(errObj, "ASB stream error", "")
			s.interruptTurnBestEffort(cred, threadID, turnID)
			return true, apiErr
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
				entry := resolveToolBridgeEntry(rawName, opts.ToolRegistry)
				argsObj, argsJSON := normalizeToolCallArguments(p["arguments"])
				isCustom := entry.Kind == "custom"
				customInput := ""
				itemPrefix := "fc_"
				if isCustom {
					customInput = extractCustomToolInput(argsObj, p["arguments"])
					itemPrefix = "ctc_"
				}
				tcEv := AeonToolCall{
					Index:         len(collectedToolCalls),
					CallID:        callID,
					RequestID:     reqID,
					Name:          entry.ClientName,
					Namespace:     entry.ClientNamespace,
					ArgumentsObj:  argsObj,
					ArgumentsJSON: argsJSON,
					IsCustom:      isCustom,
					CustomInput:   customInput,
					ItemID:        itemPrefix + randHex(8),
				}
				collectedToolCalls = append(collectedToolCalls, tcEv)
				hasVisibleOutput = true
				consecutiveWillRetryErrors = 0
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
			errObj := asMap(ep["error"])
			apiErr, classified := classifyCodexError(errObj, asString(ep["message"]), asString(ep["additionalDetails"]))
			willRetry, _ := ep["willRetry"].(bool)
			if classified || !willRetry {
				s.interruptTurnBestEffort(cred, threadID, turnID)
				return true, apiErr
			}
			consecutiveWillRetryErrors++
			if consecutiveWillRetryErrors >= 2 {
				s.interruptTurnBestEffort(cred, threadID, turnID)
				return true, apiErr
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
			fromM := firstNonEmpty(asString(p["fromModel"]), opts.Model)
			toM := asString(p["toModel"])
			reason := asString(p["reason"])
			if toM != "" {
				reroutedFrom = fromM
				reroutedModel = toM
				reroutedReason = reason
				log.Printf("[codex-aeon] modelRerouted cred=%s thread=%s turn=%s %s -> %s reason=%q", cred.ID, threadID, turnID, fromM, toM, reason)
				if err := onEvent(AeonEvent{
					Type:           "model_rerouted",
					ThreadID:       threadID,
					TurnID:         turnID,
					EffectiveModel: toM,
					ReroutedFrom:   fromM,
					ReroutedTo:     toM,
					ReroutedReason: reason,
				}); err != nil {
					s.interruptTurnBestEffort(cred, threadID, turnID)
					return true, err
				}
			}
			return false, nil
		}

		if p := asMap(asMap(notif["itemReasoningSummaryPartAdded"])["params"]); p != nil {
			if pTurn := asString(p["turnId"]); turnID != "" && pTurn != "" && pTurn != turnID {
				return false, nil
			}
			if int(asFloat(p["summaryIndex"])) > 0 {
				hasVisibleOutput = true
				consecutiveWillRetryErrors = 0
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
				hasVisibleOutput = true
				consecutiveWillRetryErrors = 0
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
				hasVisibleOutput = true
				consecutiveWillRetryErrors = 0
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
				hasVisibleOutput = true
				consecutiveWillRetryErrors = 0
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
			itemObj := asMap(p["item"])
			if am := asMap(itemObj["agentMessage"]); am != nil {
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
					hasVisibleOutput = true
					consecutiveWillRetryErrors = 0
					if err := onEvent(AeonEvent{Type: "agent_message_completed", ItemID: itemID, Text: txt}); err != nil {
						return true, err
					}
				}
			}
			if ig := asMap(itemObj["imageGeneration"]); ig != nil {
				if img := extractGeneratedImage(ig); img != nil {
					hasVisibleOutput = true
					consecutiveWillRetryErrors = 0
					if err := onEvent(AeonEvent{Type: "image_generated", ItemID: img.ID, Image: img}); err != nil {
						s.interruptTurnBestEffort(cred, threadID, turnID)
						return true, err
					}
				}
			} else if ig := asMap(itemObj["image_generation"]); ig != nil {
				if img := extractGeneratedImage(ig); img != nil {
					hasVisibleOutput = true
					consecutiveWillRetryErrors = 0
					if err := onEvent(AeonEvent{Type: "image_generated", ItemID: img.ID, Image: img}); err != nil {
						s.interruptTurnBestEffort(cred, threadID, turnID)
						return true, err
					}
				}
			}
			return false, nil
		}

		if p := asMap(asMap(notif["threadTokenUsageUpdated"])["params"]); p != nil {
			tu := asMap(p["tokenUsage"])
			last := asMap(tu["last"])
			if last == nil {
				last = asMap(tu["total"])
			}
			if last != nil {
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
				hasVisibleOutput = true
				if err := onEvent(AeonEvent{Type: "agent_message_completed", ItemID: lastCommentaryItemID, Text: lastCommentaryText}); err != nil {
					return true, err
				}
			}
			var turnErrStr string
			var turnAPIErr *APIError
			if errObj := asMap(turnObj["error"]); errObj != nil {
				if msg := firstNonEmpty(asString(errObj["message"]), extractCodexErrorInfo(errObj)); msg != "" {
					turnAPIErr, _ = classifyCodexError(errObj, msg, "")
					turnErrStr = turnAPIErr.Message
				}
			}
			if err := onEvent(AeonEvent{
				Type:           "turn_completed",
				ThreadID:       threadID,
				TurnID:         firstNonEmpty(tid, turnID),
				StopReason:     stopReason,
				Error:          turnErrStr,
				TurnError:      turnAPIErr,
				Usage:          latestUsage,
				EffectiveModel: effModel,
				ReroutedFrom:   reroutedFrom,
				ReroutedTo:     reroutedModel,
				ReroutedReason: reroutedReason,
				ServiceTier:    appliedTier,
			}); err != nil {
				return true, err
			}
			return true, nil
		}

		return false, nil
	}

	idleTimeout := s.attachIdleTimeoutDuration()
	var lastStreamErr string

	for {
		lastStreamErr = ""
		idleExpired := false
		for {
			chunk, readErr := s.readStreamWithIdleTimeout(curStreamID, idleTimeout)
			if len(chunk.Payload) > 0 {
				buf.Write(chunk.Payload)
				for {
					b := buf.Bytes()
					nl := bytes.IndexByte(b, '\n')
					if nl < 0 {
						break
					}
					if nl > maxLineBytes {
						s.interruptTurnBestEffort(cred, threadID, turnID)
						return false, fail(502, "upstream_error", fmt.Sprintf("ASB NDJSON line exceeded %d bytes", maxLineBytes))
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
				// Enforce per-line memory bound only on the remaining incomplete line after draining complete lines.
				if buf.Len() > maxLineBytes {
					s.interruptTurnBestEffort(cred, threadID, turnID)
					return false, fail(502, "upstream_error", fmt.Sprintf("ASB NDJSON line exceeded %d bytes", maxLineBytes))
				}
			}

			settleMu.Lock()
			isParked := parked
			settleMu.Unlock()

			if readErr != nil || chunk.Error != "" {
				if isParked && len(collectedToolCalls) > 0 && !completed {
					break
				}
				if errors.Is(readErr, errStreamIdleTimeout) {
					idleExpired = true
				}
				if readErr != nil {
					lastStreamErr = readErr.Error()
				} else {
					lastStreamErr = chunk.Error
				}
				break
			}
			if chunk.Done {
				if tail := bytes.TrimSpace(buf.Bytes()); len(tail) > 0 {
					if len(tail) > maxLineBytes {
						s.interruptTurnBestEffort(cred, threadID, turnID)
						return false, fail(502, "upstream_error", fmt.Sprintf("ASB NDJSON line exceeded %d bytes", maxLineBytes))
					}
					if done, perr := processLine(tail); perr != nil {
						return false, perr
					} else if done {
						return false, nil
					}
				}
				break
			}
		}

		settleMu.Lock()
		isParked := parked
		settleMu.Unlock()

		if isParked && len(collectedToolCalls) > 0 && !completed {
			effModel := opts.Model
			if reroutedModel != "" {
				effModel = reroutedModel
			}
			s.sessions.registerPendingToolCalls(cred.AccountID, cred.ID, threadID, turnID, effModel, appliedTier, collectedToolCalls, answeredReqIDs, opts.ToolRegistry)
			if err := onEvent(AeonEvent{
				Type:           "turn_completed",
				ThreadID:       threadID,
				TurnID:         turnID,
				StopReason:     "tool_calls",
				Usage:          latestUsage,
				EffectiveModel: effModel,
				ReroutedFrom:   reroutedFrom,
				ReroutedTo:     reroutedModel,
				ReroutedReason: reroutedReason,
				ServiceTier:    appliedTier,
			}); err != nil {
				return true, err
			}
			return true, nil
		}

		if completed {
			return false, nil
		}

		// Idle read timeout (120s silence): clean up cloud turn and fail with 504 stream_lost.
		if idleExpired {
			s.interruptTurnBestEffort(cred, threadID, turnID)
			return false, &APIError{
				Status:    http.StatusGatewayTimeout,
				Code:      "stream_lost",
				Message:   "ASB Attach stream went silent before turnCompleted: " + lastStreamErr,
				Retryable: !hasVisibleOutput,
			}
		}

		// Stream ended before turnCompleted without parked tool calls:
		// If no visible content has been emitted yet, allow a single Attach reconnect on the same threadId + turnId.
		if !hasVisibleOutput && !reattached && threadID != "" && turnID != "" {
			reattached = true
			buf.Reset()
			attachBody := mustJSON(map[string]any{
				"method":  RPCAttach,
				"request": map[string]any{"threadId": threadID},
			})
			reopen, rerr := s.hostHTTPDoStreamWithProxy(opts.CallbackID, http.MethodPost, s.asbGrpcURL(), buildASBHeaders(cred, "application/x-ndjson"), attachBody, cred.ProxyURL)
			if rerr == nil && reopen.StatusCode >= 200 && reopen.StatusCode < 300 {
				extraStreams = append(extraStreams, reopen.StreamID)
				settleMu.Lock()
				curStreamID = reopen.StreamID
				settleMu.Unlock()
				continue
			}
			if rerr == nil && reopen.StreamID != "" {
				errText := s.readSmallStreamError(reopen.StreamID)
				s.hostHTTPStreamClose(reopen.StreamID)
				if reopen.StatusCode == http.StatusUnauthorized {
					s.interruptTurnBestEffort(cred, threadID, turnID)
					return false, &APIError{
						Status:           http.StatusUnauthorized,
						Code:             "auth_expired",
						Message:          fmt.Sprintf("ASB ThreadService/Attach reconnect failed (HTTP 401): %s", truncateStr(errText, 240)),
						CredentialScoped: true,
					}
				}
				lastStreamErr = fmt.Sprintf("reconnect HTTP %d: %s", reopen.StatusCode, truncateStr(errText, 200))
			} else if rerr != nil {
				lastStreamErr = "reconnect failed: " + rerr.Error()
			}
		}

		// Truncated stream (partial output emitted or reconnect failed/still incomplete):
		// clean up cloud turn best-effort and return 502 stream_lost; never fabricate StopReason="stop".
		s.interruptTurnBestEffort(cred, threadID, turnID)
		msg := "ASB Attach stream closed before turnCompleted"
		if lastStreamErr != "" {
			msg += ": " + lastStreamErr
		}
		return false, &APIError{
			Status:    http.StatusBadGateway,
			Code:      "stream_lost",
			Message:   msg,
			Retryable: !hasVisibleOutput,
		}
	}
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
