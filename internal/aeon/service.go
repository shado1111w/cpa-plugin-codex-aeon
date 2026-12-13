package aeon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const stateFileName = "config.json"

// Service implements all CPA JSON ABI v1 plugin methods for Codex Aeon.
type Service struct {
	mu           sync.RWMutex
	credMu       sync.Mutex
	host         HostCall
	cfg          Config
	creds        map[string]Credential
	authFiles    map[string]string
	revoked      map[string]bool
	authDir      string
	resourceBase string
	stopped       bool
	active        sync.WaitGroup
	sessions      *sessionManager
	scheduler     *accountScheduler
	oauth         *oauthManager
	utls          *utlsClient
	utlsStreamsMu     sync.Mutex
	utlsStreams       map[string]*utlsStreamHandle
	modelSyncMu       sync.Mutex
	lastModelSync     time.Time
	rateLimitsMu      sync.RWMutex
	rateLimits        map[string]*AccountRateLimits
	errorLogs         *errorLogBuffer
	attachIdleTimeout time.Duration   // optional override for tests; 0 => defaultAttachIdleTimeout (120s)
	attachOpenTimeout time.Duration   // optional override for tests; 0 => asbAttachOpenTimeout (30s)
	unaryRPCTimeout   time.Duration   // optional override for tests; 0 => asbUnaryRPCTimeout (150s)
	listModelsTimeout time.Duration   // optional override for tests; 0 => asbListModelsTimeout (10s)
	addRetryDelays    []time.Duration // optional override for tests; nil => [300ms, 900ms]
}

const maxErrorLogEntries = 100

type errorLogBuffer struct {
	mu      sync.Mutex
	entries []UpstreamErrorLog
}

func newErrorLogBuffer() *errorLogBuffer {
	return &errorLogBuffer{}
}

func (b *errorLogBuffer) add(entry UpstreamErrorLog) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if entry.Timestamp == 0 {
		entry.Timestamp = time.Now().UnixMilli()
	}
	b.entries = append(b.entries, entry)
	if len(b.entries) > maxErrorLogEntries {
		b.entries = append([]UpstreamErrorLog(nil), b.entries[len(b.entries)-maxErrorLogEntries:]...)
	}
}

func (b *errorLogBuffer) listNewestFirst() []UpstreamErrorLog {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(b.entries)
	out := make([]UpstreamErrorLog, n)
	for i := 0; i < n; i++ {
		out[i] = b.entries[n-1-i]
	}
	return out
}

func (b *errorLogBuffer) clear() {
	b.mu.Lock()
	b.entries = nil
	b.mu.Unlock()
}

func isDownstreamStreamClosedErr(err error) bool {
	if err == nil {
		return false
	}
	if apiErr, ok := err.(*APIError); ok && apiErr.Code == "client_disconnected" {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "is not open") ||
		strings.Contains(low, "stream closed") ||
		strings.Contains(low, "stream is closed") ||
		strings.Contains(low, "broken pipe") ||
		strings.Contains(low, "connection reset by peer") ||
		strings.Contains(low, "context canceled")
}

func (s *Service) recordErrorLog(cred Credential, model string, meta ExecMeta, err error) {
	if isDownstreamStreamClosedErr(err) {
		err = nil
	}
	if s.errorLogs == nil || (err == nil && meta.ReroutedTo == "") {
		return
	}
	entry := UpstreamErrorLog{
		Timestamp:       time.Now().UnixMilli(),
		CredentialID:    cred.ID,
		CredentialLabel: firstNonEmpty(cred.Label, cred.Email, cred.ID),
		Model:           model,
		Rerouted:        meta.ReroutedTo != "",
		ReroutedFrom:    meta.ReroutedFrom,
		ReroutedTo:      meta.ReroutedTo,
		ReroutedReason:  meta.ReroutedReason,
	}
	if err != nil {
		if apiErr, ok := err.(*APIError); ok {
			entry.HTTPStatus = apiErr.Status
			entry.ErrorCode = apiErr.Code
			entry.Message = truncateStr(redactSecrets(apiErr.Message, cred), 400)
		} else {
			entry.HTTPStatus = http.StatusBadGateway
			entry.ErrorCode = "upstream_error"
			entry.Message = truncateStr(redactSecrets(err.Error(), cred), 400)
		}
	} else {
		entry.HTTPStatus = http.StatusOK
		entry.ErrorCode = "model_rerouted"
		entry.Message = fmt.Sprintf("model rerouted: %s -> %s (%s)", meta.ReroutedFrom, meta.ReroutedTo, firstNonEmpty(meta.ReroutedReason, "upstream"))
	}
	s.errorLogs.add(entry)
}

func NewService() *Service {
	cfg := DefaultConfig()
	return &Service{
		cfg:         cfg,
		creds:       map[string]Credential{},
		authFiles:   map[string]string{},
		revoked:     map[string]bool{},
		sessions:    newSessionManager(),
		scheduler:   newAccountScheduler(),
		oauth:       newOAuthManager(),
		utls:        newUTLSClient(),
		utlsStreams: map[string]*utlsStreamHandle{},
		rateLimits:  map[string]*AccountRateLimits{},
		errorLogs:   newErrorLogBuffer(),
	}
}

func (s *Service) SetHost(h HostCall) {
	s.mu.Lock()
	s.host = h
	s.mu.Unlock()
}

func (s *Service) call(method string, in, out any) error {
	s.mu.RLock()
	h := s.host
	s.mu.RUnlock()
	if h == nil {
		return errors.New("host callback is not initialized")
	}
	return h(method, in, out)
}

func (s *Service) getConfig() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Models = make([]ModelConfig, len(s.cfg.Models))
	for i, m := range s.cfg.Models {
		m.Efforts = slices.Clone(m.Efforts)
		cp.Models[i] = m
	}
	return cp
}

func (s *Service) begin() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return fail(503, "plugin_stopped", "Codex Aeon plugin is shutting down")
	}
	s.active.Add(1)
	return nil
}

// Handle dispatches every CPA plugin RPC method.
func (s *Service) Handle(method string, raw json.RawMessage) (any, error) {
	switch method {
	case "plugin.register", "plugin.reconfigure":
		if err := s.configure(raw); err != nil {
			return nil, err
		}
		return s.registration(), nil

	case "plugin.quiesce", "plugin.shutdown":
		s.mu.Lock()
		s.stopped = true
		s.mu.Unlock()
		s.closeAllUTLSStreams()
		s.active.Wait()
		return map[string]any{}, nil

	case "auth.identifier", "executor.identifier", "thinking.identifier":
		return map[string]any{"identifier": ProviderID}, nil

	case "model.static":
		return s.modelRegistration(), nil

	case "model.for_auth":
		return s.handleModelsForAuth(raw)

	case "auth.parse":
		return s.handleAuthParse(raw)

	case "auth.refresh":
		return s.handleAuthRefresh(raw)

	case "auth.login.start":
		return nil, fail(400, "unsupported", "请前往 CPAMC 控制台「Codex Aeon」页面一键自动导入或粘贴 AT / RT 凭据")

	case "auth.login.poll":
		return map[string]any{"Status": "error", "Message": "请使用 CPAMC 控制台导入 AT / RT"}, nil

	case "thinking.apply":
		return s.handleThinkingApply(raw)

	case "scheduler.pick":
		return s.handleSchedulerPick(raw)

	case "executor.execute":
		return s.handleExecute(raw)

	case "executor.execute_stream":
		return s.handleExecuteStream(raw)

	case "executor.count_tokens":
		return nil, fail(404, "not_implemented", "Codex Aeon does not expose a token counting endpoint")

	case "executor.http_request":
		return nil, fail(400, "unsupported", "Use the Codex Aeon model executor")

	case "management.register":
		return s.handleManagementRegister(raw)

	case "management.handle":
		return s.handleManagement(raw)

	default:
		return nil, fail(400, "unsupported_method", "unsupported plugin method: "+method)
	}
}

func (s *Service) registration() any {
	formats := []string{"openai", "openai-response", "claude"}
	return map[string]any{
		"schema_version": 6,
		"metadata": map[string]any{
			"Name":             PluginName,
			"Version":          Version,
			"Author":           "shado1111w",
			"GitHubRepository": "https://github.com/shado1111w/cpa-plugin-codex-aeon",
			"ConfigFields": []map[string]any{
				{"Name": "data_dir", "Type": "string", "Default": "plugins/codex-aeon-data", "Description": "插件持久化配置目录"},
				{"Name": "default_effort", "Type": "enum", "Default": "medium", "EnumValues": ValidEfforts, "Description": "全局默认思考努力程度"},
				{"Name": "default_service_tier", "Type": "enum", "Default": "", "EnumValues": []string{"", "fast", "flex", "ultrafast"}, "Description": "默认速度档位"},
				{"Name": "scheduling_strategy", "Type": "enum", "Default": StrategyRoundRobin, "EnumValues": ValidSchedulingStrategies, "Description": "多账号调度策略"},
				{"Name": "cooldown_seconds", "Type": "number", "Default": 60, "Description": "429 或连续 503 账号冷却秒数（0 表示关闭）"},
				{"Name": "max_inflight_per_account", "Type": "number", "Default": 0, "Description": "单凭据软并发上限（0 表示仅按最少活跃连接优先）"},
			},
		},
		"capabilities": map[string]any{
			"auth_provider":               true,
			"model_provider":              true,
			"thinking_applier":            true,
			"scheduler":                   true,
			"scheduler_across_priorities": true,
			"executor":                    true,
			"executor_model_scope":        "oauth",
			"executor_input_formats":      formats,
			"executor_output_formats":     formats,
			"management_api":              true,
		},
	}
}

func (s *Service) configure(raw json.RawMessage) error {
	var req struct {
		ConfigYAML []byte `json:"config_yaml"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			return fail(400, "invalid_request", "invalid register JSON")
		}
	}

	cfg := DefaultConfig()
	if len(req.ConfigYAML) > 0 {
		applyPluginConfigYAML(&cfg, req.ConfigYAML)
	}
	cfg.Normalize()

	// Overlay persisted UI settings if present in data_dir/config.json.
	statePath := filepath.Join(cfg.DataDir, stateFileName)
	if savedRaw, err := os.ReadFile(statePath); err == nil {
		var saved Config
		if json.Unmarshal(savedRaw, &saved) == nil {
			saved.DataDir = cfg.DataDir
			if saved.ASBGrpcURL == "" {
				saved.ASBGrpcURL = cfg.ASBGrpcURL
			}
			saved.Normalize()
			cfg = saved
		}
	}
	_ = os.MkdirAll(cfg.DataDir, 0o700)

	s.mu.Lock()
	s.cfg = cfg
	s.stopped = false
	s.mu.Unlock()
	return nil
}

// applyPluginConfigYAML parses simple YAML key: value (or JSON) plugin config with zero external dependencies.
func applyPluginConfigYAML(cfg *Config, raw []byte) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return
	}
	if strings.HasPrefix(trimmed, "{") {
		_ = json.Unmarshal([]byte(trimmed), cfg)
		return
	}
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		val := strings.TrimSpace(line[colon+1:])
		if idx := strings.Index(val, " #"); idx >= 0 {
			val = strings.TrimSpace(val[:idx])
		}
		val = strings.Trim(val, `"'`)
		switch key {
		case "data_dir", "data-dir":
			if val != "" {
				cfg.DataDir = val
			}
		case "asb_grpc_url", "asb-grpc-url":
			if val != "" {
				cfg.ASBGrpcURL = val
			}
		case "default_effort", "default-effort":
			cfg.DefaultEffort = val
		case "default_service_tier", "default-service-tier", "service_tier":
			cfg.DefaultServiceTier = val
		case "scheduling_strategy", "scheduling-strategy":
			cfg.SchedulingStrategy = val
		case "pinned_credential_id", "pinned-credential-id":
			cfg.PinnedCredentialID = val
		case "cooldown_seconds", "cooldown-seconds":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				cfg.CooldownSeconds = intPtr(n)
			}
		case "max_inflight_per_account", "max-inflight-per-account":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				cfg.MaxInflightPerAccount = n
			}
		case "expose_speed_models", "expose-speed-models":
			if b, err := strconv.ParseBool(val); err == nil {
				cfg.ExposeSpeedModels = boolPtr(b)
			}
		case "direct_utls", "direct-utls":
			if b, err := strconv.ParseBool(val); err == nil {
				cfg.DirectUTLS = boolPtr(b)
			}
		case "reasoning_summary", "reasoning-summary":
			if b, err := strconv.ParseBool(val); err == nil {
				cfg.ReasoningSummary = b
			}
		case "warm_pool", "warm-pool":
			if b, err := strconv.ParseBool(val); err == nil {
				cfg.WarmPool = b
			}
		case "timeout_seconds", "timeout-seconds":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				cfg.TimeoutSeconds = n
			}
		}
	}
}

func (s *Service) saveConfig(cfg Config) error {
	return s.saveConfigInternal(cfg, true)
}

func (s *Service) saveConfigInternal(cfg Config, touchAuths bool) error {
	cfg.Normalize()
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fail(500, "io_error", "failed to create data_dir: "+err.Error())
	}
	statePath := filepath.Join(cfg.DataDir, stateFileName)
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := statePath + ".tmp-" + randHex(6)
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fail(500, "io_error", "failed to save config: "+err.Error())
	}
	if err := os.Rename(tmp, statePath); err != nil {
		_ = os.Remove(tmp)
		return fail(500, "io_error", "failed to commit config: "+err.Error())
	}
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	if touchAuths {
		_ = s.touchCredentialsModelRevision()
	}
	return nil
}

// syncLiveModels fetches DiscoveryService/ListModels via cred, merges into config while keeping user overrides, and saves.
func (s *Service) syncLiveModels(cred Credential, callbackID string, touchAuths bool) ([]ModelConfig, error) {
	fresh, changed, err := s.EnsureFreshCredential(cred, callbackID)
	if err != nil {
		return nil, err
	}
	if changed {
		s.mu.RLock()
		fn := s.authFiles[cred.ID]
		s.mu.RUnlock()
		_ = s.persistCredential(fresh, fn)
	}
	live, err := s.ListLiveModels(fresh, callbackID)
	if err != nil {
		return nil, err
	}
	cfg := s.getConfig()
	cfg.Models = mergeDiscoveredModels(cfg.Models, live, cfg.DefaultEffort)
	if err := s.saveConfigInternal(cfg, touchAuths); err != nil {
		return nil, err
	}
	s.modelSyncMu.Lock()
	s.lastModelSync = time.Now()
	s.modelSyncMu.Unlock()
	return s.getConfig().Models, nil
}

func (s *Service) handleModelsForAuth(raw json.RawMessage) (any, error) {
	var req struct {
		AuthID         string `json:"AuthID"`
		StorageJSON    []byte `json:"StorageJSON"`
		HostCallbackID string `json:"host_callback_id"`
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &req)
	}

	s.modelSyncMu.Lock()
	shouldSync := s.lastModelSync.IsZero() || time.Since(s.lastModelSync) >= 10*time.Minute
	s.modelSyncMu.Unlock()

	if shouldSync {
		var cred Credential
		if len(req.StorageJSON) > 0 {
			_ = json.Unmarshal(req.StorageJSON, &cred)
		}
		if cred.AccessToken == "" && cred.RefreshToken == "" && cred.SessionToken == "" && req.AuthID != "" {
			s.mu.RLock()
			if cur, ok := s.creds[req.AuthID]; ok {
				cred = cur
			}
			s.mu.RUnlock()
		}
		if cred.AccessToken != "" || cred.RefreshToken != "" || cred.SessionToken != "" {
			// Best-effort live discovery on auth model registration; gracefully keeps fallback catalog on failure.
			_, _ = s.syncLiveModels(cred, req.HostCallbackID, false)
		}
	}
	return s.modelRegistration(), nil
}

func (s *Service) modelRegistration() any {
	cfg := s.getConfig()
	speedEnabled := cfg.SpeedModelsEnabled()
	capHint := len(cfg.Models)
	if speedEnabled {
		capHint *= 3
	}
	models := make([]map[string]any, 0, capHint)
	addEntry := func(m ModelConfig, id, displayName, desc string, inMods, outMods, efforts []string) {
		models = append(models, map[string]any{
			"ID":                         id,
			"Object":                     "model",
			"OwnedBy":                    ProviderID,
			"Type":                       "chat",
			"DisplayName":                displayName,
			"Name":                       id,
			"Description":                desc,
			"InputTokenLimit":            m.ContextLength,
			"OutputTokenLimit":           m.MaxOutput,
			"ContextLength":              m.ContextLength,
			"MaxCompletionTokens":        m.MaxOutput,
			"SupportedGenerationMethods": []string{"chat", "responses", "messages"},
			"SupportedInputModalities":   inMods,
			"SupportedOutputModalities":  outMods,
			"SupportedParameters":        []string{"tools", "tool_choice", "reasoning_effort", "reasoning", "service_tier"},
			"Thinking": map[string]any{
				"Min":            0,
				"Max":            65536,
				"ZeroAllowed":    false,
				"DynamicAllowed": true,
				"Levels":         efforts,
			},
			"UserDefined": true,
		})
	}
	for _, m := range cfg.Models {
		if !m.Enabled {
			continue
		}
		inMods := []string{"text"}
		if m.Image {
			inMods = append(inMods, "image")
		}
		outMods := []string{"text"}
		if m.ImageOutput {
			outMods = []string{"image"}
		}
		efforts := m.EffectiveEfforts()
		addEntry(m, m.ID, DisplayPrefix+m.DisplayName, m.Description, inMods, outMods, efforts)
		if speedEnabled && !m.ImageOutput {
			addEntry(m, m.ID+"-fast", DisplayPrefix+m.DisplayName+" (Fast)", "Fast mode for "+m.DisplayName, inMods, outMods, efforts)
			addEntry(m, m.ID+"-ultrafast", DisplayPrefix+m.DisplayName+" (UltraFast)", "UltraFast mode for "+m.DisplayName, inMods, outMods, efforts)
		}
	}
	return map[string]any{"Provider": ProviderID, "Models": models}
}

func (s *Service) handleThinkingApply(raw json.RawMessage) (any, error) {
	var req struct {
		Provider string `json:"Provider"`
		Model    struct {
			ID       string `json:"ID"`
			Thinking *struct {
				Levels []string `json:"Levels"`
			} `json:"Thinking"`
		} `json:"Model"`
		Config struct {
			Mode   string `json:"Mode"`
			Budget int    `json:"Budget"`
			Level  string `json:"Level"`
		} `json:"Config"`
		Body []byte `json:"Body"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fail(400, "invalid_request", "invalid thinking.apply payload")
	}

	var supported []string
	if req.Model.Thinking != nil {
		supported = req.Model.Thinking.Levels
	}
	fallback := s.getConfig().DefaultEffort
	var effort string
	switch strings.ToLower(strings.TrimSpace(req.Config.Mode)) {
	case "level":
		effort = ClampEffort(req.Config.Level, supported, fallback)
	case "budget":
		if req.Config.Budget > 0 {
			effort = ClampEffort(budgetToEffort(req.Config.Budget), supported, fallback)
		} else {
			effort = ClampEffort("low", supported, fallback)
		}
	case "none":
		effort = ClampEffort("low", supported, fallback)
	default:
		return map[string]any{"Body": req.Body}, nil
	}

	var payload map[string]any
	if len(req.Body) == 0 || json.Unmarshal(req.Body, &payload) != nil || payload == nil {
		return map[string]any{"Body": req.Body}, nil
	}
	payload["reasoning_effort"] = effort
	if r := asMap(payload["reasoning"]); r != nil {
		r["effort"] = effort
	}
	return map[string]any{"Body": mustJSON(payload)}, nil
}

// --- AuthProvider handlers ---

func (s *Service) authData(c Credential, filename string) map[string]any {
	if filename == "" {
		filename = c.ID + ".json"
	}
	nextRefresh := time.Now().Add(45 * time.Minute)
	if c.ExpiresAt > 0 {
		exp := time.UnixMilli(c.ExpiresAt).Add(-5 * time.Minute)
		if exp.After(time.Now().Add(time.Minute)) {
			nextRefresh = exp
		} else {
			nextRefresh = time.Now().Add(time.Minute)
		}
	}
	return map[string]any{
		"Provider":         ProviderID,
		"ID":               c.ID,
		"FileName":         filename,
		"Label":            c.Label,
		"Prefix":           c.Prefix,
		"ProxyURL":         c.ProxyURL,
		"Disabled":         c.Disabled,
		"StorageJSON":      mustJSON(c),
		"NextRefreshAfter": nextRefresh,
		"Metadata": map[string]any{
			"type":       ProviderID,
			"email":      c.Email,
			"plan":       c.Plan,
			"account_id": c.AccountID,
			"source":     c.Source,
			"expires_at": c.ExpiresAt,
			"priority":   c.Priority,
		},
		"Attributes": map[string]string{
			"auth_kind":  "oauth",
			"account_id": c.AccountID,
			"email":      c.Email,
		},
	}
}

func (s *Service) handleAuthParse(raw json.RawMessage) (any, error) {
	var req struct {
		Provider string `json:"Provider"`
		Path     string `json:"Path"`
		FileName string `json:"FileName"`
		RawJSON  []byte `json:"RawJSON"`
		Host     struct {
			AuthDir string `json:"AuthDir"`
		} `json:"Host"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	var c Credential
	if err := json.Unmarshal(req.RawJSON, &c); err != nil || c.Type != ProviderID {
		return map[string]any{"Handled": false}, nil
	}
	if c.AccessToken == "" && c.RefreshToken == "" && c.SessionToken == "" {
		return nil, fail(401, "invalid_auth", "Codex Aeon credential has no access_token, refresh_token, or session_token")
	}
	meta := ExtractTokenMeta(c.AccessToken, c.IDToken, c.AccountID)
	if meta.AccountID != "" {
		c.AccountID = meta.AccountID
	} else if validUpstreamAccountID(c.AccountID) == "" {
		c.AccountID = ""
	}
	if c.Email == "" {
		c.Email = meta.Email
	}
	if c.Plan == "" {
		c.Plan = meta.Plan
	}
	if c.UserID == "" {
		c.UserID = meta.UserID
	}
	if c.ExpiresAt == 0 {
		c.ExpiresAt = meta.ExpiresAt
	}
	if c.ID == "" {
		c.ID = strings.TrimSuffix(filepath.Base(req.FileName), ".json")
		if c.ID == "" {
			c.ID = stableCredentialID(c)
		}
	}
	if c.Label == "" {
		c.Label = defaultCredLabel(c)
	}

	s.mu.Lock()
	if s.revoked[c.ID] {
		// Only accept if file actually still exists on disk.
		if req.Host.AuthDir != "" && req.FileName != "" {
			if _, statErr := os.Stat(filepath.Join(req.Host.AuthDir, filepath.Base(req.FileName))); statErr != nil {
				s.mu.Unlock()
				return map[string]any{"Handled": false}, nil
			}
		}
		delete(s.revoked, c.ID)
	}
	s.creds[c.ID] = c
	if req.FileName != "" {
		s.authFiles[c.ID] = filepath.Base(req.FileName)
	}
	if req.Host.AuthDir != "" {
		s.authDir = req.Host.AuthDir
	}
	s.mu.Unlock()

	return map[string]any{"Handled": true, "Auth": s.authData(c, req.FileName)}, nil
}

func (s *Service) handleAuthRefresh(raw json.RawMessage) (any, error) {
	var req struct {
		AuthID         string `json:"AuthID"`
		StorageJSON    []byte `json:"StorageJSON"`
		HostCallbackID string `json:"host_callback_id"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	var c Credential
	if len(req.StorageJSON) > 0 {
		_ = json.Unmarshal(req.StorageJSON, &c)
	}
	s.mu.RLock()
	if cur, ok := s.creds[c.ID]; ok {
		c = cur
	} else if cur, ok := s.creds[req.AuthID]; ok {
		c = cur
	}
	filename := s.authFiles[c.ID]
	revoked := s.revoked[c.ID]
	s.mu.RUnlock()
	if revoked {
		return nil, fail(401, "auth_revoked", "Codex Aeon credential was removed")
	}

	updated, changed, err := s.EnsureFreshCredential(c, req.HostCallbackID)
	if err != nil {
		return nil, err
	}
	if changed {
		_ = s.persistCredential(updated, filename)
	}
	auth := s.authData(updated, filename)
	return map[string]any{
		"Auth":             auth,
		"NextRefreshAfter": auth["NextRefreshAfter"],
	}, nil
}

func (s *Service) persistCredential(c Credential, filename string) error {
	if filename == "" {
		filename = c.ID + ".json"
	}
	c.Type = ProviderID
	raw := mustJSON(c)
	var saved struct {
		Path string `json:"path"`
	}
	if err := s.call("host.auth.save", map[string]any{
		"name": filename,
		"json": json.RawMessage(raw),
	}, &saved); err != nil {
		return err
	}
	s.mu.Lock()
	s.creds[c.ID] = c
	s.authFiles[c.ID] = filepath.Base(filename)
	delete(s.revoked, c.ID)
	if saved.Path != "" {
		s.authDir = filepath.Dir(saved.Path)
	}
	s.mu.Unlock()
	return nil
}

// upsertCredential saves a credential if new, force==true, or strictly fresher than existing.
// If only refresh_token is supplied (no access_token), it immediately exchanges RT -> AT.
func (s *Service) upsertCredential(c Credential, callbackID string, force bool) (bool, error) {
	s.credMu.Lock()
	defer s.credMu.Unlock()

	if c.AccessToken == "" && (c.RefreshToken != "" || c.SessionToken != "") {
		var refreshed Credential
		var err error
		if c.RefreshToken != "" {
			refreshed, err = s.RefreshOAuthToken(c.RefreshToken, callbackID)
		} else {
			refreshed, err = s.RefreshSessionToken(c.SessionToken, callbackID)
		}
		if err != nil {
			return false, err
		}
		if c.Label != "" && !strings.HasPrefix(c.Label, "codex-aeon-") {
			refreshed.Label = c.Label
		}
		refreshed.Source = c.Source
		refreshed.SourcePath = c.SourcePath
		refreshed.SourceAuthIndex = c.SourceAuthIndex
		if refreshed.SessionToken == "" {
			refreshed.SessionToken = c.SessionToken
		}
		c = refreshed
	}
	if c.AccessToken == "" {
		return false, fail(400, "invalid_auth", "凭据缺少有效的 access_token")
	}
	meta := ExtractTokenMeta(c.AccessToken, c.IDToken, c.AccountID)
	if meta.AccountID != "" {
		c.AccountID = meta.AccountID
	} else if validUpstreamAccountID(c.AccountID) == "" {
		c.AccountID = ""
	}
	if c.Email == "" {
		c.Email = meta.Email
	}
	if c.Plan == "" {
		c.Plan = meta.Plan
	}
	if c.UserID == "" {
		c.UserID = meta.UserID
	}
	if c.ExpiresAt == 0 {
		c.ExpiresAt = meta.ExpiresAt
	}
	incomingCustomLabel := strings.TrimSpace(c.Label)
	defaultLbl := defaultCredLabel(c)
	if incomingCustomLabel == "" {
		c.Label = defaultLbl
	}
	isCustomLabel := incomingCustomLabel != "" &&
		incomingCustomLabel != defaultLbl &&
		incomingCustomLabel != c.Email &&
		!strings.HasPrefix(incomingCustomLabel, ProviderID+"-")

	// Match an existing credential strictly by (AccountID, UserID/Email) principal so:
	// 1. Multiple seats in the same Team/Business/Enterprise workspace (same AccountID, different UserID/Email)
	//    NEVER overwrite each other.
	// 2. Re-importing the exact same user+workspace (even if saved under a legacy AccountID-only ID)
	//    updates that credential in place without creating duplicates.
	var existing Credential
	var exists bool
	var filename string
	s.mu.RLock()
	candidateID := stableCredentialID(c)
	if cur, ok := s.creds[candidateID]; ok && sameCredentialPrincipal(cur, c) {
		existing, exists, filename = cur, true, s.authFiles[cur.ID]
	} else if c.ID != "" {
		if cur, ok := s.creds[c.ID]; ok && sameCredentialPrincipal(cur, c) {
			existing, exists, filename = cur, true, s.authFiles[cur.ID]
		}
	}
	if !exists {
		ids := make([]string, 0, len(s.creds))
		for id := range s.creds {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			cur := s.creds[id]
			if sameCredentialPrincipal(cur, c) {
				existing, exists, filename = cur, true, s.authFiles[cur.ID]
				break
			}
		}
	}
	if exists {
		c.ID = existing.ID
	} else {
		c.ID = candidateID
		for attempt := 0; ; attempt++ {
			if _, taken := s.creds[c.ID]; !taken {
				break
			}
			salt := fmt.Sprintf("%s|%s|%s|%s|%d",
				candidateID,
				firstNonEmpty(c.UserID, strings.ToLower(c.Email)),
				firstNonEmpty(c.RefreshToken, c.SessionToken),
				c.AccessToken,
				attempt,
			)
			sum := sha256.Sum256([]byte(salt))
			c.ID = ProviderID + "-" + hex.EncodeToString(sum[:8])
		}
		filename = ""
	}
	s.mu.RUnlock()

	if exists {
		if !force {
			sameTokens := existing.AccessToken == c.AccessToken && existing.RefreshToken == c.RefreshToken
			older := existing.ExpiresAt > 0 && c.ExpiresAt > 0 && c.ExpiresAt <= existing.ExpiresAt
			if sameTokens || (older && (c.RefreshToken == "" || existing.RefreshToken == c.RefreshToken)) {
				return false, nil
			}
			c.Disabled = existing.Disabled
		}
		if existing.Label != "" && (!force || !isCustomLabel) {
			c.Label = existing.Label
		}
		if existing.RefreshToken != "" && c.RefreshToken == "" && (!force || c.SessionToken == "") {
			c.RefreshToken = existing.RefreshToken
		}
		if existing.SessionToken != "" && c.SessionToken == "" && (!force || c.RefreshToken == "") {
			c.SessionToken = existing.SessionToken
		}
		if existing.ProxyURL != "" && c.ProxyURL == "" {
			c.ProxyURL = existing.ProxyURL
		}
		if existing.Prefix != "" && c.Prefix == "" {
			c.Prefix = existing.Prefix
		}
		if existing.Priority != 0 && c.Priority == 0 {
			c.Priority = existing.Priority
		}
	}
	if err := s.persistCredential(c, filename); err != nil {
		return false, fail(500, "save_failed", "保存凭据失败: "+err.Error())
	}
	return true, nil
}

func (s *Service) touchCredentialsModelRevision() error {
	s.credMu.Lock()
	defer s.credMu.Unlock()
	sum := sha256.Sum256(mustJSON(s.getConfig().Models))
	rev := hex.EncodeToString(sum[:8])

	s.mu.RLock()
	list := make([]Credential, 0, len(s.creds))
	files := map[string]string{}
	for id, c := range s.creds {
		list = append(list, c)
		files[id] = s.authFiles[id]
	}
	s.mu.RUnlock()

	for _, c := range list {
		c.ModelRevision = rev
		_ = s.persistCredential(c, files[c.ID])
	}
	return nil
}

func (s *Service) selectCredential(req ExecutorRequest, parsed ParsedRequest) (Credential, string, error) {
	var c Credential
	// Sticky account pinning: if this request resumes a parked tool turn, previous_response_id chain,
	// or multi-turn conversation thread, route back to the owning credential so cloud state is preserved.
	if ownerID := s.sessions.findOwnerCredID(parsed.ToolResults, parsed.PreviousResponseID, parsed.ConversationPrefixHash); ownerID != "" {
		s.mu.RLock()
		if cur, ok := s.creds[ownerID]; ok && !cur.Disabled && !s.revoked[ownerID] && (cur.AccessToken != "" || cur.RefreshToken != "" || cur.SessionToken != "") {
			c = cur
			fn := s.authFiles[ownerID]
			s.mu.RUnlock()
			fresh, changed, err := s.EnsureFreshCredential(c, req.HostCallbackID)
			if err == nil {
				if changed {
					_ = s.persistCredential(fresh, fn)
				}
				return fresh, fn, nil
			}
		} else {
			s.mu.RUnlock()
		}
	}

	if len(req.StorageJSON) > 0 {
		_ = json.Unmarshal(req.StorageJSON, &c)
	}
	s.mu.RLock()
	if cur, ok := s.creds[c.ID]; ok {
		c = cur
	} else if cur, ok := s.creds[req.AuthID]; ok {
		c = cur
	}
	filename := s.authFiles[c.ID]
	revoked := s.revoked[c.ID] || s.revoked[req.AuthID]
	s.mu.RUnlock()

	if revoked || c.Disabled || (c.AccessToken == "" && c.RefreshToken == "" && c.SessionToken == "") {
		return Credential{}, "", fail(401, "auth_unavailable", "Codex Aeon credential is missing or disabled")
	}
	fresh, changed, err := s.EnsureFreshCredential(c, req.HostCallbackID)
	if err != nil {
		return Credential{}, "", err
	}
	if changed {
		_ = s.persistCredential(fresh, filename)
	}
	return fresh, filename, nil
}

// --- Executor handlers ---

func (s *Service) resolveRequestBody(req ExecutorRequest) (protocol string, rawBody []byte) {
	// Prefer the native protocol format CPA negotiated for our executor.
	format := firstNonEmpty(req.Format, req.SourceFormat, "openai")
	protocol = NormalizeProtocol(format)
	rawBody = req.Payload
	if len(rawBody) == 0 {
		rawBody = req.OriginalRequest
	}
	return protocol, rawBody
}

func (s *Service) handleExecute(raw json.RawMessage) (any, error) {
	var req ExecutorRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fail(400, "invalid_request", "invalid executor request JSON")
	}
	if req.Stream && req.StreamID != "" {
		return s.handleExecuteStream(raw)
	}
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.active.Done()

	proto, body := s.resolveRequestBody(req)
	parsed, err := ParseRequest(proto, req.Model, body, s.getConfig(), req.Headers.Get("X-Codex-Service-Tier"))
	if err != nil {
		return nil, err
	}
	parsed.Stream = false
	cred, filename, err := s.selectCredential(req, parsed)
	if err != nil {
		return nil, err
	}

	s.scheduler.acquireInflight(cred.ID)
	defer s.scheduler.releaseInflight(cred.ID)

	payload, meta, err := s.ExecuteNonStreamWithMeta(cred, parsed, req.HostCallbackID)
	if err != nil && isAuthExpiredErr(err) {
		if refreshed, changed, rerr := s.ForceRefreshCredential(cred, req.HostCallbackID); rerr == nil && changed {
			_ = s.persistCredential(refreshed, filename)
			payload, meta, err = s.ExecuteNonStreamWithMeta(refreshed, parsed, req.HostCallbackID)
		}
	}
	if err != nil {
		s.scheduler.recordError(cred.ID, err, s.getConfig().EffectiveCooldownSeconds())
		s.recordErrorLog(cred, parsed.RequestedModel, meta, err)
		return nil, err
	}
	s.scheduler.recordSuccess(cred.ID)
	if meta.ReroutedTo != "" {
		s.recordErrorLog(cred, parsed.RequestedModel, meta, nil)
	}
	headers := http.Header{"Content-Type": []string{"application/json; charset=utf-8"}}
	var respMeta map[string]any
	if meta.ReroutedTo != "" {
		headers.Set("X-Codex-Rerouted-From", meta.ReroutedFrom)
		headers.Set("X-Codex-Rerouted-To", meta.ReroutedTo)
		if meta.ReroutedReason != "" {
			headers.Set("X-Codex-Rerouted-Reason", meta.ReroutedReason)
		}
		respMeta = map[string]any{
			"model_rerouted":  true,
			"rerouted_from":   meta.ReroutedFrom,
			"rerouted_to":     meta.ReroutedTo,
			"rerouted_reason": meta.ReroutedReason,
		}
	}
	return ExecutorResponse{
		Payload:  payload,
		Headers:  headers,
		Metadata: respMeta,
	}, nil
}

func (s *Service) handleExecuteStream(raw json.RawMessage) (any, error) {
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.active.Done()
	var req ExecutorRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fail(400, "invalid_request", "invalid executor stream request JSON")
	}
	return s.runStream(req)
}

func (s *Service) runStream(req ExecutorRequest) (any, error) {
	if req.StreamID == "" {
		return nil, fail(400, "invalid_request", "downstream stream_id is required")
	}
	proto, body := s.resolveRequestBody(req)
	parsed, err := ParseRequest(proto, req.Model, body, s.getConfig(), req.Headers.Get("X-Codex-Service-Tier"))
	if err != nil {
		return nil, err
	}
	parsed.Stream = true
	cred, filename, err := s.selectCredential(req, parsed)
	if err != nil {
		return nil, err
	}

	// Run stream asynchronously after pre-flight validation; surface pre-first-chunk errors cleanly via ready chan.
	s.scheduler.acquireInflight(cred.ID)
	s.active.Add(1)
	ready := make(chan error, 1)
	go func() {
		defer s.active.Done()
		defer s.scheduler.releaseInflight(cred.ID)
		started := false
		emit := func(chunk []byte) error {
			if !started {
				started = true
				ready <- nil
			}
			if err := s.call("host.stream.emit", map[string]any{
				"stream_id": req.StreamID,
				"payload":   chunk,
			}, nil); err != nil {
				if isDownstreamStreamClosedErr(err) {
					return fail(499, "client_disconnected", err.Error())
				}
				return err
			}
			return nil
		}
		streamMeta, streamErr := s.StreamToHostWithMeta(cred, parsed, req.HostCallbackID, emit)
		if !started && streamErr != nil && isAuthExpiredErr(streamErr) {
			if refreshed, changed, rerr := s.ForceRefreshCredential(cred, req.HostCallbackID); rerr == nil && changed {
				_ = s.persistCredential(refreshed, filename)
				streamMeta, streamErr = s.StreamToHostWithMeta(refreshed, parsed, req.HostCallbackID, emit)
			}
		}
		if streamErr != nil && !isDownstreamStreamClosedErr(streamErr) {
			s.scheduler.recordError(cred.ID, streamErr, s.getConfig().EffectiveCooldownSeconds())
			s.recordErrorLog(cred, parsed.RequestedModel, streamMeta, streamErr)
		} else {
			if streamErr == nil {
				s.scheduler.recordSuccess(cred.ID)
			}
			if streamMeta.ReroutedTo != "" {
				s.recordErrorLog(cred, parsed.RequestedModel, streamMeta, nil)
			}
		}
		if !started {
			if streamErr == nil {
				streamErr = fail(502, "stream_truncated", "upstream stream closed before emitting any output")
			}
			ready <- streamErr
			_ = s.call("host.stream.close", map[string]any{"stream_id": req.StreamID, "error": streamErr.Error()}, nil)
			return
		}
		closePayload := map[string]any{"stream_id": req.StreamID}
		if streamErr != nil && !isDownstreamStreamClosedErr(streamErr) {
			closePayload["error"] = streamErr.Error()
		}
		_ = s.call("host.stream.close", closePayload, nil)
	}()

	if err := <-ready; err != nil {
		return nil, err
	}
	return map[string]any{
		"headers": http.Header{
			"Content-Type":  []string{"text/event-stream; charset=utf-8"},
			"Cache-Control": []string{"no-cache"},
		},
	}, nil
}

func (s *Service) listCredentialsSorted() []Credential {
	s.mu.RLock()
	out := make([]Credential, 0, len(s.creds))
	for _, c := range s.creds {
		out = append(out, c)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		if out[i].Label != out[j].Label {
			return out[i].Label < out[j].Label
		}
		return out[i].ID < out[j].ID
	})
	return out
}
