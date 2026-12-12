package aeon

import (
	"embed"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

//go:embed ui/*
var uiFS embed.FS

const managementAPIBase = "/v0/management/codex-aeon"

func (s *Service) handleManagementRegister(raw json.RawMessage) (any, error) {
	var req struct {
		BasePath         string `json:"BasePath"`
		ResourceBasePath string `json:"ResourceBasePath"`
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &req)
	}
	if req.ResourceBasePath != "" {
		s.mu.Lock()
		s.resourceBase = strings.TrimRight(req.ResourceBasePath, "/")
		s.mu.Unlock()
	}

	routes := []map[string]string{
		{"Method": "GET", "Path": managementAPIBase + "/status"},
		{"Method": "GET", "Path": managementAPIBase + "/config"},
		{"Method": "PUT", "Path": managementAPIBase + "/config"},
		{"Method": "GET", "Path": managementAPIBase + "/credentials"},
		{"Method": "POST", "Path": managementAPIBase + "/credentials"},
		{"Method": "PUT", "Path": managementAPIBase + "/credentials"},
		{"Method": "DELETE", "Path": managementAPIBase + "/credentials"},
		{"Method": "POST", "Path": managementAPIBase + "/credentials/import-cpa-codex"},
		{"Method": "POST", "Path": managementAPIBase + "/credentials/refresh"},
		{"Method": "POST", "Path": managementAPIBase + "/credentials/rate-limits"},
		{"Method": "POST", "Path": managementAPIBase + "/oauth/start"},
		{"Method": "POST", "Path": managementAPIBase + "/oauth/exchange"},
		{"Method": "GET", "Path": managementAPIBase + "/models"},
		{"Method": "PUT", "Path": managementAPIBase + "/models"},
		{"Method": "POST", "Path": managementAPIBase + "/models/sync"},
		{"Method": "POST", "Path": managementAPIBase + "/models/test"},
		{"Method": "GET", "Path": managementAPIBase + "/errors"},
		{"Method": "DELETE", "Path": managementAPIBase + "/errors"},
	}
	resources := []map[string]string{
		{
			"Path":        "/console",
			"Menu":        PluginName,
			"Description": "Codex Aeon AT/RT 自动导入、模型与思考努力程度配置",
		},
	}
	return map[string]any{
		"routes":    routes,
		"resources": resources,
	}, nil
}

func mgmtJSON(code int, v any) (ManagementResponse, error) {
	return ManagementResponse{
		StatusCode: code,
		Headers: http.Header{
			"Content-Type":  []string{"application/json; charset=utf-8"},
			"Cache-Control": []string{"no-store"},
		},
		Body: mustJSON(v),
	}, nil
}

func (s *Service) handleManagement(raw json.RawMessage) (any, error) {
	var r ManagementRequest
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}

	// Serve embedded CPAMC console UI on /v0/resource/plugins/<id>/console (works regardless of binary filename).
	if r.Method == http.MethodGet && strings.HasPrefix(r.Path, "/v0/resource/plugins/") && strings.HasSuffix(strings.TrimRight(r.Path, "/"), "/console") {
		html, err := uiFS.ReadFile("ui/index.html")
		if err != nil {
			return nil, err
		}
		rendered := strings.ReplaceAll(string(html), "__AEON_API_BASE__", managementAPIBase)
		return ManagementResponse{
			StatusCode: http.StatusOK,
			Headers: http.Header{
				"Content-Type":           []string{"text/html; charset=utf-8"},
				"Cache-Control":          []string{"no-store"},
				"X-Content-Type-Options": []string{"nosniff"},
			},
			Body: []byte(rendered),
		}, nil
	}

	if !strings.HasPrefix(r.Path, managementAPIBase+"/") {
		return mgmtJSON(http.StatusNotFound, map[string]any{"error": "not found"})
	}
	sub := strings.TrimPrefix(r.Path, managementAPIBase)

	switch r.Method + " " + sub {
	case "GET /status":
		cfg := s.getConfig()
		enabledModels := 0
		publishedModels := 0
		speedOn := cfg.SpeedModelsEnabled()
		for _, m := range cfg.Models {
			if m.Enabled {
				enabledModels++
				if speedOn && !m.ImageOutput {
					publishedModels += 3
				} else {
					publishedModels++
				}
			}
		}
		return mgmtJSON(200, map[string]any{
			"version":              Version,
			"provider":             ProviderID,
			"credential_count":     len(s.listCredentialsSorted()),
			"model_count":          enabledModels,
			"published_count":      publishedModels,
			"total_model_count":    len(cfg.Models),
			"expose_speed_models":  cfg.SpeedModelsEnabled(),
			"default_effort":       cfg.DefaultEffort,
			"default_service_tier": cfg.DefaultServiceTier,
			"scheduling_strategy":      cfg.SchedulingStrategy,
			"pinned_credential_id":     cfg.PinnedCredentialID,
			"cooldown_seconds":         cfg.EffectiveCooldownSeconds(),
			"max_inflight_per_account": cfg.MaxInflightPerAccount,
		})

	case "GET /config":
		return mgmtJSON(200, s.getConfig())

	case "PUT /config":
		var patch struct {
			DefaultEffort         *string `json:"default_effort"`
			DefaultServiceTier    *string `json:"default_service_tier"`
			SchedulingStrategy    *string `json:"scheduling_strategy"`
			PinnedCredentialID    *string `json:"pinned_credential_id"`
			CooldownSeconds       *int    `json:"cooldown_seconds"`
			MaxInflightPerAccount *int    `json:"max_inflight_per_account"`
			ExposeSpeedModels     *bool   `json:"expose_speed_models"`
			DirectUTLS            *bool   `json:"direct_utls"`
			ReasoningSummary      *bool   `json:"reasoning_summary"`
			WarmPool              *bool   `json:"warm_pool"`
			TimeoutSeconds        *int    `json:"timeout_seconds"`
		}
		if err := json.Unmarshal(r.Body, &patch); err != nil {
			return mgmtJSON(400, map[string]any{"error": "invalid config JSON"})
		}
		cfg := s.getConfig()
		if patch.DefaultEffort != nil {
			cfg.DefaultEffort = NormalizeEffort(*patch.DefaultEffort, cfg.DefaultEffort)
		}
		if patch.DefaultServiceTier != nil {
			cfg.DefaultServiceTier = NormalizeServiceTier(*patch.DefaultServiceTier, "")
		}
		if patch.SchedulingStrategy != nil {
			cfg.SchedulingStrategy = NormalizeSchedulingStrategy(*patch.SchedulingStrategy)
		}
		if patch.PinnedCredentialID != nil {
			cfg.PinnedCredentialID = strings.TrimSpace(*patch.PinnedCredentialID)
		}
		if patch.CooldownSeconds != nil {
			v := *patch.CooldownSeconds
			if v < 0 {
				v = 0
			}
			cfg.CooldownSeconds = intPtr(v)
		}
		if patch.MaxInflightPerAccount != nil {
			v := *patch.MaxInflightPerAccount
			if v < 0 {
				v = 0
			}
			cfg.MaxInflightPerAccount = v
		}
		if patch.ExposeSpeedModels != nil {
			cfg.ExposeSpeedModels = boolPtr(*patch.ExposeSpeedModels)
		}
		if patch.DirectUTLS != nil {
			cfg.DirectUTLS = boolPtr(*patch.DirectUTLS)
		}
		if patch.ReasoningSummary != nil {
			cfg.ReasoningSummary = *patch.ReasoningSummary
		}
		if patch.WarmPool != nil {
			cfg.WarmPool = *patch.WarmPool
		}
		if patch.TimeoutSeconds != nil && *patch.TimeoutSeconds > 0 {
			cfg.TimeoutSeconds = *patch.TimeoutSeconds
		}
		if err := s.saveConfig(cfg); err != nil {
			return mgmtJSON(500, map[string]any{"error": err.Error()})
		}
		return mgmtJSON(200, s.getConfig())

	case "GET /credentials":
		return mgmtJSON(200, map[string]any{"items": s.sanitizedCredentials()})

	case "POST /credentials":
		return s.mgmtImportCredentials(r)

	case "PUT /credentials":
		return s.mgmtUpdateCredential(r)

	case "DELETE /credentials":
		return s.mgmtDeleteCredential(r.Query.Get("id"))

	case "POST /credentials/import-cpa-codex":
		imported, skipped, errs := s.ImportFromCPACodex(r.HostCallbackID)
		return mgmtJSON(200, map[string]any{
			"imported": imported,
			"skipped":  skipped,
			"errors":   errs,
			"items":    s.sanitizedCredentials(),
		})

	case "POST /credentials/refresh":
		return s.mgmtRefreshCredential(r)

	case "POST /credentials/rate-limits":
		return s.mgmtReadRateLimits(r)

	case "POST /oauth/start":
		return s.mgmtOAuthStart()

	case "POST /oauth/exchange":
		return s.mgmtOAuthExchange(r)

	case "GET /models":
		cfg := s.getConfig()
		s.modelSyncMu.Lock()
		lastSync := s.lastModelSync
		s.modelSyncMu.Unlock()
		var syncedAt int64
		if !lastSync.IsZero() {
			syncedAt = lastSync.UnixMilli()
		}
		return mgmtJSON(200, map[string]any{
			"models":               cfg.Models,
			"valid_efforts":        ValidEfforts,
			"default_effort":       cfg.DefaultEffort,
			"default_service_tier": cfg.DefaultServiceTier,
			"synced_at":            syncedAt,
		})

	case "PUT /models":
		var in struct {
			Models []ModelConfig `json:"models"`
		}
		if err := json.Unmarshal(r.Body, &in); err != nil || len(in.Models) == 0 {
			return mgmtJSON(400, map[string]any{"error": "models must be a non-empty array"})
		}
		cfg := s.getConfig()
		cfg.Models = in.Models
		if err := s.saveConfig(cfg); err != nil {
			return mgmtJSON(500, map[string]any{"error": err.Error()})
		}
		return mgmtJSON(200, map[string]any{"models": s.getConfig().Models})

	case "POST /models/sync":
		return s.mgmtSyncModels(r)

	case "POST /models/test":
		return s.mgmtTestModel(r)

	case "GET /errors":
		items := s.errorLogs.listNewestFirst()
		return mgmtJSON(200, map[string]any{
			"items":    items,
			"count":    len(items),
			"capacity": maxErrorLogEntries,
		})

	case "DELETE /errors":
		s.errorLogs.clear()
		return mgmtJSON(200, map[string]any{
			"cleared": true,
			"items":   []UpstreamErrorLog{},
		})

	default:
		return mgmtJSON(404, map[string]any{"error": "not found"})
	}
}

func (s *Service) sanitizedCredentials() []map[string]any {
	creds := s.listCredentialsSorted()
	out := make([]map[string]any, 0, len(creds))
	s.rateLimitsMu.RLock()
	rlSnap := make(map[string]*AccountRateLimits, len(s.rateLimits))
	for k, v := range s.rateLimits {
		rlSnap[k] = v
	}
	s.rateLimitsMu.RUnlock()
	for _, c := range creds {
		item := map[string]any{
			"id":                    c.ID,
			"label":                 c.Label,
			"email":                 c.Email,
			"plan":                  c.Plan,
			"account_id":            resolveUpstreamAccountID(c),
			"source":                firstNonEmpty(c.Source, "manual"),
			"has_at":                c.AccessToken != "",
			"has_rt":                c.RefreshToken != "",
			"has_st":                c.SessionToken != "",
			"expires_at":            c.ExpiresAt,
			"enabled":               !c.Disabled,
			"priority":              c.Priority,
			"usage_count":           s.scheduler.countOf(c.ID),
			"inflight":              s.scheduler.inflightOf(c.ID),
			"cooldown_remaining_sec": s.scheduler.cooldownRemainingSec(c.ID),
			"cooldown_until":        s.scheduler.cooldownUntil(c.ID),
			"proxy_url":             c.ProxyURL,
		}
		if rl := rlSnap[c.ID]; rl != nil {
			item["rate_limits"] = rl
		}
		out = append(out, item)
	}
	return out
}

func (s *Service) mgmtImportCredentials(r ManagementRequest) (ManagementResponse, error) {
	var in struct {
		Label        string `json:"label"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		Raw          string `json:"raw"`
	}
	if err := json.Unmarshal(r.Body, &in); err != nil {
		return mgmtJSON(400, map[string]any{"error": "invalid JSON body"})
	}
	parsed, err := ParseFlexibleImport(in.Raw, in.AccessToken, in.RefreshToken, in.Label)
	if err != nil {
		return mgmtJSON(400, map[string]any{"error": err.Error()})
	}

	imported := 0
	var errs []string
	for _, c := range parsed {
		if _, err := s.upsertCredential(c, r.HostCallbackID, true); err != nil {
			errs = append(errs, err.Error())
		} else {
			imported++
		}
	}
	if imported == 0 && len(errs) > 0 {
		return mgmtJSON(400, map[string]any{"error": strings.Join(errs, "; ")})
	}
	return mgmtJSON(201, map[string]any{
		"imported": imported,
		"errors":   errs,
		"items":    s.sanitizedCredentials(),
	})
}

func (s *Service) mgmtUpdateCredential(r ManagementRequest) (ManagementResponse, error) {
	id := strings.TrimSpace(r.Query.Get("id"))
	var in struct {
		ID       string  `json:"id"`
		Label    *string `json:"label"`
		Enabled  *bool   `json:"enabled"`
		Priority *int    `json:"priority"`
		ProxyURL *string `json:"proxy_url"`
	}
	if err := json.Unmarshal(r.Body, &in); err != nil {
		return mgmtJSON(400, map[string]any{"error": "invalid JSON body"})
	}
	if id == "" {
		id = strings.TrimSpace(in.ID)
	}

	s.credMu.Lock()
	defer s.credMu.Unlock()

	s.mu.RLock()
	c, ok := s.creds[id]
	filename := s.authFiles[id]
	s.mu.RUnlock()
	if !ok {
		return mgmtJSON(404, map[string]any{"error": "credential not found"})
	}
	if in.Label != nil {
		lbl := strings.TrimSpace(*in.Label)
		if lbl != "" {
			c.Label = lbl
		}
	}
	if in.Enabled != nil {
		c.Disabled = !*in.Enabled
	}
	if in.Priority != nil {
		p := *in.Priority
		if p < -1000 {
			p = -1000
		} else if p > 1000 {
			p = 1000
		}
		c.Priority = p
	}
	if in.ProxyURL != nil {
		c.ProxyURL = strings.TrimSpace(*in.ProxyURL)
	}
	if err := s.persistCredential(c, filename); err != nil {
		return mgmtJSON(500, map[string]any{"error": err.Error()})
	}
	return mgmtJSON(200, map[string]any{"items": s.sanitizedCredentials()})
}

func (s *Service) mgmtDeleteCredential(id string) (ManagementResponse, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return mgmtJSON(400, map[string]any{"error": "id is required"})
	}

	s.credMu.Lock()
	defer s.credMu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.creds[id]
	if !ok {
		return mgmtJSON(404, map[string]any{"error": "credential not found"})
	}
	filename := s.authFiles[id]
	if filename == "" {
		filename = c.ID + ".json"
	}
	if s.authDir != "" && filepath.Base(filename) == filename && !strings.ContainsAny(filename, `/\`) {
		path := filepath.Join(s.authDir, filename)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return mgmtJSON(500, map[string]any{"error": "failed to delete auth file: " + err.Error()})
		}
	}
	delete(s.creds, id)
	delete(s.authFiles, id)
	s.revoked[id] = true
	s.rateLimitsMu.Lock()
	delete(s.rateLimits, id)
	s.rateLimitsMu.Unlock()
	return mgmtJSON(200, map[string]any{"deleted": true})
}

func (s *Service) mgmtRefreshCredential(r ManagementRequest) (ManagementResponse, error) {
	var in struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(r.Body, &in)
	id := firstNonEmpty(strings.TrimSpace(r.Query.Get("id")), strings.TrimSpace(in.ID))
	if id == "" {
		return mgmtJSON(400, map[string]any{"error": "id is required"})
	}

	s.credMu.Lock()
	defer s.credMu.Unlock()

	s.mu.RLock()
	c, ok := s.creds[id]
	filename := s.authFiles[id]
	s.mu.RUnlock()
	if !ok {
		return mgmtJSON(404, map[string]any{"error": "credential not found"})
	}
	if c.RefreshToken == "" && c.SessionToken == "" {
		return mgmtJSON(400, map[string]any{"error": "该凭据既没有 Refresh Token 也没有 Session Token，无法刷新"})
	}
	var refreshed Credential
	var err error
	if c.RefreshToken != "" {
		refreshed, err = s.RefreshOAuthToken(c.RefreshToken, r.HostCallbackID)
	} else {
		refreshed, err = s.RefreshSessionToken(c.SessionToken, r.HostCallbackID)
	}
	if err != nil {
		return mgmtJSON(502, map[string]any{"error": err.Error()})
	}
	c.AccessToken = refreshed.AccessToken
	if refreshed.RefreshToken != "" {
		c.RefreshToken = refreshed.RefreshToken
	}
	if refreshed.SessionToken != "" {
		c.SessionToken = refreshed.SessionToken
	}
	if refreshed.IDToken != "" {
		c.IDToken = refreshed.IDToken
	}
	if refreshed.AccountID != "" {
		c.AccountID = refreshed.AccountID
	}
	if refreshed.Email != "" {
		c.Email = refreshed.Email
	}
	if refreshed.Plan != "" {
		c.Plan = refreshed.Plan
	}
	c.ExpiresAt = refreshed.ExpiresAt
	if err := s.persistCredential(c, filename); err != nil {
		return mgmtJSON(500, map[string]any{"error": err.Error()})
	}
	// Best-effort refresh of advisory Codex rate-limit windows right after token refresh.
	_, _ = s.ReadAccountRateLimits(c, r.HostCallbackID)
	return mgmtJSON(200, map[string]any{"items": s.sanitizedCredentials()})
}

func (s *Service) mgmtReadRateLimits(r ManagementRequest) (ManagementResponse, error) {
	var in struct {
		ID string `json:"id"`
	}
	if len(r.Body) > 0 {
		_ = json.Unmarshal(r.Body, &in)
	}
	targetID := firstNonEmpty(strings.TrimSpace(r.Query.Get("id")), strings.TrimSpace(in.ID))
	creds := s.listCredentialsSorted()
	var targets []Credential
	for _, c := range creds {
		if targetID != "" {
			if c.ID == targetID {
				targets = append(targets, c)
				break
			}
			continue
		}
		if !c.Disabled && (c.AccessToken != "" || c.RefreshToken != "" || c.SessionToken != "") {
			targets = append(targets, c)
		}
	}
	if targetID != "" && len(targets) == 0 {
		return mgmtJSON(404, map[string]any{"error": "credential not found"})
	}

	results := map[string]*AccountRateLimits{}
	var errs []string
	for _, c := range targets {
		fresh, changed, err := s.EnsureFreshCredential(c, r.HostCallbackID)
		if err != nil {
			errs = append(errs, c.Label+": "+redactSecrets(err.Error(), c))
			continue
		}
		if changed {
			s.mu.RLock()
			fn := s.authFiles[c.ID]
			s.mu.RUnlock()
			_ = s.persistCredential(fresh, fn)
		}
		rl, err := s.ReadAccountRateLimits(fresh, r.HostCallbackID)
		if err != nil {
			errs = append(errs, fresh.Label+": "+redactSecrets(err.Error(), fresh))
			continue
		}
		results[fresh.ID] = rl
	}
	if targetID != "" && len(results) == 0 && len(errs) > 0 {
		return mgmtJSON(502, map[string]any{"error": strings.Join(errs, "; "), "items": s.sanitizedCredentials()})
	}
	return mgmtJSON(200, map[string]any{
		"rate_limits": results,
		"errors":      errs,
		"items":       s.sanitizedCredentials(),
	})
}

func (s *Service) mgmtOAuthStart() (ManagementResponse, error) {
	sess, authURL, err := s.oauth.start()
	if err != nil {
		return mgmtJSON(500, map[string]any{"error": err.Error()})
	}
	return mgmtJSON(200, map[string]any{
		"state":        sess.state,
		"url":          authURL,
		"redirect_uri": sess.redirectURI,
		"expires_at":   sess.expiresAt.UnixMilli(),
	})
}

func (s *Service) mgmtOAuthExchange(r ManagementRequest) (ManagementResponse, error) {
	var in struct {
		CallbackURL string `json:"callback_url"`
		Code        string `json:"code"`
		State       string `json:"state"`
		Label       string `json:"label"`
	}
	if err := json.Unmarshal(r.Body, &in); err != nil {
		return mgmtJSON(400, map[string]any{"error": "invalid JSON body"})
	}
	rawInput := firstNonEmpty(in.CallbackURL, in.Code)
	c, err := s.ExchangeOAuthCode(rawInput, in.State, in.Label, r.HostCallbackID)
	if err != nil {
		status := http.StatusBadRequest
		if apiErr, ok := err.(*APIError); ok && apiErr.Status >= 400 && apiErr.Status != 401 && apiErr.Status != 403 {
			status = apiErr.Status
		}
		return mgmtJSON(status, map[string]any{"error": err.Error()})
	}
	return mgmtJSON(201, map[string]any{
		"id":      c.ID,
		"label":   c.Label,
		"email":   c.Email,
		"plan":    c.Plan,
		"has_at":  c.AccessToken != "",
		"has_rt":  c.RefreshToken != "",
		"items":   s.sanitizedCredentials(),
	})
}

func (s *Service) mgmtSyncModels(r ManagementRequest) (ManagementResponse, error) {
	var in struct {
		CredentialID string `json:"credential_id"`
	}
	if len(r.Body) > 0 {
		_ = json.Unmarshal(r.Body, &in)
	}
	credID := firstNonEmpty(strings.TrimSpace(r.Query.Get("credential_id")), strings.TrimSpace(in.CredentialID))
	cred, err := s.pickCredentialForTest(credID, "")
	if err != nil {
		return mgmtJSON(400, map[string]any{"error": "暂无可用的 Codex Aeon 凭据，请先导入凭据后再从上游同步模型"})
	}
	models, err := s.syncLiveModels(cred, r.HostCallbackID, true)
	if err != nil {
		return mgmtJSON(502, map[string]any{"error": redactSecrets(err.Error(), cred)})
	}
	s.modelSyncMu.Lock()
	syncedAt := s.lastModelSync.UnixMilli()
	s.modelSyncMu.Unlock()
	return mgmtJSON(200, map[string]any{
		"models":    models,
		"count":     len(models),
		"synced_at": syncedAt,
	})
}

func (s *Service) mgmtTestModel(r ManagementRequest) (ManagementResponse, error) {
	var in struct {
		CredentialID string `json:"credential_id"`
		Model        string `json:"model"`
		Effort       string `json:"effort"`
		ServiceTier  string `json:"service_tier"`
		Prompt       string `json:"prompt"`
	}
	_ = json.Unmarshal(r.Body, &in)
	cfg := s.getConfig()
	rawModel := firstNonEmpty(strings.TrimSpace(in.Model), "gpt-6.2-sol")
	model, suffixEffort, suffixTier := ParseModelSpec(rawModel)
	var supported []string
	defEffort := cfg.DefaultEffort
	if mc := findModelConfig(cfg.Models, model); mc != nil {
		supported = mc.EffectiveEfforts()
		if mc.DefaultEffort != "" {
			defEffort = mc.DefaultEffort
		}
	}
	effortIn := firstNonEmpty(strings.TrimSpace(in.Effort), suffixEffort)
	effort := ClampEffort(effortIn, supported, defEffort)
	prompt := firstNonEmpty(strings.TrimSpace(in.Prompt), "Reply with OK and nothing else.")
	tier := suffixTier
	if tier == "" {
		tier = NormalizeServiceTier(in.ServiceTier, cfg.DefaultServiceTier)
	}

	cred, err := s.pickCredentialForTest(in.CredentialID, r.HostCallbackID)
	if err != nil {
		status := http.StatusBadRequest
		if apiErr, ok := err.(*APIError); ok && apiErr.Status >= 400 && apiErr.Status != 401 && apiErr.Status != 403 {
			status = apiErr.Status
		}
		return mgmtJSON(status, map[string]any{"error": err.Error()})
	}

	start := time.Now()
	parsed := ParsedRequest{
		Protocol:         "openai",
		RequestedModel:   model,
		Model:            model,
		UpstreamModel:    ResolveUpstreamModel(model),
		WantsImage:       IsVirtualImageModel(model),
		Effort:           effort,
		ServiceTier:      tier,
		Stream:           false,
		Store:            false,
		InputItems:       []map[string]any{{"text": map[string]any{"text": prompt}}},
		ReasoningSummary: cfg.ReasoningSummary,
		IncludeUsage:     true,
	}
	if parsed.WantsImage {
		parsed.BaseInstructions, parsed.DeveloperInstructions = splitInstructionsWithImage(nil, nil, false, true, "")
	}
	rawResp, execMeta, err := s.ExecuteNonStreamWithMeta(cred, parsed, r.HostCallbackID)
	if err != nil && isAuthExpiredErr(err) {
		if refreshed, changed, rerr := s.ForceRefreshCredential(cred, r.HostCallbackID); rerr == nil && changed {
			s.mu.RLock()
			fn := s.authFiles[cred.ID]
			s.mu.RUnlock()
			_ = s.persistCredential(refreshed, fn)
			cred = refreshed
			rawResp, execMeta, err = s.ExecuteNonStreamWithMeta(cred, parsed, r.HostCallbackID)
		}
	}
	if err != nil {
		s.recordErrorLog(cred, rawModel, execMeta, err)
		return mgmtJSON(502, map[string]any{
			"error":            err.Error(),
			"credential_id":    cred.ID,
			"credential_label": cred.Label,
			"latency_ms":       time.Since(start).Milliseconds(),
		})
	}
	if execMeta.ReroutedTo != "" {
		s.recordErrorLog(cred, rawModel, execMeta, nil)
	}
	// Best-effort refresh of advisory Codex rate-limit windows for quick visibility during test.
	rl, _ := s.ReadAccountRateLimits(cred, r.HostCallbackID)

	var respObj map[string]any
	_ = json.Unmarshal(rawResp, &respObj)
	var reply, reasoning string
	if choices, ok := respObj["choices"].([]any); ok && len(choices) > 0 {
		msg := asMap(asMap(choices[0])["message"])
		reply = asString(msg["content"])
		reasoning = asString(msg["reasoning_content"])
	}
	out := map[string]any{
		"ok":               true,
		"credential_id":    cred.ID,
		"credential_label": cred.Label,
		"model":            firstNonEmpty(asString(respObj["model"]), model),
		"requested_model":  rawModel,
		"service_tier":     firstNonEmpty(asString(respObj["service_tier"]), tier, "default"),
		"effort":           effort,
		"latency_ms":       time.Since(start).Milliseconds(),
		"reply":            reply,
		"reasoning":        reasoning,
		"usage":            respObj["usage"],
	}
	if rl != nil {
		out["rate_limits"] = rl
	}
	if execMeta.ReroutedTo != "" {
		out["rerouted_from"] = execMeta.ReroutedFrom
		out["rerouted_to"] = execMeta.ReroutedTo
		out["rerouted_reason"] = execMeta.ReroutedReason
	}
	return mgmtJSON(200, out)
}
