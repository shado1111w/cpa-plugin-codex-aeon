package aeon

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

// HostCall invokes a CPA host callback method via JSON RPC.
type HostCall func(method string, in any, out any) error

// APIError carries structured error details back across the CPA JSON ABI.
type APIError struct {
	Status           int
	Code             string
	Message          string
	Retryable        bool
	CredentialScoped bool
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

func fail(status int, code, message string) *APIError {
	if code == "" {
		code = "plugin_error"
	}
	return &APIError{Status: status, Code: code, Message: message}
}

// ExecutorRequest mirrors CPA's pluginapi.ExecutorRequest RPC payload.
type ExecutorRequest struct {
	AuthID          string            `json:"AuthID"`
	AuthProvider    string            `json:"AuthProvider"`
	Model           string            `json:"Model"`
	Format          string            `json:"Format"`
	Stream          bool              `json:"Stream"`
	Alt             string            `json:"Alt"`
	Headers         http.Header       `json:"Headers"`
	Query           url.Values        `json:"Query"`
	OriginalRequest []byte            `json:"OriginalRequest"`
	SourceFormat    string            `json:"SourceFormat"`
	Payload         []byte            `json:"Payload"`
	Metadata        map[string]any    `json:"Metadata"`
	StorageJSON     []byte            `json:"StorageJSON"`
	AuthMetadata    map[string]any    `json:"AuthMetadata"`
	AuthAttributes  map[string]string `json:"AuthAttributes"`
	StreamID        string            `json:"stream_id"`
	HostCallbackID  string            `json:"host_callback_id"`
}

// ExecutorResponse mirrors CPA's pluginapi.ExecutorResponse.
type ExecutorResponse struct {
	Payload  []byte         `json:"Payload"`
	Headers  http.Header    `json:"Headers,omitempty"`
	Metadata map[string]any `json:"Metadata,omitempty"`
}

// ManagementRequest mirrors CPA's pluginapi.ManagementRequest RPC payload.
type ManagementRequest struct {
	Method         string      `json:"Method"`
	Path           string      `json:"Path"`
	Headers        http.Header `json:"Headers"`
	Query          url.Values  `json:"Query"`
	Body           []byte      `json:"Body"`
	HostCallbackID string      `json:"host_callback_id"`
}

// ManagementResponse mirrors CPA's pluginapi.ManagementResponse.
type ManagementResponse struct {
	StatusCode int         `json:"StatusCode"`
	Headers    http.Header `json:"Headers,omitempty"`
	Body       []byte      `json:"Body"`
}

// Credential is stored in CPA's auth-dir as a JSON file with type "codex-aeon".
type Credential struct {
	Type            string `json:"type"`
	ID              string `json:"id"`
	Label           string `json:"label"`
	AccessToken     string `json:"access_token"`
	RefreshToken    string `json:"refresh_token,omitempty"`
	SessionToken    string `json:"session_token,omitempty"`
	IDToken         string `json:"id_token,omitempty"`
	AccountID       string `json:"account_id,omitempty"`
	Email           string `json:"email,omitempty"`
	Plan            string `json:"plan,omitempty"`
	UserID          string `json:"user_id,omitempty"`
	ExpiresAt       int64  `json:"expires_at,omitempty"` // Unix ms
	Source          string `json:"source,omitempty"`     // "manual" | "codex-cli" | "magpie-codex" | "cpa-codex"
	SourcePath      string `json:"source_path,omitempty"`
	SourceAuthIndex string `json:"source_auth_index,omitempty"`
	Disabled        bool   `json:"disabled,omitempty"`
	Priority        int    `json:"priority,omitempty"`
	ProxyURL        string `json:"proxy_url,omitempty"`
	Prefix          string `json:"prefix,omitempty"`
	ModelRevision   string `json:"model_revision,omitempty"`

	extraFields map[string]json.RawMessage
}

var knownCredentialKeys = []string{
	"type", "id", "label", "access_token", "refresh_token", "session_token", "id_token",
	"account_id", "email", "plan", "user_id", "expires_at",
	"source", "source_path", "source_auth_index",
	"disabled", "priority", "proxy_url", "prefix", "model_revision",
}

func (c *Credential) UnmarshalJSON(raw []byte) error {
	type alias Credential
	var known alias
	if err := json.Unmarshal(raw, &known); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err == nil {
		for key := range fields {
			for _, k := range knownCredentialKeys {
				if strings.EqualFold(key, k) {
					delete(fields, key)
					break
				}
			}
		}
	}
	*c = Credential(known)
	c.extraFields = fields
	return nil
}

func (c Credential) MarshalJSON() ([]byte, error) {
	type alias Credential
	raw, err := json.Marshal(alias(c))
	if err != nil || len(c.extraFields) == 0 {
		return raw, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	for k, v := range c.extraFields {
		if _, exists := fields[k]; !exists {
			fields[k] = v
		}
	}
	return json.Marshal(fields)
}

// RateLimitWindow describes one Codex account quota window (5h primary or 7d secondary).
type RateLimitWindow struct {
	UsedPercent        float64 `json:"used_percent"`
	ResetAt            int64   `json:"reset_at,omitempty"`
	WindowDurationMins int     `json:"window_duration_mins,omitempty"`
}

// CreditsInfo describes Codex account credits returned by ReadAccountRateLimits.
type CreditsInfo struct {
	HasCredits bool   `json:"has_credits"`
	Unlimited  bool   `json:"unlimited"`
	Balance    string `json:"balance,omitempty"`
}

// AccountRateLimits holds advisory Codex quota windows for UI visibility only.
// Note: aeon_child is not auto-disabled when the 7d Codex window reaches 100%.
type AccountRateLimits struct {
	LimitID              string           `json:"limit_id,omitempty"`
	PlanType             string           `json:"plan_type,omitempty"`
	RateLimitReachedType string           `json:"rate_limit_reached_type,omitempty"`
	Primary              *RateLimitWindow `json:"primary,omitempty"`
	Secondary            *RateLimitWindow `json:"secondary,omitempty"`
	Credits              *CreditsInfo     `json:"credits,omitempty"`
	FetchedAt            int64            `json:"fetched_at"`
	AdvisoryOnly         bool             `json:"advisory_only"`
	Note                 string           `json:"note,omitempty"`
}

// UpstreamErrorLog captures a single redacted upstream error or modelRerouted event for observability.
type UpstreamErrorLog struct {
	Timestamp       int64  `json:"timestamp"`
	CredentialID    string `json:"credential_id,omitempty"`
	CredentialLabel string `json:"credential_label,omitempty"`
	Model           string `json:"model,omitempty"`
	HTTPStatus      int    `json:"http_status"`
	ErrorCode       string `json:"error_code,omitempty"`
	Message         string `json:"message,omitempty"`
	Rerouted        bool   `json:"rerouted"`
	ReroutedFrom    string `json:"rerouted_from,omitempty"`
	ReroutedTo      string `json:"rerouted_to,omitempty"`
	ReroutedReason  string `json:"rerouted_reason,omitempty"`
}

// Config holds minimal persistent settings for the plugin.
type Config struct {
	DataDir               string        `json:"data_dir" yaml:"data_dir"`
	ASBGrpcURL            string        `json:"asb_grpc_url" yaml:"asb_grpc_url"`
	DefaultEffort         string        `json:"default_effort" yaml:"default_effort"`
	DefaultServiceTier    string        `json:"default_service_tier" yaml:"default_service_tier"`
	SchedulingStrategy    string        `json:"scheduling_strategy" yaml:"scheduling_strategy"`
	PinnedCredentialID    string        `json:"pinned_credential_id" yaml:"pinned_credential_id"`
	CooldownSeconds       *int          `json:"cooldown_seconds,omitempty" yaml:"cooldown_seconds,omitempty"`
	MaxInflightPerAccount int           `json:"max_inflight_per_account,omitempty" yaml:"max_inflight_per_account,omitempty"`
	ExposeSpeedModels     *bool         `json:"expose_speed_models,omitempty" yaml:"expose_speed_models,omitempty"`
	DirectUTLS            *bool         `json:"direct_utls,omitempty" yaml:"direct_utls,omitempty"`
	ReasoningSummary      bool          `json:"reasoning_summary" yaml:"reasoning_summary"`
	WarmPool              bool          `json:"warm_pool" yaml:"warm_pool"`
	TimeoutSeconds        int           `json:"timeout_seconds" yaml:"timeout_seconds"`
	Models                []ModelConfig `json:"models" yaml:"models"`
}

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

func (c Config) EffectiveCooldownSeconds() int {
	if c.CooldownSeconds == nil {
		return 60
	}
	if *c.CooldownSeconds < 0 {
		return 0
	}
	if *c.CooldownSeconds > 3600 {
		return 3600
	}
	return *c.CooldownSeconds
}

func (c Config) SpeedModelsEnabled() bool {
	if c.ExposeSpeedModels == nil {
		return true
	}
	return *c.ExposeSpeedModels
}

func (c Config) DirectUTLSEnabled() bool {
	if c.DirectUTLS == nil {
		return true
	}
	return *c.DirectUTLS
}

func DefaultConfig() Config {
	return Config{
		DataDir:               "plugins/codex-aeon-data",
		ASBGrpcURL:            DefaultASBGrpcURL,
		DefaultEffort:         "medium",
		DefaultServiceTier:    "",
		SchedulingStrategy:    StrategyRoundRobin,
		PinnedCredentialID:    "",
		CooldownSeconds:       intPtr(60),
		MaxInflightPerAccount: 0,
		ExposeSpeedModels:     boolPtr(true),
		DirectUTLS:            boolPtr(true),
		ReasoningSummary:      true,
		WarmPool:              true,
		TimeoutSeconds:        300,
		Models:                DefaultModels(),
	}
}

func (c *Config) Normalize() {
	if strings.TrimSpace(c.DataDir) == "" {
		c.DataDir = "plugins/codex-aeon-data"
	}
	if strings.TrimSpace(c.ASBGrpcURL) == "" {
		c.ASBGrpcURL = DefaultASBGrpcURL
	}
	c.DefaultEffort = NormalizeEffort(c.DefaultEffort, "medium")
	c.DefaultServiceTier = NormalizeServiceTier(c.DefaultServiceTier, "")
	c.SchedulingStrategy = NormalizeSchedulingStrategy(c.SchedulingStrategy)
	c.PinnedCredentialID = strings.TrimSpace(c.PinnedCredentialID)
	if c.CooldownSeconds == nil {
		c.CooldownSeconds = intPtr(60)
	} else {
		v := c.EffectiveCooldownSeconds()
		c.CooldownSeconds = intPtr(v)
	}
	if c.MaxInflightPerAccount < 0 {
		c.MaxInflightPerAccount = 0
	} else if c.MaxInflightPerAccount > 1000 {
		c.MaxInflightPerAccount = 1000
	}
	if c.TimeoutSeconds <= 0 || c.TimeoutSeconds > 3600 {
		c.TimeoutSeconds = 300
	}
	// Preserve dynamically discovered models while normalizing defaults and clamping efforts.
	if len(c.Models) == 0 {
		c.Models = DefaultModels()
		return
	}
	defaultsByID := make(map[string]ModelConfig, len(DefaultModels()))
	for _, dm := range DefaultModels() {
		defaultsByID[strings.ToLower(dm.ID)] = dm
	}
	seen := make(map[string]bool, len(c.Models))
	normalized := make([]ModelConfig, 0, len(c.Models))
	for _, m := range c.Models {
		id := strings.TrimSpace(m.ID)
		if id == "" {
			continue
		}
		key := strings.ToLower(id)
		if seen[key] {
			continue
		}
		seen[key] = true
		m.ID = id
		dm, isKnown := defaultsByID[key]
		if m.DisplayName == "" {
			if isKnown {
				m.DisplayName = dm.DisplayName
			} else {
				m.DisplayName = id
			}
		}
		if m.ContextLength <= 0 {
			if isKnown && dm.ContextLength > 0 {
				m.ContextLength = dm.ContextLength
			} else {
				m.ContextLength = 272000
			}
		}
		if m.MaxOutput <= 0 {
			if isKnown && dm.MaxOutput > 0 {
				m.MaxOutput = dm.MaxOutput
			} else {
				m.MaxOutput = 128000
			}
		}
		if len(m.Efforts) == 0 {
			if isKnown && len(dm.Efforts) > 0 {
				m.Efforts = append([]string(nil), dm.Efforts...)
			} else {
				m.Efforts = append([]string(nil), ValidEfforts...)
			}
		}
		highest := m.Efforts[len(m.Efforts)-1]
		if m.MaxEffort == "" {
			m.MaxEffort = highest
		} else {
			m.MaxEffort = ClampEffort(m.MaxEffort, m.Efforts, highest)
		}
		effAllowed := m.EffectiveEfforts()
		fallbackDef := c.DefaultEffort
		if isKnown && dm.DefaultEffort != "" {
			fallbackDef = dm.DefaultEffort
		}
		if m.DefaultEffort != "" {
			m.DefaultEffort = ClampEffort(m.DefaultEffort, effAllowed, fallbackDef)
		} else {
			m.DefaultEffort = ClampEffort(fallbackDef, effAllowed, effAllowed[0])
		}
		if isKnown && dm.ImageOutput {
			m.ImageOutput = true
		}
		normalized = append(normalized, m)
	}
	if len(normalized) == 0 {
		c.Models = DefaultModels()
		return
	}
	c.Models = normalized
}

// mergeDiscoveredModels updates the catalog from upstream DiscoveryService/ListModels
// while preserving each model's user-configured enabled/default_effort/max_effort overrides.
func mergeDiscoveredModels(existing, live []ModelConfig, globalDefaultEffort string) []ModelConfig {
	prevByID := make(map[string]ModelConfig, len(existing))
	for _, m := range existing {
		prevByID[strings.ToLower(strings.TrimSpace(m.ID))] = m
	}
	merged := make([]ModelConfig, 0, len(live))
	for _, lm := range live {
		key := strings.ToLower(strings.TrimSpace(lm.ID))
		if key == "" {
			continue
		}
		if prev, ok := prevByID[key]; ok {
			lm.Enabled = prev.Enabled
			if prev.MaxEffort != "" {
				lm.MaxEffort = ClampEffort(prev.MaxEffort, lm.Efforts, lm.MaxEffort)
			}
			allowed := lm.EffectiveEfforts()
			if prev.DefaultEffort != "" {
				lm.DefaultEffort = ClampEffort(prev.DefaultEffort, allowed, lm.DefaultEffort)
			} else {
				lm.DefaultEffort = ClampEffort(lm.DefaultEffort, allowed, globalDefaultEffort)
			}
		} else {
			lm.Enabled = true
			lm.DefaultEffort = ClampEffort(lm.DefaultEffort, lm.EffectiveEfforts(), globalDefaultEffort)
		}
		merged = append(merged, lm)
	}
	// Preserve virtual image models (e.g. gpt-image-2) across upstream DiscoveryService/ListModels syncs.
	seenMerged := make(map[string]bool, len(merged))
	for _, m := range merged {
		seenMerged[strings.ToLower(strings.TrimSpace(m.ID))] = true
	}
	for _, vm := range VirtualImageModels() {
		key := strings.ToLower(strings.TrimSpace(vm.ID))
		if seenMerged[key] {
			continue
		}
		if prev, ok := prevByID[key]; ok {
			vm.Enabled = prev.Enabled
			if prev.MaxEffort != "" {
				vm.MaxEffort = ClampEffort(prev.MaxEffort, vm.Efforts, vm.MaxEffort)
			}
			allowed := vm.EffectiveEfforts()
			if prev.DefaultEffort != "" {
				vm.DefaultEffort = ClampEffort(prev.DefaultEffort, allowed, vm.DefaultEffort)
			}
		}
		merged = append(merged, vm)
	}
	return merged
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
