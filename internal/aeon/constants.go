package aeon

import (
	"slices"
	"strings"
)

const (
	ProviderID    = "codex-aeon"
	PluginID      = "codex-aeon"
	PluginName    = "Codex Aeon"
	DisplayPrefix = "Codex Aeon · "
	Version       = "0.1.0"

	DefaultASBBaseURL = "https://codex-cloud-backend.chatgpt.com"
	DefaultASBGrpcURL = DefaultASBBaseURL + "/grpc"

	OAuthAuthURL     = "https://auth.openai.com/oauth/authorize"
	OAuthTokenURL    = "https://auth.openai.com/oauth/token"
	OAuthClientID    = "app_EMoamEEZ73f0CkXaXp7hrann"
	OAuthRedirectURI = "http://localhost:1455/auth/callback"
	ChatGPTSessionURL = "https://chatgpt.com/api/auth/session"

	CodexOriginator = "Codex Desktop"
	CodexProductSKU = "codex"
	CodexUserAgent  = "Codex Desktop/26.1201.41126 (Windows; x86_64)"

	RPCListModels           = "/oaiproto.codex_app_server_backend.DiscoveryService/ListModels"
	RPCReadRateLimits       = "/oaiproto.codex_app_server_backend.DiscoveryService/ReadAccountRateLimits"
	RPCPrewarm              = "/oaiproto.codex_app_server_backend.ThreadService/Prewarm"
	RPCResume               = "/oaiproto.codex_app_server_backend.ThreadService/Resume"
	RPCAttach               = "/oaiproto.codex_app_server_backend.ThreadService/Attach"
	RPCAddUserMessage       = "/oaiproto.codex_app_server_backend.ThreadService/AddUserMessage"
	RPCRespondServerRequest = "/oaiproto.codex_app_server_backend.ThreadService/RespondServerRequest"
	RPCInterruptTurn        = "/oaiproto.codex_app_server_backend.ThreadService/InterruptTurn"
)

var ValidEfforts = []string{"low", "medium", "high", "xhigh", "max", "ultra"}

var ValidServiceTiers = []string{"fast", "flex", "ultrafast"}

// ModelConfig describes one model served by Codex Aeon.
type ModelConfig struct {
	ID            string   `json:"id" yaml:"id"`
	DisplayName   string   `json:"display_name" yaml:"display_name"`
	Description   string   `json:"description,omitempty" yaml:"description,omitempty"`
	ContextLength int64    `json:"context_length" yaml:"context_length"`
	MaxOutput     int64    `json:"max_output" yaml:"max_output"`
	Efforts       []string `json:"efforts" yaml:"efforts"`
	DefaultEffort string   `json:"default_effort" yaml:"default_effort"`
	MaxEffort     string   `json:"max_effort,omitempty" yaml:"max_effort,omitempty"`
	Image         bool     `json:"image" yaml:"image"`
	Enabled       bool     `json:"enabled" yaml:"enabled"`
}

// EffectiveEfforts returns the model's supported efforts capped by MaxEffort (if set).
func (m ModelConfig) EffectiveEfforts() []string {
	base := m.Efforts
	if len(base) == 0 {
		base = ValidEfforts
	}
	maxRank := effortRank(m.MaxEffort)
	if maxRank < 0 {
		return slices.Clone(base)
	}
	var out []string
	for _, e := range base {
		if r := effortRank(e); r >= 0 && r <= maxRank {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return []string{base[0]}
	}
	return out
}

func effortRank(effort string) int {
	return slices.Index(ValidEfforts, strings.ToLower(strings.TrimSpace(effort)))
}

func DefaultModels() []ModelConfig {
	allEfforts := []string{"low", "medium", "high", "xhigh", "max", "ultra"}
	fiveEfforts := []string{"low", "medium", "high", "xhigh", "max"}
	return []ModelConfig{
		{ID: "gpt-6.2-sol", DisplayName: "GPT-6.2-Sol", ContextLength: 500000, MaxOutput: 128000, Efforts: slices.Clone(allEfforts), DefaultEffort: "medium", MaxEffort: "ultra", Image: true, Enabled: true},
		{ID: "gpt-6.2-astra", DisplayName: "GPT-6.2-Astra", ContextLength: 272000, MaxOutput: 128000, Efforts: slices.Clone(allEfforts), DefaultEffort: "high", MaxEffort: "ultra", Image: true, Enabled: true},
		{ID: "gpt-6.1-terra", DisplayName: "GPT-6.1 Terra", ContextLength: 272000, MaxOutput: 128000, Efforts: slices.Clone(allEfforts), DefaultEffort: "medium", MaxEffort: "ultra", Image: true, Enabled: true},
		{ID: "gpt-6.1-sol", DisplayName: "GPT-6.1-Sol", ContextLength: 272000, MaxOutput: 128000, Efforts: slices.Clone(allEfforts), DefaultEffort: "medium", MaxEffort: "ultra", Image: true, Enabled: true},
		{ID: "gpt-6-sol", DisplayName: "GPT-6-Sol", ContextLength: 272000, MaxOutput: 128000, Efforts: slices.Clone(allEfforts), DefaultEffort: "medium", MaxEffort: "ultra", Image: true, Enabled: true},
		{ID: "gpt-6-luna", DisplayName: "GPT-6-Luna", ContextLength: 272000, MaxOutput: 128000, Efforts: slices.Clone(fiveEfforts), DefaultEffort: "low", MaxEffort: "max", Image: true, Enabled: true},
		{ID: "gpt-6-astra", DisplayName: "GPT-6-Astra", ContextLength: 272000, MaxOutput: 128000, Efforts: slices.Clone(allEfforts), DefaultEffort: "high", MaxEffort: "ultra", Image: true, Enabled: true},
		{ID: "gpt-5.6-luna", DisplayName: "GPT-5.6-Luna", ContextLength: 272000, MaxOutput: 128000, Efforts: slices.Clone(fiveEfforts), DefaultEffort: "low", MaxEffort: "max", Image: true, Enabled: true},
	}
}

// NormalizeEffort maps any effort string or alias to a valid Codex Aeon effort level.
func NormalizeEffort(raw, fallback string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return fallback
	}
	if slices.Contains(ValidEfforts, v) {
		return v
	}
	switch v {
	case "minimal", "none", "off", "0":
		return "low"
	case "auto":
		return fallback
	case "extra_high", "extra-high", "very_high", "very-high":
		return "xhigh"
	default:
		return fallback
	}
}

// ClampEffort ensures effort is within supported levels, clamping down along the effort ladder
// when a requested level exceeds the model's highest allowed level.
func ClampEffort(effort string, supported []string, fallback string) string {
	if len(supported) == 0 {
		return NormalizeEffort(effort, fallback)
	}
	norm := NormalizeEffort(effort, fallback)
	if slices.Contains(supported, norm) {
		return norm
	}
	targetRank := effortRank(norm)
	if targetRank >= 0 {
		best := ""
		bestRank := -1
		for _, s := range supported {
			if r := effortRank(s); r >= 0 && r <= targetRank && r > bestRank {
				best = s
				bestRank = r
			}
		}
		if best != "" {
			return best
		}
	}
	if slices.Contains(supported, fallback) {
		return fallback
	}
	return supported[0]
}

// NormalizeServiceTier maps tier aliases to Codex Aeon wire values ("fast", "flex", "ultrafast", or "").
func NormalizeServiceTier(raw, fallback string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return fallback
	}
	switch v {
	case "default", "standard", "auto", "none", "off":
		return ""
	case "priority", "fast":
		return "fast"
	case "flex", "ultrafast":
		return v
	default:
		return fallback
	}
}

// ParseModelSpec splits optional provider prefix ("codex-aeon/"), CPA thinking suffix ("(xhigh)"),
// and speed-tier model suffix ("-fast", "-ultrafast", "-ultra-fast", "-flex").
func ParseModelSpec(raw string) (model, suffixEffort, suffixTier string) {
	m := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(m), ProviderID+"/") {
		m = strings.TrimSpace(m[len(ProviderID)+1:])
	}
	if strings.HasPrefix(m, DisplayPrefix) {
		label := strings.TrimSpace(m[len(DisplayPrefix):])
		for _, def := range DefaultModels() {
			if strings.EqualFold(def.DisplayName, label) {
				m = def.ID
				break
			}
		}
	}
	if strings.HasSuffix(m, ")") {
		if idx := strings.LastIndex(m, "("); idx > 0 {
			inner := strings.TrimSpace(m[idx+1 : len(m)-1])
			if mapped := NormalizeEffort(inner, ""); mapped != "" || strings.EqualFold(inner, "auto") {
				suffixEffort = mapped
				m = strings.TrimSpace(m[:idx])
			}
		}
	}
	lower := strings.ToLower(m)
	switch {
	case strings.HasSuffix(lower, "-ultrafast") && len(m) > len("-ultrafast"):
		suffixTier = "ultrafast"
		m = m[:len(m)-len("-ultrafast")]
	case strings.HasSuffix(lower, "-ultra-fast") && len(m) > len("-ultra-fast"):
		suffixTier = "ultrafast"
		m = m[:len(m)-len("-ultra-fast")]
	case strings.HasSuffix(lower, "-fast") && len(m) > len("-fast"):
		suffixTier = "fast"
		m = m[:len(m)-len("-fast")]
	case strings.HasSuffix(lower, "-flex") && len(m) > len("-flex"):
		suffixTier = "flex"
		m = m[:len(m)-len("-flex")]
	}
	if m == "" {
		return "gpt-6.2-sol", suffixEffort, suffixTier
	}
	return m, suffixEffort, suffixTier
}

// ParseModelAndEffortSuffix splits CPA-style model suffixes like "gpt-6.2-sol(xhigh)"
// and strips optional "codex-aeon/" prefix.
func ParseModelAndEffortSuffix(raw string) (model string, suffixEffort string) {
	m, eff, _ := ParseModelSpec(raw)
	return m, eff
}
