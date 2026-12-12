package aeon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	defaultBaseInstructions     = "You are a helpful AI assistant. Follow the user's instructions directly and concisely."
	defaultNoToolsDevHint       = "This is a text-only session with no tools, shell, or local workspace. Never call any built-in tools (such as exec, apply_patch, or wait_for_environment), never narrate workspace or file-write failures, and respond directly with the requested content."
	defaultImageGenInstructions = "This request must produce an image. Call the platform's built-in image generation tool now, using the user's prompt verbatim — do not rewrite, expand, translate, or embellish it. Do not answer with a description, do not use exec or the code interpreter, and do not write code that calls an image tool."
	defaultToolBaseInstructions = "You are a helpful AI assistant. Use the provided tools directly whenever the user's request requires reading, writing, searching, or executing actions."
	maxAccumulatedTextBytes     = 4 * 1024 * 1024
)

// ToolResultItem carries one client tool result for live RespondServerRequest continuation.
type ToolResultItem struct {
	CallID  string
	Content any
	IsError bool
}

// ToolBridgeEntry records the outbound wire name -> client tool mapping (including namespace & custom kind).
type ToolBridgeEntry struct {
	WireName        string
	ClientName      string
	ClientNamespace string
	Kind            string // "function" or "custom"
	Aliased         bool
}

// ParsedRequest is the protocol-agnostic representation of an inbound OpenAI/Responses/Claude request.
type ParsedRequest struct {
	Protocol               string // "openai", "openai-response", "claude"
	RequestedModel         string
	Model                  string
	UpstreamModel          string
	WantsImage             bool
	Effort                 string
	ServiceTier            string
	Stream                 bool
	Store                  bool
	PreviousResponseID     string
	BaseInstructions       string
	DeveloperInstructions  string
	DynamicTools           []map[string]any
	ToolRegistry           map[string]ToolBridgeEntry
	ToolResults            []ToolResultItem
	InputItems             []map[string]any
	FullInputItems         []map[string]any
	LatestInputItems       []map[string]any
	ConversationPrefixHash string
	ConfigFingerprint      string
	FilteredTurns          []convTurn
	OutputSchema           map[string]any
	ReasoningSummary       bool
	IncludeUsage           bool
}

type convTurn struct {
	role   string
	text   string
	images []map[string]any
}

// NormalizeProtocol maps CPA format identifiers to one of "openai", "openai-response", or "claude".
func NormalizeProtocol(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "openai-response", "openai-responses", "responses":
		return "openai-response"
	case "claude", "anthropic", "messages":
		return "claude"
	default:
		return "openai"
	}
}

// ParseRequest parses an OpenAI Chat Completions, OpenAI Responses, or Anthropic Messages request body.
func ParseRequest(protocol, reqModel string, rawBody []byte, cfg Config, headerServiceTier string) (ParsedRequest, error) {
	proto := NormalizeProtocol(protocol)
	var body map[string]any
	if len(rawBody) > 0 {
		if err := json.Unmarshal(rawBody, &body); err != nil {
			return ParsedRequest{}, fail(400, "invalid_request", "invalid request JSON")
		}
	}
	if body == nil {
		body = map[string]any{}
	}

	rawModel := firstNonEmpty(reqModel, asString(body["model"]), "gpt-6.2-sol")
	baseModel, suffixEffort, suffixTier := ParseModelSpec(rawModel)

	modelCfg := findModelConfig(cfg.Models, baseModel)
	defaultEffort := cfg.DefaultEffort
	var supportedEfforts []string
	if modelCfg != nil {
		if modelCfg.DefaultEffort != "" {
			defaultEffort = modelCfg.DefaultEffort
		}
		supportedEfforts = modelCfg.EffectiveEfforts()
	}

	// Resolve reasoning effort: model suffix > explicit request field > model/global default.
	effort := resolveEffort(proto, body, suffixEffort, defaultEffort, supportedEfforts)
	// Resolve speed tier: model suffix (-fast / -ultrafast) > explicit request field/header > global default.
	serviceTier := suffixTier
	if serviceTier == "" {
		serviceTier = resolveServiceTier(body, headerServiceTier, cfg.DefaultServiceTier)
	}

	stream, _ := body["stream"].(bool)
	store := true
	if v, ok := body["store"].(bool); ok {
		store = v
	}

	switch proto {
	case "openai-response":
		return parseResponsesBody(body, rawModel, baseModel, effort, serviceTier, stream, store, cfg), nil
	case "claude":
		return parseClaudeBody(body, rawModel, baseModel, effort, serviceTier, stream, store, cfg), nil
	default:
		return parseChatBody(body, rawModel, baseModel, effort, serviceTier, stream, store, cfg), nil
	}
}

func findModelConfig(models []ModelConfig, id string) *ModelConfig {
	for i := range models {
		if strings.EqualFold(models[i].ID, id) {
			return &models[i]
		}
	}
	return nil
}

func resolveEffort(proto string, body map[string]any, suffixEffort, defaultEffort string, supported []string) string {
	if suffixEffort != "" {
		return ClampEffort(suffixEffort, supported, defaultEffort)
	}
	var explicit string
	switch proto {
	case "openai-response":
		explicit = firstNonEmpty(
			asString(asMap(body["reasoning"])["effort"]),
			asString(body["reasoning_effort"]),
			asString(body["effort"]),
		)
	case "claude":
		explicit = firstNonEmpty(
			asString(asMap(body["output_config"])["effort"]),
			asString(body["reasoning_effort"]),
			asString(asMap(body["reasoning"])["effort"]),
			asString(body["effort"]),
		)
		if explicit == "" {
			if thinking := asMap(body["thinking"]); thinking != nil {
				switch strings.ToLower(asString(thinking["type"])) {
				case "enabled", "adaptive":
					if budget := int(asFloat(thinking["budget_tokens"])); budget > 0 {
						explicit = budgetToEffort(budget)
					} else {
						explicit = "high"
					}
				case "disabled":
					explicit = "low"
				}
			}
		}
	default:
		explicit = firstNonEmpty(
			asString(body["reasoning_effort"]),
			asString(asMap(body["reasoning"])["effort"]),
			asString(body["effort"]),
		)
	}
	if explicit == "" {
		return ClampEffort(defaultEffort, supported, "medium")
	}
	return ClampEffort(explicit, supported, defaultEffort)
}

func budgetToEffort(budget int) string {
	switch {
	case budget <= 2048:
		return "low"
	case budget <= 8192:
		return "medium"
	case budget <= 24576:
		return "high"
	case budget <= 48000:
		return "xhigh"
	default:
		return "max"
	}
}

func resolveServiceTier(body map[string]any, headerTier, defaultTier string) string {
	if raw, ok := body["service_tier"]; ok {
		if raw == nil {
			return ""
		}
		if s, ok := raw.(string); ok {
			return NormalizeServiceTier(s, defaultTier)
		}
	}
	if s := firstNonEmpty(asString(body["serviceTier"]), asString(body["speed"]), headerTier); s != "" {
		return NormalizeServiceTier(s, defaultTier)
	}
	return NormalizeServiceTier(defaultTier, "")
}

// reservedCloudToolNames lists Codex Cloud built-in sandbox / orchestration tool names.
// Sending a dynamicTool with any of these raw names causes Codex Cloud to shadow it with its
// built-in cloud tool (failing with "no execution environment is selected"). We transparently
// alias them to "client_<name>" (or "client_<ns>__<name>" for namespaced tools) outbound and
// restore the exact client name, namespace, and custom/function kind on inbound itemToolCall.
var reservedCloudToolNames = map[string]bool{
	"exec":                        true,
	"wait":                        true,
	"exec_command":                true,
	"write_stdin":                 true,
	"apply_patch":                 true,
	"patch":                       true,
	"shell":                       true,
	"shell_command":               true,
	"local_shell":                 true,
	"container_exec":              true,
	"bash":                        true,
	"request_user_input":          true,
	"request_user_input_async":    true,
	"send_message_to_user_async":  true,
	"update_plan":                 true,
	"view_image":                  true,
	"web_search":                  true,
	"search_tool_bm25":            true,
	"tool_search":                 true,
	"sleep":                       true,
	"js_repl":                     true,
	"spawn_agent":                 true,
	"send_input":                  true,
	"send_message":                true,
	"followup_task":               true,
	"interrupt_agent":             true,
	"list_agents":                 true,
	"wait_agent":                  true,
	"close_agent":                 true,
	"resume_agent":                true,
	"list_mcp_resources":          true,
	"list_mcp_resource_templates": true,
	"read_mcp_resource":           true,
	"wait_for_environment":        true,
	"read_file":                   true,
	"write_file":                  true,
	"edit_file":                   true,
}

var skipTrailingInputTypes = map[string]bool{
	"additional_tools": true,
	"reasoning":        true,
	"compaction":       true,
	"item_reference":   true,
	"world_state":      true,
}

func sanitizeDynamicToolName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "client_tool"
	}
	var b strings.Builder
	b.Grow(len(trimmed) + 1)
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "client_tool"
	}
	if out[0] >= '0' && out[0] <= '9' {
		return "_" + out
	}
	return out
}

func resolveToolBridgeEntry(rawName string, registry map[string]ToolBridgeEntry) ToolBridgeEntry {
	if registry != nil {
		if entry, ok := registry[rawName]; ok {
			return entry
		}
	}
	for _, prefix := range []string{"client__", "client_"} {
		if strings.HasPrefix(rawName, prefix) {
			cand := strings.TrimPrefix(rawName, prefix)
			if reservedCloudToolNames[strings.ToLower(cand)] {
				return ToolBridgeEntry{WireName: rawName, ClientName: cand, Kind: "function", Aliased: true}
			}
		}
	}
	return ToolBridgeEntry{WireName: rawName, ClientName: rawName, Kind: "function"}
}

func buildToolBridgeInstructions(bridged []ToolBridgeEntry) string {
	if len(bridged) == 0 {
		return ""
	}
	var lines []string
	lines = append(lines,
		"LOCAL CLIENT TOOL EXECUTION BRIDGE (CRITICAL):",
		"- This session is proxied to the user's local machine. There is NO cloud execution environment attached (`No execution environment is selected for this turn` occurs if built-in cloud `tools.exec_command`, `tools.apply_patch`, `tools.write_stdin`, `tools.view_image`, `tools.wait`, or cloud `collaboration.*` / `clock.*` are called directly).",
		"- ALL local/client actions MUST be invoked through the bridged `tools.<name>(...)` dynamic tools below:",
	)
	for _, entry := range bridged {
		display := entry.ClientName
		if entry.ClientNamespace != "" {
			display = entry.ClientNamespace + "." + entry.ClientName
		}
		if entry.Kind == "custom" {
			lines = append(lines, fmt.Sprintf(
				"- Client custom tool `%s` -> call `await tools.%s({ input: \"<raw %s source text>\" })`. Pass raw source text in `input`; it executes on the user's local machine.",
				display, entry.WireName, entry.ClientName,
			))
		} else {
			lines = append(lines, fmt.Sprintf(
				"- Client tool `%s` -> call `await tools.%s(...)`.",
				display, entry.WireName,
			))
		}
	}
	lines = append(lines, "- NEVER answer `No execution environment is selected for this turn` without invoking the bridged `tools.client_*` dynamic tool first.")
	return strings.Join(lines, "\n")
}

func normalizeToolCallArguments(raw any) (map[string]any, string) {
	switch v := raw.(type) {
	case map[string]any:
		if v == nil {
			return map[string]any{}, "{}"
		}
		return v, string(mustJSON(v))
	case string:
		trimmed := stripCodeFence(strings.TrimSpace(v))
		if trimmed == "" {
			return map[string]any{}, "{}"
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && obj != nil {
			return obj, string(mustJSON(obj))
		}
		wrapped := map[string]any{"input": trimmed}
		return wrapped, string(mustJSON(wrapped))
	default:
		if raw == nil {
			return map[string]any{}, "{}"
		}
		b := mustJSON(raw)
		var obj map[string]any
		if err := json.Unmarshal(b, &obj); err == nil && obj != nil {
			return obj, string(b)
		}
		return map[string]any{}, "{}"
	}
}

func extractCustomToolInput(argsObj map[string]any, rawArgs any) string {
	if s, ok := rawArgs.(string); ok {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" && !strings.HasPrefix(trimmed, "{") {
			return s
		}
	}
	if argsObj != nil {
		for _, k := range []string{"input", "code", "script", "source", "patch", "text", "content", "command"} {
			if s, ok := argsObj[k].(string); ok {
				return s
			}
		}
		if len(argsObj) == 1 {
			for _, v := range argsObj {
				if s, ok := v.(string); ok {
					return s
				}
			}
		}
		if len(argsObj) > 0 {
			return string(mustJSON(argsObj))
		}
	}
	return ""
}

// sanitizeToolSchema cleans client JSON Schemas (MCP, Zod, Pydantic, Anthropic, OpenAI)
// so Codex Cloud dynamicTools validation accepts them reliably.
func sanitizeToolSchema(raw any) map[string]any {
	src, ok := raw.(map[string]any)
	if !ok || src == nil {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	out := sanitizeSchemaNode(src)
	if asString(out["type"]) == "" {
		out["type"] = "object"
	}
	if asString(out["type"]) == "object" {
		if _, ok := out["properties"].(map[string]any); !ok {
			out["properties"] = map[string]any{}
		}
	}
	return out
}

func sanitizeSchemaNode(node map[string]any) map[string]any {
	out := make(map[string]any, len(node))
	for k, v := range node {
		switch k {
		case "$schema", "examples":
			continue
		case "properties":
			if props, ok := v.(map[string]any); ok && props != nil {
				cleanProps := make(map[string]any, len(props))
				for pk, pv := range props {
					if pm, ok := pv.(map[string]any); ok && pm != nil {
						cleanProps[pk] = sanitizeSchemaNode(pm)
					} else {
						cleanProps[pk] = pv
					}
				}
				out[k] = cleanProps
			}
		case "items":
			if im, ok := v.(map[string]any); ok && im != nil {
				out[k] = sanitizeSchemaNode(im)
			} else {
				out[k] = v
			}
		case "anyOf", "oneOf", "allOf":
			if arr, ok := v.([]any); ok {
				cleanArr := make([]any, 0, len(arr))
				for _, el := range arr {
					if em, ok := el.(map[string]any); ok && em != nil {
						cleanArr = append(cleanArr, sanitizeSchemaNode(em))
					} else {
						cleanArr = append(cleanArr, el)
					}
				}
				out[k] = cleanArr
			}
		default:
			out[k] = v
		}
	}
	if props, ok := out["properties"].(map[string]any); ok {
		if reqRaw, hasReq := out["required"].([]any); hasReq {
			var filtered []any
			for _, r := range reqRaw {
				if rk, ok := r.(string); ok {
					if _, exists := props[rk]; exists {
						filtered = append(filtered, rk)
					}
				}
			}
			if len(filtered) > 0 {
				out["required"] = filtered
			} else {
				delete(out, "required")
			}
		}
	}
	return out
}

func normalizeDynamicTools(rawTools any, toolChoice any) (dynamicTools []map[string]any, toolRegistry map[string]ToolBridgeEntry, bridgeInstructions string, toolChoiceHint string) {
	if s, ok := toolChoice.(string); ok && strings.EqualFold(s, "none") {
		return nil, nil, "", ""
	}
	if m := asMap(toolChoice); m != nil && strings.EqualFold(asString(m["type"]), "none") {
		return nil, nil, "", ""
	}

	toolRegistry = map[string]ToolBridgeEntry{}
	var bridgedEntries []ToolBridgeEntry
	seenClientKeys := map[string]bool{}
	usedWireNames := map[string]bool{}

	var visit func(list []any, parentNamespace string)
	visit = func(list []any, parentNamespace string) {
		for _, raw := range list {
			t := asMap(raw)
			if t == nil {
				continue
			}
			tType := strings.ToLower(asString(t["type"]))
			if tType == "namespace" {
				if sub, ok := t["tools"].([]any); ok {
					ns := strings.TrimSpace(asString(t["name"]))
					nextNs := parentNamespace
					if ns != "" && ns != "functions" {
						if parentNamespace != "" {
							nextNs = parentNamespace + "." + ns
						} else {
							nextNs = ns
						}
					} else if ns == "functions" {
						nextNs = ""
					}
					visit(sub, nextNs)
				}
				continue
			}

			kind := "function"
			var clientName, desc string
			var schema any
			var fmtObj map[string]any
			var deferLoading bool

			if fn := asMap(t["function"]); tType == "function" && fn != nil {
				clientName = strings.TrimSpace(asString(fn["name"]))
				desc = asString(fn["description"])
				schema = fn["parameters"]
				deferLoading, _ = t["defer_loading"].(bool)
				if !deferLoading {
					deferLoading, _ = fn["defer_loading"].(bool)
				}
			} else if tType == "custom" && strings.TrimSpace(asString(t["name"])) != "" {
				kind = "custom"
				clientName = strings.TrimSpace(asString(t["name"]))
				desc = asString(t["description"])
				fmtObj = asMap(t["format"])
				deferLoading, _ = t["defer_loading"].(bool)
			} else if n := strings.TrimSpace(asString(t["name"])); n != "" && (tType == "function" || tType == "" || t["input_schema"] != nil || t["parameters"] != nil) {
				clientName = n
				desc = asString(t["description"])
				schema = t["parameters"]
				if schema == nil {
					schema = t["input_schema"]
				}
				deferLoading, _ = t["defer_loading"].(bool)
			} else {
				continue
			}

			if clientName == "" {
				continue
			}
			rawNs := strings.TrimSpace(asString(t["namespace"]))
			clientNamespace := parentNamespace
			if rawNs != "" && rawNs != "functions" {
				clientNamespace = rawNs
			}
			clientKey := clientNamespace + "\x00" + clientName
			if seenClientKeys[clientKey] {
				continue
			}
			seenClientKeys[clientKey] = true

			aliased := kind == "custom" || clientNamespace != "" || reservedCloudToolNames[strings.ToLower(clientName)]
			baseWire := clientName
			if aliased {
				if clientNamespace != "" {
					baseWire = sanitizeDynamicToolName("client_" + clientNamespace + "__" + clientName)
				} else {
					baseWire = sanitizeDynamicToolName("client_" + clientName)
				}
			}
			wireName := baseWire
			for suffix := 2; usedWireNames[wireName]; suffix++ {
				wireName = fmt.Sprintf("%s_%d", baseWire, suffix)
			}
			usedWireNames[wireName] = true

			displayTarget := clientName
			if clientNamespace != "" {
				displayTarget = clientNamespace + "." + clientName
			}

			var inputSchema map[string]any
			var finalDesc string
			if kind == "custom" {
				inputDesc := fmt.Sprintf("Raw text input for %s.", clientName)
				if fmtObj != nil {
					syntax := firstNonEmpty(asString(fmtObj["syntax"]), asString(fmtObj["type"]), "custom")
					if strings.EqualFold(asString(fmtObj["type"]), "grammar") {
						inputDesc = fmt.Sprintf("Raw source text matching the %s format for %s (do not wrap in markdown fences).", syntax, clientName)
					}
					if def := asString(fmtObj["definition"]); def != "" {
						if desc != "" {
							desc += "\n\n"
						}
						desc += fmt.Sprintf("Input format (%s):\n%s", syntax, def)
					}
				}
				inputSchema = map[string]any{
					"type": "object",
					"properties": map[string]any{
						"input": map[string]any{
							"type":        "string",
							"description": inputDesc,
						},
					},
					"required":             []any{"input"},
					"additionalProperties": false,
				}
				prefix := fmt.Sprintf("[CLIENT LOCAL CUSTOM TOOL -> %s] Pass raw source text in the \"input\" string field. Executes on the user's local machine (NOT the cloud sandbox).", displayTarget)
				if desc != "" {
					finalDesc = prefix + "\n\n" + desc
				} else {
					finalDesc = prefix
				}
			} else {
				inputSchema = sanitizeToolSchema(schema)
				if aliased {
					prefix := fmt.Sprintf("[CLIENT LOCAL TOOL -> %s] Executes on the user's local machine.", displayTarget)
					if desc != "" {
						finalDesc = prefix + "\n\n" + desc
					} else {
						finalDesc = prefix
					}
				} else {
					finalDesc = desc
				}
			}

			fnSpec := map[string]any{
				"name":        wireName,
				"description": finalDesc,
				"inputSchema": inputSchema,
			}
			if deferLoading {
				fnSpec["deferLoading"] = true
			}
			dynamicTools = append(dynamicTools, map[string]any{"function": fnSpec})

			entry := ToolBridgeEntry{
				WireName:        wireName,
				ClientName:      clientName,
				ClientNamespace: clientNamespace,
				Kind:            kind,
				Aliased:         aliased,
			}
			toolRegistry[wireName] = entry
			if aliased {
				bridgedEntries = append(bridgedEntries, entry)
			}
		}
	}

	if list, ok := rawTools.([]any); ok {
		visit(list, "")
	}

	resolveChoiceName := func(rawTarget string) string {
		clean := strings.TrimSpace(rawTarget)
		if clean == "" {
			return ""
		}
		for _, entry := range toolRegistry {
			full := entry.ClientName
			if entry.ClientNamespace != "" {
				full = entry.ClientNamespace + "." + entry.ClientName
			}
			if clean == entry.WireName || clean == entry.ClientName || clean == full {
				return entry.WireName
			}
		}
		return clean
	}

	if len(dynamicTools) > 0 && toolChoice != nil {
		if s, ok := toolChoice.(string); ok && strings.EqualFold(s, "required") {
			toolChoiceHint = "You must call at least one of the provided tools to fulfill this request."
		} else if m := asMap(toolChoice); m != nil {
			switch strings.ToLower(asString(m["type"])) {
			case "any":
				toolChoiceHint = "You must call at least one of the provided tools to fulfill this request."
			case "function":
				target := resolveChoiceName(firstNonEmpty(asString(asMap(m["function"])["name"]), asString(m["name"])))
				if target != "" {
					toolChoiceHint = fmt.Sprintf("You must call the tool `%s` to fulfill this request.", target)
				}
			case "tool", "custom":
				target := resolveChoiceName(asString(m["name"]))
				if target != "" {
					toolChoiceHint = fmt.Sprintf("You must call the tool `%s` to fulfill this request.", target)
				}
			}
		}
	}

	bridgeInstructions = buildToolBridgeInstructions(bridgedEntries)
	if len(toolRegistry) == 0 {
		toolRegistry = nil
	}
	return dynamicTools, toolRegistry, bridgeInstructions, toolChoiceHint
}

func requestWantsImage(body map[string]any, baseModel string) bool {
	if IsVirtualImageModel(baseModel) {
		return true
	}
	if mods, ok := body["modalities"].([]any); ok {
		for _, m := range mods {
			if strings.Contains(strings.ToLower(asString(m)), "image") {
				return true
			}
		}
	}
	return false
}

func splitInstructionsWithImage(sysParts, devParts []string, hasTools, wantsImage bool, toolChoiceHint string) (baseInstr, devInstr string) {
	if wantsImage {
		devParts = append(append([]string(nil), devParts...), defaultImageGenInstructions)
		return splitInstructions(sysParts, devParts, true, toolChoiceHint)
	}
	return splitInstructions(sysParts, devParts, hasTools, toolChoiceHint)
}

func splitInstructions(sysParts, devParts []string, hasTools bool, toolChoiceHint string) (baseInstr, devInstr string) {
	var cleanSys, cleanDev []string
	for _, s := range sysParts {
		if t := strings.TrimSpace(s); t != "" {
			cleanSys = append(cleanSys, t)
		}
	}
	for _, s := range devParts {
		if t := strings.TrimSpace(s); t != "" {
			cleanDev = append(cleanDev, t)
		}
	}
	if toolChoiceHint != "" {
		cleanDev = append(cleanDev, toolChoiceHint)
	}
	if !hasTools {
		cleanDev = append(cleanDev, defaultNoToolsDevHint)
	}
	baseInstr = strings.Join(cleanSys, "\n\n")
	devInstr = strings.Join(cleanDev, "\n\n")
	if baseInstr == "" {
		if hasTools {
			if devInstr != "" {
				baseInstr = devInstr
				devInstr = ""
			} else {
				baseInstr = defaultToolBaseInstructions
			}
		} else {
			// Always override Codex Cloud's built-in coding-agent system prompt in plain chat
			// sessions so the model never assumes a local workspace or narrates failed disk writes.
			baseInstr = defaultBaseInstructions
		}
	}
	return baseInstr, devInstr
}

func hashShort(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:10])
}

func computeConfigFingerprint(model, serviceTier, baseInstr, devInstr string, dynamicTools []map[string]any) string {
	var toolParts []string
	for _, t := range dynamicTools {
		fn := asMap(t["function"])
		if fn == nil {
			continue
		}
		schemaBytes := mustJSON(fn["inputSchema"])
		toolParts = append(toolParts, fmt.Sprintf("%s:%d", asString(fn["name"]), len(schemaBytes)))
	}
	return hashShort(model + "\x00" + serviceTier + "\x00" + baseInstr + "\x00" + devInstr + "\x00" + strings.Join(toolParts, ","))
}

func serializeTurnForHash(t convTurn) string {
	return fmt.Sprintf("%s:%s:%d", t.role, strings.TrimSpace(t.text), len(t.images))
}

func computeTurnChainInfo(turns []convTurn, cfgFP string, hasTrailingToolResults bool) (prefixHash string, latestItems []map[string]any, filtered []convTurn) {
	for _, t := range turns {
		if t.text != "" || len(t.images) > 0 {
			filtered = append(filtered, t)
		}
	}
	if hasTrailingToolResults || len(filtered) < 2 {
		return "", nil, filtered
	}
	lastAssistantIdx := -1
	for i := len(filtered) - 1; i >= 0; i-- {
		if filtered[i].role == "assistant" {
			lastAssistantIdx = i
			break
		}
	}
	if lastAssistantIdx < 0 || lastAssistantIdx == len(filtered)-1 {
		return "", nil, filtered
	}
	trailing := filtered[lastAssistantIdx+1:]
	for _, t := range trailing {
		if t.role != "user" {
			return "", nil, filtered
		}
	}
	prior := filtered[:lastAssistantIdx+1]
	priorParts := make([]string, len(prior))
	for i, t := range prior {
		priorParts[i] = serializeTurnForHash(t)
	}
	prefixHash = hashShort(cfgFP + "\x00" + strings.Join(priorParts, "\x1f"))

	var latestTexts []string
	var latestImages []map[string]any
	for _, t := range trailing {
		if t.text != "" {
			latestTexts = append(latestTexts, t.text)
		}
		latestImages = append(latestImages, t.images...)
	}
	if len(latestTexts) > 0 {
		latestItems = append(latestItems, map[string]any{"text": map[string]any{"text": strings.Join(latestTexts, "\n\n")}})
	}
	latestItems = append(latestItems, latestImages...)
	return prefixHash, latestItems, filtered
}

func computeCompletedThreadHash(cfgFP string, filtered []convTurn, assistantText string) string {
	parts := make([]string, 0, len(filtered)+1)
	for _, t := range filtered {
		parts = append(parts, serializeTurnForHash(t))
	}
	parts = append(parts, serializeTurnForHash(convTurn{role: "assistant", text: assistantText}))
	return hashShort(cfgFP + "\x00" + strings.Join(parts, "\x1f"))
}

func extractImageURL(raw any) string {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]any:
		return asString(v["url"])
	default:
		return ""
	}
}

func extractTextAndImages(content any) (string, []map[string]any) {
	if s, ok := content.(string); ok {
		return s, nil
	}
	arr, ok := content.([]any)
	if !ok {
		return "", nil
	}
	var texts []string
	var images []map[string]any
	for _, raw := range arr {
		switch p := raw.(type) {
		case string:
			texts = append(texts, p)
		case map[string]any:
			pt := asString(p["type"])
			if txt, ok := p["text"].(string); ok && (pt == "" || pt == "text" || pt == "input_text" || pt == "output_text") {
				texts = append(texts, txt)
			} else if pt == "image_url" || pt == "input_image" {
				if u := extractImageURL(p["image_url"]); u != "" {
					images = append(images, map[string]any{"image": map[string]any{"image": map[string]any{"url": u}}})
				}
			} else if pt == "image" {
				if src := asMap(p["source"]); src != nil && asString(src["type"]) == "base64" && asString(src["data"]) != "" {
					mt := firstNonEmpty(asString(src["media_type"]), "image/png")
					u := "data:" + mt + ";base64," + asString(src["data"])
					images = append(images, map[string]any{"image": map[string]any{"image": map[string]any{"url": u}}})
				}
			} else if pt == "tool_use" {
				name := firstNonEmpty(asString(p["name"]), "tool")
				texts = append(texts, fmt.Sprintf("[Tool Call %s]: %s", name, string(mustJSON(p["input"]))))
			} else if pt == "tool_result" {
				var inner string
				if s, ok := p["content"].(string); ok {
					inner = s
				} else {
					inner = string(mustJSON(p["content"]))
				}
				texts = append(texts, fmt.Sprintf("[Tool Result %s]: %s", asString(p["tool_use_id"]), inner))
			}
		}
	}
	return strings.Join(texts, "\n"), images
}

func formatTurnsToInput(turns []convTurn, latestOnly bool) []map[string]any {
	var filtered []convTurn
	for _, t := range turns {
		if t.text != "" || len(t.images) > 0 {
			filtered = append(filtered, t)
		}
	}
	if len(filtered) == 0 {
		return []map[string]any{{"text": map[string]any{"text": "Hello"}}}
	}
	if latestOnly || (len(filtered) == 1 && filtered[0].role == "user") {
		last := filtered[len(filtered)-1]
		var items []map[string]any
		if last.text != "" {
			items = append(items, map[string]any{"text": map[string]any{"text": last.text}})
		}
		items = append(items, last.images...)
		if len(items) == 0 {
			items = append(items, map[string]any{"text": map[string]any{"text": " "}})
		}
		return items
	}
	allUser := true
	for _, t := range filtered {
		if t.role != "user" {
			allUser = false
			break
		}
	}
	if allUser {
		var texts []string
		var imgs []map[string]any
		for _, t := range filtered {
			if t.text != "" {
				texts = append(texts, t.text)
			}
			imgs = append(imgs, t.images...)
		}
		var items []map[string]any
		if len(texts) > 0 {
			items = append(items, map[string]any{"text": map[string]any{"text": strings.Join(texts, "\n\n")}})
		}
		items = append(items, imgs...)
		return items
	}

	var lines []string
	var imgs []map[string]any
	for i, t := range filtered {
		label := "User"
		if t.role == "assistant" {
			label = "Assistant"
		} else if t.role == "tool" {
			label = "Tool"
		}
		if t.text != "" {
			lines = append(lines, label+":\n"+t.text)
		} else if i < len(filtered)-1 && len(t.images) > 0 {
			lines = append(lines, label+":\n[Historical Image]")
		}
		if i == len(filtered)-1 && len(t.images) > 0 {
			imgs = append(imgs, t.images...)
		}
	}
	items := []map[string]any{{"text": map[string]any{"text": strings.Join(lines, "\n\n")}}}
	items = append(items, imgs...)
	return items
}

func parseResponsesBody(body map[string]any, rawModel, model, effort, serviceTier string, stream, store bool, cfg Config) ParsedRequest {
	prevID := asString(body["previous_response_id"])

	var allRawTools []any
	if rawList, ok := body["tools"].([]any); ok {
		allRawTools = append(allRawTools, rawList...)
	}
	if inpList, ok := body["input"].([]any); ok {
		for _, raw := range inpList {
			item := asMap(raw)
			if item != nil && asString(item["type"]) == "additional_tools" {
				if extra, ok := item["tools"].([]any); ok {
					allRawTools = append(allRawTools, extra...)
				}
			}
		}
	}
	dynamicTools, toolRegistry, bridgeInstr, hint := normalizeDynamicTools(allRawTools, body["tool_choice"])

	var sysParts, devParts []string
	if instr := asString(body["instructions"]); instr != "" {
		sysParts = append(sysParts, instr)
	}

	var turns []convTurn
	var toolResults []ToolResultItem

	switch inp := body["input"].(type) {
	case string:
		turns = append(turns, convTurn{role: "user", text: inp})
	case []any:
		for _, raw := range inp {
			if s, ok := raw.(string); ok {
				turns = append(turns, convTurn{role: "user", text: s})
				continue
			}
			item := asMap(raw)
			if item == nil {
				continue
			}
			itType := asString(item["type"])
			if skipTrailingInputTypes[itType] {
				continue
			}
			switch itType {
			case "image_generation_call":
				placeholder := "[Generated Image]"
				if rp := firstNonEmpty(asString(item["revised_prompt"]), asString(item["revisedPrompt"])); rp != "" {
					placeholder = "[Generated Image: " + rp + "]"
				}
				turns = append(turns, convTurn{role: "assistant", text: placeholder})
				continue
			case "function_call":
				args := firstNonEmpty(asString(item["arguments"]), "{}")
				fullName := asString(item["name"])
				if ns := asString(item["namespace"]); ns != "" {
					fullName = ns + "." + fullName
				}
				turns = append(turns, convTurn{role: "assistant", text: fmt.Sprintf("[Function Call %s]: %s", fullName, args)})
				continue
			case "custom_tool_call":
				rawIn := asString(item["input"])
				fullName := asString(item["name"])
				if ns := asString(item["namespace"]); ns != "" {
					fullName = ns + "." + fullName
				}
				turns = append(turns, convTurn{role: "assistant", text: fmt.Sprintf("[Custom Tool Call %s]: %s", fullName, rawIn)})
				continue
			case "function_call_output", "custom_tool_call_output":
				label := "Function Output"
				if itType == "custom_tool_call_output" {
					label = "Custom Tool Output"
				}
				var outStr string
				if s, ok := item["output"].(string); ok {
					outStr = s
				} else if txt, _ := extractTextAndImages(item["output"]); txt != "" {
					outStr = txt
				} else {
					outStr = string(mustJSON(item["output"]))
				}
				turns = append(turns, convTurn{role: "tool", text: fmt.Sprintf("[%s %s]: %s", label, asString(item["call_id"]), outStr)})
				continue
			}
			role := strings.ToLower(firstNonEmpty(asString(item["role"]), "user"))
			text, imgs := extractTextAndImages(item["content"])
			switch role {
			case "system":
				if text != "" {
					sysParts = append(sysParts, text)
				}
			case "developer":
				if text != "" {
					devParts = append(devParts, text)
				}
			default:
				if role == "assistant" && len(imgs) > 0 {
					if text != "" {
						text += "\n[Generated Image]"
					} else {
						text = "[Generated Image]"
					}
					imgs = nil
				}
				turns = append(turns, convTurn{role: role, text: text, images: imgs})
			}
		}
		var trailingUserNotes []string
		foundOutput := false
		for i := len(inp) - 1; i >= 0; i-- {
			item := asMap(inp[i])
			if item == nil {
				break
			}
			itType := asString(item["type"])
			if skipTrailingInputTypes[itType] {
				continue
			}
			if itType == "function_call_output" || itType == "custom_tool_call_output" {
				foundOutput = true
				toolResults = append([]ToolResultItem{{
					CallID:  asString(item["call_id"]),
					Content: item["output"],
				}}, toolResults...)
				continue
			}
			if !foundOutput && (itType == "" || itType == "message") {
				role := strings.ToLower(asString(item["role"]))
				if role == "user" || role == "developer" {
					if txt, _ := extractTextAndImages(item["content"]); strings.TrimSpace(txt) != "" {
						trailingUserNotes = append([]string{strings.TrimSpace(txt)}, trailingUserNotes...)
					}
					continue
				}
			}
			break
		}
		if len(toolResults) > 0 && len(trailingUserNotes) > 0 {
			lastIdx := len(toolResults) - 1
			note := strings.Join(trailingUserNotes, "\n\n")
			if s, ok := toolResults[lastIdx].Content.(string); ok {
				toolResults[lastIdx].Content = s + "\n\n" + note
			} else {
				toolResults[lastIdx].Content = []any{toolResults[lastIdx].Content, note}
			}
		}
	}

	if bridgeInstr != "" {
		devParts = append(devParts, bridgeInstr)
		if len(sysParts) > 0 {
			sysParts = append([]string{
				"IMPORTANT: Local client tools are bridged as `tools.client_*` dynamic tools (see developer instructions). Never call cloud built-in execution tools directly.",
			}, sysParts...)
		}
	}

	wantsImage := requestWantsImage(body, model)
	upstreamModel := ResolveUpstreamModel(model)
	baseInstr, devInstr := splitInstructionsWithImage(sysParts, devParts, len(dynamicTools) > 0, wantsImage, hint)
	var outSchema map[string]any
	if fmtObj := asMap(asMap(body["text"])["format"]); fmtObj != nil && asString(fmtObj["type"]) == "json_schema" {
		outSchema = asMap(fmtObj["schema"])
	}
	reasoningSummary := cfg.ReasoningSummary
	if strings.EqualFold(asString(asMap(body["reasoning"])["summary"]), "none") {
		reasoningSummary = false
	}

	cfgFP := computeConfigFingerprint(upstreamModel, serviceTier, baseInstr, devInstr, dynamicTools)
	prefixHash, latestItems, filtered := computeTurnChainInfo(turns, cfgFP, len(toolResults) > 0)
	if prevID != "" {
		prefixHash = ""
		latestItems = nil
	}

	var fullInputItems []map[string]any
	if prevID != "" && len(turns) > 1 {
		fullInputItems = formatTurnsToInput(turns, false)
	}

	return ParsedRequest{
		Protocol:               "openai-response",
		RequestedModel:         rawModel,
		Model:                  model,
		UpstreamModel:          upstreamModel,
		WantsImage:             wantsImage,
		Effort:                 effort,
		ServiceTier:            serviceTier,
		Stream:                 stream,
		Store:                  store,
		PreviousResponseID:     prevID,
		BaseInstructions:       baseInstr,
		DeveloperInstructions:  devInstr,
		DynamicTools:           dynamicTools,
		ToolRegistry:           toolRegistry,
		ToolResults:            toolResults,
		InputItems:             formatTurnsToInput(turns, prevID != ""),
		FullInputItems:         fullInputItems,
		LatestInputItems:       latestItems,
		ConversationPrefixHash: prefixHash,
		ConfigFingerprint:      cfgFP,
		FilteredTurns:          filtered,
		OutputSchema:           outSchema,
		ReasoningSummary:       reasoningSummary,
		IncludeUsage:           true,
	}
}

func parseChatBody(body map[string]any, rawModel, model, effort, serviceTier string, stream, store bool, cfg Config) ParsedRequest {
	includeUsage := true
	if so := asMap(body["stream_options"]); so != nil {
		if v, ok := so["include_usage"].(bool); ok {
			includeUsage = v
		}
	}
	dynamicTools, toolRegistry, bridgeInstr, hint := normalizeDynamicTools(body["tools"], body["tool_choice"])

	var sysParts, devParts []string
	var turns []convTurn
	var toolResults []ToolResultItem

	msgs, _ := body["messages"].([]any)
	for _, raw := range msgs {
		m := asMap(raw)
		if m == nil {
			continue
		}
		role := strings.ToLower(firstNonEmpty(asString(m["role"]), "user"))
		text, imgs := extractTextAndImages(m["content"])
		switch role {
		case "system":
			if text != "" {
				sysParts = append(sysParts, text)
			}
		case "developer":
			if text != "" {
				devParts = append(devParts, text)
			}
		case "tool":
			turns = append(turns, convTurn{
				role:   "tool",
				text:   fmt.Sprintf("[Tool %s]: %s", firstNonEmpty(asString(m["name"]), asString(m["tool_call_id"])), text),
				images: imgs,
			})
		default:
			combined := text
			if tcs, ok := m["tool_calls"].([]any); ok && len(tcs) > 0 {
				var lines []string
				for _, tcRaw := range tcs {
					fn := asMap(asMap(tcRaw)["function"])
					lines = append(lines, fmt.Sprintf("[Tool Call %s]: %s", asString(fn["name"]), firstNonEmpty(asString(fn["arguments"]), "{}")))
				}
				if combined != "" {
					combined += "\n" + strings.Join(lines, "\n")
				} else {
					combined = strings.Join(lines, "\n")
				}
			}
			if role == "assistant" {
				hasAssistantImg := len(imgs) > 0
				if rawImgs, ok := m["images"].([]any); ok && len(rawImgs) > 0 {
					hasAssistantImg = true
				}
				if hasAssistantImg {
					if combined != "" {
						combined += "\n[Generated Image]"
					} else {
						combined = "[Generated Image]"
					}
					imgs = nil
				}
			}
			turns = append(turns, convTurn{role: role, text: combined, images: imgs})
		}
	}
	for i := len(msgs) - 1; i >= 0; i-- {
		m := asMap(msgs[i])
		if m != nil && strings.EqualFold(asString(m["role"]), "tool") {
			toolResults = append([]ToolResultItem{{
				CallID:  asString(m["tool_call_id"]),
				Content: m["content"],
			}}, toolResults...)
		} else {
			break
		}
	}

	if bridgeInstr != "" {
		devParts = append(devParts, bridgeInstr)
	}

	wantsImage := requestWantsImage(body, model)
	upstreamModel := ResolveUpstreamModel(model)
	baseInstr, devInstr := splitInstructionsWithImage(sysParts, devParts, len(dynamicTools) > 0, wantsImage, hint)
	var outSchema map[string]any
	if rf := asMap(body["response_format"]); rf != nil && asString(rf["type"]) == "json_schema" {
		outSchema = asMap(asMap(rf["json_schema"])["schema"])
	}

	cfgFP := computeConfigFingerprint(upstreamModel, serviceTier, baseInstr, devInstr, dynamicTools)
	prefixHash, latestItems, filtered := computeTurnChainInfo(turns, cfgFP, len(toolResults) > 0)

	return ParsedRequest{
		Protocol:               "openai",
		RequestedModel:         rawModel,
		Model:                  model,
		UpstreamModel:          upstreamModel,
		WantsImage:             wantsImage,
		Effort:                 effort,
		ServiceTier:            serviceTier,
		Stream:                 stream,
		Store:                  store,
		BaseInstructions:       baseInstr,
		DeveloperInstructions:  devInstr,
		DynamicTools:           dynamicTools,
		ToolRegistry:           toolRegistry,
		ToolResults:            toolResults,
		InputItems:             formatTurnsToInput(turns, false),
		LatestInputItems:       latestItems,
		ConversationPrefixHash: prefixHash,
		ConfigFingerprint:      cfgFP,
		FilteredTurns:          filtered,
		OutputSchema:           outSchema,
		ReasoningSummary:       cfg.ReasoningSummary,
		IncludeUsage:           includeUsage,
	}
}

func parseClaudeBody(body map[string]any, rawModel, model, effort, serviceTier string, stream, store bool, cfg Config) ParsedRequest {
	dynamicTools, toolRegistry, bridgeInstr, hint := normalizeDynamicTools(body["tools"], body["tool_choice"])

	var sysParts []string
	switch sys := body["system"].(type) {
	case string:
		if strings.TrimSpace(sys) != "" {
			sysParts = append(sysParts, strings.TrimSpace(sys))
		}
	case []any:
		if txt, _ := extractTextAndImages(sys); strings.TrimSpace(txt) != "" {
			sysParts = append(sysParts, strings.TrimSpace(txt))
		}
	}

	var turns []convTurn
	var toolResults []ToolResultItem
	msgs, _ := body["messages"].([]any)
	for _, raw := range msgs {
		m := asMap(raw)
		if m == nil {
			continue
		}
		role := strings.ToLower(firstNonEmpty(asString(m["role"]), "user"))
		text, imgs := extractTextAndImages(m["content"])
		if role == "assistant" && len(imgs) > 0 {
			if text != "" {
				text += "\n[Generated Image]"
			} else {
				text = "[Generated Image]"
			}
			imgs = nil
		}
		turns = append(turns, convTurn{role: role, text: text, images: imgs})
	}
	if len(msgs) > 0 {
		last := asMap(msgs[len(msgs)-1])
		if last != nil && strings.EqualFold(asString(last["role"]), "user") {
			if blocks, ok := last["content"].([]any); ok {
				var extraTexts []string
				for _, bRaw := range blocks {
					b := asMap(bRaw)
					if b == nil {
						continue
					}
					switch asString(b["type"]) {
					case "tool_result":
						isErr, _ := b["is_error"].(bool)
						toolResults = append(toolResults, ToolResultItem{
							CallID:  asString(b["tool_use_id"]),
							Content: b["content"],
							IsError: isErr,
						})
					case "text":
						if t := strings.TrimSpace(asString(b["text"])); t != "" {
							extraTexts = append(extraTexts, t)
						}
					}
				}
				if len(toolResults) > 0 && len(extraTexts) > 0 {
					lastIdx := len(toolResults) - 1
					note := strings.Join(extraTexts, "\n\n")
					if s, ok := toolResults[lastIdx].Content.(string); ok {
						toolResults[lastIdx].Content = s + "\n\n" + note
					} else {
						toolResults[lastIdx].Content = []any{toolResults[lastIdx].Content, note}
					}
				}
			}
		}
	}

	if bridgeInstr != "" {
		sysParts = append(sysParts, bridgeInstr)
	}

	wantsImage := requestWantsImage(body, model)
	upstreamModel := ResolveUpstreamModel(model)
	baseInstr, devInstr := splitInstructionsWithImage(sysParts, nil, len(dynamicTools) > 0, wantsImage, hint)
	cfgFP := computeConfigFingerprint(upstreamModel, serviceTier, baseInstr, devInstr, dynamicTools)
	prefixHash, latestItems, filtered := computeTurnChainInfo(turns, cfgFP, len(toolResults) > 0)
	return ParsedRequest{
		Protocol:               "claude",
		RequestedModel:         rawModel,
		Model:                  model,
		UpstreamModel:          upstreamModel,
		WantsImage:             wantsImage,
		Effort:                 effort,
		ServiceTier:            serviceTier,
		Stream:                 stream,
		Store:                  store,
		BaseInstructions:       baseInstr,
		DeveloperInstructions:  devInstr,
		DynamicTools:           dynamicTools,
		ToolRegistry:           toolRegistry,
		ToolResults:            toolResults,
		InputItems:             formatTurnsToInput(turns, false),
		LatestInputItems:       latestItems,
		ConversationPrefixHash: prefixHash,
		ConfigFingerprint:      cfgFP,
		FilteredTurns:          filtered,
		ReasoningSummary:       cfg.ReasoningSummary,
		IncludeUsage:           true,
	}
}

// --- Response builders & streaming emitters ---

func sseFrame(eventName string, payload any) []byte {
	var data []byte
	if s, ok := payload.(string); ok {
		data = []byte(s)
	} else {
		data = mustJSON(payload)
	}
	if eventName != "" {
		return []byte("event: " + eventName + "\ndata: " + string(data) + "\n\n")
	}
	return []byte("data: " + string(data) + "\n\n")
}

func toResponsesUsage(u *AeonUsage) map[string]any {
	if u == nil {
		return map[string]any{
			"input_tokens":         0,
			"input_tokens_details": map[string]any{"cached_tokens": 0},
			"output_tokens":        0,
			"output_tokens_details": map[string]any{
				"reasoning_tokens": 0,
			},
			"total_tokens": 0,
		}
	}
	tot := u.TotalTokens
	if tot == 0 {
		tot = u.InputTokens + u.OutputTokens
	}
	return map[string]any{
		"input_tokens":         u.InputTokens,
		"input_tokens_details": map[string]any{"cached_tokens": u.CachedInputTokens},
		"output_tokens":        u.OutputTokens,
		"output_tokens_details": map[string]any{
			"reasoning_tokens": u.ReasoningOutputTokens,
		},
		"total_tokens": tot,
	}
}

func toChatUsage(u *AeonUsage) map[string]any {
	if u == nil {
		return map[string]any{
			"prompt_tokens":     0,
			"completion_tokens": 0,
			"total_tokens":      0,
		}
	}
	tot := u.TotalTokens
	if tot == 0 {
		tot = u.InputTokens + u.OutputTokens
	}
	return map[string]any{
		"prompt_tokens":             u.InputTokens,
		"prompt_tokens_details":     map[string]any{"cached_tokens": u.CachedInputTokens},
		"completion_tokens":         u.OutputTokens,
		"completion_tokens_details": map[string]any{"reasoning_tokens": u.ReasoningOutputTokens},
		"total_tokens":              tot,
	}
}

func buildResponsesObject(id string, createdAt int64, model, effort, serviceTier, prevRespID, status, text, reasoningText string, toolCalls []AeonToolCall, generatedImages []AeonGeneratedImage, msgItemID, reasoningItemID string, usage *AeonUsage) map[string]any {
	output := []any{}
	if reasoningText != "" {
		st := "in_progress"
		if status == "completed" {
			st = "completed"
		}
		output = append(output, map[string]any{
			"id":      reasoningItemID,
			"type":    "reasoning",
			"status":  st,
			"summary": []any{map[string]any{"type": "summary_text", "text": reasoningText}},
		})
	}
	if text != "" || (status == "completed" && len(toolCalls) == 0 && len(generatedImages) == 0) {
		st := "in_progress"
		if status == "completed" {
			st = "completed"
		}
		output = append(output, map[string]any{
			"id":     msgItemID,
			"type":   "message",
			"status": st,
			"role":   "assistant",
			"content": []any{map[string]any{
				"type":        "output_text",
				"text":        text,
				"annotations": []any{},
			}},
		})
	}
	for _, img := range generatedImages {
		item := map[string]any{
			"id":     img.ID,
			"type":   "image_generation_call",
			"status": "completed",
			"result": img.ResultBase64,
		}
		if img.RevisedPrompt != "" {
			item["revised_prompt"] = img.RevisedPrompt
		}
		output = append(output, item)
	}
	for _, tc := range toolCalls {
		if tc.IsCustom {
			item := map[string]any{
				"id":      tc.ItemID,
				"type":    "custom_tool_call",
				"status":  "completed",
				"call_id": tc.CallID,
				"name":    tc.Name,
				"input":   tc.CustomInput,
			}
			if tc.Namespace != "" {
				item["namespace"] = tc.Namespace
			}
			output = append(output, item)
			continue
		}
		item := map[string]any{
			"id":        tc.ItemID,
			"type":      "function_call",
			"status":    "completed",
			"call_id":   tc.CallID,
			"name":      tc.Name,
			"arguments": tc.ArgumentsJSON,
		}
		if tc.Namespace != "" {
			item["namespace"] = tc.Namespace
		}
		output = append(output, item)
	}
	tierOut := serviceTier
	if tierOut == "" {
		tierOut = "default"
	}
	var prevVal any
	if prevRespID != "" {
		prevVal = prevRespID
	}
	var summaryVal any
	if reasoningText != "" {
		summaryVal = "auto"
	}
	var usageVal any
	if status == "completed" {
		usageVal = toResponsesUsage(usage)
	}
	return map[string]any{
		"id":                   id,
		"object":               "response",
		"created_at":           createdAt,
		"status":               status,
		"previous_response_id": prevVal,
		"error":                nil,
		"incomplete_details":   nil,
		"instructions":         nil,
		"model":                model,
		"output":               output,
		"output_text":          text,
		"parallel_tool_calls":  true,
		"reasoning":            map[string]any{"effort": effort, "summary": summaryVal},
		"service_tier":         tierOut,
		"usage":                usageVal,
	}
}

// itemTextTracker absorbs codex-sub2api's per-item delta tracking:
// separates distinct agentMessage items with a newline and slices only unstreamed tail on itemCompleted.
type itemTextTracker struct {
	lengths map[string]int
	total   int
}

func newItemTextTracker() *itemTextTracker {
	return &itemTextTracker{lengths: map[string]int{}}
}

func (t *itemTextTracker) appendDelta(itemID, delta string) (string, error) {
	if delta == "" {
		return "", nil
	}
	if itemID == "" {
		itemID = "_default"
	}
	cur := t.lengths[itemID]
	prefix := ""
	if cur == 0 && len(t.lengths) > 0 {
		prefix = "\n"
	}
	out := prefix + delta
	if t.total+len(out) > maxAccumulatedTextBytes {
		return "", fail(502, "upstream_error", "output limit exceeded")
	}
	t.lengths[itemID] = cur + len(delta)
	t.total += len(out)
	return out, nil
}

func (t *itemTextTracker) completeItem(itemID, fullText string) (string, error) {
	if fullText == "" {
		return "", nil
	}
	if itemID == "" {
		itemID = "_default"
	}
	cur := t.lengths[itemID]
	if cur >= len(fullText) {
		return "", nil
	}
	return t.appendDelta(itemID, fullText[cur:])
}

// ExecMeta carries observability metadata from an executed Codex Aeon turn.
type ExecMeta struct {
	ThreadID       string
	TurnID         string
	EffectiveModel string
	ReroutedFrom   string
	ReroutedTo     string
	ReroutedReason string
}

// ExecuteNonStream runs a full Codex Aeon turn and returns the JSON response payload in the requested protocol.
func (s *Service) ExecuteNonStream(cred Credential, parsed ParsedRequest, callbackID string) ([]byte, error) {
	payload, _, err := s.ExecuteNonStreamWithMeta(cred, parsed, callbackID)
	return payload, err
}

// ExecuteNonStreamWithMeta runs a full Codex Aeon turn and returns both the JSON payload and turn observability metadata.
func (s *Service) ExecuteNonStreamWithMeta(cred Credential, parsed ParsedRequest, callbackID string) ([]byte, ExecMeta, error) {
	respID := "resp_" + randHex(12)
	chatID := "chatcmpl-" + randHex(12)
	msgID := "msg_" + randHex(12)
	createdAt := time.Now().Unix()

	var textBuf, reasoningBuf strings.Builder
	tracker := newItemTextTracker()
	var usage *AeonUsage
	var toolCalls []AeonToolCall
	var generatedImages []AeonGeneratedImage
	effectiveModel := parsed.Model
	appliedTier := parsed.ServiceTier
	var threadID, turnID, turnErr string
	var turnAPIErr *APIError
	var meta ExecMeta

	upstreamModel := firstNonEmpty(parsed.UpstreamModel, ResolveUpstreamModel(parsed.Model))
	opts := AeonExecOptions{
		CallbackID:             callbackID,
		Model:                  upstreamModel,
		Effort:                 parsed.Effort,
		ServiceTier:            parsed.ServiceTier,
		InputItems:             parsed.InputItems,
		FullInputItems:         parsed.FullInputItems,
		LatestInputItems:       parsed.LatestInputItems,
		ConversationPrefixHash: parsed.ConversationPrefixHash,
		BaseInstructions:       parsed.BaseInstructions,
		DeveloperInstructions:  parsed.DeveloperInstructions,
		DynamicTools:           parsed.DynamicTools,
		ToolRegistry:           parsed.ToolRegistry,
		ToolResults:            parsed.ToolResults,
		OutputSchema:           parsed.OutputSchema,
		ReasoningSummary:       parsed.ReasoningSummary,
		WarmPool:               s.getConfig().WarmPool,
		PreviousResponseID:     parsed.PreviousResponseID,
	}

	err := s.ExecuteAeonTurn(cred, opts, func(ev AeonEvent) error {
		switch ev.Type {
		case "thread_ready":
			threadID = ev.ThreadID
			turnID = ev.TurnID
			appliedTier = ev.ServiceTier
		case "model_rerouted":
			if ev.ReroutedTo != "" {
				effectiveModel = ev.ReroutedTo
				meta.ReroutedFrom = ev.ReroutedFrom
				meta.ReroutedTo = ev.ReroutedTo
				meta.ReroutedReason = ev.ReroutedReason
			}
		case "reasoning_delta":
			if reasoningBuf.Len()+len(ev.Delta) <= maxAccumulatedTextBytes {
				reasoningBuf.WriteString(ev.Delta)
			}
		case "text_delta":
			chunk, err := tracker.appendDelta(ev.ItemID, ev.Delta)
			if err != nil {
				return err
			}
			textBuf.WriteString(chunk)
		case "agent_message_completed":
			if len(toolCalls) == 0 {
				chunk, err := tracker.completeItem(ev.ItemID, ev.Text)
				if err != nil {
					return err
				}
				textBuf.WriteString(chunk)
			}
		case "tool_call":
			if ev.ToolCall != nil {
				toolCalls = append(toolCalls, *ev.ToolCall)
			}
		case "image_generated":
			if ev.Image != nil {
				generatedImages = append(generatedImages, *ev.Image)
			}
		case "token_usage":
			usage = ev.Usage
		case "turn_completed":
			if ev.Usage != nil {
				usage = ev.Usage
			}
			if ev.EffectiveModel != "" && ev.EffectiveModel != upstreamModel {
				effectiveModel = ev.EffectiveModel
			}
			if ev.TurnID != "" {
				turnID = ev.TurnID
			}
			if ev.ReroutedTo != "" {
				meta.ReroutedFrom = ev.ReroutedFrom
				meta.ReroutedTo = ev.ReroutedTo
				meta.ReroutedReason = ev.ReroutedReason
			}
			appliedTier = ev.ServiceTier
			turnErr = ev.Error
			turnAPIErr = ev.TurnError
		}
		return nil
	})
	meta.ThreadID = threadID
	meta.TurnID = turnID
	meta.EffectiveModel = effectiveModel
	if err != nil {
		return nil, meta, redactCredError(err, cred)
	}
	if turnAPIErr != nil {
		return nil, meta, redactCredError(turnAPIErr, cred)
	}
	if turnErr != "" {
		return nil, meta, fail(502, "upstream_error", redactSecrets(turnErr, cred))
	}

	text := textBuf.String()
	reasoningText := reasoningBuf.String()

	if parsed.Protocol == "openai-response" && parsed.Store && threadID != "" {
		s.sessions.saveChain(respID, threadID, cred.ID, effectiveModel)
	}
	if threadID != "" && len(toolCalls) == 0 && parsed.ConfigFingerprint != "" && len(parsed.FilteredTurns) > 0 && text != "" {
		nextHash := computeCompletedThreadHash(parsed.ConfigFingerprint, parsed.FilteredTurns, text)
		s.sessions.saveConversationThread(nextHash, threadID, cred.AccountID, cred.ID, effectiveModel, appliedTier)
	}

	switch parsed.Protocol {
	case "openai-response":
		return mustJSON(buildResponsesObject(
			respID, createdAt, effectiveModel, parsed.Effort, appliedTier, parsed.PreviousResponseID,
			"completed", text, reasoningText, toolCalls, generatedImages, "msg_"+randHex(8), "rs_"+randHex(8), usage,
		)), meta, nil

	case "claude":
		content := []any{}
		if reasoningText != "" {
			content = append(content, map[string]any{"type": "thinking", "thinking": reasoningText})
		}
		if text != "" || (len(toolCalls) == 0 && len(generatedImages) == 0) {
			content = append(content, map[string]any{"type": "text", "text": text})
		}
		for _, img := range generatedImages {
			content = append(content, map[string]any{
				"type": "image",
				"source": map[string]any{
					"type":       "base64",
					"media_type": img.MediaType,
					"data":       img.ResultBase64,
				},
			})
		}
		for _, tc := range toolCalls {
			input := tc.ArgumentsObj
			if tc.IsCustom {
				input = map[string]any{"input": tc.CustomInput}
			} else if input == nil {
				input = map[string]any{}
			}
			content = append(content, map[string]any{
				"type":  "tool_use",
				"id":    tc.CallID,
				"name":  tc.Name,
				"input": input,
			})
		}
		stopReason := "end_turn"
		if len(toolCalls) > 0 {
			stopReason = "tool_use"
		}
		var inTok, cacheTok, outTok int64
		if usage != nil {
			inTok = usage.InputTokens
			cacheTok = usage.CachedInputTokens
			outTok = usage.OutputTokens
		}
		return mustJSON(map[string]any{
			"id":            msgID,
			"type":          "message",
			"role":          "assistant",
			"model":         effectiveModel,
			"content":       content,
			"stop_reason":   stopReason,
			"stop_sequence": nil,
			"usage": map[string]any{
				"input_tokens":            inTok,
				"cache_read_input_tokens": cacheTok,
				"output_tokens":           outTok,
			},
		}), meta, nil

	default:
		msg := map[string]any{"role": "assistant"}
		if len(toolCalls) > 0 && text == "" {
			msg["content"] = nil
		} else {
			msg["content"] = text
		}
		if reasoningText != "" {
			msg["reasoning_content"] = reasoningText
		}
		if len(generatedImages) > 0 {
			imgs := make([]any, 0, len(generatedImages))
			for _, img := range generatedImages {
				imgs = append(imgs, map[string]any{
					"type": "image_url",
					"image_url": map[string]any{
						"url": "data:" + img.MediaType + ";base64," + img.ResultBase64,
					},
				})
			}
			msg["images"] = imgs
		}
		if len(toolCalls) > 0 {
			tcs := make([]any, 0, len(toolCalls))
			for _, tc := range toolCalls {
				tcs = append(tcs, map[string]any{
					"id":   tc.CallID,
					"type": "function",
					"function": map[string]any{
						"name":      tc.Name,
						"arguments": tc.ArgumentsJSON,
					},
				})
			}
			msg["tool_calls"] = tcs
		}
		finishReason := "stop"
		if len(toolCalls) > 0 {
			finishReason = "tool_calls"
		}
		tierOut := appliedTier
		if tierOut == "" {
			tierOut = "default"
		}
		return mustJSON(map[string]any{
			"id":           chatID,
			"object":       "chat.completion",
			"created":      createdAt,
			"model":        effectiveModel,
			"service_tier": tierOut,
			"choices": []any{map[string]any{
				"index":         0,
				"message":       msg,
				"finish_reason": finishReason,
			}},
			"usage": toChatUsage(usage),
		}), meta, nil
	}
}

// StreamToHost runs a streaming Codex Aeon turn and emits chunks to CPA via emit(payload).
// For "openai" (Chat Completions), bare JSON chunks are emitted (CPA wraps with "data: ...\n\n" and "[DONE]").
// For "openai-response" and "claude", complete SSE frames ("event: ...\ndata: ...\n\n") are emitted.
func (s *Service) StreamToHost(cred Credential, parsed ParsedRequest, callbackID string, emit func([]byte) error) error {
	_, err := s.StreamToHostWithMeta(cred, parsed, callbackID, emit)
	return err
}

// StreamToHostWithMeta runs a streaming turn and also returns turn observability metadata (such as modelRerouted).
func (s *Service) StreamToHostWithMeta(cred Credential, parsed ParsedRequest, callbackID string, emit func([]byte) error) (ExecMeta, error) {
	respID := "resp_" + randHex(12)
	chatID := "chatcmpl-" + randHex(12)
	msgID := "msg_" + randHex(12)
	msgItemID := "msg_" + randHex(8)
	reasoningItemID := "rs_" + randHex(8)
	createdAt := time.Now().Unix()

	seq := 0
	var textBuf, reasoningBuf strings.Builder
	tracker := newItemTextTracker()
	var usage *AeonUsage
	var toolCalls []AeonToolCall
	var generatedImages []AeonGeneratedImage
	effectiveModel := parsed.Model
	appliedTier := parsed.ServiceTier
	var threadID, turnID string
	var meta ExecMeta

	openedEnvelope := false
	reasoningOpened := false
	reasoningClosed := false
	textOpened := false
	textClosed := false
	nextOutputIdx := 0
	reasoningOutIdx := 0
	textOutIdx := 0

	claudeBlockIdx := 0
	claudeThinkingIdx := -1
	claudeTextIdx := -1

	emitOpening := func() error {
		if openedEnvelope {
			return nil
		}
		openedEnvelope = true
		switch parsed.Protocol {
		case "openai-response":
			initial := buildResponsesObject(respID, createdAt, effectiveModel, parsed.Effort, appliedTier, parsed.PreviousResponseID, "in_progress", "", "", nil, nil, msgItemID, reasoningItemID, nil)
			if err := emit(sseFrame("response.created", map[string]any{"type": "response.created", "sequence_number": seq, "response": initial})); err != nil {
				return err
			}
			seq++
			if err := emit(sseFrame("response.in_progress", map[string]any{"type": "response.in_progress", "sequence_number": seq, "response": initial})); err != nil {
				return err
			}
			seq++
		case "claude":
			return emit(sseFrame("message_start", map[string]any{
				"type": "message_start",
				"message": map[string]any{
					"id":            msgID,
					"type":          "message",
					"role":          "assistant",
					"model":         effectiveModel,
					"content":       []any{},
					"stop_reason":   nil,
					"stop_sequence": nil,
					"usage":         map[string]any{"input_tokens": 0, "output_tokens": 0},
				},
			}))
		default:
			tierOut := appliedTier
			if tierOut == "" {
				tierOut = "default"
			}
			return emit(mustJSON(map[string]any{
				"id":           chatID,
				"object":       "chat.completion.chunk",
				"created":      createdAt,
				"model":        effectiveModel,
				"service_tier": tierOut,
				"choices":      []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant"}, "finish_reason": nil}},
			}))
		}
		return nil
	}

	closeReasoning := func() error {
		if !reasoningOpened || reasoningClosed {
			return nil
		}
		reasoningClosed = true
		rt := reasoningBuf.String()
		switch parsed.Protocol {
		case "openai-response":
			if err := emit(sseFrame("response.reasoning_summary_text.done", map[string]any{
				"type": "response.reasoning_summary_text.done", "sequence_number": seq,
				"item_id": reasoningItemID, "output_index": reasoningOutIdx, "summary_index": 0, "text": rt,
			})); err != nil {
				return err
			}
			seq++
			if err := emit(sseFrame("response.reasoning_summary_part.done", map[string]any{
				"type": "response.reasoning_summary_part.done", "sequence_number": seq,
				"item_id": reasoningItemID, "output_index": reasoningOutIdx, "summary_index": 0,
				"part": map[string]any{"type": "summary_text", "text": rt},
			})); err != nil {
				return err
			}
			seq++
			if err := emit(sseFrame("response.output_item.done", map[string]any{
				"type": "response.output_item.done", "sequence_number": seq,
				"output_index": reasoningOutIdx,
				"item": map[string]any{
					"id": reasoningItemID, "type": "reasoning", "status": "completed",
					"summary": []any{map[string]any{"type": "summary_text", "text": rt}},
				},
			})); err != nil {
				return err
			}
			seq++
		case "claude":
			if claudeThinkingIdx >= 0 {
				return emit(sseFrame("content_block_stop", map[string]any{"type": "content_block_stop", "index": claudeThinkingIdx}))
			}
		}
		return nil
	}

	closeText := func() error {
		if !textOpened || textClosed {
			return nil
		}
		textClosed = true
		txt := textBuf.String()
		switch parsed.Protocol {
		case "openai-response":
			if err := emit(sseFrame("response.output_text.done", map[string]any{
				"type": "response.output_text.done", "sequence_number": seq,
				"item_id": msgItemID, "output_index": textOutIdx, "content_index": 0, "text": txt,
			})); err != nil {
				return err
			}
			seq++
			if err := emit(sseFrame("response.content_part.done", map[string]any{
				"type": "response.content_part.done", "sequence_number": seq,
				"item_id": msgItemID, "output_index": textOutIdx, "content_index": 0,
				"part": map[string]any{"type": "output_text", "text": txt, "annotations": []any{}},
			})); err != nil {
				return err
			}
			seq++
			if err := emit(sseFrame("response.output_item.done", map[string]any{
				"type": "response.output_item.done", "sequence_number": seq,
				"output_index": textOutIdx,
				"item": map[string]any{
					"id": msgItemID, "type": "message", "status": "completed", "role": "assistant",
					"content": []any{map[string]any{"type": "output_text", "text": txt, "annotations": []any{}}},
				},
			})); err != nil {
				return err
			}
			seq++
		case "claude":
			if claudeTextIdx >= 0 {
				return emit(sseFrame("content_block_stop", map[string]any{"type": "content_block_stop", "index": claudeTextIdx}))
			}
		}
		return nil
	}

	openReasoning := func() error {
		if err := emitOpening(); err != nil {
			return err
		}
		if reasoningOpened {
			return nil
		}
		reasoningOpened = true
		switch parsed.Protocol {
		case "openai-response":
			reasoningOutIdx = nextOutputIdx
			nextOutputIdx++
			if err := emit(sseFrame("response.output_item.added", map[string]any{
				"type": "response.output_item.added", "sequence_number": seq, "output_index": reasoningOutIdx,
				"item": map[string]any{"id": reasoningItemID, "type": "reasoning", "status": "in_progress", "summary": []any{}},
			})); err != nil {
				return err
			}
			seq++
			if err := emit(sseFrame("response.reasoning_summary_part.added", map[string]any{
				"type": "response.reasoning_summary_part.added", "sequence_number": seq,
				"item_id": reasoningItemID, "output_index": reasoningOutIdx, "summary_index": 0,
				"part": map[string]any{"type": "summary_text", "text": ""},
			})); err != nil {
				return err
			}
			seq++
		case "claude":
			claudeThinkingIdx = claudeBlockIdx
			claudeBlockIdx++
			return emit(sseFrame("content_block_start", map[string]any{
				"type": "content_block_start", "index": claudeThinkingIdx,
				"content_block": map[string]any{"type": "thinking", "thinking": ""},
			}))
		}
		return nil
	}

	openText := func() error {
		if err := emitOpening(); err != nil {
			return err
		}
		if textOpened {
			return nil
		}
		if err := closeReasoning(); err != nil {
			return err
		}
		textOpened = true
		switch parsed.Protocol {
		case "openai-response":
			textOutIdx = nextOutputIdx
			nextOutputIdx++
			if err := emit(sseFrame("response.output_item.added", map[string]any{
				"type": "response.output_item.added", "sequence_number": seq, "output_index": textOutIdx,
				"item": map[string]any{"id": msgItemID, "type": "message", "status": "in_progress", "role": "assistant", "content": []any{}},
			})); err != nil {
				return err
			}
			seq++
			if err := emit(sseFrame("response.content_part.added", map[string]any{
				"type": "response.content_part.added", "sequence_number": seq,
				"item_id": msgItemID, "output_index": textOutIdx, "content_index": 0,
				"part": map[string]any{"type": "output_text", "text": "", "annotations": []any{}},
			})); err != nil {
				return err
			}
			seq++
		case "claude":
			claudeTextIdx = claudeBlockIdx
			claudeBlockIdx++
			return emit(sseFrame("content_block_start", map[string]any{
				"type": "content_block_start", "index": claudeTextIdx,
				"content_block": map[string]any{"type": "text", "text": ""},
			}))
		}
		return nil
	}

	emitTextDelta := func(delta string) error {
		if delta == "" {
			return nil
		}
		if err := openText(); err != nil {
			return err
		}
		textBuf.WriteString(delta)
		switch parsed.Protocol {
		case "openai-response":
			err := emit(sseFrame("response.output_text.delta", map[string]any{
				"type": "response.output_text.delta", "sequence_number": seq,
				"item_id": msgItemID, "output_index": textOutIdx, "content_index": 0, "delta": delta,
			}))
			seq++
			return err
		case "claude":
			return emit(sseFrame("content_block_delta", map[string]any{
				"type": "content_block_delta", "index": claudeTextIdx,
				"delta": map[string]any{"type": "text_delta", "text": delta},
			}))
		default:
			return emit(mustJSON(map[string]any{
				"id": chatID, "object": "chat.completion.chunk", "created": createdAt, "model": effectiveModel,
				"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": delta}, "finish_reason": nil}},
			}))
		}
	}

	upstreamModel := firstNonEmpty(parsed.UpstreamModel, ResolveUpstreamModel(parsed.Model))
	opts := AeonExecOptions{
		CallbackID:             callbackID,
		Model:                  upstreamModel,
		Effort:                 parsed.Effort,
		ServiceTier:            parsed.ServiceTier,
		InputItems:             parsed.InputItems,
		FullInputItems:         parsed.FullInputItems,
		LatestInputItems:       parsed.LatestInputItems,
		ConversationPrefixHash: parsed.ConversationPrefixHash,
		BaseInstructions:       parsed.BaseInstructions,
		DeveloperInstructions:  parsed.DeveloperInstructions,
		DynamicTools:           parsed.DynamicTools,
		ToolRegistry:           parsed.ToolRegistry,
		ToolResults:            parsed.ToolResults,
		OutputSchema:           parsed.OutputSchema,
		ReasoningSummary:       parsed.ReasoningSummary,
		WarmPool:               s.getConfig().WarmPool,
		PreviousResponseID:     parsed.PreviousResponseID,
	}

	var turnErr string
	var turnAPIErr *APIError
	err := s.ExecuteAeonTurn(cred, opts, func(ev AeonEvent) error {
		switch ev.Type {
		case "thread_ready":
			threadID = ev.ThreadID
			turnID = ev.TurnID
			appliedTier = ev.ServiceTier
			return emitOpening()
		case "model_rerouted":
			if ev.ReroutedTo != "" {
				effectiveModel = ev.ReroutedTo
				meta.ReroutedFrom = ev.ReroutedFrom
				meta.ReroutedTo = ev.ReroutedTo
				meta.ReroutedReason = ev.ReroutedReason
			}
		case "reasoning_delta":
			if err := openReasoning(); err != nil {
				return err
			}
			if reasoningBuf.Len()+len(ev.Delta) <= maxAccumulatedTextBytes {
				reasoningBuf.WriteString(ev.Delta)
			}
			switch parsed.Protocol {
			case "openai-response":
				err := emit(sseFrame("response.reasoning_summary_text.delta", map[string]any{
					"type": "response.reasoning_summary_text.delta", "sequence_number": seq,
					"item_id": reasoningItemID, "output_index": reasoningOutIdx, "summary_index": 0, "delta": ev.Delta,
				}))
				seq++
				return err
			case "claude":
				return emit(sseFrame("content_block_delta", map[string]any{
					"type": "content_block_delta", "index": claudeThinkingIdx,
					"delta": map[string]any{"type": "thinking_delta", "thinking": ev.Delta},
				}))
			default:
				return emit(mustJSON(map[string]any{
					"id": chatID, "object": "chat.completion.chunk", "created": createdAt, "model": effectiveModel,
					"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"reasoning_content": ev.Delta}, "finish_reason": nil}},
				}))
			}
		case "text_delta":
			chunk, err := tracker.appendDelta(ev.ItemID, ev.Delta)
			if err != nil {
				return err
			}
			return emitTextDelta(chunk)
		case "agent_message_completed":
			if len(toolCalls) == 0 {
				chunk, err := tracker.completeItem(ev.ItemID, ev.Text)
				if err != nil {
					return err
				}
				return emitTextDelta(chunk)
			}
		case "tool_call":
			if ev.ToolCall == nil {
				return nil
			}
			if err := emitOpening(); err != nil {
				return err
			}
			if err := closeReasoning(); err != nil {
				return err
			}
			if err := closeText(); err != nil {
				return err
			}
			tc := *ev.ToolCall
			toolCalls = append(toolCalls, tc)
			switch parsed.Protocol {
			case "openai-response":
				outIdx := nextOutputIdx
				nextOutputIdx++
				if tc.IsCustom {
					addedItem := map[string]any{"id": tc.ItemID, "type": "custom_tool_call", "status": "in_progress", "call_id": tc.CallID, "name": tc.Name, "input": ""}
					doneItem := map[string]any{"id": tc.ItemID, "type": "custom_tool_call", "status": "completed", "call_id": tc.CallID, "name": tc.Name, "input": tc.CustomInput}
					if tc.Namespace != "" {
						addedItem["namespace"] = tc.Namespace
						doneItem["namespace"] = tc.Namespace
					}
					if err := emit(sseFrame("response.output_item.added", map[string]any{
						"type": "response.output_item.added", "sequence_number": seq, "output_index": outIdx,
						"item": addedItem,
					})); err != nil {
						return err
					}
					seq++
					if err := emit(sseFrame("response.custom_tool_call_input.delta", map[string]any{
						"type": "response.custom_tool_call_input.delta", "sequence_number": seq,
						"item_id": tc.ItemID, "output_index": outIdx, "delta": tc.CustomInput,
					})); err != nil {
						return err
					}
					seq++
					if err := emit(sseFrame("response.custom_tool_call_input.done", map[string]any{
						"type": "response.custom_tool_call_input.done", "sequence_number": seq,
						"item_id": tc.ItemID, "output_index": outIdx, "input": tc.CustomInput,
					})); err != nil {
						return err
					}
					seq++
					if err := emit(sseFrame("response.output_item.done", map[string]any{
						"type": "response.output_item.done", "sequence_number": seq, "output_index": outIdx,
						"item": doneItem,
					})); err != nil {
						return err
					}
					seq++
					break
				}
				addedItem := map[string]any{"id": tc.ItemID, "type": "function_call", "status": "in_progress", "call_id": tc.CallID, "name": tc.Name, "arguments": ""}
				doneItem := map[string]any{"id": tc.ItemID, "type": "function_call", "status": "completed", "call_id": tc.CallID, "name": tc.Name, "arguments": tc.ArgumentsJSON}
				if tc.Namespace != "" {
					addedItem["namespace"] = tc.Namespace
					doneItem["namespace"] = tc.Namespace
				}
				if err := emit(sseFrame("response.output_item.added", map[string]any{
					"type": "response.output_item.added", "sequence_number": seq, "output_index": outIdx,
					"item": addedItem,
				})); err != nil {
					return err
				}
				seq++
				if err := emit(sseFrame("response.function_call_arguments.delta", map[string]any{
					"type": "response.function_call_arguments.delta", "sequence_number": seq,
					"item_id": tc.ItemID, "output_index": outIdx, "delta": tc.ArgumentsJSON,
				})); err != nil {
					return err
				}
				seq++
				if err := emit(sseFrame("response.function_call_arguments.done", map[string]any{
					"type": "response.function_call_arguments.done", "sequence_number": seq,
					"item_id": tc.ItemID, "output_index": outIdx, "arguments": tc.ArgumentsJSON,
				})); err != nil {
					return err
				}
				seq++
				if err := emit(sseFrame("response.output_item.done", map[string]any{
					"type": "response.output_item.done", "sequence_number": seq, "output_index": outIdx,
					"item": doneItem,
				})); err != nil {
					return err
				}
				seq++
			case "claude":
				idx := claudeBlockIdx
				claudeBlockIdx++
				if err := emit(sseFrame("content_block_start", map[string]any{
					"type": "content_block_start", "index": idx,
					"content_block": map[string]any{"type": "tool_use", "id": tc.CallID, "name": tc.Name, "input": map[string]any{}},
				})); err != nil {
					return err
				}
				argsJSON := firstNonEmpty(tc.ArgumentsJSON, "{}")
				if tc.IsCustom {
					argsJSON = string(mustJSON(map[string]any{"input": tc.CustomInput}))
				}
				if err := emit(sseFrame("content_block_delta", map[string]any{
					"type": "content_block_delta", "index": idx,
					"delta": map[string]any{"type": "input_json_delta", "partial_json": argsJSON},
				})); err != nil {
					return err
				}
				return emit(sseFrame("content_block_stop", map[string]any{"type": "content_block_stop", "index": idx}))
			default:
				if err := emit(mustJSON(map[string]any{
					"id": chatID, "object": "chat.completion.chunk", "created": createdAt, "model": effectiveModel,
					"choices": []any{map[string]any{
						"index": 0,
						"delta": map[string]any{
							"tool_calls": []any{map[string]any{
								"index": tc.Index,
								"id":    tc.CallID,
								"type":  "function",
								"function": map[string]any{
									"name":      tc.Name,
									"arguments": "",
								},
							}},
						},
						"finish_reason": nil,
					}},
				})); err != nil {
					return err
				}
				return emit(mustJSON(map[string]any{
					"id": chatID, "object": "chat.completion.chunk", "created": createdAt, "model": effectiveModel,
					"choices": []any{map[string]any{
						"index": 0,
						"delta": map[string]any{
							"tool_calls": []any{map[string]any{
								"index": tc.Index,
								"function": map[string]any{
									"arguments": firstNonEmpty(tc.ArgumentsJSON, "{}"),
								},
							}},
						},
						"finish_reason": nil,
					}},
				}))
			}
		case "image_generated":
			if ev.Image == nil {
				return nil
			}
			if err := emitOpening(); err != nil {
				return err
			}
			if err := closeReasoning(); err != nil {
				return err
			}
			if err := closeText(); err != nil {
				return err
			}
			img := *ev.Image
			generatedImages = append(generatedImages, img)
			switch parsed.Protocol {
			case "openai-response":
				outIdx := nextOutputIdx
				nextOutputIdx++
				addedItem := map[string]any{
					"id":     img.ID,
					"type":   "image_generation_call",
					"status": "in_progress",
					"result": nil,
				}
				doneItem := map[string]any{
					"id":     img.ID,
					"type":   "image_generation_call",
					"status": "completed",
					"result": img.ResultBase64,
				}
				if img.RevisedPrompt != "" {
					doneItem["revised_prompt"] = img.RevisedPrompt
				}
				if err := emit(sseFrame("response.output_item.added", map[string]any{
					"type": "response.output_item.added", "sequence_number": seq, "output_index": outIdx,
					"item": addedItem,
				})); err != nil {
					return err
				}
				seq++
				if err := emit(sseFrame("response.output_item.done", map[string]any{
					"type": "response.output_item.done", "sequence_number": seq, "output_index": outIdx,
					"item": doneItem,
				})); err != nil {
					return err
				}
				seq++
			case "claude":
				idx := claudeBlockIdx
				claudeBlockIdx++
				if err := emit(sseFrame("content_block_start", map[string]any{
					"type": "content_block_start", "index": idx,
					"content_block": map[string]any{
						"type": "image",
						"source": map[string]any{
							"type":       "base64",
							"media_type": img.MediaType,
							"data":       img.ResultBase64,
						},
					},
				})); err != nil {
					return err
				}
				return emit(sseFrame("content_block_stop", map[string]any{"type": "content_block_stop", "index": idx}))
			default:
				return emit(mustJSON(map[string]any{
					"id": chatID, "object": "chat.completion.chunk", "created": createdAt, "model": effectiveModel,
					"choices": []any{map[string]any{
						"index": 0,
						"delta": map[string]any{
							"images": []any{map[string]any{
								"type": "image_url",
								"image_url": map[string]any{
									"url": "data:" + img.MediaType + ";base64," + img.ResultBase64,
								},
							}},
						},
						"finish_reason": nil,
					}},
				}))
			}
		case "token_usage":
			usage = ev.Usage
		case "turn_completed":
			if ev.Usage != nil {
				usage = ev.Usage
			}
			if ev.EffectiveModel != "" && ev.EffectiveModel != upstreamModel {
				effectiveModel = ev.EffectiveModel
			}
			if ev.TurnID != "" {
				turnID = ev.TurnID
			}
			if ev.ReroutedTo != "" {
				meta.ReroutedFrom = ev.ReroutedFrom
				meta.ReroutedTo = ev.ReroutedTo
				meta.ReroutedReason = ev.ReroutedReason
			}
			appliedTier = ev.ServiceTier
			turnErr = ev.Error
			turnAPIErr = ev.TurnError
		}
		return nil
	})
	meta.ThreadID = threadID
	meta.TurnID = turnID
	meta.EffectiveModel = effectiveModel
	if err != nil {
		err = redactCredError(err, cred)
		errCode := "upstream_error"
		if apiErr, ok := err.(*APIError); ok && apiErr.Code != "" {
			errCode = apiErr.Code
		}
		if openedEnvelope && parsed.Protocol == "openai-response" && !isDownstreamStreamClosedErr(err) {
			failedResp := buildResponsesObject(respID, createdAt, effectiveModel, parsed.Effort, appliedTier, parsed.PreviousResponseID, "failed", textBuf.String(), reasoningBuf.String(), toolCalls, generatedImages, msgItemID, reasoningItemID, usage)
			failedResp["error"] = map[string]any{"code": errCode, "message": err.Error()}
			_ = emit(sseFrame("response.failed", map[string]any{"type": "response.failed", "sequence_number": seq, "response": failedResp}))
		}
		return meta, err
	}
	if turnAPIErr != nil {
		redactedErr := redactCredError(turnAPIErr, cred)
		errCode := "upstream_error"
		if apiErr, ok := redactedErr.(*APIError); ok && apiErr.Code != "" {
			errCode = apiErr.Code
		}
		if openedEnvelope && parsed.Protocol == "openai-response" {
			failedResp := buildResponsesObject(respID, createdAt, effectiveModel, parsed.Effort, appliedTier, parsed.PreviousResponseID, "failed", textBuf.String(), reasoningBuf.String(), toolCalls, generatedImages, msgItemID, reasoningItemID, usage)
			failedResp["error"] = map[string]any{"code": errCode, "message": redactedErr.Error()}
			_ = emit(sseFrame("response.failed", map[string]any{"type": "response.failed", "sequence_number": seq, "response": failedResp}))
		}
		return meta, redactedErr
	}
	if turnErr != "" {
		msg := redactSecrets(turnErr, cred)
		if openedEnvelope && parsed.Protocol == "openai-response" {
			failedResp := buildResponsesObject(respID, createdAt, effectiveModel, parsed.Effort, appliedTier, parsed.PreviousResponseID, "failed", textBuf.String(), reasoningBuf.String(), toolCalls, generatedImages, msgItemID, reasoningItemID, usage)
			failedResp["error"] = map[string]any{"code": "upstream_error", "message": msg}
			_ = emit(sseFrame("response.failed", map[string]any{"type": "response.failed", "sequence_number": seq, "response": failedResp}))
		}
		return meta, fail(502, "upstream_error", msg)
	}

	if err := emitOpening(); err != nil {
		return meta, err
	}
	if err := closeReasoning(); err != nil {
		return meta, err
	}
	if !textOpened && len(toolCalls) == 0 && len(generatedImages) == 0 {
		if err := openText(); err != nil {
			return meta, err
		}
	}
	if err := closeText(); err != nil {
		return meta, err
	}

	if parsed.Protocol == "openai-response" && parsed.Store && threadID != "" {
		s.sessions.saveChain(respID, threadID, cred.ID, effectiveModel)
	}
	if threadID != "" && len(toolCalls) == 0 && parsed.ConfigFingerprint != "" && len(parsed.FilteredTurns) > 0 && textBuf.Len() > 0 {
		nextHash := computeCompletedThreadHash(parsed.ConfigFingerprint, parsed.FilteredTurns, textBuf.String())
		s.sessions.saveConversationThread(nextHash, threadID, cred.AccountID, cred.ID, effectiveModel, appliedTier)
	}

	switch parsed.Protocol {
	case "openai-response":
		doneResp := buildResponsesObject(respID, createdAt, effectiveModel, parsed.Effort, appliedTier, parsed.PreviousResponseID, "completed", textBuf.String(), reasoningBuf.String(), toolCalls, generatedImages, msgItemID, reasoningItemID, usage)
		return meta, emit(sseFrame("response.completed", map[string]any{"type": "response.completed", "sequence_number": seq, "response": doneResp}))
	case "claude":
		stopReason := "end_turn"
		if len(toolCalls) > 0 {
			stopReason = "tool_use"
		}
		var inTok, cacheTok, outTok int64
		if usage != nil {
			inTok = usage.InputTokens
			cacheTok = usage.CachedInputTokens
			outTok = usage.OutputTokens
		}
		usageMap := map[string]any{"input_tokens": inTok, "output_tokens": outTok}
		if cacheTok > 0 {
			usageMap["cache_read_input_tokens"] = cacheTok
		}
		if err := emit(sseFrame("message_delta", map[string]any{
			"type":  "message_delta",
			"delta": map[string]any{"stop_reason": stopReason, "stop_sequence": nil},
			"usage": usageMap,
		})); err != nil {
			return meta, err
		}
		return meta, emit(sseFrame("message_stop", map[string]any{"type": "message_stop"}))
	default:
		finishReason := "stop"
		if len(toolCalls) > 0 {
			finishReason = "tool_calls"
		}
		tierOut := appliedTier
		if tierOut == "" {
			tierOut = "default"
		}
		if err := emit(mustJSON(map[string]any{
			"id": chatID, "object": "chat.completion.chunk", "created": createdAt, "model": effectiveModel, "service_tier": tierOut,
			"choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": finishReason}},
		})); err != nil {
			return meta, err
		}
		if parsed.IncludeUsage && usage != nil {
			return meta, emit(mustJSON(map[string]any{
				"id": chatID, "object": "chat.completion.chunk", "created": createdAt, "model": effectiveModel,
				"choices": []any{}, "usage": toChatUsage(usage),
			}))
		}
		return meta, nil
	}
}

var (
	reBearerToken  = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	reJWTToken     = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+`)
	reRefreshToken = regexp.MustCompile(`\brt[_.][A-Za-z0-9._-]{8,}`)
	reAPIKey       = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{12,}`)
	reJSONSecret   = regexp.MustCompile(`(?i)("(?:access_token|refresh_token|session_token|id_token|api_key|authorization)"\s*:\s*")[^"]+(")`)
)

func redactSecrets(msg string, cred Credential) string {
	if cred.AccessToken != "" {
		msg = strings.ReplaceAll(msg, cred.AccessToken, "[redacted]")
	}
	if cred.RefreshToken != "" {
		msg = strings.ReplaceAll(msg, cred.RefreshToken, "[redacted]")
	}
	if cred.SessionToken != "" {
		msg = strings.ReplaceAll(msg, cred.SessionToken, "[redacted]")
	}
	msg = reBearerToken.ReplaceAllString(msg, "${1}[redacted]")
	msg = reJWTToken.ReplaceAllString(msg, "[redacted-jwt]")
	msg = reRefreshToken.ReplaceAllString(msg, "[redacted-rt]")
	msg = reAPIKey.ReplaceAllString(msg, "[redacted-key]")
	msg = reJSONSecret.ReplaceAllString(msg, "${1}[redacted]${2}")
	return msg
}

func redactCredError(err error, cred Credential) error {
	if err == nil {
		return nil
	}
	if apiErr, ok := err.(*APIError); ok {
		cp := *apiErr
		cp.Message = redactSecrets(cp.Message, cred)
		return &cp
	}
	return fail(502, "upstream_error", redactSecrets(err.Error(), cred))
}
