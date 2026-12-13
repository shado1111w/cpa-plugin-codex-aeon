package aeon

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// TokenMeta holds claims extracted from ChatGPT/OpenAI JWT tokens.
type TokenMeta struct {
	AccountID string
	Email     string
	Plan      string
	ExpiresAt int64 // Unix ms
	UserID    string
}

// DecodeJWTPayload decodes the payload segment of a JWT without verifying signature.
func DecodeJWTPayload(jwt string) map[string]any {
	parts := strings.Split(strings.TrimSpace(jwt), ".")
	if len(parts) < 2 {
		return nil
	}
	seg := parts[1]
	seg = strings.ReplaceAll(seg, "-", "+")
	seg = strings.ReplaceAll(seg, "_", "/")
	if rem := len(seg) % 4; rem != 0 {
		seg += strings.Repeat("=", 4-rem)
	}
	raw, err := base64.StdEncoding.DecodeString(seg)
	if err != nil {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func validUpstreamAccountID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.Contains(s, "@") {
		return ""
	}
	return s
}

// resolveUpstreamAccountID returns the real upstream ChatGPT-Account-Id, prioritizing the Access Token JWT's
// https://api.openai.com/auth -> chatgpt_account_id claim over saved AccountID fields and never returning an email.
func resolveUpstreamAccountID(cred Credential) string {
	meta := ExtractTokenMeta(cred.AccessToken, cred.IDToken, cred.AccountID)
	return validUpstreamAccountID(meta.AccountID)
}

// ExtractTokenMeta reads account_id, email, plan, exp, and user_id from AT / ID token JWTs.
// Priority for AccountID: AT JWT auth.chatgpt_account_id > ID JWT auth.chatgpt_account_id > JWT account_id > explicitAccountID (never email).
func ExtractTokenMeta(accessToken, idToken, explicitAccountID string) TokenMeta {
	ap := DecodeJWTPayload(accessToken)
	ip := DecodeJWTPayload(idToken)

	apAuth := asMap(ap["https://api.openai.com/auth"])
	ipAuth := asMap(ip["https://api.openai.com/auth"])
	authClaim := apAuth
	if len(authClaim) == 0 {
		authClaim = ipAuth
	}
	profileClaim := asMap(ap["https://api.openai.com/profile"])
	if len(profileClaim) == 0 {
		profileClaim = asMap(ip["https://api.openai.com/profile"])
	}

	accountID := firstNonEmpty(
		validUpstreamAccountID(asString(apAuth["chatgpt_account_id"])),
		validUpstreamAccountID(asString(ipAuth["chatgpt_account_id"])),
		validUpstreamAccountID(asString(ap["account_id"])),
		validUpstreamAccountID(asString(ip["account_id"])),
		validUpstreamAccountID(explicitAccountID),
	)
	email := firstNonEmpty(
		asString(profileClaim["email"]),
		asString(ip["email"]),
		asString(ap["email"]),
	)
	plan := firstNonEmpty(
		asString(authClaim["chatgpt_plan_type"]),
		asString(authClaim["plan_type"]),
	)
	userID := firstNonEmpty(
		asString(authClaim["chatgpt_user_id"]),
		asString(authClaim["user_id"]),
		asString(ip["sub"]),
		asString(ap["sub"]),
	)

	var expiresAt int64
	if expSec := asFloat(ap["exp"]); expSec > 0 {
		expiresAt = int64(expSec * 1000)
	}

	return TokenMeta{
		AccountID: accountID,
		Email:     email,
		Plan:      plan,
		ExpiresAt: expiresAt,
		UserID:    userID,
	}
}

// ParseCodexAuthJSON parses ~/.codex/auth.json, ChatGPT /api/auth/session JSON, CPA codex JSON, or flat AT/RT JSON.
func ParseCodexAuthJSON(raw []byte, source string) (Credential, error) {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return Credential{}, fmt.Errorf("invalid auth JSON: %w", err)
	}
	tokens := asMap(root["tokens"])
	if len(tokens) == 0 {
		tokens = root
	}
	userObj := asMap(root["user"])
	acctObj := asMap(root["account"])

	at := firstNonEmpty(
		asString(tokens["access_token"]),
		asString(tokens["accessToken"]),
		asString(tokens["access"]),
		asString(tokens["at"]),
		asString(root["access_token"]),
		asString(root["accessToken"]),
		asString(root["at"]),
	)
	rt := firstNonEmpty(
		asString(tokens["refresh_token"]),
		asString(tokens["refreshToken"]),
		asString(tokens["refresh"]),
		asString(tokens["rt"]),
		asString(root["refresh_token"]),
		asString(root["refreshToken"]),
		asString(root["rt"]),
	)
	idToken := firstNonEmpty(
		asString(tokens["id_token"]),
		asString(tokens["idToken"]),
		asString(root["id_token"]),
		asString(root["idToken"]),
	)
	sessionToken := firstNonEmpty(
		asString(tokens["session_token"]),
		asString(tokens["sessionToken"]),
		asString(root["session_token"]),
		asString(root["sessionToken"]),
	)
	explicitAcct := firstNonEmpty(
		asString(tokens["account_id"]),
		asString(tokens["accountId"]),
		asString(root["account_id"]),
		asString(root["accountId"]),
		asString(acctObj["id"]),
	)

	if at == "" && rt == "" && sessionToken == "" {
		return Credential{}, fmt.Errorf("JSON 中未找到 access_token / accessToken、refresh_token / refreshToken 或 sessionToken")
	}

	meta := ExtractTokenMeta(at, idToken, explicitAcct)
	email := firstNonEmpty(meta.Email, asString(root["email"]), asString(userObj["email"]))
	userID := firstNonEmpty(meta.UserID, asString(root["user_id"]), asString(root["userId"]), asString(userObj["id"]))
	plan := firstNonEmpty(meta.Plan, asString(root["plan"]), asString(root["plan_type"]), asString(root["planType"]), asString(acctObj["planType"]))
	label := firstNonEmpty(asString(root["label"]), email)

	exp := meta.ExpiresAt
	if exp == 0 {
		if rawExp := firstNonEmpty(asString(root["expired"]), asString(root["expires"])); rawExp != "" {
			if t, err := time.Parse(time.RFC3339, rawExp); err == nil {
				exp = t.UnixMilli()
			}
		} else if rawExpMs := int64(asFloat(root["expires_at"])); rawExpMs > 0 {
			exp = rawExpMs
		}
	}

	c := Credential{
		Type:         ProviderID,
		Label:        label,
		AccessToken:  at,
		RefreshToken: rt,
		SessionToken: sessionToken,
		IDToken:      idToken,
		AccountID:    meta.AccountID,
		Email:        email,
		Plan:         plan,
		UserID:       userID,
		ExpiresAt:    exp,
		Source:       source,
	}
	c.ID = stableCredentialID(c)
	if c.Label == "" {
		c.Label = defaultCredLabel(c)
	}
	return c, nil
}

// ParseFlexibleImport accepts JSON object, JSON array, or line-delimited AT/RT text.
func ParseFlexibleImport(rawText, explicitAT, explicitRT, label string) ([]Credential, error) {
	explicitAT = cleanTokenInput(explicitAT)
	explicitRT = cleanTokenInput(explicitRT)
	rawText = stripCodeFence(strings.TrimSpace(rawText))

	// If the user pasted JSON (or AT|RT line) directly into the AT/RT single-line input box, handle it seamlessly.
	if rawText == "" && (strings.HasPrefix(explicitAT, "{") || strings.HasPrefix(explicitAT, "[") || strings.Contains(explicitAT, "|")) {
		rawText = stripCodeFence(explicitAT)
		explicitAT = ""
	}
	if rawText == "" && (strings.HasPrefix(explicitRT, "{") || strings.HasPrefix(explicitRT, "[") || strings.Contains(explicitRT, "|")) {
		rawText = stripCodeFence(explicitRT)
		explicitRT = ""
	}

	if rawText == "" && (explicitAT != "" || explicitRT != "") {
		if explicitAT != "" && isRefreshTokenPrefix(explicitAT) && explicitRT == "" {
			explicitRT = explicitAT
			explicitAT = ""
		}
		if explicitAT != "" && !looksLikeToken(explicitAT) {
			return nil, fail(400, "invalid_request", "Access Token 格式无效（如粘贴的是 JSON 请贴到下方大输入框，或检查是否包含多余字符）")
		}
		var sessionTok string
		if explicitRT != "" {
			if !looksLikeToken(explicitRT) {
				return nil, fail(400, "invalid_request", "Refresh Token 格式无效")
			}
			// ChatGPT web sessionToken is a 5-part JWE (4 dots, starts with eyJ).
			if strings.HasPrefix(explicitRT, "eyJ") && strings.Count(explicitRT, ".") == 4 {
				sessionTok = explicitRT
				explicitRT = ""
			}
		}
		c := buildCredentialFromTokens(explicitAT, explicitRT, "", "", label, "manual")
		if sessionTok != "" {
			c.SessionToken = sessionTok
			c.ID = stableCredentialID(c)
		}
		return []Credential{c}, nil
	}
	if rawText == "" {
		return nil, fail(400, "invalid_request", "请提供 Access Token、Refresh Token 或 auth.json / session JSON 内容")
	}

	// 1. JSON array
	if strings.HasPrefix(rawText, "[") {
		var items []json.RawMessage
		if err := json.Unmarshal([]byte(rawText), &items); err == nil {
			var out []Credential
			for _, item := range items {
				if c, err := ParseCodexAuthJSON(item, "manual"); err == nil {
					if label != "" && len(items) == 1 {
						c.Label = label
					}
					out = append(out, c)
				}
			}
			if len(out) > 0 {
				return out, nil
			}
			return nil, fail(400, "invalid_request", "JSON 数组中未找到有效的 access_token / refresh_token")
		}
		return nil, fail(400, "invalid_request", "JSON 数组格式不完整或有语法错误")
	}

	// 2. Single JSON object
	if strings.HasPrefix(rawText, "{") {
		if json.Valid([]byte(rawText)) {
			c, err := ParseCodexAuthJSON([]byte(rawText), "manual")
			if err != nil {
				return nil, fail(400, "invalid_request", err.Error())
			}
			if label != "" {
				c.Label = label
			}
			return []Credential{c}, nil
		}
		// Check if it's NDJSON (multiple JSON objects, one per line); otherwise reject broken JSON clearly.
		var ndjsonOut []Credential
		for _, line := range strings.Split(rawText, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "{") && json.Valid([]byte(line)) {
				if c, err := ParseCodexAuthJSON([]byte(line), "manual"); err == nil {
					ndjsonOut = append(ndjsonOut, c)
				}
			}
		}
		if len(ndjsonOut) > 0 {
			return ndjsonOut, nil
		}
		return nil, fail(400, "invalid_request", "JSON 格式不完整或有语法错误，请检查粘贴内容是否完整")
	}

	// 3. Line-by-line (JSON lines, AT|RT, AT RT, AT,RT, single AT or single RT)
	lines := strings.Split(rawText, "\n")
	var out []Credential
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "{") {
			if c, err := ParseCodexAuthJSON([]byte(line), "manual"); err == nil {
				out = append(out, c)
				continue
			}
			continue
		}
		at, rt := splitTokenLine(line)
		if at == "" && rt == "" {
			continue
		}
		c := buildCredentialFromTokens(at, rt, "", "", "", "manual")
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fail(400, "invalid_request", "未能解析出有效的 AT / RT 或 JSON 凭据")
	}
	if len(out) == 1 && strings.TrimSpace(label) != "" {
		out[0].Label = strings.TrimSpace(label)
	}
	return out, nil
}

func stripCodeFence(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		if nl := strings.IndexByte(s, '\n'); nl >= 0 {
			s = s[nl+1:]
		}
		if idx := strings.LastIndex(s, "```"); idx >= 0 {
			s = s[:idx]
		}
		s = strings.TrimSpace(s)
	}
	if len(s) >= 2 && strings.HasPrefix(s, "`") && strings.HasSuffix(s, "`") {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func cleanTokenInput(s string) string {
	s = stripCodeFence(strings.TrimSpace(s))
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "Bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	s = strings.TrimRight(s, ",;")
	return strings.TrimSpace(s)
}

func isRefreshTokenPrefix(tok string) bool {
	return strings.HasPrefix(tok, "rt_") || strings.HasPrefix(tok, "rt.")
}

func looksLikeToken(tok string) bool {
	if len(tok) < 16 {
		return false
	}
	return !strings.ContainsAny(tok, " \t\r\n{}\"'`:,")
}

func splitTokenLine(line string) (at, rt string) {
	var parts []string
	switch {
	case strings.Contains(line, "|"):
		parts = strings.Split(line, "|")
	case strings.Contains(line, "\t"):
		parts = strings.Split(line, "\t")
	case strings.Contains(line, ","):
		parts = strings.Split(line, ",")
	default:
		parts = strings.Fields(line)
	}
	for _, p := range parts {
		tok := strings.TrimSpace(p)
		if !looksLikeToken(tok) {
			continue
		}
		if isRefreshTokenPrefix(tok) {
			if rt == "" {
				rt = tok
			}
			continue
		}
		if strings.Count(tok, ".") == 2 && strings.HasPrefix(tok, "eyJ") {
			if at == "" {
				at = tok
			}
			continue
		}
		if at == "" {
			at = tok
		} else if rt == "" {
			rt = tok
		}
	}
	return at, rt
}

func buildCredentialFromTokens(at, rt, idToken, accountID, label, source string) Credential {
	meta := ExtractTokenMeta(at, idToken, accountID)
	c := Credential{
		Type:         ProviderID,
		Label:        strings.TrimSpace(label),
		AccessToken:  strings.TrimSpace(at),
		RefreshToken: strings.TrimSpace(rt),
		IDToken:      strings.TrimSpace(idToken),
		AccountID:    meta.AccountID,
		Email:        meta.Email,
		Plan:         meta.Plan,
		UserID:       meta.UserID,
		ExpiresAt:    meta.ExpiresAt,
		Source:       source,
	}
	c.ID = stableCredentialID(c)
	if c.Label == "" {
		c.Label = defaultCredLabel(c)
	}
	return c
}

func credentialPrincipalKey(c Credential) string {
	acct := validUpstreamAccountID(c.AccountID)
	uid := strings.TrimSpace(c.UserID)
	email := strings.ToLower(strings.TrimSpace(c.Email))
	switch {
	case acct != "" && uid != "":
		return "acct:" + acct + "|user:" + uid
	case acct != "" && email != "":
		return "acct:" + acct + "|email:" + email
	case uid != "":
		return "user:" + uid
	case email != "":
		return "email:" + email
	case acct != "":
		return "acct:" + acct
	default:
		return firstNonEmpty(strings.TrimSpace(c.RefreshToken), strings.TrimSpace(c.SessionToken), strings.TrimSpace(c.AccessToken))
	}
}

func stableCredentialID(c Credential) string {
	key := credentialPrincipalKey(c)
	sum := sha256.Sum256([]byte(key))
	return ProviderID + "-" + hex.EncodeToString(sum[:8])
}

// sameCredentialPrincipal reports whether two credentials belong to the exact same
// (workspace/account, user) seat. Team/Business/Enterprise seats share AccountID,
// so AccountID alone never implies the same credential.
func sameCredentialPrincipal(a, b Credential) bool {
	acctA := validUpstreamAccountID(a.AccountID)
	acctB := validUpstreamAccountID(b.AccountID)
	uidA := strings.TrimSpace(a.UserID)
	uidB := strings.TrimSpace(b.UserID)
	emailA := strings.ToLower(strings.TrimSpace(a.Email))
	emailB := strings.ToLower(strings.TrimSpace(b.Email))

	if acctA != "" && acctB != "" && acctA != acctB {
		return false
	}
	if uidA != "" && uidB != "" {
		if uidA != uidB {
			return false
		}
		if emailA != "" && emailB != "" && emailA != emailB {
			return false
		}
		return acctA == acctB || acctA == "" || acctB == ""
	}
	if emailA != "" && emailB != "" {
		if emailA != emailB {
			return false
		}
		return acctA == acctB || acctA == "" || acctB == ""
	}
	if rtA, rtB := strings.TrimSpace(a.RefreshToken), strings.TrimSpace(b.RefreshToken); rtA != "" && rtB != "" {
		return rtA == rtB
	}
	if stA, stB := strings.TrimSpace(a.SessionToken), strings.TrimSpace(b.SessionToken); stA != "" && stB != "" {
		return stA == stB
	}
	if atA, atB := strings.TrimSpace(a.AccessToken), strings.TrimSpace(b.AccessToken); atA != "" && atB != "" {
		return atA == atB
	}
	return false
}

func defaultCredLabel(c Credential) string {
	if c.Email != "" {
		if c.Plan != "" {
			return c.Email + " (" + c.Plan + ")"
		}
		return c.Email
	}
	if c.AccountID != "" {
		short := c.AccountID
		if len(short) > 12 {
			short = short[:12]
		}
		return "Codex " + short
	}
	if len(c.ID) > 16 {
		return c.ID
	}
	return "Codex Aeon"
}

// RefreshOAuthToken exchanges a refresh_token for a fresh access_token via CPA host HTTP.
func (s *Service) RefreshOAuthToken(refreshToken, callbackID string) (Credential, error) {
	rt := strings.TrimSpace(refreshToken)
	if rt == "" {
		return Credential{}, fail(401, "auth_expired", "missing refresh_token")
	}
	body := mustJSON(map[string]any{
		"grant_type":    "refresh_token",
		"client_id":     OAuthClientID,
		"refresh_token": rt,
	})
	resp, err := s.hostHTTPDo(callbackID, http.MethodPost, OAuthTokenURL, http.Header{
		"Content-Type":         []string{"application/json"},
		"Accept":               []string{"application/json"},
		"User-Agent":           []string{CodexUserAgent},
		"Originator":           []string{CodexOriginator},
		"X-OpenAI-Product-Sku": []string{CodexProductSKU},
	}, body)
	if err != nil {
		return Credential{}, fail(502, "transient_transport", "OpenAI OAuth refresh transport error: "+err.Error())
	}
	var data map[string]any
	_ = json.Unmarshal(resp.Body, &data)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := firstNonEmpty(
			asString(data["error_description"]),
			asString(asMap(data["error"])["message"]),
			asString(data["error"]),
			fmt.Sprintf("HTTP %d", resp.StatusCode),
		)
		status := resp.StatusCode
		if status == 400 {
			status = 401
		}
		return Credential{}, fail(status, "auth_refresh_failed", "OpenAI OAuth refresh failed: "+msg)
	}
	at := asString(data["access_token"])
	if at == "" {
		return Credential{}, fail(502, "auth_refresh_failed", "OpenAI OAuth refresh returned no access_token")
	}
	nextRT := firstNonEmpty(asString(data["refresh_token"]), rt)
	idToken := asString(data["id_token"])
	meta := ExtractTokenMeta(at, idToken, "")
	exp := meta.ExpiresAt
	if exp == 0 {
		if sec := asFloat(data["expires_in"]); sec > 0 {
			exp = time.Now().Add(time.Duration(sec) * time.Second).UnixMilli()
		} else {
			exp = time.Now().Add(time.Hour).UnixMilli()
		}
	}
	c := Credential{
		Type:         ProviderID,
		AccessToken:  at,
		RefreshToken: nextRT,
		IDToken:      idToken,
		AccountID:    meta.AccountID,
		Email:        meta.Email,
		Plan:         meta.Plan,
		UserID:       meta.UserID,
		ExpiresAt:    exp,
	}
	c.ID = stableCredentialID(c)
	c.Label = defaultCredLabel(c)
	return c, nil
}

// RefreshSessionToken attempts to refresh a ChatGPT Web accessToken using its __Secure-next-auth.session-token cookie.
func (s *Service) RefreshSessionToken(sessionToken, callbackID string) (Credential, error) {
	st := strings.TrimSpace(sessionToken)
	if st == "" {
		return Credential{}, fail(401, "auth_expired", "missing session_token")
	}
	resp, err := s.hostHTTPDo(callbackID, http.MethodGet, ChatGPTSessionURL, http.Header{
		"Accept":     []string{"application/json"},
		"Cookie":     []string{"__Secure-next-auth.session-token=" + st},
		"User-Agent": []string{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
	}, nil)
	if err != nil {
		return Credential{}, fail(502, "transient_transport", "ChatGPT session 刷新网络失败: "+err.Error())
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Credential{}, fail(502, "session_refresh_failed", fmt.Sprintf("ChatGPT session 刷新失败 (HTTP %d，可能被 Cloudflare 拦截或已失效，建议使用 OAuth 登录获取 RT)", resp.StatusCode))
	}
	c, err := ParseCodexAuthJSON(resp.Body, "manual")
	if err != nil || c.AccessToken == "" {
		return Credential{}, fail(502, "session_refresh_failed", "ChatGPT session 响应未返回有效 accessToken（sessionToken 可能已失效）")
	}
	if c.SessionToken == "" {
		c.SessionToken = st
	}
	return c, nil
}

// EnsureFreshCredential picks up fresher CPA Codex tokens if linked, or refreshes via RT / sessionToken if expiring within 2 minutes.
func (s *Service) EnsureFreshCredential(c Credential, callbackID string) (Credential, bool, error) {
	nowMs := time.Now().UnixMilli()

	// 1. If linked to a CPA native codex auth record, check if CPA already refreshed it.
	if c.Source == "cpa-codex" && c.SourceAuthIndex != "" && (c.AccessToken == "" || (c.ExpiresAt > 0 && c.ExpiresAt-nowMs < 120_000)) {
		if fresher, ok := s.readCPACodexAuth(c.SourceAuthIndex); ok && fresher.AccessToken != "" && fresher.ExpiresAt > c.ExpiresAt {
			c.AccessToken = fresher.AccessToken
			if fresher.RefreshToken != "" {
				c.RefreshToken = fresher.RefreshToken
			}
			if fresher.IDToken != "" {
				c.IDToken = fresher.IDToken
			}
			if fresher.AccountID != "" {
				c.AccountID = fresher.AccountID
			}
			c.ExpiresAt = fresher.ExpiresAt
			return c, true, nil
		}
	}

	// 2. Refresh via OpenAI OAuth RT (preferred) or ChatGPT sessionToken (fallback) if AT is missing or expiring within 2 minutes.
	needsRefresh := c.AccessToken == "" || (c.ExpiresAt > 0 && c.ExpiresAt-nowMs < 120_000)
	if needsRefresh && (c.RefreshToken != "" || c.SessionToken != "") {
		var refreshed Credential
		var err error
		if c.RefreshToken != "" {
			refreshed, err = s.RefreshOAuthToken(c.RefreshToken, callbackID)
		} else {
			refreshed, err = s.RefreshSessionToken(c.SessionToken, callbackID)
		}
		if err != nil {
			if c.AccessToken != "" && c.ExpiresAt > nowMs {
				// Still marginally valid, let upstream decide.
				return c, false, nil
			}
			return c, false, err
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
		if refreshed.UserID != "" {
			c.UserID = refreshed.UserID
		}
		c.ExpiresAt = refreshed.ExpiresAt
		return c, true, nil
	}

	if c.AccessToken == "" {
		return c, false, fail(401, "auth_expired", "Codex Aeon credential has no access_token")
	}
	return c, false, nil
}

// ForceRefreshCredential forces a token refresh via OAuth RT (preferred) or sessionToken after an upstream 401.
// Returns changed=true only when upstream returned a strictly different access_token.
func (s *Service) ForceRefreshCredential(c Credential, callbackID string) (Credential, bool, error) {
	if c.RefreshToken == "" && c.SessionToken == "" {
		return c, false, nil
	}
	oldAT := c.AccessToken
	var refreshed Credential
	var err error
	if c.RefreshToken != "" {
		refreshed, err = s.RefreshOAuthToken(c.RefreshToken, callbackID)
	} else {
		refreshed, err = s.RefreshSessionToken(c.SessionToken, callbackID)
	}
	if err != nil {
		return c, false, err
	}
	if refreshed.AccessToken == "" || refreshed.AccessToken == oldAT {
		return c, false, nil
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
	if refreshed.UserID != "" {
		c.UserID = refreshed.UserID
	}
	c.ExpiresAt = refreshed.ExpiresAt
	return c, true, nil
}

func isAuthExpiredErr(err error) bool {
	if err == nil {
		return false
	}
	if apiErr, ok := err.(*APIError); ok {
		return apiErr.Status == 401 || apiErr.Code == "auth_expired"
	}
	return false
}

func (s *Service) readCPACodexAuth(authIndex string) (Credential, bool) {
	var resp struct {
		JSON json.RawMessage `json:"json"`
	}
	if err := s.call("host.auth.get", map[string]any{"auth_index": authIndex}, &resp); err != nil || len(resp.JSON) == 0 {
		return Credential{}, false
	}
	c, err := ParseCodexAuthJSON(resp.JSON, "cpa-codex")
	if err != nil {
		return Credential{}, false
	}
	c.SourceAuthIndex = authIndex
	return c, true
}

// ImportFromCPACodex reads CPA's existing built-in "codex" OAuth credentials via host.auth.list + host.auth.get
// and imports their AT/RT as codex-aeon credentials without touching CPA's own codex files.
func (s *Service) ImportFromCPACodex(callbackID string) (imported int, skipped int, errs []string) {
	var listResp struct {
		Files []struct {
			ID        string `json:"id"`
			AuthIndex string `json:"auth_index"`
			Name      string `json:"name"`
			Type      string `json:"type"`
			Provider  string `json:"provider"`
			Disabled  bool   `json:"disabled"`
			Email     string `json:"email"`
		} `json:"files"`
	}
	if err := s.call("host.auth.list", struct{}{}, &listResp); err != nil {
		return 0, 0, []string{"host.auth.list failed: " + err.Error()}
	}
	for _, entry := range listResp.Files {
		prov := strings.ToLower(strings.TrimSpace(firstNonEmpty(entry.Provider, entry.Type)))
		if prov != "codex" || entry.Disabled || entry.AuthIndex == "" {
			continue
		}
		c, ok := s.readCPACodexAuth(entry.AuthIndex)
		if !ok {
			continue
		}
		if c.Email == "" && entry.Email != "" {
			c.Email = entry.Email
		}
		if c.Label == "" {
			c.Label = defaultCredLabel(c)
		}
		added, err := s.upsertCredential(c, callbackID, false)
		if err != nil {
			errs = append(errs, err.Error())
		} else if added {
			imported++
		} else {
			skipped++
		}
	}
	return imported, skipped, errs
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok && m != nil {
		return m
	}
	return nil
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func asFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err == nil {
			return f
		}
		return 0
	default:
		return 0
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
