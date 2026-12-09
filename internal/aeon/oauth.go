package aeon

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type oauthSession struct {
	state        string
	codeVerifier string
	redirectURI  string
	expiresAt    time.Time
}

type oauthManager struct {
	mu       sync.Mutex
	sessions map[string]oauthSession
}

func newOAuthManager() *oauthManager {
	return &oauthManager{sessions: map[string]oauthSession{}}
}

func generatePKCE() (verifier, challenge string, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func (m *oauthManager) start() (oauthSession, string, error) {
	verifier, challenge, err := generatePKCE()
	if err != nil {
		return oauthSession{}, "", err
	}
	stateBuf := make([]byte, 16)
	if _, err := rand.Read(stateBuf); err != nil {
		return oauthSession{}, "", err
	}
	state := hex.EncodeToString(stateBuf)
	sess := oauthSession{
		state:        state,
		codeVerifier: verifier,
		redirectURI:  OAuthRedirectURI,
		expiresAt:    time.Now().Add(15 * time.Minute),
	}

	params := url.Values{
		"client_id":                  {OAuthClientID},
		"response_type":              {"code"},
		"redirect_uri":               {sess.redirectURI},
		"scope":                      {"openid email profile offline_access"},
		"state":                      {state},
		"code_challenge":             {challenge},
		"code_challenge_method":      {"S256"},
		"prompt":                     {"login"},
		"id_token_add_organizations": {"true"},
		"codex_cli_simplified_flow":  {"true"},
	}
	authURL := OAuthAuthURL + "?" + params.Encode()

	m.mu.Lock()
	now := time.Now()
	for k, v := range m.sessions {
		if now.After(v.expiresAt) {
			delete(m.sessions, k)
		}
	}
	m.sessions[state] = sess
	m.mu.Unlock()

	return sess, authURL, nil
}

func (m *oauthManager) pop(state string) (oauthSession, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[state]
	if !ok {
		return oauthSession{}, false
	}
	if time.Now().After(sess.expiresAt) {
		delete(m.sessions, state)
		return oauthSession{}, false
	}
	delete(m.sessions, state)
	return sess, true
}

func (m *oauthManager) restore(sess oauthSession) {
	m.mu.Lock()
	m.sessions[sess.state] = sess
	m.mu.Unlock()
}

// ParseOAuthCallbackInput extracts (code, state) from a full callback URL, query string, or raw code.
func ParseOAuthCallbackInput(input, fallbackState string) (code, state string, err error) {
	raw := strings.TrimSpace(input)
	if raw == "" {
		return "", "", fail(400, "invalid_request", "请粘贴浏览器跳转后的回调 URL 或授权码 code")
	}
	if strings.Contains(raw, "://") {
		u, parseErr := url.Parse(raw)
		if parseErr != nil {
			return "", "", fail(400, "invalid_request", "回调 URL 格式无效: "+parseErr.Error())
		}
		q := u.Query()
		if errDesc := firstNonEmpty(q.Get("error_description"), q.Get("error")); errDesc != "" {
			return "", "", fail(400, "oauth_error", "OpenAI OAuth 返回错误: "+errDesc)
		}
		code = strings.TrimSpace(q.Get("code"))
		state = firstNonEmpty(strings.TrimSpace(q.Get("state")), strings.TrimSpace(fallbackState))
	} else if strings.Contains(raw, "code=") {
		q, parseErr := url.ParseQuery(strings.TrimPrefix(raw, "?"))
		if parseErr != nil {
			return "", "", fail(400, "invalid_request", "回调参数格式无效")
		}
		code = strings.TrimSpace(q.Get("code"))
		state = firstNonEmpty(strings.TrimSpace(q.Get("state")), strings.TrimSpace(fallbackState))
	} else {
		code = raw
		state = strings.TrimSpace(fallbackState)
	}

	if code == "" {
		return "", "", fail(400, "invalid_request", "未在回调内容中找到授权码 code")
	}
	if state == "" {
		return "", "", fail(400, "invalid_request", "缺少 state 参数，请先点击「生成 OAuth 登录链接」并粘贴完整回调 URL")
	}
	return code, state, nil
}

// ExchangeOAuthCode trades an OpenAI OAuth PKCE authorization code for AT + RT + IDToken.
func (s *Service) ExchangeOAuthCode(callbackInput, fallbackState, label, callbackID string) (Credential, error) {
	code, state, err := ParseOAuthCallbackInput(callbackInput, fallbackState)
	if err != nil {
		return Credential{}, err
	}
	sess, ok := s.oauth.pop(state)
	if !ok {
		return Credential{}, fail(400, "invalid_state", "OAuth state 无效或已过期（有效期 15 分钟），请重新生成登录链接")
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {OAuthClientID},
		"code":          {code},
		"redirect_uri":  {sess.redirectURI},
		"code_verifier": {sess.codeVerifier},
	}
	resp, err := s.hostHTTPDo(callbackID, http.MethodPost, OAuthTokenURL, http.Header{
		"Content-Type":         []string{"application/x-www-form-urlencoded"},
		"Accept":               []string{"application/json"},
		"User-Agent":           []string{CodexUserAgent},
		"Originator":           []string{CodexOriginator},
		"X-OpenAI-Product-Sku": []string{CodexProductSKU},
	}, []byte(form.Encode()))
	if err != nil {
		s.oauth.restore(sess)
		return Credential{}, fail(502, "transient_transport", "换取 Token 网络请求失败: "+err.Error())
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
		return Credential{}, fail(502, "oauth_exchange_failed", "OpenAI OAuth 换取 AT/RT 失败: "+msg)
	}

	at := asString(data["access_token"])
	rt := asString(data["refresh_token"])
	idToken := asString(data["id_token"])
	if at == "" {
		return Credential{}, fail(502, "oauth_exchange_failed", "OpenAI OAuth 响应中缺少 access_token")
	}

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
		Label:        strings.TrimSpace(label),
		AccessToken:  at,
		RefreshToken: rt,
		IDToken:      idToken,
		AccountID:    meta.AccountID,
		Email:        meta.Email,
		Plan:         meta.Plan,
		UserID:       meta.UserID,
		ExpiresAt:    exp,
		Source:       "oauth-pkce",
	}
	c.ID = stableCredentialID(c)
	if c.Label == "" {
		c.Label = defaultCredLabel(c)
	}

	if _, err := s.upsertCredential(c, callbackID, true); err != nil {
		return Credential{}, err
	}
	return c, nil
}
