package aeon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func makeTeamSeatJWT(accountID, userID, email, plan string, exp time.Time) string {
	authClaims := map[string]any{
		"chatgpt_plan_type": plan,
	}
	if accountID != "" {
		authClaims["chatgpt_account_id"] = accountID
	}
	if userID != "" {
		authClaims["chatgpt_user_id"] = userID
	}
	claims := map[string]any{
		"https://api.openai.com/auth": authClaims,
		"exp":                         float64(exp.Unix()),
	}
	if email != "" {
		claims["https://api.openai.com/profile"] = map[string]any{
			"email": email,
		}
	}
	return makeFakeJWT(claims)
}

func TestImportSameTeamWorkspaceDifferentSeatsNeverOverwrite(t *testing.T) {
	fh := newFakeHost()
	svc := NewService()
	svc.SetHost(fh.call)

	sharedWorkspace := "35711504-3e33-45c9-a096-59ffcbd7dcbd"
	atA := makeTeamSeatJWT(sharedWorkspace, "user-seat-A", "alice@icloud.com", "team", time.Now().Add(24*time.Hour))
	atB := makeTeamSeatJWT(sharedWorkspace, "user-seat-B", "bob@icloud.com", "team", time.Now().Add(24*time.Hour))

	respA, err := svc.mgmtImportCredentials(ManagementRequest{
		Method: http.MethodPost,
		Body: mustJSON(map[string]any{
			"access_token":  atA,
			"refresh_token": "rt_seat_a_1234567890",
		}),
	})
	if err != nil || respA.StatusCode != 201 {
		t.Fatalf("import seat A failed: status=%d err=%v body=%s", respA.StatusCode, err, string(respA.Body))
	}

	respB, err := svc.mgmtImportCredentials(ManagementRequest{
		Method: http.MethodPost,
		Body: mustJSON(map[string]any{
			"access_token":  atB,
			"refresh_token": "rt_seat_b_1234567890",
		}),
	})
	if err != nil || respB.StatusCode != 201 {
		t.Fatalf("import seat B failed: status=%d err=%v body=%s", respB.StatusCode, err, string(respB.Body))
	}

	svc.mu.RLock()
	credCount := len(svc.creds)
	emails := map[string]string{}
	for id, c := range svc.creds {
		emails[c.Email] = id
	}
	svc.mu.RUnlock()

	if credCount != 2 {
		t.Fatalf("expected 2 distinct team seat credentials, got %d (creds=%v)", credCount, emails)
	}
	if emails["alice@icloud.com"] == "" || emails["bob@icloud.com"] == "" {
		t.Fatalf("missing expected seats: %v", emails)
	}
	if emails["alice@icloud.com"] == emails["bob@icloud.com"] {
		t.Fatalf("team seats collided on same ID: %s", emails["alice@icloud.com"])
	}
	if len(fh.savedAuths) != 2 {
		t.Fatalf("expected 2 distinct auth files saved on disk, got %d", len(fh.savedAuths))
	}
}

func TestImportDifferentWorkspaceSameUserNeverOverwrite(t *testing.T) {
	fh := newFakeHost()
	svc := NewService()
	svc.SetHost(fh.call)

	atPersonal := makeTeamSeatJWT("acct-personal-1111", "user-same-001", "alice@icloud.com", "plus", time.Now().Add(24*time.Hour))
	atTeam := makeTeamSeatJWT("acct-team-2222", "user-same-001", "alice@icloud.com", "team", time.Now().Add(24*time.Hour))

	for _, at := range []string{atPersonal, atTeam} {
		resp, err := svc.mgmtImportCredentials(ManagementRequest{
			Method: http.MethodPost,
			Body:   mustJSON(map[string]any{"access_token": at}),
		})
		if err != nil || resp.StatusCode != 201 {
			t.Fatalf("import failed: status=%d err=%v body=%s", resp.StatusCode, err, string(resp.Body))
		}
	}

	svc.mu.RLock()
	credCount := len(svc.creds)
	svc.mu.RUnlock()
	if credCount != 2 || len(fh.savedAuths) != 2 {
		t.Fatalf("expected 2 distinct workspace credentials for same user, got creds=%d files=%d", credCount, len(fh.savedAuths))
	}
}

func TestImportLegacyAccountIDFileDoesNotOverwriteOtherSeatAndUpdatesSameSeat(t *testing.T) {
	fh := newFakeHost()
	svc := NewService()
	svc.SetHost(fh.call)

	sharedWorkspace := "35711504-3e33-45c9-a096-59ffcbd7dcbd"
	legacySum := sha256.Sum256([]byte(sharedWorkspace))
	legacyID := ProviderID + "-" + hex.EncodeToString(legacySum[:8])
	legacyFile := legacyID + ".json"

	atOldA := makeTeamSeatJWT(sharedWorkspace, "user-seat-A", "ruler-00-vodkas@icloud.com", "team", time.Now().Add(12*time.Hour))
	legacyCred := Credential{
		Type:         ProviderID,
		ID:           legacyID,
		Label:        "My Custom Seat A",
		AccessToken:  atOldA,
		RefreshToken: "rt_legacy_seat_a_999999",
		AccountID:    sharedWorkspace,
		UserID:       "user-seat-A",
		Email:        "ruler-00-vodkas@icloud.com",
		Plan:         "team",
		Priority:     10,
		ProxyURL:     "http://127.0.0.1:7890",
		Prefix:       "team-a",
		ExpiresAt:    time.Now().Add(12 * time.Hour).UnixMilli(),
	}
	if _, err := svc.handleAuthParse(mustJSON(map[string]any{
		"Provider": ProviderID,
		"FileName": legacyFile,
		"RawJSON":  mustJSON(legacyCred),
	})); err != nil {
		t.Fatalf("handleAuthParse legacy seat A failed: %v", err)
	}
	fh.savedAuths[legacyFile] = mustJSON(legacyCred)

	// 1. Import a DIFFERENT seat in the SAME Team workspace -> must NOT overwrite legacy Seat A.
	atB := makeTeamSeatJWT(sharedWorkspace, "user-seat-B", "second-seat@icloud.com", "team", time.Now().Add(24*time.Hour))
	respB, err := svc.mgmtImportCredentials(ManagementRequest{
		Method: http.MethodPost,
		Body:   mustJSON(map[string]any{"access_token": atB, "refresh_token": "rt_seat_b_8888888888"}),
	})
	if err != nil || respB.StatusCode != 201 {
		t.Fatalf("import seat B failed: status=%d err=%v body=%s", respB.StatusCode, err, string(respB.Body))
	}

	svc.mu.RLock()
	if len(svc.creds) != 2 {
		svc.mu.RUnlock()
		t.Fatalf("expected legacy Seat A + new Seat B = 2 creds, got %d", len(svc.creds))
	}
	gotA := svc.creds[legacyID]
	svc.mu.RUnlock()
	if gotA.Email != "ruler-00-vodkas@icloud.com" || gotA.AccessToken != atOldA {
		t.Fatalf("legacy Seat A was corrupted/overwritten by Seat B: %+v", gotA)
	}

	// 2. Re-import Seat A with a fresher AT (without RT / custom label) -> must update legacy Seat A in place, preserving RT & settings.
	atNewA := makeTeamSeatJWT(sharedWorkspace, "user-seat-A", "ruler-00-vodkas@icloud.com", "team", time.Now().Add(48*time.Hour))
	respA2, err := svc.mgmtImportCredentials(ManagementRequest{
		Method: http.MethodPost,
		Body:   mustJSON(map[string]any{"access_token": atNewA}),
	})
	if err != nil || respA2.StatusCode != 201 {
		t.Fatalf("re-import seat A failed: status=%d err=%v body=%s", respA2.StatusCode, err, string(respA2.Body))
	}

	svc.mu.RLock()
	if len(svc.creds) != 2 {
		svc.mu.RUnlock()
		t.Fatalf("re-importing legacy Seat A should update in place (expected 2 creds), got %d", len(svc.creds))
	}
	updatedA := svc.creds[legacyID]
	svc.mu.RUnlock()

	if updatedA.AccessToken != atNewA {
		t.Fatalf("expected Seat A access_token to be updated")
	}
	if updatedA.RefreshToken != "rt_legacy_seat_a_999999" {
		t.Fatalf("expected Seat A refresh_token to be preserved, got %q", updatedA.RefreshToken)
	}
	if updatedA.Label != "My Custom Seat A" || updatedA.ProxyURL != "http://127.0.0.1:7890" || updatedA.Priority != 10 || updatedA.Prefix != "team-a" {
		t.Fatalf("expected Seat A custom metadata preserved, got %+v", updatedA)
	}
	if len(fh.savedAuths) != 2 {
		t.Fatalf("expected exactly 2 files on disk (legacy Seat A + new Seat B), got %d", len(fh.savedAuths))
	}
}

func TestImportCollisionGuardWithoutUserOrEmail(t *testing.T) {
	fh := newFakeHost()
	svc := NewService()
	svc.SetHost(fh.call)

	sharedWorkspace := "acct-shared-no-user"
	at1 := makeTeamSeatJWT(sharedWorkspace, "", "", "team", time.Now().Add(24*time.Hour))
	at2 := makeTeamSeatJWT(sharedWorkspace, "", "", "team", time.Now().Add(48*time.Hour))

	for i, at := range []string{at1, at2} {
		resp, err := svc.mgmtImportCredentials(ManagementRequest{
			Method: http.MethodPost,
			Body: mustJSON(map[string]any{
				"access_token":  at,
				"refresh_token": "rt_opaque_token_" + string(rune('a'+i)) + "_1234567890",
			}),
		})
		if err != nil || resp.StatusCode != 201 {
			t.Fatalf("import %d failed: status=%d err=%v", i, resp.StatusCode, err)
		}
	}

	svc.mu.RLock()
	count := len(svc.creds)
	svc.mu.RUnlock()
	if count != 2 || len(fh.savedAuths) != 2 {
		t.Fatalf("expected collision guard to preserve both credentials, got creds=%d files=%d", count, len(fh.savedAuths))
	}
}

func TestHandleExecuteStreamPreFirstChunkErrorDoesNotPanicWaitGroup(t *testing.T) {
	fh := newFakeHost()
	fh.httpDo = func(_, _ string, _ http.Header, _ []byte) (hostHTTPResponse, error) {
		return hostHTTPResponse{
			StatusCode: 503,
			Body:       []byte(`{"error":{"message":"server overloaded"}}`),
		}, nil
	}
	svc := NewService()
	svc.SetHost(fh.call)
	svc.mu.Lock()
	svc.cfg.DirectUTLS = boolPtr(false)
	svc.cfg.WarmPool = false
	svc.mu.Unlock()

	at := makeTeamSeatJWT("acct-wg-test", "user-wg-test", "wg@example.com", "team", time.Now().Add(24*time.Hour))
	cred := buildCredentialFromTokens(at, "", "", "acct-wg-test", "wg", "manual")
	svc.mu.Lock()
	svc.creds[cred.ID] = cred
	svc.authFiles[cred.ID] = cred.ID + ".json"
	svc.mu.Unlock()

	req := ExecutorRequest{
		AuthID:       cred.ID,
		AuthProvider: ProviderID,
		Model:        "gpt-6.2-sol",
		Format:       "openai",
		Stream:       true,
		StreamID:     "stream-wg-panic-check",
		Payload: mustJSON(map[string]any{
			"model":    "gpt-6.2-sol",
			"stream":   true,
			"messages": []any{map[string]any{"role": "user", "content": "hi"}},
		}),
	}
	_, err := svc.Handle("executor.execute_stream", json.RawMessage(mustJSON(req)))
	if err == nil {
		t.Fatalf("expected upstream 503 error before first chunk")
	}

	// Verify plugin.shutdown WaitGroup is balanced (no negative counter panic and no hang).
	done := make(chan struct{})
	go func() {
		_, _ = svc.Handle("plugin.shutdown", json.RawMessage(`{}`))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("plugin.shutdown hung: WaitGroup counter leaked")
	}
}
