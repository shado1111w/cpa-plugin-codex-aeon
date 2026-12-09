package aeon

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"sort"
	"strings"
	"sync"
)

const (
	StrategyRoundRobin = "round-robin"
	StrategyFillFirst  = "fill-first"
	StrategyLeastUsed  = "least-used"
	StrategyRandom     = "random"
	StrategyPinned     = "pinned"
)

var ValidSchedulingStrategies = []string{
	StrategyRoundRobin,
	StrategyFillFirst,
	StrategyLeastUsed,
	StrategyRandom,
	StrategyPinned,
}

func NormalizeSchedulingStrategy(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case StrategyRoundRobin, "rr", "rotate":
		return StrategyRoundRobin
	case StrategyFillFirst, "priority", "first":
		return StrategyFillFirst
	case StrategyLeastUsed, "least_used", "least":
		return StrategyLeastUsed
	case StrategyRandom, "rand":
		return StrategyRandom
	case StrategyPinned, "pin", "fixed", "sticky":
		return StrategyPinned
	default:
		return StrategyRoundRobin
	}
}

type accountScheduler struct {
	mu       sync.Mutex
	rrCursor uint64
	counts   map[string]int64
}

func newAccountScheduler() *accountScheduler {
	return &accountScheduler{counts: map[string]int64{}}
}

type schedCandidate struct {
	ID       string
	Priority int
}

func (a *accountScheduler) countOf(id string) int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.counts[id]
}

func (a *accountScheduler) pick(candidates []schedCandidate, strategy, pinnedID string) (string, bool) {
	if len(candidates) == 0 {
		return "", false
	}
	strategy = NormalizeSchedulingStrategy(strategy)

	// Sort deterministically: highest priority first, then ID ascending.
	sorted := append([]schedCandidate(nil), candidates...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority > sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})

	a.mu.Lock()
	defer a.mu.Unlock()

	// Pinned strategy checks across all tiers for the pinned credential first.
	if strategy == StrategyPinned && pinnedID != "" {
		for _, c := range sorted {
			if c.ID == pinnedID {
				a.counts[c.ID]++
				return c.ID, true
			}
		}
		// Pinned credential is unavailable/cooled down: gracefully fall back to top priority.
	}

	// Restrict selection to the highest available priority tier.
	topPriority := sorted[0].Priority
	tier := make([]schedCandidate, 0, len(sorted))
	for _, c := range sorted {
		if c.Priority == topPriority {
			tier = append(tier, c)
		}
	}

	var chosen string
	switch strategy {
	case StrategyFillFirst, StrategyPinned:
		chosen = tier[0].ID

	case StrategyLeastUsed:
		best := tier[0]
		bestCount := a.counts[best.ID]
		for _, c := range tier[1:] {
			if cnt := a.counts[c.ID]; cnt < bestCount {
				best = c
				bestCount = cnt
			}
		}
		chosen = best.ID

	case StrategyRandom:
		var b [8]byte
		_, _ = rand.Read(b[:])
		idx := int(binary.LittleEndian.Uint64(b[:]) % uint64(len(tier)))
		chosen = tier[idx].ID

	default: // StrategyRoundRobin
		idx := int(a.rrCursor % uint64(len(tier)))
		a.rrCursor++
		chosen = tier[idx].ID
	}

	a.counts[chosen]++
	return chosen, true
}

// handleSchedulerPick implements CPA's "scheduler.pick" callback for codex-aeon credentials only.
func (s *Service) handleSchedulerPick(raw json.RawMessage) (any, error) {
	var req struct {
		Provider   string   `json:"Provider"`
		Providers  []string `json:"Providers"`
		Model      string   `json:"Model"`
		Candidates []struct {
			ID       string `json:"ID"`
			Provider string `json:"Provider"`
			Priority int    `json:"Priority"`
		} `json:"Candidates"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return map[string]any{"handled": false}, nil
	}

	// Only schedule codex-aeon candidates; never interfere with other CPA providers.
	var ours []schedCandidate
	s.mu.RLock()
	for _, c := range req.Candidates {
		if !strings.EqualFold(strings.TrimSpace(c.Provider), ProviderID) {
			continue
		}
		prio := c.Priority
		if stored, ok := s.creds[c.ID]; ok && stored.Priority != 0 && prio == 0 {
			prio = stored.Priority
		}
		ours = append(ours, schedCandidate{ID: c.ID, Priority: prio})
	}
	s.mu.RUnlock()

	if len(ours) == 0 {
		return map[string]any{"handled": false}, nil
	}

	cfg := s.getConfig()
	chosen, ok := s.scheduler.pick(ours, cfg.SchedulingStrategy, cfg.PinnedCredentialID)
	if !ok {
		return map[string]any{"handled": false}, nil
	}
	return map[string]any{
		"handled": true,
		"auth_id": chosen,
	}, nil
}

// pickCredentialForTest selects either an explicit credential or uses the configured multi-account strategy.
func (s *Service) pickCredentialForTest(requestedID, callbackID string) (Credential, error) {
	requestedID = strings.TrimSpace(requestedID)
	creds := s.listCredentialsSorted()
	if len(creds) == 0 {
		return Credential{}, fail(400, "auth_unavailable", "没有已导入的 Codex Aeon 凭据，请先在上方导入 AT / RT")
	}

	if requestedID != "" {
		for _, c := range creds {
			if c.ID == requestedID {
				if c.AccessToken == "" && c.RefreshToken == "" {
					return Credential{}, fail(400, "auth_unavailable", "所选凭据缺少 AT / RT")
				}
				fresh, changed, err := s.EnsureFreshCredential(c, callbackID)
				if err != nil {
					return Credential{}, fail(502, "auth_refresh_failed", err.Error())
				}
				if changed {
					s.mu.RLock()
					fn := s.authFiles[c.ID]
					s.mu.RUnlock()
					_ = s.persistCredential(fresh, fn)
				}
				return fresh, nil
			}
		}
		return Credential{}, fail(404, "not_found", "未找到指定的测试凭据")
	}

	byID := map[string]Credential{}
	var candidates []schedCandidate
	for _, c := range creds {
		if c.Disabled || (c.AccessToken == "" && c.RefreshToken == "") {
			continue
		}
		byID[c.ID] = c
		candidates = append(candidates, schedCandidate{ID: c.ID, Priority: c.Priority})
	}
	if len(candidates) == 0 {
		return Credential{}, fail(400, "auth_unavailable", "没有已启用的 Codex Aeon 凭据，请先启用至少一个凭据")
	}

	cfg := s.getConfig()
	chosenID, ok := s.scheduler.pick(candidates, cfg.SchedulingStrategy, cfg.PinnedCredentialID)
	if !ok {
		return Credential{}, fail(400, "auth_unavailable", "未能选择可用凭据")
	}
	c := byID[chosenID]
	fresh, changed, err := s.EnsureFreshCredential(c, callbackID)
	if err != nil {
		return Credential{}, fail(502, "auth_refresh_failed", err.Error())
	}
	if changed {
		s.mu.RLock()
		fn := s.authFiles[c.ID]
		s.mu.RUnlock()
		_ = s.persistCredential(fresh, fn)
	}
	return fresh, nil
}
