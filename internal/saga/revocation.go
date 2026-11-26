package saga

import (
	"errors"
	"sync"
)

var ErrStaleCredentialVersion = errors.New("stale event version rejected by monotonic revocation guard")

type RevocationCommand struct {
	IdempotencyKey string
	TenantID       string
	SubjectID      string
	Version        int
}

type PlaneTargets struct {
	RevokeNVUTOSessions func(tenantID, subjectID string) error
	RevokeHydraTokens   func(tenantID, subjectID string) error
	PruneSpiceDBTuples  func(tenantID, subjectID string) error
}

type Coordinator struct {
	mu             sync.Mutex
	completedSteps map[string]map[string]bool
	highWaterMark  map[string]int
}

func NewCoordinator() *Coordinator {
	return &Coordinator{
		completedSteps: make(map[string]map[string]bool),
		highWaterMark:  make(map[string]int),
	}
}

func (c *Coordinator) ExecuteRevocation(cmd RevocationCommand, targets PlaneTargets) error {
	if cmd.IdempotencyKey == "" || cmd.TenantID == "" || cmd.SubjectID == "" || cmd.Version < 1 {
		return errors.New("idempotency_key, tenant_id, subject_id, and positive version required")
	}
	principalKey := cmd.TenantID + ":" + cmd.SubjectID

	c.mu.Lock()
	if hw := c.highWaterMark[principalKey]; cmd.Version < hw {
		c.mu.Unlock()
		return ErrStaleCredentialVersion
	}
	if _, ok := c.completedSteps[cmd.IdempotencyKey]; !ok {
		c.completedSteps[cmd.IdempotencyKey] = make(map[string]bool)
	}
	done := c.completedSteps[cmd.IdempotencyKey]
	c.mu.Unlock()

	steps := []struct {
		name string
		fn   func(string, string) error
	}{
		{"nvuto_sessions", targets.RevokeNVUTOSessions},
		{"hydra_tokens", targets.RevokeHydraTokens},
		{"spicedb_tuples", targets.PruneSpiceDBTuples},
	}

	for _, step := range steps {
		if step.fn == nil {
			continue
		}
		c.mu.Lock()
		already := done[step.name]
		c.mu.Unlock()
		if already {
			continue
		}
		if err := step.fn(cmd.TenantID, cmd.SubjectID); err != nil {
			return err
		}
		c.mu.Lock()
		done[step.name] = true
		c.mu.Unlock()
	}

	c.mu.Lock()
	if cmd.Version > c.highWaterMark[principalKey] {
		c.highWaterMark[principalKey] = cmd.Version
	}
	c.mu.Unlock()
	return nil
}
