package telemetry

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

var ErrHighCardinalityOrPIILabel = errors.New("telemetry label rejected: high-cardinality or PII key forbidden")

var allowedLabelKeys = map[string]bool{
	"outcome": true,
	"route":   true,
	"plane":   true,
	"status":  true,
}

type Registry struct {
	mu       sync.Mutex
	counters map[string]uint64
}

func NewRegistry() *Registry {
	return &Registry{counters: make(map[string]uint64)}
}

func (r *Registry) IncCounter(metric string, labels map[string]string) error {
	switch metric {
	case "auth_login_total", "auth_refresh_reuse_total", "auth_stepup_total", "db_pool_wait_total":
	default:
		return fmt.Errorf("unregistered metric: %s", metric)
	}
	keys := make([]string, 0, len(labels))
	for k, v := range labels {
		lk := strings.ToLower(strings.TrimSpace(k))
		if !allowedLabelKeys[lk] || strings.Contains(v, "@") || len(v) > 64 {
			return ErrHighCardinalityOrPIILabel
		}
		keys = append(keys, lk+"="+v)
	}
	sort.Strings(keys)
	series := metric + "{" + strings.Join(keys, ",") + "}"
	r.mu.Lock()
	r.counters[series]++
	r.mu.Unlock()
	return nil
}

func (r *Registry) Value(series string) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counters[series]
}
