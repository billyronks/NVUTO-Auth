package resilience

import (
	"context"
	"errors"
)

var ErrBulkheadSaturated = errors.New("bulkhead saturated: failing closed with 503 to protect hot auth lanes")

type Bulkhead struct {
	sem chan struct{}
}

func NewBulkhead(maxConcurrency int) *Bulkhead {
	if maxConcurrency <= 0 {
		maxConcurrency = 1
	}
	return &Bulkhead{sem: make(chan struct{}, maxConcurrency)}
}

// TryExecute acquires a bulkhead slot without unbounded queueing or blocks until ctx expires.
func (b *Bulkhead) TryExecute(ctx context.Context, fn func(context.Context) error) error {
	select {
	case b.sem <- struct{}{}:
		defer func() { <-b.sem }()
		return fn(ctx)
	case <-ctx.Done():
		return ErrBulkheadSaturated
	default:
		return ErrBulkheadSaturated
	}
}

