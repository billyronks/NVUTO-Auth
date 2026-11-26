package metering

import (
	"errors"
	"sync"
)

var ErrTenantQuotaExceeded = errors.New("FinOps tenant channel quota exceeded: circuit breaker tripped")

type Channel string

const (
	ChannelSMTP      Channel = "smtp_email"
	ChannelSMSBrivas Channel = "sms_brivas_verify"
	ChannelSCIMBulk  Channel = "scim_bulk_ops"
)

type Ledger struct {
	mu     sync.Mutex
	limits map[Channel]uint64
	usage  map[string]uint64
}

func NewLedger(limits map[Channel]uint64) *Ledger {
	cp := make(map[Channel]uint64, len(limits))
	for k, v := range limits {
		cp[k] = v
	}
	return &Ledger{limits: cp, usage: make(map[string]uint64)}
}

func (l *Ledger) Consume(tenantID string, ch Channel, units uint64) error {
	if tenantID == "" || units == 0 {
		return errors.New("tenant_id and positive units required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	capLimit, ok := l.limits[ch]
	if !ok || capLimit == 0 {
		return ErrTenantQuotaExceeded
	}
	key := tenantID + "|" + string(ch)
	if l.usage[key]+units > capLimit {
		return ErrTenantQuotaExceeded
	}
	l.usage[key] += units
	return nil
}
