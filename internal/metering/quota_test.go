package metering

import "testing"

func TestTenantCostQuotaIsolatesNoisyNeighborBillingExhaustion(t *testing.T) {
	l := NewLedger(map[Channel]uint64{
		ChannelSMSBrivas: 5,
		ChannelSMTP:      20,
	})
	for i := 0; i < 5; i++ {
		if err := l.Consume("tenant-noisy", ChannelSMSBrivas, 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Consume("tenant-noisy", ChannelSMSBrivas, 1); err != ErrTenantQuotaExceeded {
		t.Fatalf("expected ErrTenantQuotaExceeded on 6th SMS, got %v", err)
	}
	// Sibling tenant quota remains unaffected.
	if err := l.Consume("tenant-calm", ChannelSMSBrivas, 1); err != nil {
		t.Fatalf("noisy tenant starved sibling tenant quota: %v", err)
	}
}
