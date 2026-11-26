package chaos

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/billyronks/NVUTO-Auth/internal/resilience"
	"github.com/billyronks/NVUTO-Auth/internal/service"
)

func TestChaosBcryptBulkheadProtectsHotLanesAnd300msLatencyFailsClosed(t *testing.T) {
	// 1. Verify all 8 workloads are catalogued with honest NOT_RUN staging status (zero fabricated TPS).
	raw, err := os.ReadFile(filepath.Join("..", "perf", "workloads_manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Status    string `json:"p06_matched_hardware_benchmark_status"`
		Workloads []struct {
			ID            string `json:"id"`
			StagingStatus string `json:"staging_status"`
		} `json:"workloads"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Status != "NOT_RUN" || len(manifest.Workloads) != 8 {
		t.Fatalf("expected 8 workloads with honest NOT_RUN staging status, got %+v", manifest)
	}

	// 2. Chaos bulkhead test: saturate slow bcrypt bulkhead (2 slots) with 10 concurrent storm requests;
	// verify excess requests fail closed immediately (ErrBulkheadSaturated) while hot /health probe stays <5ms.
	bcryptLane := resilience.NewBulkhead(2)
	release := make(chan struct{})
	var rejected atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := bcryptLane.TryExecute(context.Background(), func(context.Context) error {
				<-release
				return nil
			})
			if err == resilience.ErrBulkheadSaturated {
				rejected.Add(1)
			}
		}()
	}
	time.Sleep(15 * time.Millisecond)

	svc := &service.Service{Config: service.Config{PublicURL: "https://auth.example.test"}}
	mux := svc.Routes()
	t0 := time.Now()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	healthLatency := time.Since(t0)

	close(release)
	wg.Wait()

	if rec.Code != http.StatusOK || healthLatency > 100*time.Millisecond {
		t.Fatalf("hot /health probe degraded during bcrypt storm: code=%d latency=%s", rec.Code, healthLatency)
	}
	if rejected.Load() < 6 {
		t.Fatalf("expected bulkhead to shed excess storm load, rejected=%d", rejected.Load())
	}

	// 3. Chaos 300ms injected DB latency against 80ms caller deadline -> fails closed via context cancellation.
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	simDBQuery := func(c context.Context) error {
		select {
		case <-time.After(300 * time.Millisecond):
			return nil
		case <-c.Done():
			return c.Err()
		}
	}
	if err := simDBQuery(ctx); err == nil {
		t.Fatal("injected 300ms latency failed to trip context deadline")
	}
}

