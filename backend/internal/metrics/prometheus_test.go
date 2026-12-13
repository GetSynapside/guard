package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPrometheusRecorderAndHandler(t *testing.T) {
	rec := NewPrometheusRecorder()

	rec.IncIngestBatch("accepted")
	rec.AddIngestEvents(12)
	rec.IncIngestDropped("persist_full", 2)
	rec.ObserveDBCopy(25 * time.Millisecond)
	rec.IncDecisionEmitted("layer2_subnet_24", false)
	rec.IncSyncRequest(true)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rw := httptest.NewRecorder()
	rec.Handler().ServeHTTP(rw, req)

	if rw.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rw.Code)
	}

	body := rw.Body.String()
	expected := []string{
		`tg_ingest_batches_total{status="accepted"} 1`,
		`tg_ingest_events_received_total 12`,
		`tg_ingest_events_dropped_total{reason="persist_full"} 2`,
		`tg_db_copy_duration_seconds_count 1`,
		`tg_analyzer_decisions_emitted_total{dry_run="false",rule="layer2_subnet_24"} 1`,
		`tg_sync_requests_total{reset="true"} 1`,
	}
	for _, want := range expected {
		if !strings.Contains(body, want) {
			t.Errorf("expected /metrics output to contain %q\nbody:\n%s", want, body)
		}
	}
}
