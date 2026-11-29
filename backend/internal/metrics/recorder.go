package metrics

import "time"

// Recorder defines the instrumentation contract for Synapside Guard.
//
// TODO(phase2): Implement PrometheusRecorder backed by github.com/prometheus/client_golang
// exposing /metrics on a dedicated internal listener with:
//   - tg_ingest_batches_total{status}
//   - tg_ingest_events_received_total
//   - tg_ingest_events_dropped_total{reason}
//   - tg_db_copy_duration_seconds
//   - tg_analyzer_decisions_emitted_total{rule,dry_run}
//   - tg_sync_requests_total{reset}
type Recorder interface {
	IncIngestBatch(status string)
	AddIngestEvents(count int)
	IncIngestDropped(reason string, count int)
	ObserveDBCopy(d time.Duration)
	IncDecisionEmitted(rule string, dryRun bool)
	IncSyncRequest(reset bool)
}

// NoopRecorder is the zero-overhead MMP v0.1 implementation.
type NoopRecorder struct{}

func (NoopRecorder) IncIngestBatch(string)            {}
func (NoopRecorder) AddIngestEvents(int)              {}
func (NoopRecorder) IncIngestDropped(string, int)     {}
func (NoopRecorder) ObserveDBCopy(time.Duration)      {}
func (NoopRecorder) IncDecisionEmitted(string, bool)  {}
func (NoopRecorder) IncSyncRequest(bool)              {}
