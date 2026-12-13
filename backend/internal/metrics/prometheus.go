package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// PrometheusRecorder implements Recorder backed by an isolated Prometheus registry.
type PrometheusRecorder struct {
	registry       *prometheus.Registry
	ingestBatches  *prometheus.CounterVec
	ingestEvents   prometheus.Counter
	ingestDropped  *prometheus.CounterVec
	dbCopyDuration prometheus.Histogram
	decisionsTotal *prometheus.CounterVec
	syncRequests   *prometheus.CounterVec
}

// NewPrometheusRecorder creates a PrometheusRecorder with all Guard metrics registered.
func NewPrometheusRecorder() *PrometheusRecorder {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	r := &PrometheusRecorder{
		registry: reg,
		ingestBatches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tg_ingest_batches_total",
			Help: "Total number of event batches received by ingest endpoint.",
		}, []string{"status"}),
		ingestEvents: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tg_ingest_events_received_total",
			Help: "Total number of aggregated traffic events accepted into the pipeline.",
		}),
		ingestDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tg_ingest_events_dropped_total",
			Help: "Total number of traffic events dropped due to channel backpressure.",
		}, []string{"reason"}),
		dbCopyDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "tg_db_copy_duration_seconds",
			Help:    "Duration of PostgreSQL COPY operations into traffic_events.",
			Buckets: prometheus.DefBuckets,
		}),
		decisionsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tg_analyzer_decisions_emitted_total",
			Help: "Total number of ban decisions emitted by Layer-1 and Layer-2 analyzers.",
		}, []string{"rule", "dry_run"}),
		syncRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tg_sync_requests_total",
			Help: "Total number of bouncer decision sync requests served.",
		}, []string{"reset"}),
	}

	reg.MustRegister(
		r.ingestBatches,
		r.ingestEvents,
		r.ingestDropped,
		r.dbCopyDuration,
		r.decisionsTotal,
		r.syncRequests,
	)
	return r
}

func (r *PrometheusRecorder) IncIngestBatch(status string) {
	r.ingestBatches.WithLabelValues(status).Inc()
}

func (r *PrometheusRecorder) AddIngestEvents(count int) {
	if count > 0 {
		r.ingestEvents.Add(float64(count))
	}
}

func (r *PrometheusRecorder) IncIngestDropped(reason string, count int) {
	if count > 0 {
		r.ingestDropped.WithLabelValues(reason).Add(float64(count))
	}
}

func (r *PrometheusRecorder) ObserveDBCopy(d time.Duration) {
	r.dbCopyDuration.Observe(d.Seconds())
}

func (r *PrometheusRecorder) IncDecisionEmitted(rule string, dryRun bool) {
	r.decisionsTotal.WithLabelValues(rule, strconv.FormatBool(dryRun)).Inc()
}

func (r *PrometheusRecorder) IncSyncRequest(reset bool) {
	r.syncRequests.WithLabelValues(strconv.FormatBool(reset)).Inc()
}

// Handler returns an HTTP handler exposing the /metrics Prometheus text exposition endpoint.
func (r *PrometheusRecorder) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(r.registry, promhttp.HandlerOpts{}))
	return mux
}
