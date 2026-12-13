package ingest

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/getSynapside/guard/backend/internal/analyzer"
	"github.com/getSynapside/guard/backend/internal/metrics"
	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/getSynapside/guard/backend/internal/storage"
)

// EnrichedBatch pairs an incoming plugin batch with its authenticated identity.
type EnrichedBatch struct {
	TenantID string
	AgentID  string
	Batch    protocol.EventBatch
}

// EventWriter abstracts bulk persistence for testing.
type EventWriter interface {
	CopyEvents(ctx context.Context, rows []storage.EventRecord, rec metrics.Recorder) error
}

// Pipeline performs non-blocking fan-out to real-time analysis and batched Postgres COPY.
type Pipeline struct {
	analyzerCh chan EnrichedBatch
	persistCh  chan storage.EventRecord

	engine   *analyzer.Engine
	writer   EventWriter
	recorder metrics.Recorder
	logger   *slog.Logger

	wg sync.WaitGroup
}

func NewPipeline(engine *analyzer.Engine, writer EventWriter, recorder metrics.Recorder, logger *slog.Logger) *Pipeline {
	if recorder == nil {
		recorder = metrics.NoopRecorder{}
	}
	return &Pipeline{
		analyzerCh: make(chan EnrichedBatch, 4096),
		persistCh:  make(chan storage.EventRecord, 8192),
		engine:     engine,
		writer:     writer,
		recorder:   recorder,
		logger:     logger,
	}
}

// Submit dispatches a batch without blocking the HTTP handler.
func (p *Pipeline) Submit(eb EnrichedBatch) {
	p.recorder.AddIngestEvents(len(eb.Batch.Events))

	select {
	case p.analyzerCh <- eb:
	default:
		p.recorder.IncIngestDropped("analyzer_full", len(eb.Batch.Events))
	}

	windowStart := time.Unix(eb.Batch.WindowStart, 0).UTC()
	if eb.Batch.WindowStart <= 0 {
		windowStart = time.Now().UTC()
	}

	for _, ev := range eb.Batch.Events {
		addr, err := netip.ParseAddr(ev.IP)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		count := ev.Count
		if count <= 0 {
			count = 1
		}
		rec := storage.EventRecord{
			WindowStart: windowStart,
			TenantID:    eb.TenantID,
			AgentID:     eb.AgentID,
			ClientIP:    addr,
			Host:        ev.Host,
			Method:      ev.Method,
			Path:        ev.Path,
			UserAgent:   ev.UA,
			StatusCode:  int16(ev.Status),
			ReqCount:    int32(count),
			AvgDurMs:    int32(ev.AvgDurMs),
			Blocked:     ev.Blocked,
		}
		select {
		case p.persistCh <- rec:
		default:
			p.recorder.IncIngestDropped("persist_full", 1)
		}
	}
}

// Start launches the analyzer and batch-writer goroutines.
func (p *Pipeline) Start(ctx context.Context) {
	p.wg.Add(2)
	go func() {
		defer p.wg.Done()
		p.runAnalyzer(ctx)
	}()
	go func() {
		defer p.wg.Done()
		p.runBatchWriter(ctx)
	}()
}

// Wait blocks until background workers drain and exit.
func (p *Pipeline) Wait() {
	p.wg.Wait()
}

func (p *Pipeline) runAnalyzer(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case eb := <-p.analyzerCh:
			if p.engine != nil {
				p.engine.AnalyzeBatch(ctx, eb.TenantID, eb.Batch)
			}
		}
	}
}

func (p *Pipeline) runBatchWriter(ctx context.Context) {
	const (
		maxBatchSize  = 1000
		flushInterval = 2 * time.Second
	)
	buf := make([]storage.EventRecord, 0, maxBatchSize)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	flush := func(flushCtx context.Context) {
		if len(buf) == 0 || p.writer == nil {
			buf = buf[:0]
			return
		}
		if err := p.writer.CopyEvents(flushCtx, buf, p.recorder); err != nil {
			p.logger.Error("batch copy failed", "rows", len(buf), "err", err)
		}
		buf = buf[:0]
	}

	for {
		select {
		case <-ctx.Done():
			// Drain remaining queued items before shutdown
			for draining := true; draining; {
				select {
				case r := <-p.persistCh:
					buf = append(buf, r)
					if len(buf) >= maxBatchSize {
						flush(context.Background())
					}
				default:
					draining = false
				}
			}
			flush(context.Background())
			return
		case r := <-p.persistCh:
			buf = append(buf, r)
			if len(buf) >= maxBatchSize {
				flush(ctx)
			}
		case <-ticker.C:
			flush(ctx)
		}
	}
}
