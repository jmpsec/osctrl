package alerts

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jmpsec/osctrl/pkg/tracing"
	"github.com/rs/zerolog/log"
)

// worker.go — async dispatch of matched hits.
//
// The ingest path enqueues hits on a buffered channel and returns; it
// never blocks on dispatch (activityWriter pattern: select-default drop
// with a counter when the buffer is full). Worker goroutines drain the
// channel and run the full fan-out: cooldown claim (Redis) → render →
// channels (Stage 3) → history write. Until Stage 3 lands, the worker
// performs the claim + history write so the pipeline is observable
// end-to-end through alert_history rows.

// DispatchSink processes one claimed hit. Implemented by the channel
// fan-out in Stage 3; tests substitute their own.
type DispatchSink interface {
	Dispatch(ctx context.Context, h Hit) error
}

// WorkerMetrics collects the counters exposed to Prometheus. Kept as
// plain atomics so the hot path never touches the registry; cmd/tls
// polls them from its metrics endpoint.
type WorkerMetrics struct {
	// Matched counts hits accepted into the queue.
	Matched atomic.Uint64
	// Dropped counts hits rejected because the queue was full.
	Dropped atomic.Uint64
	// Dispatched counts hits processed by the sink.
	Dispatched atomic.Uint64
	// Collapsed counts hits suppressed by the cooldown gate.
	Collapsed atomic.Uint64
	// Acknowledged and Silenced count hits muted by each workflow.
	Acknowledged atomic.Uint64
	Silenced     atomic.Uint64
	// Digested counts hits buffered into a digest window, DigestsSent the
	// summarized notifications delivered, and DigestFailed the digest
	// deliveries that had to be requeued.
	Digested     atomic.Uint64
	DigestsSent  atomic.Uint64
	DigestFailed atomic.Uint64
	// Failed counts sink errors.
	Failed atomic.Uint64
}

// QueueDepth returns the current queue length.
func (w *Worker) QueueDepth() int {
	if w == nil {
		return 0
	}
	return len(w.queue)
}

// WorkerSnapshot is a point-in-time read of the worker counters, for callers
// outside this package (the health heartbeat). Plain values, not atomics, so
// the caller cannot mutate live counters.
type WorkerSnapshot struct {
	QueueDepth    int
	QueueCapacity int
	Matched       uint64
	Dispatched    uint64
	Collapsed     uint64
	Acknowledged  uint64
	Silenced      uint64
	Digested      uint64
	DigestsSent   uint64
	DigestFailed  uint64
	Dropped       uint64
	Failed        uint64
}

// MetricsSnapshot reads the counters. Safe on a nil worker (alerts disabled).
func (w *Worker) MetricsSnapshot() WorkerSnapshot {
	if w == nil {
		return WorkerSnapshot{}
	}
	return WorkerSnapshot{
		QueueDepth:    len(w.queue),
		QueueCapacity: cap(w.queue),
		Matched:       w.metrics.Matched.Load(),
		Dispatched:    w.metrics.Dispatched.Load(),
		Collapsed:     w.metrics.Collapsed.Load(),
		Acknowledged:  w.metrics.Acknowledged.Load(),
		Silenced:      w.metrics.Silenced.Load(),
		Digested:      w.metrics.Digested.Load(),
		DigestsSent:   w.metrics.DigestsSent.Load(),
		DigestFailed:  w.metrics.DigestFailed.Load(),
		Dropped:       w.metrics.Dropped.Load(),
		Failed:        w.metrics.Failed.Load(),
	}
}

// claimGate is the cooldown surface the worker needs. *State
// implements it; tests substitute their own.
type claimGate interface {
	Claim(ctx context.Context, h Hit) (bool, error)
	Release(ctx context.Context, h Hit)
}

// suppressionAuditGate rate-limits suppressed-hit history rows so a silenced
// flood does not turn into a history flood. *State implements it.
type suppressionAuditGate interface {
	ClaimSuppressionAudit(ctx context.Context, h Hit, suppressionID uint) (bool, error)
}

// digestGate buffers hits into windows and returns the ones whose deadline
// has passed. *State implements it; a state without it (nil Redis, test
// doubles) simply dispatches every hit immediately.
type digestGate interface {
	AddDigest(ctx context.Context, h Hit) (bool, error)
	ClaimDueDigests(ctx context.Context, now time.Time, limit int) ([]Hit, error)
	RequeueDigest(ctx context.Context, h Hit) error
}

// Worker is the dispatch pipeline behind the matcher.
type Worker struct {
	store   *Store
	state   claimGate
	manager *Manager
	sink    DispatchSink
	queue   chan Hit
	metrics WorkerMetrics
	workers int
	wg      sync.WaitGroup
	stop    chan struct{}
	// sinkSelfRecords marks sinks that write their own alert_history
	// rows (the channel dispatcher does, so history attributes per
	// channel). When false, the worker writes a catch-all row.
	sinkSelfRecords bool
	// syncFlush, when true, dispatches synchronously in Enqueue (test
	// mode) so integration tests can assert outcomes without sleeps.
	syncFlush bool
	// now is overridable in tests for silence/acknowledgement expiry.
	now func() time.Time
	// digestInterval is the flusher cadence; overridable in tests.
	digestInterval time.Duration
	// digestTimeout bounds one flusher pass.
	digestTimeout time.Duration
}

// Worker defaults tuned for the ingest goroutine's non-blocking
// contract: queue holds a burst of large batches; workers are few
// because dispatch is I/O-bound but low-rate (post-cooldown).
const (
	defaultQueueSize = 8192
	defaultWorkers   = 2
	// defaultDigestFlushInterval is how often the worker checks for expired
	// digest windows. A digest is at most this much late.
	defaultDigestFlushInterval = 30 * time.Second
	// digestFlushTimeout bounds one flusher pass so a slow sink cannot hold
	// the goroutine (and shutdown) indefinitely.
	digestFlushTimeout = 2 * time.Minute
)

// NewWorker builds and starts the dispatch worker pool. store is the
// rule snapshot (for future per-rule lookups); state may be nil (claims
// pass through); sink may be nil (hits are only claimed + recorded).
// Set selfRecording when the sink writes its own history rows.
func NewWorker(store *Store, state claimGate, manager *Manager, sink DispatchSink, queueSize, workers int) *Worker {
	if queueSize <= 0 {
		queueSize = defaultQueueSize
	}
	if workers <= 0 {
		workers = defaultWorkers
	}
	w := &Worker{
		store:           store,
		state:           state,
		manager:         manager,
		sink:            sink,
		queue:           make(chan Hit, queueSize),
		workers:         workers,
		stop:            make(chan struct{}),
		sinkSelfRecords: sink != nil && isSelfRecordingSink(sink),
		now:             time.Now,
		digestInterval:  defaultDigestFlushInterval,
		digestTimeout:   digestFlushTimeout,
	}
	for i := 0; i < workers; i++ {
		w.wg.Add(1)
		go w.run()
	}
	if _, ok := state.(digestGate); ok {
		w.wg.Add(1)
		go w.runDigestFlusher()
	}
	return w
}

// isSelfRecordingSink reports whether the sink writes alert history
// itself (the channel dispatcher does, for per-channel attribution).
func isSelfRecordingSink(sink DispatchSink) bool {
	_, ok := sink.(*Dispatcher)
	return ok
}

// NewSyncWorker builds a worker that dispatches inline (tests only).
func NewSyncWorker(store *Store, state claimGate, manager *Manager, sink DispatchSink) *Worker {
	w := &Worker{
		store:     store,
		state:     state,
		manager:   manager,
		sink:      sink,
		queue:     make(chan Hit, 16),
		workers:   0,
		syncFlush: true,
		now:       time.Now,
	}
	return w
}

// Enqueue offers hits to the dispatch pipeline. Never blocks: a full
// queue drops the hit and bumps the counter. Nil worker is a no-op
// (alerts disabled), which keeps the ingest hook allocation-free when
// the feature is off.
func (w *Worker) Enqueue(hits []Hit) {
	if w == nil || len(hits) == 0 {
		return
	}
	for _, h := range hits {
		w.metrics.Matched.Add(1)
		if w.syncFlush {
			w.dispatch(context.Background(), h)
			continue
		}
		select {
		case w.queue <- h:
		default:
			w.metrics.Dropped.Add(1)
			log.Warn().
				Uint("rule_id", h.RuleID).
				Str("entity", h.Entity).
				Msg("dropping alert hit because dispatch queue is full")
		}
	}
}

// Close drains the queue and stops the workers.
func (w *Worker) Close() {
	if w == nil || w.syncFlush {
		return
	}
	close(w.stop)
	w.wg.Wait()
}

func (w *Worker) run() {
	defer w.wg.Done()
	for {
		select {
		case <-w.stop:
			w.drain()
			return
		case h := <-w.queue:
			w.dispatch(context.Background(), h)
		}
	}
}

// drain flushes anything still queued after stop was signaled.
func (w *Worker) drain() {
	for {
		select {
		case h := <-w.queue:
			w.dispatch(context.Background(), h)
		default:
			return
		}
	}
}

// Deliver runs one hit through the pipeline inline, bypassing the lossy
// queue, and reports whether it was dispatched or deliberately collapsed
// by the cooldown. Callers that must not lose a hit (the inactivity sweep)
// use it and retry on false.
func (w *Worker) Deliver(ctx context.Context, h Hit) bool {
	if w == nil {
		return false
	}
	w.metrics.Matched.Add(1)
	return w.dispatch(ctx, h)
}

// dispatch runs the claim → sink → history pipeline for one hit. It returns
// false only when the sink failed.
func (w *Worker) dispatch(ctx context.Context, h Hit) bool {
	ctx, span := tracing.StartSpan(ctx, "alerts.dispatch")
	defer span.End()

	// Acknowledgement / silence gate. It runs before the cooldown claim so a
	// muted hit never consumes the window that the next real alert needs.
	if w.manager != nil {
		now := time.Now()
		if w.now != nil {
			now = w.now()
		}
		sup, err := w.manager.ActiveSuppression(h, now)
		if err != nil {
			// Fail open: a suppression lookup outage must not block alerting.
			log.Warn().Err(err).Msg("alert suppression lookup failed — dispatching anyway")
		} else if sup != nil {
			switch sup.Kind {
			case HistoryOutcomeAcknowledged:
				w.metrics.Acknowledged.Add(1)
			case HistoryOutcomeSilenced:
				w.metrics.Silenced.Add(1)
			}
			w.recordSuppressed(ctx, h, sup)
			return true
		}
	}

	// Digest gate. A rule with a digest window buffers the hit instead of
	// notifying. It runs after suppression (a muted hit is not buffered) and
	// before the cooldown, which a digest replaces. Hits carrying actions —
	// Slack approval buttons — must stay individual, so they skip it. With
	// no digest-capable state (no Redis) the hit dispatches immediately.
	if h.DigestMinutes > 0 && len(h.Actions) == 0 {
		if gate, ok := w.state.(digestGate); ok {
			buffered, err := gate.AddDigest(ctx, h)
			if err != nil {
				log.Warn().Err(err).Msg("alert digest buffering failed — dispatching immediately")
			} else if buffered {
				w.metrics.Digested.Add(1)
				return true
			}
		}
	}

	// Cooldown gate. A nil state (no Redis configured) fails open.
	if w.state != nil {
		ok, err := w.state.Claim(ctx, h)
		if err != nil {
			log.Warn().Err(err).Msg("alert cooldown claim failed — dispatching anyway")
		}
		if !ok {
			w.metrics.Collapsed.Add(1)
			return true
		}
	}
	if w.sink != nil {
		if err := w.sink.Dispatch(ctx, h); err != nil {
			w.metrics.Failed.Add(1)
			log.Err(err).
				Uint("rule_id", h.RuleID).
				Str("entity", h.Entity).
				Msg("alert dispatch failed")
			// Release the claim so the next hit retries within the
			// window instead of being swallowed by the cooldown.
			if w.state != nil {
				w.state.Release(ctx, h)
			}
			return false
		}
	}
	w.metrics.Dispatched.Add(1)
	// History is written only for successfully dispatched alerts. The
	// dispatcher (channel fan-out) records per-channel rows itself
	// through the same manager when it is the sink; this catch-all
	// write only runs when the sink does not self-record (tests, or
	// the no-channel bootstrap path in cmd/tls).
	if w.manager != nil && !w.sinkSelfRecords {
		if err := w.manager.RecordHistory(AlertHistory{
			RuleID:        h.RuleID,
			RuleName:      h.RuleName,
			Environment:   h.Environment,
			NodeUUID:      h.NodeUUID,
			Entity:        h.Entity,
			Detail:        h.Detail,
			DigestCount:   h.DigestCount,
			DigestMinutes: h.DigestMinutes,
		}); err != nil {
			log.Err(err).Msg("recording alert history failed")
		}
	}
	return true
}

// recordSuppressed writes an auditable history row for a muted hit. It is
// rate-limited to one row per suppression + rule + entity per cooldown window
// so a silenced flood does not become a history flood; the suppression rows
// themselves remain the durable audit trail.
func (w *Worker) recordSuppressed(ctx context.Context, h Hit, sup *Suppression) {
	if w.manager == nil || sup == nil {
		return
	}
	if gate, ok := w.state.(suppressionAuditGate); ok {
		ok, err := gate.ClaimSuppressionAudit(ctx, h, sup.ID)
		if err != nil {
			log.Warn().Err(err).Msg("alert suppression audit claim failed — recording anyway")
		} else if !ok {
			return
		}
	}
	detail := h.Detail
	if h.HistoryDetail != "" {
		detail = h.HistoryDetail
	}
	if err := w.manager.RecordHistory(AlertHistory{
		RuleID:        h.RuleID,
		RuleName:      h.RuleName,
		Environment:   h.Environment,
		NodeUUID:      h.NodeUUID,
		Entity:        h.Entity,
		Detail:        detail,
		Outcome:       sup.Kind,
		SuppressedBy:  sup.Owner,
		DigestCount:   h.DigestCount,
		DigestMinutes: h.DigestMinutes,
	}); err != nil {
		log.Err(err).Msg("recording suppressed alert history failed")
	}
}

// deliverDigest sends one claimed digest. It runs the same suppression check
// as a live hit — a silence created after the window opened still mutes it —
// and writes the same history row, with the summarized count. Delivery goes
// through the sink once, not per original hit.
func (w *Worker) deliverDigest(ctx context.Context, h Hit) bool {
	ctx, span := tracing.StartSpan(ctx, "alerts.digest")
	defer span.End()

	if w.manager != nil {
		now := time.Now()
		if w.now != nil {
			now = w.now()
		}
		sup, err := w.manager.ActiveSuppression(h, now)
		if err != nil {
			log.Warn().Err(err).Msg("alert digest suppression lookup failed — dispatching anyway")
		} else if sup != nil {
			switch sup.Kind {
			case HistoryOutcomeAcknowledged:
				w.metrics.Acknowledged.Add(1)
			case HistoryOutcomeSilenced:
				w.metrics.Silenced.Add(1)
			}
			w.recordSuppressed(ctx, h, sup)
			return true
		}
	}

	if w.sink != nil {
		if err := w.sink.Dispatch(ctx, h); err != nil {
			w.metrics.Failed.Add(1)
			w.metrics.DigestFailed.Add(1)
			log.Err(err).
				Uint("rule_id", h.RuleID).
				Int("digest_count", h.DigestCount).
				Msg("alert digest dispatch failed")
			// Put the window back so the next pass retries it, merging with
			// any hits that arrived for the same key in the meantime.
			if gate, ok := w.state.(digestGate); ok {
				if err := gate.RequeueDigest(ctx, h); err != nil {
					log.Warn().Err(err).Msg("alert digest requeue failed")
				}
			}
			return false
		}
	}
	w.metrics.Dispatched.Add(1)
	w.metrics.DigestsSent.Add(1)
	if w.manager != nil && !w.sinkSelfRecords {
		if err := w.manager.RecordHistory(AlertHistory{
			RuleID:        h.RuleID,
			RuleName:      h.RuleName,
			Environment:   h.Environment,
			NodeUUID:      h.NodeUUID,
			Entity:        h.Entity,
			Detail:        h.Detail,
			DigestCount:   h.DigestCount,
			DigestMinutes: h.DigestMinutes,
		}); err != nil {
			log.Err(err).Msg("recording digest history failed")
		}
	}
	return true
}

// runDigestFlusher periodically dispatches expired digest windows.
func (w *Worker) runDigestFlusher() {
	defer w.wg.Done()
	interval := w.digestInterval
	if interval <= 0 {
		interval = defaultDigestFlushInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-w.stop:
			w.flushDigests(context.Background())
			return
		case <-ticker.C:
			timeout := w.digestTimeout
			if timeout <= 0 {
				timeout = digestFlushTimeout
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			w.flushDigests(ctx)
			cancel()
		}
	}
}

// FlushDigests runs one flusher pass inline. The worker's own goroutine uses
// it on a ticker; tests call it directly.
func (w *Worker) FlushDigests(ctx context.Context) int {
	if w == nil {
		return 0
	}
	return w.flushDigests(ctx)
}

func (w *Worker) flushDigests(ctx context.Context) int {
	gate, ok := w.state.(digestGate)
	if !ok {
		return 0
	}
	now := time.Now()
	if w.now != nil {
		now = w.now()
	}
	hits, err := gate.ClaimDueDigests(ctx, now, digestFlushBatch)
	if err != nil {
		log.Warn().Err(err).Msg("alert digest flush failed — will retry")
		return 0
	}
	for _, h := range hits {
		w.deliverDigest(ctx, h)
	}
	return len(hits)
}
