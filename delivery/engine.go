// Package delivery sends events to endpoints. Every attempt is one conveyor
// job: the job records its attempt and, in the same transaction, enqueues
// the next attempt with relay's own backoff. conveyor's own retries are
// reserved for infrastructure failures such as a lost database connection.
package delivery

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"time"

	"github.com/Easlkad/conveyor"
	"github.com/Easlkad/relay/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	DefaultQueue = "deliveries"
	// jobAttempts bounds conveyor retries of one delivery attempt that failed
	// before its result could be recorded (database errors, lost lease).
	jobAttempts = 5
	// probeMargin is added to the HTTP timeout for a probe's lease.
	probeMargin = time.Second
)

// DefaultBreaker opens a circuit after five failures in a row for 30s,
// doubling up to ten minutes while probes keep failing.
var DefaultBreaker = store.Breaker{Threshold: 5, Cooldown: 30 * time.Second, MaxCooldown: 10 * time.Minute}

// DefaultReconcileAfter is how long a pending delivery may sit past its
// attempt time without a live job before it is enqueued again.
const DefaultReconcileAfter = 10 * time.Minute

type deliverArgs struct {
	DeliveryID int64 `json:"delivery_id"`
	Attempt    int   `json:"attempt"`
}

func (deliverArgs) Kind() string { return "relay.deliver" }

type reconcileArgs struct{}

func (reconcileArgs) Kind() string { return "relay.reconcile" }

type cleanupArgs struct{}

func (cleanupArgs) Kind() string { return "relay.cleanup" }

// Retention bounds the history kept. The zero value keeps everything.
type Retention struct {
	Events int           // newest events kept, 0 for no limit
	MaxAge time.Duration // events older than this are deleted, 0 for no limit
}

func (r Retention) enabled() bool { return r.Events > 0 || r.MaxAge > 0 }

type Config struct {
	Policy Policy // zero value uses DefaultPolicy
	// Breaker zero value uses DefaultBreaker; a negative Threshold disables it.
	Breaker store.Breaker
	// ReconcileAfter zero uses DefaultReconcileAfter; negative disables the
	// periodic reconciliation.
	ReconcileAfter time.Duration
	// Retention, when set, deletes old events and finished delivery jobs
	// every minute.
	Retention   Retention
	Queue       string
	Concurrency int
	Sender      *Sender
	Logger      *slog.Logger
	// Conveyor tunes the job client; its Queues and Logger are set by relay.
	Conveyor conveyor.Config
}

type Engine struct {
	pool           *pgxpool.Pool
	store          *store.Store
	client         *conveyor.Client
	sender         *Sender
	policy         Policy
	breaker        store.Breaker
	reconcileAfter time.Duration
	retention      Retention
	queue          string
	logger         *slog.Logger
}

// Migrate creates conveyor's and relay's tables in the pool's schema. They
// must share it: events and their delivery jobs commit in one transaction.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	if err := conveyor.Migrate(ctx, pool); err != nil {
		return err
	}
	return store.Migrate(ctx, pool)
}

func New(pool *pgxpool.Pool, st *store.Store, cfg Config) (*Engine, error) {
	e := &Engine{pool: pool, store: st, sender: cfg.Sender, policy: cfg.Policy, breaker: cfg.Breaker,
		reconcileAfter: cfg.ReconcileAfter, retention: cfg.Retention, queue: cfg.Queue, logger: cfg.Logger}
	// A nil schedule means the default; an empty one means a single attempt.
	if e.policy.Schedule == nil {
		e.policy.Schedule, e.policy.Jitter = DefaultPolicy.Schedule, DefaultPolicy.Jitter
	}
	if e.policy.Timeout <= 0 {
		e.policy.Timeout = DefaultPolicy.Timeout
	}
	if e.breaker == (store.Breaker{}) {
		e.breaker = DefaultBreaker
	}
	if e.breaker.Threshold > 0 && (e.breaker.Cooldown <= 0 || e.breaker.MaxCooldown < e.breaker.Cooldown) {
		return nil, errors.New("delivery: breaker needs a positive cooldown no longer than its maximum")
	}
	if e.reconcileAfter == 0 {
		e.reconcileAfter = DefaultReconcileAfter
	}
	if e.queue == "" {
		e.queue = DefaultQueue
	}
	if e.sender == nil {
		e.sender = NewSender()
	}
	if e.logger == nil {
		e.logger = slog.Default()
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 8
	}
	var workers conveyor.Workers
	if err := conveyor.Register(&workers, e.deliver); err != nil {
		return nil, err
	}
	if err := conveyor.Register(&workers, e.reconcileJob); err != nil {
		return nil, err
	}
	if err := conveyor.Register(&workers, e.cleanupJob); err != nil {
		return nil, err
	}
	cc := cfg.Conveyor
	cc.Queues = map[string]int{e.queue: cfg.Concurrency}
	cc.Logger = e.logger
	if cc.RetryMax == 0 {
		cc.RetryMax = time.Minute
	}
	if cc.LeaseDuration == 0 {
		cc.LeaseDuration = 30 * time.Second
	}
	if cc.LeaseDuration <= e.policy.Timeout {
		return nil, errors.New("delivery: lease must outlast the HTTP timeout")
	}
	client, err := conveyor.NewClient(pool, &workers, cc)
	if err != nil {
		return nil, err
	}
	e.client = client
	return e, nil
}

// Policy is the retry policy in effect.
func (e *Engine) Policy() Policy { return e.policy }

// Run processes deliveries until ctx is cancelled.
func (e *Engine) Run(ctx context.Context) error {
	if e.reconcileAfter > 0 {
		if err := e.client.UpsertPeriodic(ctx, conveyor.PeriodicJob{Name: "relay.reconcile", Spec: "@every 1m",
			Args: reconcileArgs{}, Options: conveyor.EnqueueOptions{Queue: e.queue, MaxAttempts: 3}}); err != nil {
			return err
		}
	}
	// A cleanup job left from an earlier run with retention does nothing.
	if e.retention.enabled() {
		if err := e.client.UpsertPeriodic(ctx, conveyor.PeriodicJob{Name: "relay.cleanup", Spec: "@every 1m",
			Args: cleanupArgs{}, Options: conveyor.EnqueueOptions{Queue: e.queue, MaxAttempts: 3}}); err != nil {
			return err
		}
	}
	return e.client.Run(ctx)
}

// Publish stores an event and enqueues its first delivery attempts atomically.
func (e *Engine) Publish(ctx context.Context, in store.NewEvent) (*store.Event, []store.Delivery, bool, error) {
	return e.store.CreateEvent(ctx, in, func(ctx context.Context, tx pgx.Tx, d store.Delivery) error {
		return e.enqueue(ctx, tx, d.ID, 1, time.Time{}, "")
	})
}

// PublishTx is Publish inside the caller's transaction, which must write
// to the engine's schema: the event commits or rolls back with the change
// it reports.
func (e *Engine) PublishTx(ctx context.Context, tx pgx.Tx, in store.NewEvent) (*store.Event, []store.Delivery, bool, error) {
	return store.CreateEventTx(ctx, tx, in, func(ctx context.Context, tx pgx.Tx, d store.Delivery) error {
		return e.enqueue(ctx, tx, d.ID, 1, time.Time{}, "")
	})
}

// Resend puts a dead delivery back in the queue with a fresh retry budget.
func (e *Engine) Resend(ctx context.Context, deliveryID int64) (*store.Delivery, error) {
	return e.store.Resend(ctx, deliveryID, func(ctx context.Context, tx pgx.Tx, attempt int) error {
		return e.enqueue(ctx, tx, deliveryID, attempt, time.Time{}, "")
	})
}

// enqueue schedules attempt n of a delivery. The unique key makes a second
// enqueue of the same attempt return the first job; suffix distinguishes the
// extra jobs of an attempt that was deferred or lost.
func (e *Engine) enqueue(ctx context.Context, tx pgx.Tx, deliveryID int64, attempt int, at time.Time, suffix string) error {
	_, err := e.client.EnqueueTx(ctx, tx, deliverArgs{DeliveryID: deliveryID, Attempt: attempt}, conveyor.EnqueueOptions{
		Queue: e.queue, MaxAttempts: jobAttempts, RunAt: at,
		UniqueKey: fmt.Sprintf("delivery:%d:%d%s", deliveryID, attempt, suffix),
	})
	return err
}

func (e *Engine) deliver(ctx context.Context, j *conveyor.TypedJob[deliverArgs]) error {
	args := j.Args
	t, err := e.store.Target(ctx, args.DeliveryID)
	if errors.Is(err, store.ErrNotFound) {
		return nil // removed by retention cleanup
	}
	if err != nil {
		return err
	}
	d := t.Delivery
	// A rerun of an attempt that was already recorded must not send again.
	if d.State != store.StatePending || d.Attempts != args.Attempt-1 {
		return nil
	}
	// The retry policy counts the attempts since the last manual resend.
	n := args.Attempt - d.BudgetStart
	a := store.Attempt{DeliveryID: d.ID, Attempt: args.Attempt, StartedAt: time.Now(), Outcome: store.OutcomeRetry,
		AfterResend: d.BudgetStart > 0 && n == 1}
	var next time.Time
	if !t.Endpoint.Active {
		a.Error, a.Outcome = "endpoint disabled", store.OutcomeDead
	} else {
		ok, probe, retryAt, err := e.store.Admit(ctx, t.Endpoint.ID, e.policy.Timeout+probeMargin)
		if err != nil {
			return err
		}
		if !ok {
			return e.postpone(ctx, j, retryAt)
		}
		a.EndpointID, a.Probe, a.StartedAt = t.Endpoint.ID, probe, time.Now()
		r := e.sender.Send(ctx, t, e.policy.Timeout)
		a.Duration, a.StatusCode, a.Error, a.Response = r.Duration, r.StatusCode, r.ErrorText(), r.Response
		switch {
		case r.Success():
			a.Outcome = store.OutcomeSuccess
		case r.Permanent() || n >= e.policy.MaxAttempts():
			a.Outcome = store.OutcomeDead
		default:
			next = time.Now().Add(e.policy.Delay(n, r.RetryAfter))
		}
	}
	recorded, err := e.store.RecordAttempt(ctx, a, next, e.breaker, func(ctx context.Context, tx pgx.Tx) error {
		return e.enqueue(ctx, tx, d.ID, args.Attempt+1, next, "")
	})
	if err != nil {
		return err
	}
	if recorded {
		e.logger.Info("delivery attempt", "delivery", d.ID, "attempt", args.Attempt,
			"status", a.StatusCode, "outcome", a.Outcome, "probe", a.Probe, "error", a.Error)
	}
	return nil
}

// postpone moves the attempt past an open circuit without spending it. The
// new job's key derives from this job, so a rerun does not add another.
// Jitter keeps the deferred attempts of one endpoint from all firing at once.
func (e *Engine) postpone(ctx context.Context, j *conveyor.TypedJob[deliverArgs], at time.Time) error {
	if wait := time.Until(at); wait > 0 {
		at = at.Add(time.Duration(rand.Int64N(int64(wait/5) + 1)))
	}
	args := j.Args
	_, err := e.store.DeferAttempt(ctx, args.DeliveryID, args.Attempt, at, func(ctx context.Context, tx pgx.Tx) error {
		return e.enqueue(ctx, tx, args.DeliveryID, args.Attempt, at, fmt.Sprintf(":defer:%d", j.ID))
	})
	return err
}

func (e *Engine) reconcileJob(ctx context.Context, j *conveyor.TypedJob[reconcileArgs]) error {
	n, err := e.Reconcile(ctx, e.reconcileAfter, j.ID)
	if n > 0 {
		e.logger.Warn("re-enqueued deliveries without a job", "count", n)
	}
	return err
}

// Reconcile enqueues again the pending deliveries whose attempt is overdue by
// more than olderThan and that have no live job. That happens when conveyor
// discards a job after repeated infrastructure failures. token makes the new
// jobs' keys unique to this run; a repeated run with one token adds nothing.
func (e *Engine) Reconcile(ctx context.Context, olderThan time.Duration, token int64) (int, error) {
	rows, err := e.pool.Query(ctx, `SELECT d.id, d.attempts FROM relay_deliveries d
 WHERE d.state='pending' AND coalesce(d.next_attempt_at, d.created_at) < now() - make_interval(secs => $1::float8)
 AND NOT EXISTS (SELECT 1 FROM conveyor_jobs j WHERE j.kind=$2 AND (j.args->>'delivery_id')::bigint = d.id
  AND j.state IN ('scheduled', 'available', 'running', 'retryable'))
 ORDER BY d.id LIMIT 100`, olderThan.Seconds(), deliverArgs{}.Kind())
	if err != nil {
		return 0, err
	}
	type lost struct {
		id       int64
		attempts int
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (lost, error) {
		var l lost
		return l, row.Scan(&l.id, &l.attempts)
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, l := range found {
		now := time.Now()
		ok, err := e.store.DeferAttempt(ctx, l.id, l.attempts+1, now, func(ctx context.Context, tx pgx.Tx) error {
			return e.enqueue(ctx, tx, l.id, l.attempts+1, now, fmt.Sprintf(":reconcile:%d", token))
		})
		if err != nil {
			return n, err
		}
		if ok {
			n++
		}
	}
	return n, nil
}

func (e *Engine) cleanupJob(ctx context.Context, _ *conveyor.TypedJob[cleanupArgs]) error {
	if !e.retention.enabled() {
		return nil
	}
	events, jobs, err := e.Cleanup(ctx, e.retention)
	if events > 0 || jobs > 0 {
		e.logger.Info("retention cleanup", "events", events, "jobs", jobs)
	}
	return err
}

// Cleanup deletes the events outside r and relay's finished jobs older than
// r.MaxAge (an hour when unset). Like Reconcile, it works on conveyor's table directly.
func (e *Engine) Cleanup(ctx context.Context, r Retention) (events, jobs int64, err error) {
	keep, age := r.Events, r.MaxAge
	if keep <= 0 {
		keep = math.MaxInt32
	}
	if age <= 0 {
		age = 100 * 365 * 24 * time.Hour
	}
	if events, err = e.store.Cleanup(ctx, keep, age); err != nil {
		return events, 0, err
	}
	tag, err := e.pool.Exec(ctx, `DELETE FROM conveyor_jobs WHERE kind = ANY($1)
 AND state IN ('completed', 'cancelled', 'discarded') AND finished_at < now() - make_interval(secs => $2::float8)`,
		[]string{deliverArgs{}.Kind(), reconcileArgs{}.Kind(), cleanupArgs{}.Kind()}, cmp.Or(r.MaxAge, time.Hour).Seconds())
	return events, tag.RowsAffected(), err
}
