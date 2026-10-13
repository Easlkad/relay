// Package delivery sends events to endpoints. Every attempt is one conveyor
// job: the job records its attempt and, in the same transaction, enqueues
// the next attempt with relay's own backoff. conveyor's own retries are
// reserved for infrastructure failures such as a lost database connection.
package delivery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"conveyor"
	"github.com/Easlkad/relay/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	DefaultQueue = "deliveries"
	// jobAttempts bounds conveyor retries of one delivery attempt that failed
	// before its result could be recorded (database errors, lost lease).
	jobAttempts = 5
)

type deliverArgs struct {
	DeliveryID int64 `json:"delivery_id"`
	Attempt    int   `json:"attempt"`
}

func (deliverArgs) Kind() string { return "relay.deliver" }

type Config struct {
	Policy      Policy // zero value uses DefaultPolicy
	Queue       string
	Concurrency int
	Sender      *Sender
	Logger      *slog.Logger
	// Conveyor tunes the job client; its Queues and Logger are set by relay.
	Conveyor conveyor.Config
}

type Engine struct {
	store  *store.Store
	client *conveyor.Client
	sender *Sender
	policy Policy
	queue  string
	logger *slog.Logger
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
	e := &Engine{store: st, sender: cfg.Sender, policy: cfg.Policy, queue: cfg.Queue, logger: cfg.Logger}
	// A nil schedule means the default; an empty one means a single attempt.
	if e.policy.Schedule == nil {
		e.policy.Schedule, e.policy.Jitter = DefaultPolicy.Schedule, DefaultPolicy.Jitter
	}
	if e.policy.Timeout <= 0 {
		e.policy.Timeout = DefaultPolicy.Timeout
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

// Run processes deliveries until ctx is cancelled.
func (e *Engine) Run(ctx context.Context) error { return e.client.Run(ctx) }

// Publish stores an event and enqueues its first delivery attempts atomically.
func (e *Engine) Publish(ctx context.Context, in store.NewEvent) (*store.Event, []store.Delivery, bool, error) {
	return e.store.CreateEvent(ctx, in, func(ctx context.Context, tx pgx.Tx, d store.Delivery) error {
		return e.enqueue(ctx, tx, d.ID, 1, time.Time{})
	})
}

func (e *Engine) enqueue(ctx context.Context, tx pgx.Tx, deliveryID int64, attempt int, at time.Time) error {
	// The key makes a second enqueue of the same attempt return the first job.
	_, err := e.client.EnqueueTx(ctx, tx, deliverArgs{DeliveryID: deliveryID, Attempt: attempt}, conveyor.EnqueueOptions{
		Queue: e.queue, MaxAttempts: jobAttempts, RunAt: at,
		UniqueKey: fmt.Sprintf("delivery:%d:%d", deliveryID, attempt),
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
	// A rerun of an attempt that was already recorded must not send again.
	if t.Delivery.State != store.StatePending || t.Delivery.Attempts != args.Attempt-1 {
		return nil
	}
	a := store.Attempt{DeliveryID: args.DeliveryID, Attempt: args.Attempt, StartedAt: time.Now(), Outcome: store.OutcomeRetry}
	var next time.Time
	if !t.Endpoint.Active {
		a.Error, a.Outcome = "endpoint disabled", store.OutcomeDead
	} else {
		r := e.sender.Send(ctx, t, e.policy.Timeout)
		a.Duration, a.StatusCode, a.Error, a.Response = r.Duration, r.StatusCode, r.ErrorText(), r.Response
		switch {
		case r.Success():
			a.Outcome = store.OutcomeSuccess
		case r.Permanent() || args.Attempt >= e.policy.MaxAttempts():
			a.Outcome = store.OutcomeDead
		default:
			next = time.Now().Add(e.policy.Delay(args.Attempt, r.RetryAfter))
		}
	}
	recorded, err := e.store.RecordAttempt(ctx, a, next, func(ctx context.Context, tx pgx.Tx) error {
		return e.enqueue(ctx, tx, args.DeliveryID, args.Attempt+1, next)
	})
	if err != nil {
		return err
	}
	if recorded {
		e.logger.Info("delivery attempt", "delivery", args.DeliveryID, "attempt", args.Attempt,
			"status", a.StatusCode, "outcome", a.Outcome, "error", a.Error)
	}
	return nil
}
