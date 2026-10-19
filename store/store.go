// Package store keeps endpoints, events, deliveries and attempts in Postgres.
// It knows nothing about the job queue: callers pass enqueue callbacks that
// run inside the store's transactions.
package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Easlkad/relay/signing"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

const (
	StatePending   = "pending"
	StateSucceeded = "succeeded"
	StateDead      = "dead"

	OutcomeSuccess = "success"
	OutcomeRetry   = "retry"
	OutcomeDead    = "dead"

	CircuitClosed   = "closed"
	CircuitOpen     = "open"
	CircuitHalfOpen = "half-open"
)

var (
	ErrNotFound            = pgx.ErrNoRows
	ErrNotDead             = errors.New("store: only dead deliveries can be resent")
	ErrEndpointDisabled    = errors.New("store: endpoint is disabled")
	ErrIdempotencyConflict = errors.New("store: idempotency key reused with a different request")
	ErrInvalidEvent        = errors.New("store: event type is required and data must be valid JSON")
	ErrInvalidEndpoint     = errors.New("store: endpoint needs an absolute http(s) URL and 1-50 event types")
)

type Endpoint struct {
	ID         int64
	URL        string
	Secret     string
	EventTypes []string
	Active     bool
	CreatedAt  time.Time
	// PreviousSecret still signs until PreviousExpiresAt after a rotation.
	PreviousSecret      *string
	PreviousExpiresAt   *time.Time
	ConsecutiveFailures int
	// CircuitOpenUntil is nil while the circuit is closed.
	CircuitOpenUntil *time.Time
	CircuitOpens     int
}

// SigningSecrets returns the secrets valid at t, newest first.
func (e *Endpoint) SigningSecrets(t time.Time) []string {
	secrets := []string{e.Secret}
	if e.Rotating(t) {
		secrets = append(secrets, *e.PreviousSecret)
	}
	return secrets
}

// Rotating reports whether the previous secret is still valid at t.
func (e *Endpoint) Rotating(t time.Time) bool {
	return e.PreviousSecret != nil && e.PreviousExpiresAt != nil && t.Before(*e.PreviousExpiresAt)
}

// Circuit reports the breaker state at t.
func (e *Endpoint) Circuit(t time.Time) string {
	switch {
	case e.CircuitOpenUntil == nil:
		return CircuitClosed
	case t.Before(*e.CircuitOpenUntil):
		return CircuitOpen
	default:
		return CircuitHalfOpen
	}
}

type Event struct {
	ID             int64
	PublicID       string
	Type           string
	Body           []byte
	IdempotencyKey *string
	CreatedAt      time.Time
}

type Delivery struct {
	ID         int64
	EventID    int64
	EndpointID int64
	State      string
	Attempts   int
	// BudgetStart is the attempt count when the delivery was last resent;
	// the retry policy applies to the attempts after it.
	BudgetStart   int
	NextAttemptAt *time.Time
	LastError     *string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

type Attempt struct {
	DeliveryID int64
	Attempt    int
	StartedAt  time.Time
	Duration   time.Duration
	StatusCode int // 0 when no response was received
	Error      string
	Response   string
	Outcome    string
	// AfterResend marks the first attempt after a manual resend.
	AfterResend bool
	// EndpointID is set when a request was sent; the result then feeds the
	// endpoint's circuit breaker. Probe marks the half-open trial request.
	EndpointID int64
	Probe      bool
}

// Breaker opens an endpoint's circuit after Threshold consecutive failed
// requests for Cooldown, doubled on every failed probe up to MaxCooldown.
// A Threshold of zero or less never opens the circuit.
type Breaker struct {
	Threshold   int
	Cooldown    time.Duration
	MaxCooldown time.Duration
}

type Store struct{ pool *pgxpool.Pool }

func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Migrate applies embedded migrations once, serialized by an advisory lock.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(58201377410)`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS relay_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	files, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	for _, file := range files {
		tag, err := tx.Exec(ctx, `INSERT INTO relay_migrations(version) VALUES ($1) ON CONFLICT DO NOTHING`, file.Name())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			continue
		}
		sql, err := migrations.ReadFile("migrations/" + file.Name())
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, string(sql)); err != nil {
			return fmt.Errorf("migration %s: %w", file.Name(), err)
		}
	}
	return tx.Commit(ctx)
}

// qualify prefixes every column of a column list with a table alias.
func qualify(alias, columns string) string {
	return alias + "." + strings.ReplaceAll(columns, ", ", ", "+alias+".")
}

// seconds turns a duration into the float Postgres make_interval expects.
func seconds(d time.Duration) float64 { return d.Seconds() }

const endpointColumns = `id, url, secret, event_types, active, created_at, previous_secret, previous_expires_at, consecutive_failures, circuit_open_until, circuit_opens`

func (e *Endpoint) fields() []any {
	return []any{&e.ID, &e.URL, &e.Secret, &e.EventTypes, &e.Active, &e.CreatedAt,
		&e.PreviousSecret, &e.PreviousExpiresAt, &e.ConsecutiveFailures, &e.CircuitOpenUntil, &e.CircuitOpens}
}

func scanEndpoint(row pgx.Row) (*Endpoint, error) {
	e := new(Endpoint)
	return e, row.Scan(e.fields()...)
}

// CreateEndpoint registers a URL with a freshly generated signing secret.
func (s *Store) CreateEndpoint(ctx context.Context, rawURL string, eventTypes []string) (*Endpoint, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		len(eventTypes) == 0 || len(eventTypes) > 50 || slices.Contains(eventTypes, "") {
		return nil, ErrInvalidEndpoint
	}
	secret, err := signing.GenerateSecret()
	if err != nil {
		return nil, err
	}
	return scanEndpoint(s.pool.QueryRow(ctx, `INSERT INTO relay_endpoints(url, secret, event_types)
 VALUES ($1, $2, $3) RETURNING `+endpointColumns, rawURL, secret, eventTypes))
}

func (s *Store) Endpoint(ctx context.Context, id int64) (*Endpoint, error) {
	return scanEndpoint(s.pool.QueryRow(ctx, `SELECT `+endpointColumns+` FROM relay_endpoints WHERE id=$1`, id))
}

func (s *Store) ListEndpoints(ctx context.Context) ([]Endpoint, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+endpointColumns+` FROM relay_endpoints ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Endpoint, error) {
		e, err := scanEndpoint(row)
		return *e, err
	})
}

// DeleteEndpoint removes an endpoint with its deliveries and their
// attempts. Jobs of those deliveries find nothing when they run and finish
// without sending; the events stay, for other endpoints and retention.
func (s *Store) DeleteEndpoint(ctx context.Context, id int64) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM relay_endpoints WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

func (s *Store) SetEndpointActive(ctx context.Context, id int64, active bool) error {
	tag, err := s.pool.Exec(ctx, `UPDATE relay_endpoints SET active=$2 WHERE id=$1`, id, active)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// ConfigureEndpoint sets the event types an endpoint receives and, unless
// secret is empty, replaces its secret, dropping any rotated-out one. It is
// for endpoints whose secret is agreed outside relay, such as a subscriber
// configured on both sides.
func (s *Store) ConfigureEndpoint(ctx context.Context, id int64, eventTypes []string, secret string) error {
	if len(eventTypes) == 0 || len(eventTypes) > 50 || slices.Contains(eventTypes, "") {
		return ErrInvalidEndpoint
	}
	if secret != "" {
		if _, err := signing.ParseSecret(secret); err != nil {
			return err
		}
	}
	tag, err := s.pool.Exec(ctx, `UPDATE relay_endpoints SET event_types = $2,
 secret = COALESCE(NULLIF($3, ''), secret),
 previous_secret = CASE WHEN $3 = '' THEN previous_secret END,
 previous_expires_at = CASE WHEN $3 = '' THEN previous_expires_at END
 WHERE id = $1`, id, eventTypes, secret)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// RotateSecret gives the endpoint a new secret. For grace the old secret keeps
// signing too, so receivers can switch over without rejecting deliveries; a
// zero grace drops it at once. Rotating again during a grace period replaces
// the previous secret with the one being rotated out.
func (s *Store) RotateSecret(ctx context.Context, id int64, grace time.Duration) (*Endpoint, error) {
	if grace < 0 {
		return nil, errors.New("store: grace period must not be negative")
	}
	secret, err := signing.GenerateSecret()
	if err != nil {
		return nil, err
	}
	return scanEndpoint(s.pool.QueryRow(ctx, `UPDATE relay_endpoints SET
 previous_secret = CASE WHEN $3::float8 > 0 THEN secret END,
 previous_expires_at = CASE WHEN $3::float8 > 0 THEN now() + make_interval(secs => $3::float8) END,
 secret = $2
 WHERE id=$1 RETURNING `+endpointColumns, id, secret, seconds(grace)))
}

// Admit decides whether an attempt for the endpoint may send now. A closed
// circuit admits everyone. A half-open circuit admits the single attempt that
// claims the probe lease (probe is then true). Otherwise retryAt tells when to
// ask again: when the circuit half-opens or the running probe's lease ends.
func (s *Store) Admit(ctx context.Context, endpointID int64, probeLease time.Duration) (ok, probe bool, retryAt time.Time, err error) {
	var openUntil, probeUntil *time.Time
	var now time.Time
	// The outer SELECT sees the row as it was before the claim.
	err = s.pool.QueryRow(ctx, `WITH claim AS (
 UPDATE relay_endpoints SET probe_until = now() + make_interval(secs => $2::float8)
 WHERE id=$1 AND circuit_open_until <= now() AND (probe_until IS NULL OR probe_until <= now())
 RETURNING id)
 SELECT EXISTS (SELECT 1 FROM claim), circuit_open_until, probe_until, now() FROM relay_endpoints WHERE id=$1`,
		endpointID, seconds(probeLease)).Scan(&probe, &openUntil, &probeUntil, &now)
	if err != nil || probe || openUntil == nil {
		return err == nil, probe, time.Time{}, err
	}
	retryAt = *openUntil
	if probeUntil != nil && probeUntil.After(retryAt) {
		retryAt = *probeUntil
	}
	// A probe claimed concurrently is not visible above; look again shortly.
	return false, false, maxTime(retryAt, now.Add(250*time.Millisecond)), nil
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

type NewEvent struct {
	Type string
	Data json.RawMessage
	// IdempotencyKey makes retried submissions return the original event.
	IdempotencyKey string
	// Endpoints, unless nil, limits the fan-out to these endpoints, still
	// only the active ones subscribed to Type: it routes an event to its
	// owner when every tenant has an endpoint of its own.
	Endpoints []int64
}

// envelope is the Standard Webhooks payload shape.
type envelope struct {
	Type      string          `json:"type"`
	Timestamp time.Time       `json:"timestamp"`
	Data      json.RawMessage `json:"data"`
}

const eventColumns = `id, public_id, type, body, idempotency_key, created_at`

func scanEvent(row pgx.Row) (*Event, error) {
	e := new(Event)
	var body string
	err := row.Scan(&e.ID, &e.PublicID, &e.Type, &body, &e.IdempotencyKey, &e.CreatedAt)
	e.Body = []byte(body)
	return e, err
}

const deliveryColumns = `id, event_id, endpoint_id, state, attempts, budget_start, next_attempt_at, last_error, created_at, updated_at`

func (d *Delivery) fields() []any {
	return []any{&d.ID, &d.EventID, &d.EndpointID, &d.State, &d.Attempts, &d.BudgetStart, &d.NextAttemptAt, &d.LastError, &d.CreatedAt, &d.UpdatedAt}
}

func scanDelivery(row pgx.Row) (*Delivery, error) {
	d := new(Delivery)
	return d, row.Scan(d.fields()...)
}

func collectDeliveries(rows pgx.Rows) ([]Delivery, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Delivery, error) {
		d, err := scanDelivery(row)
		return *d, err
	})
}

// CreateEvent stores the event and fans it out to every active subscribed
// endpoint. enqueue runs once per delivery in the same transaction, so the
// event, its deliveries and their jobs commit or roll back together.
// created is false when the idempotency key matched an earlier event; that
// event and its deliveries are returned and nothing is enqueued.
func (s *Store) CreateEvent(ctx context.Context, in NewEvent, enqueue func(context.Context, pgx.Tx, Delivery) error) (ev *Event, deliveries []Delivery, created bool, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, false, err
	}
	defer tx.Rollback(context.Background())
	if ev, deliveries, created, err = CreateEventTx(ctx, tx, in, enqueue); err != nil {
		return nil, nil, false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, nil, false, err
	}
	return ev, deliveries, created, nil
}

// CreateEventTx is CreateEvent inside the caller's transaction, for a
// producer whose tables share relay's schema: the event then commits or
// rolls back with the change it reports, a transactional outbox.
func CreateEventTx(ctx context.Context, tx pgx.Tx, in NewEvent, enqueue func(context.Context, pgx.Tx, Delivery) error) (ev *Event, deliveries []Delivery, created bool, err error) {
	var data bytes.Buffer
	if in.Type == "" || json.Compact(&data, in.Data) != nil {
		return nil, nil, false, ErrInvalidEvent
	}
	hash := sha256.Sum256(append([]byte(in.Type+"\x00"), data.Bytes()...))
	now := time.Now().UTC().Truncate(time.Microsecond)
	body, err := json.Marshal(envelope{Type: in.Type, Timestamp: now, Data: data.Bytes()})
	if err != nil {
		return nil, nil, false, err
	}
	var key *string
	if in.IdempotencyKey != "" {
		key = &in.IdempotencyKey
	}
	// A concurrent insert with the same key waits here for the other
	// transaction and then returns no row instead of failing.
	ev, err = scanEvent(tx.QueryRow(ctx, `INSERT INTO relay_events(public_id, type, body, idempotency_key, request_hash, created_at)
 VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (idempotency_key) DO NOTHING RETURNING `+eventColumns,
		"evt_"+rand.Text(), in.Type, string(body), key, hash[:], now))
	if errors.Is(err, pgx.ErrNoRows) {
		return existingEvent(ctx, tx, in.IdempotencyKey, hash[:])
	}
	if err != nil {
		return nil, nil, false, err
	}
	rows, err := tx.Query(ctx, `INSERT INTO relay_deliveries(event_id, endpoint_id)
 SELECT $1, id FROM relay_endpoints WHERE active AND ($2 = ANY(event_types) OR '*' = ANY(event_types))
 AND ($3::bigint[] IS NULL OR id = ANY($3)) ORDER BY id RETURNING `+deliveryColumns, ev.ID, ev.Type, in.Endpoints)
	if err != nil {
		return nil, nil, false, err
	}
	if deliveries, err = collectDeliveries(rows); err != nil {
		return nil, nil, false, err
	}
	for _, d := range deliveries {
		if err = enqueue(ctx, tx, d); err != nil {
			return nil, nil, false, err
		}
	}
	return ev, deliveries, true, nil
}

func existingEvent(ctx context.Context, tx pgx.Tx, key string, hash []byte) (*Event, []Delivery, bool, error) {
	ev := new(Event)
	var body string
	var stored []byte
	err := tx.QueryRow(ctx, `SELECT `+eventColumns+`, request_hash FROM relay_events WHERE idempotency_key=$1`, key).Scan(
		&ev.ID, &ev.PublicID, &ev.Type, &body, &ev.IdempotencyKey, &ev.CreatedAt, &stored)
	if err != nil {
		return nil, nil, false, err
	}
	ev.Body = []byte(body)
	if !bytes.Equal(stored, hash) {
		return nil, nil, false, ErrIdempotencyConflict
	}
	deliveries, err := eventDeliveries(ctx, tx, ev.ID)
	return ev, deliveries, false, err
}

func eventDeliveries(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, eventID int64) ([]Delivery, error) {
	rows, err := q.Query(ctx, `SELECT `+deliveryColumns+` FROM relay_deliveries WHERE event_id=$1 ORDER BY id`, eventID)
	if err != nil {
		return nil, err
	}
	return collectDeliveries(rows)
}

// EventByPublicID returns an event and its deliveries.
func (s *Store) EventByPublicID(ctx context.Context, publicID string) (*Event, []Delivery, error) {
	ev, err := scanEvent(s.pool.QueryRow(ctx, `SELECT `+eventColumns+` FROM relay_events WHERE public_id=$1`, publicID))
	if err != nil {
		return nil, nil, err
	}
	deliveries, err := eventDeliveries(ctx, s.pool, ev.ID)
	return ev, deliveries, err
}

// Target is everything one delivery attempt needs.
type Target struct {
	Delivery Delivery
	Event    Event
	Endpoint Endpoint
}

func (s *Store) Target(ctx context.Context, deliveryID int64) (*Target, error) {
	t := new(Target)
	ev := &t.Event
	var body string
	fields := append(t.Delivery.fields(), &ev.ID, &ev.PublicID, &ev.Type, &body, &ev.IdempotencyKey, &ev.CreatedAt)
	err := s.pool.QueryRow(ctx, `SELECT `+qualify("d", deliveryColumns)+`, `+qualify("e", eventColumns)+`, `+qualify("p", endpointColumns)+`
 FROM relay_deliveries d JOIN relay_events e ON e.id=d.event_id JOIN relay_endpoints p ON p.id=d.endpoint_id
 WHERE d.id=$1`, deliveryID).Scan(append(fields, t.Endpoint.fields()...)...)
	ev.Body = []byte(body)
	return t, err
}

// RecordAttempt stores an attempt and advances its delivery, but only if the
// delivery is still pending at attempt a.Attempt-1. A job that runs twice
// (at-least-once) therefore records each attempt once; recorded is false for
// the losing run. next is the time of the following attempt when the outcome
// is retry; enqueueNext then runs in the same transaction. When a request was
// sent (a.EndpointID set) the endpoint's circuit is updated with b.
func (s *Store) RecordAttempt(ctx context.Context, a Attempt, next time.Time, b Breaker, enqueueNext func(context.Context, pgx.Tx) error) (recorded bool, err error) {
	state := map[string]string{OutcomeSuccess: StateSucceeded, OutcomeRetry: StatePending, OutcomeDead: StateDead}[a.Outcome]
	if state == "" {
		return false, fmt.Errorf("store: unknown outcome %q", a.Outcome)
	}
	var nextAt *time.Time
	if a.Outcome == OutcomeRetry {
		nextAt = &next
	}
	var lastErr *string
	if msg := attemptSummary(a); msg != "" {
		lastErr = &msg
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(context.Background())
	tag, err := tx.Exec(ctx, `UPDATE relay_deliveries SET state=$3, attempts=$2, next_attempt_at=$4, last_error=$5, updated_at=now()
 WHERE id=$1 AND attempts=$2-1 AND state='pending'`, a.DeliveryID, a.Attempt, state, nextAt, lastErr)
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO relay_attempts(delivery_id, attempt, started_at, duration_ms, status_code, error, response, outcome, after_resend, probe)
 VALUES ($1, $2, $3, $4, NULLIF($5, 0), NULLIF($6, ''), NULLIF($7, ''), $8, $9, $10)`,
		a.DeliveryID, a.Attempt, a.StartedAt, a.Duration.Milliseconds(), a.StatusCode, clean(a.Error), clean(a.Response), a.Outcome, a.AfterResend, a.Probe); err != nil {
		return false, err
	}
	if a.EndpointID != 0 {
		if err = recordHealth(ctx, tx, a, b); err != nil {
			return false, err
		}
	}
	if a.Outcome == OutcomeRetry {
		if err = enqueueNext(ctx, tx); err != nil {
			return false, err
		}
	}
	return true, tx.Commit(ctx)
}

// recordHealth feeds one request's result into the endpoint's circuit. Any
// success closes it. A failure opens it after b.Threshold failures in a row,
// and a failed probe reopens it with a doubled cooldown. Failures of requests
// that were already in flight when the circuit opened only count.
func recordHealth(ctx context.Context, tx pgx.Tx, a Attempt, b Breaker) error {
	if a.Outcome == OutcomeSuccess {
		_, err := tx.Exec(ctx, `UPDATE relay_endpoints SET consecutive_failures=0, circuit_open_until=NULL, circuit_opens=0, probe_until=NULL WHERE id=$1`, a.EndpointID)
		return err
	}
	// SET expressions see the latest row version even when a concurrent
	// failure updated it first, so only one of them trips the circuit.
	const trip = `($2::boolean OR (circuit_open_until IS NULL AND $3::int > 0 AND consecutive_failures + 1 >= $3::int))`
	_, err := tx.Exec(ctx, `UPDATE relay_endpoints SET consecutive_failures = consecutive_failures + 1,
 circuit_opens = CASE WHEN `+trip+` THEN circuit_opens + 1 ELSE circuit_opens END,
 circuit_open_until = CASE WHEN `+trip+`
  THEN now() + make_interval(secs => least($4::float8 * power(2, least(circuit_opens, 30)), $5::float8)) ELSE circuit_open_until END,
 probe_until = CASE WHEN $2::boolean THEN NULL ELSE probe_until END
 WHERE id=$1`, a.EndpointID, a.Probe, b.Threshold, seconds(b.Cooldown), seconds(b.MaxCooldown))
	return err
}

func attemptSummary(a Attempt) string {
	switch {
	case a.Outcome == OutcomeSuccess:
		return ""
	case a.Error != "":
		return clean(a.Error)
	default:
		return fmt.Sprintf("HTTP %d", a.StatusCode)
	}
}

// clean makes receiver-controlled text safe for a Postgres text column.
func clean(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", "")
}

// DeferAttempt moves attempt n of a pending delivery to at without spending
// it, for example while the endpoint's circuit is open. enqueue schedules the
// job that will make the attempt, in the same transaction. deferred is false
// when the attempt was already made by another run.
func (s *Store) DeferAttempt(ctx context.Context, deliveryID int64, attempt int, at time.Time, enqueue func(context.Context, pgx.Tx) error) (deferred bool, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(context.Background())
	tag, err := tx.Exec(ctx, `UPDATE relay_deliveries SET next_attempt_at=$3, updated_at=now()
 WHERE id=$1 AND attempts=$2-1 AND state='pending'`, deliveryID, attempt, at)
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	if err = enqueue(ctx, tx); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// Resend puts a dead delivery back to pending with a fresh retry budget.
// enqueue schedules its next attempt in the same transaction.
func (s *Store) Resend(ctx context.Context, deliveryID int64, enqueue func(ctx context.Context, tx pgx.Tx, attempt int) error) (*Delivery, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	var state string
	var active bool
	if err = tx.QueryRow(ctx, `SELECT d.state, p.active FROM relay_deliveries d JOIN relay_endpoints p ON p.id=d.endpoint_id
 WHERE d.id=$1 FOR UPDATE OF d`, deliveryID).Scan(&state, &active); err != nil {
		return nil, err
	}
	switch {
	case state != StateDead:
		return nil, ErrNotDead
	case !active:
		return nil, ErrEndpointDisabled
	}
	d, err := scanDelivery(tx.QueryRow(ctx, `UPDATE relay_deliveries SET state='pending', budget_start=attempts, next_attempt_at=now(), updated_at=now()
 WHERE id=$1 RETURNING `+deliveryColumns, deliveryID))
	if err != nil {
		return nil, err
	}
	if err = enqueue(ctx, tx, d.Attempts+1); err != nil {
		return nil, err
	}
	return d, tx.Commit(ctx)
}

func (s *Store) Attempts(ctx context.Context, deliveryID int64) ([]Attempt, error) {
	rows, err := s.pool.Query(ctx, `SELECT delivery_id, attempt, started_at, duration_ms, coalesce(status_code, 0), coalesce(error, ''), coalesce(response, ''), outcome, after_resend, probe
 FROM relay_attempts WHERE delivery_id=$1 ORDER BY attempt`, deliveryID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAttempt)
}

func scanAttempt(row pgx.CollectableRow) (Attempt, error) {
	var a Attempt
	var ms int64
	err := row.Scan(&a.DeliveryID, &a.Attempt, &a.StartedAt, &ms, &a.StatusCode, &a.Error, &a.Response, &a.Outcome, &a.AfterResend, &a.Probe)
	a.Duration = time.Duration(ms) * time.Millisecond
	return a, err
}

// DeliveryRow is a delivery with the event and endpoint fields lists show.
type DeliveryRow struct {
	Delivery
	EventPublicID string
	EventType     string
	EndpointURL   string
}

type DeliveryFilter struct {
	State      string // empty means any
	EndpointID int64  // zero means any
	Limit      int
}

func (s *Store) ListDeliveries(ctx context.Context, f DeliveryFilter) ([]DeliveryRow, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 50
	}
	rows, err := s.pool.Query(ctx, `SELECT `+qualify("d", deliveryColumns)+`, e.public_id, e.type, p.url
 FROM relay_deliveries d JOIN relay_events e ON e.id=d.event_id JOIN relay_endpoints p ON p.id=d.endpoint_id
 WHERE ($1='' OR d.state=$1) AND ($2=0 OR d.endpoint_id=$2) ORDER BY d.id DESC LIMIT $3`, f.State, f.EndpointID, f.Limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (DeliveryRow, error) {
		var r DeliveryRow
		err := row.Scan(append(r.Delivery.fields(), &r.EventPublicID, &r.EventType, &r.EndpointURL)...)
		return r, err
	})
}

// DeliveryCounts returns the number of deliveries in each state.
func (s *Store) DeliveryCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT state, count(*) FROM relay_deliveries GROUP BY state`)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{StatePending: 0, StateSucceeded: 0, StateDead: 0}
	var state string
	var n int
	_, err = pgx.ForEachRow(rows, []any{&state, &n}, func() error {
		counts[state] = n
		return nil
	})
	return counts, err
}

// Cleanup deletes the events beyond the keep newest and those older than
// maxAge, with their deliveries and attempts. Jobs of deleted deliveries
// find nothing when they run and finish without sending.
func (s *Store) Cleanup(ctx context.Context, keep int, maxAge time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM relay_events WHERE created_at < now() - make_interval(secs => $2::float8)
 OR id <= (SELECT id FROM relay_events ORDER BY id DESC OFFSET $1 LIMIT 1)`, keep, seconds(maxAge))
	return tag.RowsAffected(), err
}

// EventAttempts returns the attempts of every delivery of an event, keyed
// by delivery ID.
func (s *Store) EventAttempts(ctx context.Context, eventID int64) (map[int64][]Attempt, error) {
	rows, err := s.pool.Query(ctx, `SELECT a.delivery_id, a.attempt, a.started_at, a.duration_ms, coalesce(a.status_code, 0), coalesce(a.error, ''), coalesce(a.response, ''), a.outcome, a.after_resend, a.probe
 FROM relay_attempts a JOIN relay_deliveries d ON d.id=a.delivery_id WHERE d.event_id=$1 ORDER BY a.delivery_id, a.attempt`, eventID)
	if err != nil {
		return nil, err
	}
	as, err := pgx.CollectRows(rows, scanAttempt)
	if err != nil {
		return nil, err
	}
	byDelivery := map[int64][]Attempt{}
	for _, a := range as {
		byDelivery[a.DeliveryID] = append(byDelivery[a.DeliveryID], a)
	}
	return byDelivery, nil
}

// Ping checks that the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }
