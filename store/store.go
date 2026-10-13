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
)

var (
	ErrNotFound            = pgx.ErrNoRows
	ErrIdempotencyConflict = errors.New("store: idempotency key reused with a different request")
	ErrInvalidEvent        = errors.New("store: event type is required and data must be valid JSON")
)

type Endpoint struct {
	ID         int64
	URL        string
	Secret     string
	EventTypes []string
	Active     bool
	CreatedAt  time.Time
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
	ID            int64
	EventID       int64
	EndpointID    int64
	State         string
	Attempts      int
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

const endpointColumns = `id, url, secret, event_types, active, created_at`

func scanEndpoint(row pgx.Row) (*Endpoint, error) {
	e := new(Endpoint)
	return e, row.Scan(&e.ID, &e.URL, &e.Secret, &e.EventTypes, &e.Active, &e.CreatedAt)
}

// CreateEndpoint registers a URL with a freshly generated signing secret.
func (s *Store) CreateEndpoint(ctx context.Context, url string, eventTypes []string) (*Endpoint, error) {
	if url == "" || len(eventTypes) == 0 {
		return nil, errors.New("store: endpoint needs a URL and at least one event type")
	}
	secret, err := signing.GenerateSecret()
	if err != nil {
		return nil, err
	}
	return scanEndpoint(s.pool.QueryRow(ctx, `INSERT INTO relay_endpoints(url, secret, event_types)
 VALUES ($1, $2, $3) RETURNING `+endpointColumns, url, secret, eventTypes))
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

func (s *Store) SetEndpointActive(ctx context.Context, id int64, active bool) error {
	tag, err := s.pool.Exec(ctx, `UPDATE relay_endpoints SET active=$2 WHERE id=$1`, id, active)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

type NewEvent struct {
	Type string
	Data json.RawMessage
	// IdempotencyKey makes retried submissions return the original event.
	IdempotencyKey string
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

const deliveryColumns = `id, event_id, endpoint_id, state, attempts, next_attempt_at, last_error, created_at, updated_at`

func scanDelivery(row pgx.Row) (*Delivery, error) {
	d := new(Delivery)
	return d, row.Scan(&d.ID, &d.EventID, &d.EndpointID, &d.State, &d.Attempts, &d.NextAttemptAt, &d.LastError, &d.CreatedAt, &d.UpdatedAt)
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

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, false, err
	}
	defer tx.Rollback(context.Background())
	// A concurrent insert with the same key waits here for the other
	// transaction and then returns no row instead of failing.
	ev, err = scanEvent(tx.QueryRow(ctx, `INSERT INTO relay_events(public_id, type, body, idempotency_key, request_hash, created_at)
 VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (idempotency_key) DO NOTHING RETURNING `+eventColumns,
		"evt_"+rand.Text(), in.Type, string(body), key, hash[:], now))
	if errors.Is(err, pgx.ErrNoRows) {
		return s.existingEvent(ctx, tx, in.IdempotencyKey, hash[:])
	}
	if err != nil {
		return nil, nil, false, err
	}
	rows, err := tx.Query(ctx, `INSERT INTO relay_deliveries(event_id, endpoint_id)
 SELECT $1, id FROM relay_endpoints WHERE active AND ($2 = ANY(event_types) OR '*' = ANY(event_types))
 ORDER BY id RETURNING `+deliveryColumns, ev.ID, ev.Type)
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
	if err = tx.Commit(ctx); err != nil {
		return nil, nil, false, err
	}
	return ev, deliveries, true, nil
}

func (s *Store) existingEvent(ctx context.Context, tx pgx.Tx, key string, hash []byte) (*Event, []Delivery, bool, error) {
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
	rows, err := tx.Query(ctx, `SELECT `+deliveryColumns+` FROM relay_deliveries WHERE event_id=$1 ORDER BY id`, ev.ID)
	if err != nil {
		return nil, nil, false, err
	}
	deliveries, err := collectDeliveries(rows)
	return ev, deliveries, false, err
}

// Target is everything one delivery attempt needs.
type Target struct {
	Delivery Delivery
	Event    Event
	Endpoint Endpoint
}

func (s *Store) Target(ctx context.Context, deliveryID int64) (*Target, error) {
	t := new(Target)
	d, ev, ep := &t.Delivery, &t.Event, &t.Endpoint
	var body string
	err := s.pool.QueryRow(ctx, `SELECT d.id, d.event_id, d.endpoint_id, d.state, d.attempts, d.next_attempt_at, d.last_error, d.created_at, d.updated_at,
 e.id, e.public_id, e.type, e.body, e.idempotency_key, e.created_at,
 p.id, p.url, p.secret, p.event_types, p.active, p.created_at
 FROM relay_deliveries d JOIN relay_events e ON e.id=d.event_id JOIN relay_endpoints p ON p.id=d.endpoint_id
 WHERE d.id=$1`, deliveryID).Scan(
		&d.ID, &d.EventID, &d.EndpointID, &d.State, &d.Attempts, &d.NextAttemptAt, &d.LastError, &d.CreatedAt, &d.UpdatedAt,
		&ev.ID, &ev.PublicID, &ev.Type, &body, &ev.IdempotencyKey, &ev.CreatedAt,
		&ep.ID, &ep.URL, &ep.Secret, &ep.EventTypes, &ep.Active, &ep.CreatedAt)
	ev.Body = []byte(body)
	return t, err
}

// RecordAttempt stores an attempt and advances its delivery, but only if the
// delivery is still pending at attempt a.Attempt-1. A job that runs twice
// (at-least-once) therefore records each attempt once; recorded is false for
// the losing run. next is the time of the following attempt when the outcome
// is retry; enqueueNext then runs in the same transaction.
func (s *Store) RecordAttempt(ctx context.Context, a Attempt, next time.Time, enqueueNext func(context.Context, pgx.Tx) error) (recorded bool, err error) {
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
	if _, err = tx.Exec(ctx, `INSERT INTO relay_attempts(delivery_id, attempt, started_at, duration_ms, status_code, error, response, outcome)
 VALUES ($1, $2, $3, $4, NULLIF($5, 0), NULLIF($6, ''), NULLIF($7, ''), $8)`,
		a.DeliveryID, a.Attempt, a.StartedAt, a.Duration.Milliseconds(), a.StatusCode, clean(a.Error), clean(a.Response), a.Outcome); err != nil {
		return false, err
	}
	if a.Outcome == OutcomeRetry {
		if err = enqueueNext(ctx, tx); err != nil {
			return false, err
		}
	}
	return true, tx.Commit(ctx)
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

func (s *Store) Attempts(ctx context.Context, deliveryID int64) ([]Attempt, error) {
	rows, err := s.pool.Query(ctx, `SELECT delivery_id, attempt, started_at, duration_ms, coalesce(status_code, 0), coalesce(error, ''), coalesce(response, ''), outcome
 FROM relay_attempts WHERE delivery_id=$1 ORDER BY attempt`, deliveryID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Attempt, error) {
		var a Attempt
		var ms int64
		err := row.Scan(&a.DeliveryID, &a.Attempt, &a.StartedAt, &ms, &a.StatusCode, &a.Error, &a.Response, &a.Outcome)
		a.Duration = time.Duration(ms) * time.Millisecond
		return a, err
	})
}

// DeliveryRow is a delivery with the event and endpoint fields lists show.
type DeliveryRow struct {
	Delivery
	EventPublicID string
	EventType     string
	EndpointURL   string
}

type DeliveryFilter struct {
	State string // empty means any
	Limit int
}

func (s *Store) ListDeliveries(ctx context.Context, f DeliveryFilter) ([]DeliveryRow, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 50
	}
	rows, err := s.pool.Query(ctx, `SELECT d.id, d.event_id, d.endpoint_id, d.state, d.attempts, d.next_attempt_at, d.last_error, d.created_at, d.updated_at,
 e.public_id, e.type, p.url
 FROM relay_deliveries d JOIN relay_events e ON e.id=d.event_id JOIN relay_endpoints p ON p.id=d.endpoint_id
 WHERE $1='' OR d.state=$1 ORDER BY d.id DESC LIMIT $2`, f.State, f.Limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (DeliveryRow, error) {
		var r DeliveryRow
		d := &r.Delivery
		err := row.Scan(&d.ID, &d.EventID, &d.EndpointID, &d.State, &d.Attempts, &d.NextAttemptAt, &d.LastError, &d.CreatedAt, &d.UpdatedAt,
			&r.EventPublicID, &r.EventType, &r.EndpointURL)
		return r, err
	})
}
