// Package api is relay's JSON HTTP API. Every request needs the API key as
// a bearer token; without a configured key the API is disabled.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Easlkad/relay/delivery"
	"github.com/Easlkad/relay/store"
)

const (
	maxBody = 1 << 20
	// DefaultGrace keeps a rotated-out secret signing for a day.
	DefaultGrace = 24 * time.Hour
	maxGrace     = 30 * 24 * time.Hour
)

type server struct {
	store  *store.Store
	engine *delivery.Engine
	key    string
	logger *slog.Logger
}

// New returns the API handler for paths under /api/.
func New(st *store.Store, engine *delivery.Engine, apiKey string, logger *slog.Logger) http.Handler {
	return newHandler(st, engine, apiKey, logger, false)
}

// NewPublisher returns an API that can only publish events and read them
// back: no endpoints, deliveries or secrets. The public demo serves it to
// producers on its internal network.
func NewPublisher(st *store.Store, engine *delivery.Engine, apiKey string, logger *slog.Logger) http.Handler {
	return newHandler(st, engine, apiKey, logger, true)
}

func newHandler(st *store.Store, engine *delivery.Engine, apiKey string, logger *slog.Logger, publishOnly bool) http.Handler {
	s := &server{store: st, engine: engine, key: apiKey, logger: logger}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/events", s.createEvent)
	mux.HandleFunc("GET /api/events/{id}", s.getEvent)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "no such API route")
	})
	if publishOnly {
		return s.authenticate(mux)
	}
	mux.HandleFunc("GET /api/endpoints", s.listEndpoints)
	mux.HandleFunc("POST /api/endpoints", s.createEndpoint)
	mux.HandleFunc("PATCH /api/endpoints/{id}", s.updateEndpoint)
	mux.HandleFunc("POST /api/endpoints/{id}/rotate", s.rotateSecret)
	mux.HandleFunc("GET /api/deliveries", s.listDeliveries)
	mux.HandleFunc("GET /api/deliveries/{id}", s.getDelivery)
	mux.HandleFunc("POST /api/deliveries/{id}/resend", s.resend)
	return s.authenticate(mux)
}

func (s *server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.key == "" {
			writeError(w, http.StatusServiceUnavailable, "API disabled: RELAY_API_KEY is not set")
			return
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(s.key)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="relay"`)
			writeError(w, http.StatusUnauthorized, "missing or invalid API key")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Event is an event as the API shows it; Payload is the exact signed body.
type Event struct {
	ID             string          `json:"id"`
	Type           string          `json:"type"`
	IdempotencyKey *string         `json:"idempotency_key,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	Payload        json.RawMessage `json:"payload"`
	Deliveries     []Delivery      `json:"deliveries,omitempty"`
}

type Delivery struct {
	ID            int64      `json:"id"`
	EventID       string     `json:"event_id,omitempty"`
	EventType     string     `json:"event_type,omitempty"`
	EndpointID    int64      `json:"endpoint_id"`
	EndpointURL   string     `json:"endpoint_url,omitempty"`
	State         string     `json:"state"`
	Attempts      int        `json:"attempts"`
	BudgetStart   int        `json:"budget_start"`
	NextAttemptAt *time.Time `json:"next_attempt_at"`
	LastError     *string    `json:"last_error"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	History       []Attempt  `json:"history,omitempty"`
}

type Attempt struct {
	Attempt     int       `json:"attempt"`
	StartedAt   time.Time `json:"started_at"`
	DurationMS  int64     `json:"duration_ms"`
	StatusCode  int       `json:"status_code,omitempty"`
	Error       string    `json:"error,omitempty"`
	Response    string    `json:"response,omitempty"`
	Outcome     string    `json:"outcome"`
	AfterResend bool      `json:"after_resend,omitempty"`
	Probe       bool      `json:"probe,omitempty"`
}

// Endpoint never includes the secret except right after it was generated.
type Endpoint struct {
	ID                      int64      `json:"id"`
	URL                     string     `json:"url"`
	EventTypes              []string   `json:"event_types"`
	Active                  bool       `json:"active"`
	CreatedAt               time.Time  `json:"created_at"`
	Secret                  string     `json:"secret,omitempty"`
	PreviousSecretExpiresAt *time.Time `json:"previous_secret_expires_at,omitempty"`
	Circuit                 Circuit    `json:"circuit"`
}

type Circuit struct {
	State               string     `json:"state"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	OpenUntil           *time.Time `json:"open_until,omitempty"`
}

func endpointJSON(e *store.Endpoint, now time.Time) Endpoint {
	out := Endpoint{ID: e.ID, URL: e.URL, EventTypes: e.EventTypes, Active: e.Active, CreatedAt: e.CreatedAt,
		Circuit: Circuit{State: e.Circuit(now), ConsecutiveFailures: e.ConsecutiveFailures, OpenUntil: e.CircuitOpenUntil}}
	if e.Rotating(now) {
		out.PreviousSecretExpiresAt = e.PreviousExpiresAt
	}
	return out
}

func deliveryJSON(d *store.Delivery) Delivery {
	return Delivery{ID: d.ID, EndpointID: d.EndpointID, State: d.State, Attempts: d.Attempts, BudgetStart: d.BudgetStart,
		NextAttemptAt: d.NextAttemptAt, LastError: d.LastError, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt}
}

func eventJSON(ev *store.Event, ds []store.Delivery) Event {
	out := Event{ID: ev.PublicID, Type: ev.Type, IdempotencyKey: ev.IdempotencyKey, CreatedAt: ev.CreatedAt, Payload: ev.Body}
	for i := range ds {
		out.Deliveries = append(out.Deliveries, deliveryJSON(&ds[i]))
	}
	return out
}

func (s *server) createEvent(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	if len(in.Data) == 0 {
		in.Data = json.RawMessage(`{}`)
	}
	key := r.Header.Get("Idempotency-Key")
	if len(key) > 255 {
		writeError(w, http.StatusBadRequest, "Idempotency-Key is longer than 255 characters")
		return
	}
	ev, ds, created, err := s.engine.Publish(r.Context(), store.NewEvent{Type: in.Type, Data: in.Data, IdempotencyKey: key})
	switch {
	case errors.Is(err, store.ErrInvalidEvent):
		writeError(w, http.StatusUnprocessableEntity, "type is required and data must be JSON")
	case errors.Is(err, store.ErrIdempotencyConflict):
		writeError(w, http.StatusConflict, "Idempotency-Key was already used for a different event")
	case err != nil:
		s.internal(w, r, err)
	case created:
		writeJSON(w, http.StatusCreated, eventJSON(ev, ds))
	default:
		w.Header().Set("Idempotent-Replayed", "true")
		writeJSON(w, http.StatusOK, eventJSON(ev, ds))
	}
}

func (s *server) getEvent(w http.ResponseWriter, r *http.Request) {
	ev, ds, err := s.store.EventByPublicID(r.Context(), r.PathValue("id"))
	if s.failed(w, r, err) {
		return
	}
	writeJSON(w, http.StatusOK, eventJSON(ev, ds))
}

func (s *server) listEndpoints(w http.ResponseWriter, r *http.Request) {
	eps, err := s.store.ListEndpoints(r.Context())
	if s.failed(w, r, err) {
		return
	}
	now := time.Now()
	out := make([]Endpoint, len(eps))
	for i := range eps {
		out[i] = endpointJSON(&eps[i], now)
	}
	writeJSON(w, http.StatusOK, map[string]any{"endpoints": out})
}

func (s *server) createEndpoint(w http.ResponseWriter, r *http.Request) {
	var in struct {
		URL        string   `json:"url"`
		EventTypes []string `json:"event_types"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	ep, err := s.store.CreateEndpoint(r.Context(), in.URL, in.EventTypes)
	if errors.Is(err, store.ErrInvalidEndpoint) {
		writeError(w, http.StatusUnprocessableEntity, `url must be an absolute http or https URL and event_types 1-50 non-empty types, or ["*"] for all`)
		return
	}
	if s.failed(w, r, err) {
		return
	}
	out := endpointJSON(ep, time.Now())
	out.Secret = ep.Secret
	writeJSON(w, http.StatusCreated, out)
}

func (s *server) updateEndpoint(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		Active *bool `json:"active"`
	}
	if !s.decode(w, r, &in) {
		return
	}
	if in.Active == nil {
		writeError(w, http.StatusUnprocessableEntity, "active is required")
		return
	}
	if s.failed(w, r, s.store.SetEndpointActive(r.Context(), id, *in.Active)) {
		return
	}
	ep, err := s.store.Endpoint(r.Context(), id)
	if s.failed(w, r, err) {
		return
	}
	writeJSON(w, http.StatusOK, endpointJSON(ep, time.Now()))
}

func (s *server) rotateSecret(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		GraceSeconds *int64 `json:"grace_seconds"`
	}
	if r.ContentLength != 0 && !s.decode(w, r, &in) {
		return
	}
	grace := DefaultGrace
	if in.GraceSeconds != nil {
		grace = time.Duration(*in.GraceSeconds) * time.Second
	}
	if grace < 0 || grace > maxGrace {
		writeError(w, http.StatusUnprocessableEntity, "grace_seconds must be between 0 and 2592000")
		return
	}
	ep, err := s.store.RotateSecret(r.Context(), id, grace)
	if s.failed(w, r, err) {
		return
	}
	out := endpointJSON(ep, time.Now())
	out.Secret = ep.Secret
	writeJSON(w, http.StatusOK, out)
}

func (s *server) listDeliveries(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.DeliveryFilter{State: q.Get("state")}
	if f.State != "" && f.State != store.StatePending && f.State != store.StateSucceeded && f.State != store.StateDead {
		writeError(w, http.StatusBadRequest, "state must be pending, succeeded or dead")
		return
	}
	var err error
	if v := q.Get("endpoint_id"); v != "" {
		if f.EndpointID, err = strconv.ParseInt(v, 10, 64); err != nil {
			writeError(w, http.StatusBadRequest, "endpoint_id must be a number")
			return
		}
	}
	if v := q.Get("limit"); v != "" {
		if f.Limit, err = strconv.Atoi(v); err != nil {
			writeError(w, http.StatusBadRequest, "limit must be a number")
			return
		}
	}
	rows, err := s.store.ListDeliveries(r.Context(), f)
	if s.failed(w, r, err) {
		return
	}
	out := make([]Delivery, len(rows))
	for i, row := range rows {
		out[i] = deliveryJSON(&row.Delivery)
		out[i].EventID, out[i].EventType, out[i].EndpointURL = row.EventPublicID, row.EventType, row.EndpointURL
	}
	writeJSON(w, http.StatusOK, map[string]any{"deliveries": out})
}

func (s *server) getDelivery(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	t, err := s.store.Target(r.Context(), id)
	if s.failed(w, r, err) {
		return
	}
	as, err := s.store.Attempts(r.Context(), id)
	if s.failed(w, r, err) {
		return
	}
	out := deliveryJSON(&t.Delivery)
	out.EventID, out.EventType, out.EndpointURL = t.Event.PublicID, t.Event.Type, t.Endpoint.URL
	out.History = make([]Attempt, len(as))
	for i, a := range as {
		out.History[i] = Attempt{Attempt: a.Attempt, StartedAt: a.StartedAt, DurationMS: a.Duration.Milliseconds(), StatusCode: a.StatusCode,
			Error: a.Error, Response: a.Response, Outcome: a.Outcome, AfterResend: a.AfterResend, Probe: a.Probe}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) resend(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	d, err := s.engine.Resend(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotDead):
		writeError(w, http.StatusConflict, "only dead deliveries can be resent")
	case errors.Is(err, store.ErrEndpointDisabled):
		writeError(w, http.StatusConflict, "the endpoint is disabled; enable it before resending")
	case s.failed(w, r, err):
	default:
		writeJSON(w, http.StatusAccepted, deliveryJSON(d))
	}
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "not found")
		return 0, false
	}
	return id, true
}

// decode reads a JSON body of at most maxBody bytes into v.
func (s *server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body is larger than 1 MiB")
		} else {
			writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		}
		return false
	}
	return true
}

// failed writes the response for err and reports whether there was one.
func (s *server) failed(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	default:
		s.internal(w, r, err)
	}
	return true
}

func (s *server) internal(w http.ResponseWriter, r *http.Request, err error) {
	s.logger.Error("api", "method", r.Method, "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
