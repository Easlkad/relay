package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Easlkad/conveyor"
	"github.com/Easlkad/relay/internal/testdb"
	"github.com/Easlkad/relay/store"
	"github.com/Easlkad/relay/verify"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Each test gets a private schema holding both relay and conveyor tables.
func testPool(t *testing.T) *pgxpool.Pool { return testdb.New(t, Migrate) }

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func fastPolicy(retries int) Policy {
	p := Policy{Schedule: []time.Duration{}, Timeout: 2 * time.Second}
	for range retries {
		p.Schedule = append(p.Schedule, 20*time.Millisecond)
	}
	return p
}

func testEngine(t *testing.T, pool *pgxpool.Pool, p Policy, options ...func(*Config)) *Engine {
	t.Helper()
	cfg := Config{Policy: p, Logger: quiet, ReconcileAfter: -1,
		Conveyor: conveyor.Config{PollInterval: 5 * time.Millisecond, RetryBase: 10 * time.Millisecond, RetryMax: 40 * time.Millisecond,
			// Scheduled retries become runnable on the maintenance tick.
			RescueInterval: 10 * time.Millisecond}}
	for _, o := range options {
		o(&cfg)
	}
	e, err := New(pool, store.New(pool), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func run(t *testing.T, e *Engine) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	})
}

func waitState(t *testing.T, st *store.Store, deliveryID int64, want string) *store.Target {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		target, err := st.Target(context.Background(), deliveryID)
		if err != nil {
			t.Fatal(err)
		}
		if target.Delivery.State == want {
			return target
		}
		if time.Now().After(deadline) {
			t.Fatalf("delivery %d: state %s after %d attempts, want %s", deliveryID, target.Delivery.State, target.Delivery.Attempts, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func publish(t *testing.T, e *Engine, typ string) (*store.Event, []store.Delivery) {
	t.Helper()
	ev, ds, _, err := e.Publish(context.Background(), store.NewEvent{Type: typ, Data: json.RawMessage(`{"order_id": 42}`)})
	if err != nil {
		t.Fatal(err)
	}
	return ev, ds
}

func endpoint(t *testing.T, st *store.Store, url string, types ...string) *store.Endpoint {
	t.Helper()
	ep, err := st.CreateEndpoint(context.Background(), url, types)
	if err != nil {
		t.Fatal(err)
	}
	return ep
}

func attempts(t *testing.T, st *store.Store, deliveryID int64) []store.Attempt {
	t.Helper()
	as, err := st.Attempts(context.Background(), deliveryID)
	if err != nil {
		t.Fatal(err)
	}
	return as
}

// receiver verifies every request and answers with the next scripted status.
type receiver struct {
	srv      *httptest.Server
	verifier *verify.Verifier
	mu       sync.Mutex
	statuses []int
	ids      []string
	bodies   []string
	badSig   int
}

func newReceiver(t *testing.T, statuses ...int) *receiver {
	r := &receiver{statuses: statuses}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		id, err := r.verifier.Verify(req.Header, body)
		if err != nil {
			r.badSig++
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		r.ids = append(r.ids, id)
		r.bodies = append(r.bodies, string(body))
		status := http.StatusOK
		if len(r.statuses) > 0 {
			status, r.statuses = r.statuses[0], r.statuses[1:]
		}
		w.WriteHeader(status)
		fmt.Fprintf(w, "answer %d", status)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) register(t *testing.T, st *store.Store, types ...string) *store.Endpoint {
	ep := endpoint(t, st, r.srv.URL, types...)
	v, err := verify.New(ep.Secret)
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.verifier = v
	r.mu.Unlock()
	return ep
}

func (r *receiver) requests() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.ids) + r.badSig
}

func TestRetryThenSuccess(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	e := testEngine(t, pool, fastPolicy(3))
	rcv := newReceiver(t, 500, 503, 200)
	rcv.register(t, st, "order.paid")
	ev, ds := publish(t, e, "order.paid")
	if len(ds) != 1 {
		t.Fatalf("deliveries = %d", len(ds))
	}
	run(t, e)
	target := waitState(t, st, ds[0].ID, store.StateSucceeded)
	if target.Delivery.Attempts != 3 || target.Delivery.LastError != nil {
		t.Fatalf("delivery = %+v", target.Delivery)
	}
	as := attempts(t, st, ds[0].ID)
	got := ""
	for _, a := range as {
		got += fmt.Sprintf("%d:%s ", a.StatusCode, a.Outcome)
	}
	if got != "500:retry 503:retry 200:success " {
		t.Fatalf("attempts = %s", got)
	}
	if as[2].Response != "answer 200" {
		t.Fatalf("response = %q", as[2].Response)
	}
	rcv.mu.Lock()
	defer rcv.mu.Unlock()
	if rcv.badSig != 0 {
		t.Fatalf("%d requests failed verification", rcv.badSig)
	}
	for i, id := range rcv.ids {
		if id != ev.PublicID || rcv.bodies[i] != string(ev.Body) {
			t.Fatalf("request %d: id=%s body=%s", i, id, rcv.bodies[i])
		}
	}
	var envelope struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(ev.Body, &envelope); err != nil || envelope.Type != "order.paid" || string(envelope.Data) != `{"order_id":42}` {
		t.Fatalf("body = %s (%v)", ev.Body, err)
	}
}

func TestDeadLetterAfterMaxAttempts(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	e := testEngine(t, pool, fastPolicy(3))
	rcv := newReceiver(t, 503, 503, 503, 503, 503)
	rcv.register(t, st, "*")
	_, ds := publish(t, e, "order.paid")
	run(t, e)
	target := waitState(t, st, ds[0].ID, store.StateDead)
	if target.Delivery.Attempts != 4 || *target.Delivery.LastError != "HTTP 503" || target.Delivery.NextAttemptAt != nil {
		t.Fatalf("delivery = %+v", target.Delivery)
	}
	if as := attempts(t, st, ds[0].ID); as[3].Outcome != store.OutcomeDead {
		t.Fatalf("last attempt = %+v", as[3])
	}
	time.Sleep(100 * time.Millisecond)
	if n := rcv.requests(); n != 4 {
		t.Fatalf("receiver got %d requests, want 4", n)
	}
	// Every attempt is a completed job: conveyor's retries were not used.
	var completed, other int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FILTER (WHERE state='completed'), count(*) FILTER (WHERE state<>'completed') FROM conveyor_jobs`).Scan(&completed, &other); err != nil {
		t.Fatal(err)
	}
	if completed != 4 || other != 0 {
		t.Fatalf("jobs: completed=%d other=%d", completed, other)
	}
}

func TestClientErrorIsPermanent(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	e := testEngine(t, pool, fastPolicy(3))
	rcv := newReceiver(t, 400)
	rcv.register(t, st, "*")
	_, ds := publish(t, e, "order.paid")
	run(t, e)
	target := waitState(t, st, ds[0].ID, store.StateDead)
	if target.Delivery.Attempts != 1 {
		t.Fatalf("attempts = %d, want 1", target.Delivery.Attempts)
	}
}

func TestTimeoutIsRecorded(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	p := fastPolicy(0)
	p.Timeout = 100 * time.Millisecond
	e := testEngine(t, pool, p)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reading the body lets the server notice the client hanging up.
		_, _ = io.ReadAll(r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	t.Cleanup(slow.Close)
	endpoint(t, st, slow.URL, "*")
	_, ds := publish(t, e, "order.paid")
	run(t, e)
	waitState(t, st, ds[0].ID, store.StateDead)
	a := attempts(t, st, ds[0].ID)[0]
	if !strings.HasPrefix(a.Error, "timeout after") || a.StatusCode != 0 || a.Duration > 2*time.Second {
		t.Fatalf("attempt = %+v", a)
	}
}

func TestConnectionRefused(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	e := testEngine(t, pool, fastPolicy(1))
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	endpoint(t, st, closed.URL, "*")
	_, ds := publish(t, e, "order.paid")
	run(t, e)
	waitState(t, st, ds[0].ID, store.StateDead)
	as := attempts(t, st, ds[0].ID)
	if len(as) != 2 || as[0].Outcome != store.OutcomeRetry || as[0].Error == "" || strings.Contains(as[0].Error, closed.URL) {
		t.Fatalf("attempts = %+v", as)
	}
}

func TestFanOutAndIdempotency(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	e := testEngine(t, pool, fastPolicy(1))
	ctx := context.Background()
	a := endpoint(t, st, "http://a.invalid", "order.paid")
	b := endpoint(t, st, "http://b.invalid", "*")
	endpoint(t, st, "http://c.invalid", "order.refunded")
	d := endpoint(t, st, "http://d.invalid", "order.paid")
	if err := st.SetEndpointActive(ctx, d.ID, false); err != nil {
		t.Fatal(err)
	}
	in := store.NewEvent{Type: "order.paid", Data: json.RawMessage(`{"order_id": 42}`), IdempotencyKey: "order-42-paid"}
	ev, ds, created, err := e.Publish(ctx, in)
	if err != nil || !created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	if len(ds) != 2 || ds[0].EndpointID != a.ID || ds[1].EndpointID != b.ID {
		t.Fatalf("deliveries = %+v", ds)
	}

	// Whitespace differences are the same request.
	in.Data = json.RawMessage(`{"order_id":42}`)
	again, ds2, created, err := e.Publish(ctx, in)
	if err != nil || created || again.ID != ev.ID || len(ds2) != 2 {
		t.Fatalf("replay: created=%v err=%v event=%d deliveries=%d", created, err, again.ID, len(ds2))
	}
	in.Data = json.RawMessage(`{"order_id": 43}`)
	if _, _, _, err = e.Publish(ctx, in); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("conflict: err=%v", err)
	}

	// Concurrent submissions with one key create one event.
	var wg sync.WaitGroup
	var made atomic.Int32
	for range 10 {
		wg.Go(func() {
			_, _, created, err := e.Publish(ctx, store.NewEvent{Type: "order.shipped", Data: json.RawMessage(`{}`), IdempotencyKey: "race"})
			if err != nil {
				t.Error(err)
			}
			if created {
				made.Add(1)
			}
		})
	}
	wg.Wait()
	if made.Load() != 1 {
		t.Fatalf("concurrent publish created %d events", made.Load())
	}
	var events, deliveries, jobs int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM relay_events), (SELECT count(*) FROM relay_deliveries), (SELECT count(*) FROM conveyor_jobs)`).Scan(&events, &deliveries, &jobs); err != nil {
		t.Fatal(err)
	}
	// order.paid → a, b; order.shipped → b.
	if events != 2 || deliveries != 3 || jobs != 3 {
		t.Fatalf("events=%d deliveries=%d jobs=%d", events, deliveries, jobs)
	}
	if _, _, _, err = e.Publish(ctx, store.NewEvent{Type: "x", Data: json.RawMessage(`{broken`)}); !errors.Is(err, store.ErrInvalidEvent) {
		t.Fatalf("invalid JSON: err=%v", err)
	}
}

func TestEventRollsBackWithEnqueue(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	ctx := context.Background()
	endpoint(t, st, "http://a.invalid", "*")
	boom := errors.New("enqueue failed")
	_, _, _, err := st.CreateEvent(ctx, store.NewEvent{Type: "order.paid", Data: json.RawMessage(`{}`)},
		func(context.Context, pgx.Tx, store.Delivery) error { return boom })
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	var events, deliveries int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM relay_events), (SELECT count(*) FROM relay_deliveries)`).Scan(&events, &deliveries); err != nil {
		t.Fatal(err)
	}
	if events != 0 || deliveries != 0 {
		t.Fatalf("rollback left events=%d deliveries=%d", events, deliveries)
	}
}

// A job that runs again after its attempt was recorded must not resend.
func TestRerunJobDoesNotResend(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	e := testEngine(t, pool, fastPolicy(1))
	rcv := newReceiver(t)
	rcv.register(t, st, "*")
	_, ds := publish(t, e, "order.paid")
	run(t, e)
	waitState(t, st, ds[0].ID, store.StateSucceeded)
	for _, attempt := range []int{1, 2} {
		job := &conveyor.TypedJob[deliverArgs]{Args: deliverArgs{DeliveryID: ds[0].ID, Attempt: attempt}}
		if err := e.deliver(context.Background(), job); err != nil {
			t.Fatal(err)
		}
	}
	if n := rcv.requests(); n != 1 {
		t.Fatalf("receiver got %d requests, want 1", n)
	}
	if n := len(attempts(t, st, ds[0].ID)); n != 1 {
		t.Fatalf("%d attempts recorded", n)
	}
}

func TestDisabledEndpointDeadLetters(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	e := testEngine(t, pool, fastPolicy(3))
	rcv := newReceiver(t)
	ep := rcv.register(t, st, "*")
	_, ds := publish(t, e, "order.paid")
	if err := st.SetEndpointActive(context.Background(), ep.ID, false); err != nil {
		t.Fatal(err)
	}
	run(t, e)
	target := waitState(t, st, ds[0].ID, store.StateDead)
	if *target.Delivery.LastError != "endpoint disabled" || rcv.requests() != 0 {
		t.Fatalf("delivery = %+v, requests = %d", target.Delivery, rcv.requests())
	}
}

// An event can be routed to chosen endpoints, published inside the
// producer's transaction, and outlive an endpoint deleted with its
// deliveries.
func TestTargetedPublishInProducerTx(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	e := testEngine(t, pool, fastPolicy(1))
	ctx := context.Background()
	a := endpoint(t, st, "http://a.invalid", "*")
	b := endpoint(t, st, "http://b.invalid", "order.paid")
	endpoint(t, st, "http://c.invalid", "*")
	d := endpoint(t, st, "http://d.invalid", "order.refunded")
	if _, err := pool.Exec(ctx, `CREATE TABLE orders (id int PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	publishWithOrder := func(id int, endpoints []int64, commit bool) []store.Delivery {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `INSERT INTO orders VALUES ($1)`, id); err != nil {
			t.Fatal(err)
		}
		_, ds, _, err := e.PublishTx(ctx, tx, store.NewEvent{Type: "order.paid", Data: json.RawMessage(`{}`), Endpoints: endpoints})
		if err != nil {
			t.Fatal(err)
		}
		if commit {
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
		return ds
	}
	if ds := publishWithOrder(1, []int64{a.ID}, true); len(ds) != 1 || ds[0].EndpointID != a.ID {
		t.Fatalf("routed to a: %+v", ds)
	}
	// This one rolls back.
	if ds := publishWithOrder(2, []int64{b.ID}, false); len(ds) != 1 {
		t.Fatalf("routed to b: %+v", ds)
	}
	// An endpoint not subscribed to the type gets nothing even if named.
	if ds := publishWithOrder(3, []int64{d.ID}, true); len(ds) != 0 {
		t.Fatalf("routed nowhere: %+v", ds)
	}
	var events, deliveries, jobs int
	count := func() {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM relay_events), (SELECT count(*) FROM relay_deliveries), (SELECT count(*) FROM conveyor_jobs)`).Scan(&events, &deliveries, &jobs); err != nil {
			t.Fatal(err)
		}
	}
	// The rolled back order took its event, delivery and job with it.
	if count(); events != 2 || deliveries != 1 || jobs != 1 {
		t.Fatalf("events=%d deliveries=%d jobs=%d", events, deliveries, jobs)
	}
	if err := st.DeleteEndpoint(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteEndpoint(ctx, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if count(); events != 2 || deliveries != 0 {
		t.Fatalf("after delete: events=%d deliveries=%d", events, deliveries)
	}
	// The orphaned job finds nothing and sends nothing.
	run(t, e)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var left int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM conveyor_jobs WHERE state NOT IN ('completed', 'discarded', 'cancelled')`).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d jobs left", left)
		}
	}
}
