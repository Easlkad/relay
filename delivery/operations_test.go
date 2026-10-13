package delivery

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Easlkad/relay/signing"
	"github.com/Easlkad/relay/store"
	"github.com/Easlkad/relay/verify"
)

func TestResendStartsFreshBudget(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	ctx := context.Background()
	e := testEngine(t, pool, fastPolicy(1))
	rcv := newReceiver(t, 503, 503, 503, 200)
	ep := rcv.register(t, st, "*")
	_, ds := publish(t, e, "order.paid")
	run(t, e)
	waitState(t, st, ds[0].ID, store.StateDead)
	if _, err := e.Resend(ctx, ds[0].ID); err != nil {
		t.Fatal(err)
	}
	// Two attempts per budget: without the reset attempt 3 would dead-letter.
	target := waitState(t, st, ds[0].ID, store.StateSucceeded)
	if target.Delivery.Attempts != 4 || target.Delivery.BudgetStart != 2 {
		t.Fatalf("delivery = %+v", target.Delivery)
	}
	var got []string
	for _, a := range attempts(t, st, ds[0].ID) {
		mark := ""
		if a.AfterResend {
			mark = "*"
		}
		got = append(got, mark+a.Outcome)
	}
	if strings.Join(got, " ") != "retry dead *retry success" {
		t.Fatalf("attempts = %v", got)
	}

	if _, err := e.Resend(ctx, ds[0].ID); !errors.Is(err, store.ErrNotDead) {
		t.Fatalf("resend succeeded delivery: err = %v", err)
	}
	if _, err := e.Resend(ctx, 999999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("resend missing delivery: err = %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE relay_deliveries SET state='dead' WHERE id=$1`, ds[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := st.SetEndpointActive(ctx, ep.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Resend(ctx, ds[0].ID); !errors.Is(err, store.ErrEndpointDisabled) {
		t.Fatalf("resend to disabled endpoint: err = %v", err)
	}
}

// gap is the time between the end of attempt a and the start of b.
func gap(a, b store.Attempt) time.Duration { return b.StartedAt.Sub(a.StartedAt.Add(a.Duration)) }

func TestCircuitOpensAndProbes(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	breaker := store.Breaker{Threshold: 2, Cooldown: 300 * time.Millisecond, MaxCooldown: time.Second}
	e := testEngine(t, pool, fastPolicy(8), func(c *Config) { c.Breaker = breaker })
	rcv := newReceiver(t, 503, 503, 503, 200)
	ep := rcv.register(t, st, "*")
	_, ds := publish(t, e, "order.paid")
	run(t, e)
	waitState(t, st, ds[0].ID, store.StateSucceeded)

	// Two failures open the circuit. Waiting for it spends no attempts; the
	// first probe fails and reopens it for twice as long, the second succeeds.
	as := attempts(t, st, ds[0].ID)
	if len(as) != 4 || rcv.requests() != 4 {
		t.Fatalf("attempts = %d, requests = %d", len(as), rcv.requests())
	}
	if as[0].Probe || as[1].Probe || !as[2].Probe || !as[3].Probe {
		t.Fatalf("probe flags = %v %v %v %v, want only the last two", as[0].Probe, as[1].Probe, as[2].Probe, as[3].Probe)
	}
	const slack = 50 * time.Millisecond
	if g := gap(as[0], as[1]); g > breaker.Cooldown {
		t.Fatalf("closed circuit waited %s", g)
	}
	if g := gap(as[1], as[2]); g < breaker.Cooldown-slack {
		t.Fatalf("first probe after %s, want >= %s", g, breaker.Cooldown)
	}
	if g := gap(as[2], as[3]); g < 2*breaker.Cooldown-slack {
		t.Fatalf("second probe after %s, want >= %s", g, 2*breaker.Cooldown)
	}
	got, err := st.Endpoint(context.Background(), ep.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Circuit(time.Now()) != store.CircuitClosed || got.ConsecutiveFailures != 0 || got.CircuitOpens != 0 {
		t.Fatalf("endpoint after recovery = %+v", got)
	}
}

func TestHalfOpenSendsOneProbe(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	ctx := context.Background()
	p := fastPolicy(3)
	p.Timeout = 500 * time.Millisecond
	e := testEngine(t, pool, p, func(c *Config) {
		c.Breaker = store.Breaker{Threshold: 1, Cooldown: 200 * time.Millisecond, MaxCooldown: time.Second}
	})
	type span struct{ start, end time.Time }
	var mu sync.Mutex
	var spans []span
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		mu.Lock()
		first := len(spans) == 0
		spans = append(spans, span{start: start})
		i := len(spans) - 1
		mu.Unlock()
		if first {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			time.Sleep(100 * time.Millisecond)
		}
		mu.Lock()
		spans[i].end = time.Now()
		mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	ep := endpoint(t, st, srv.URL, "*")
	run(t, e)
	_, first := publish(t, e, "order.paid")
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := st.Endpoint(ctx, ep.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.CircuitOpenUntil != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("circuit did not open")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ids := []int64{first[0].ID}
	for range 4 {
		_, ds := publish(t, e, "order.paid")
		ids = append(ids, ds[0].ID)
	}
	for _, id := range ids {
		waitState(t, st, id, store.StateSucceeded)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(spans) != 6 {
		t.Fatalf("receiver got %d requests, want 6", len(spans))
	}
	slices.SortFunc(spans, func(a, b span) int { return a.start.Compare(b.start) })
	// spans[1] is the probe; nothing else was sent until it had answered.
	for _, s := range spans[2:] {
		if s.start.Before(spans[1].end) {
			t.Fatalf("request at %s overlapped the probe %s-%s", s.start, spans[1].start, spans[1].end)
		}
	}
}

func TestRotationSignsWithBothSecrets(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	ctx := context.Background()
	e := testEngine(t, pool, fastPolicy(0))
	ep := endpoint(t, st, "http://placeholder.invalid", "*")
	oldV, err := verify.New(ep.Secret)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := st.RotateSecret(ctx, ep.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.Secret == ep.Secret || rotated.PreviousSecret == nil || *rotated.PreviousSecret != ep.Secret || !rotated.Rotating(time.Now()) {
		t.Fatalf("rotated = %+v", rotated)
	}
	newV, err := verify.New(rotated.Secret)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var oldErr, newErr error
	var sigs int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		_, oldErr = oldV.Verify(r.Header, body)
		_, newErr = newV.Verify(r.Header, body)
		sigs = len(strings.Fields(r.Header.Get(signing.HeaderSignature)))
	}))
	t.Cleanup(srv.Close)
	if _, err = pool.Exec(ctx, `UPDATE relay_endpoints SET url=$2 WHERE id=$1`, ep.ID, srv.URL); err != nil {
		t.Fatal(err)
	}
	_, ds := publish(t, e, "order.paid")
	send := func() {
		t.Helper()
		target, err := st.Target(ctx, ds[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		if r := e.sender.Send(ctx, target, time.Second); !r.Success() {
			t.Fatalf("send = %+v", r)
		}
	}

	send()
	mu.Lock()
	if oldErr != nil || newErr != nil || sigs != 2 {
		t.Fatalf("during grace: old=%v new=%v signatures=%d", oldErr, newErr, sigs)
	}
	mu.Unlock()

	// Without a grace period the old secret stops signing at once.
	if rotated, err = st.RotateSecret(ctx, ep.ID, 0); err != nil || rotated.PreviousSecret != nil {
		t.Fatalf("rotate without grace: %+v %v", rotated, err)
	}
	if newV, err = verify.New(rotated.Secret); err != nil {
		t.Fatal(err)
	}
	send()
	mu.Lock()
	defer mu.Unlock()
	if oldErr == nil || newErr != nil || sigs != 1 {
		t.Fatalf("after grace: old=%v new=%v signatures=%d", oldErr, newErr, sigs)
	}
}

func TestReconcileRequeuesLostDelivery(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	ctx := context.Background()
	e := testEngine(t, pool, fastPolicy(0))
	rcv := newReceiver(t)
	rcv.register(t, st, "*")
	_, ds := publish(t, e, "order.paid")
	// conveyor gave up on the job after repeated infrastructure failures.
	if _, err := pool.Exec(ctx, `UPDATE conveyor_jobs SET state='discarded', finished_at=now()`); err != nil {
		t.Fatal(err)
	}
	reconcile := func(token int64) int {
		t.Helper()
		n, err := e.Reconcile(ctx, time.Minute, token)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := reconcile(1); n != 0 {
		t.Fatalf("reconciled %d deliveries that are not overdue", n)
	}
	if _, err := pool.Exec(ctx, `UPDATE relay_deliveries SET created_at = now() - interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	if n := reconcile(1); n != 1 {
		t.Fatalf("reconciled %d, want 1", n)
	}
	// The new job is live, so a later run leaves the delivery alone.
	if n := reconcile(2); n != 0 {
		t.Fatalf("second run reconciled %d", n)
	}
	run(t, e)
	waitState(t, st, ds[0].ID, store.StateSucceeded)
	if n := rcv.requests(); n != 1 {
		t.Fatalf("receiver got %d requests", n)
	}
}

func TestCleanupKeepsNewestEvents(t *testing.T) {
	pool := testPool(t)
	st := store.New(pool)
	ctx := context.Background()
	e := testEngine(t, pool, fastPolicy(0))
	rcv := newReceiver(t, 200)
	rcv.register(t, st, "*")
	var ids []int64
	for range 4 {
		ev, _ := publish(t, e, "order.paid")
		ids = append(ids, ev.ID)
	}
	run(t, e)
	for _, id := range ids {
		var state string
		for deadline := time.Now().Add(10 * time.Second); state != store.StateSucceeded; {
			if time.Now().After(deadline) {
				t.Fatalf("event %d not delivered", id)
			}
			if err := pool.QueryRow(ctx, `SELECT state FROM relay_deliveries WHERE event_id=$1`, id).Scan(&state); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	// The oldest event is also past the age limit; the second falls outside the newest two.
	if _, err := pool.Exec(ctx, `UPDATE relay_events SET created_at = now() - interval '2 hours' WHERE id=$1`, ids[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE conveyor_jobs SET finished_at = now() - interval '2 hours' WHERE kind='relay.deliver'`); err != nil {
		t.Fatal(err)
	}
	events, jobs, err := e.Cleanup(ctx, Retention{Events: 2, MaxAge: time.Hour})
	if err != nil || events != 2 || jobs != 4 {
		t.Fatalf("cleanup: events=%d jobs=%d err=%v", events, jobs, err)
	}
	var left []int64
	rows, _ := pool.Query(ctx, `SELECT id FROM relay_events ORDER BY id`)
	for rows.Next() {
		var id int64
		_ = rows.Scan(&id)
		left = append(left, id)
	}
	var orphans int
	if err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM relay_deliveries) + (SELECT count(*) FROM relay_attempts) - 4`).Scan(&orphans); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(left, ids[2:]) || orphans != 0 {
		t.Fatalf("left %v (want %v), %d extra rows", left, ids[2:], orphans)
	}
	// Nothing to do the second time; a zero retention deletes nothing.
	if events, jobs, err = e.Cleanup(ctx, Retention{Events: 2, MaxAge: time.Hour}); events != 0 || jobs != 0 || err != nil {
		t.Fatalf("second cleanup: %d %d %v", events, jobs, err)
	}
	if events, _, err = e.Cleanup(ctx, Retention{}); events != 0 || err != nil {
		t.Fatalf("zero retention: %d %v", events, err)
	}
}
