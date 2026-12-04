package demo

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Easlkad/conveyor"
	"github.com/Easlkad/relay/delivery"
	"github.com/Easlkad/relay/internal/testdb"
	"github.com/Easlkad/relay/signing"
	"github.com/Easlkad/relay/store"
	"github.com/Easlkad/relay/web"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestReceiver(t *testing.T) (*Receiver, map[string]string, *clock) {
	t.Helper()
	secrets := map[string]string{}
	for _, p := range Presets {
		s, err := signing.GenerateSecret()
		if err != nil {
			t.Fatal(err)
		}
		secrets[p.Path] = s
	}
	r, err := NewReceiver(secrets)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Now()}
	r.now = c.now
	r.SlowDelay = 50 * time.Millisecond
	return r, secrets, c
}

// deliver posts a signed message to a preset, as relay would.
func deliver(t *testing.T, h http.Handler, preset, secret, id string) *httptest.ResponseRecorder {
	t.Helper()
	key, err := signing.ParseSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"type":"order.paid","data":{}}`)
	req := httptest.NewRequest("POST", "/"+preset, bytes.NewReader(body))
	signing.SetHeaders(req.Header, [][]byte{key}, id, time.Now(), body)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func expect(t *testing.T, rec *httptest.ResponseRecorder, code int, text string) {
	t.Helper()
	if rec.Code != code || !strings.Contains(rec.Body.String(), text) {
		t.Fatalf("got %d %q, want %d containing %q", rec.Code, rec.Body.String(), code, text)
	}
}

func TestPresets(t *testing.T) {
	r, secrets, c := newTestReceiver(t)

	expect(t, deliver(t, r, "healthy", secrets["healthy"], "evt_1"), 200, "processed")
	// Receivers deduplicate by message id, per receiver.
	expect(t, deliver(t, r, "healthy", secrets["healthy"], "evt_1"), 200, "duplicate")
	expect(t, deliver(t, r, "healthy", secrets["healthy"], "evt_2"), 200, "processed")
	expect(t, deliver(t, r, "healthy", secrets["flaky"], "evt_3"), 401, "no matching signature")

	r.random = func() float64 { return 0.2 }
	expect(t, deliver(t, r, "flaky", secrets["flaky"], "evt_1"), 500, "simulated failure")
	r.random = func() float64 { return 0.7 }
	expect(t, deliver(t, r, "flaky", secrets["flaky"], "evt_1"), 200, "processed")

	expect(t, deliver(t, r, "outage", secrets["outage"], "evt_1"), 503, "back in 10s")
	c.t = c.t.Add(6 * time.Second)
	expect(t, deliver(t, r, "outage", secrets["outage"], "evt_1"), 503, "back in 4s")
	// The outage is per message: a new one starts its own ten seconds.
	expect(t, deliver(t, r, "outage", secrets["outage"], "evt_2"), 503, "back in 10s")
	c.t = c.t.Add(4 * time.Second)
	expect(t, deliver(t, r, "outage", secrets["outage"], "evt_1"), 200, "processed")

	// The receiver checks against a secret relay does not have.
	expect(t, deliver(t, r, "wrong-secret", secrets["wrong-secret"], "evt_1"), 200, "processed")
	other, _ := signing.GenerateSecret()
	expect(t, deliver(t, r, "wrong-secret", other, "evt_1"), 401, "signature check failed")

	if rec := deliver(t, r, "nothing", secrets["healthy"], "evt_1"); rec.Code != 404 {
		t.Fatalf("unknown preset: %d", rec.Code)
	}
}

// The slow receiver starts the work even when the sender gives up, so the
// retry is acknowledged as a duplicate.
func TestSlowReceiverTimeoutThenDuplicate(t *testing.T) {
	r, secrets, _ := newTestReceiver(t)
	r.SlowDelay = time.Hour
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	key, _ := signing.ParseSecret(secrets["slow"])
	post := func(timeout time.Duration) (int, string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		body := []byte(`{}`)
		req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+"/slow", bytes.NewReader(body))
		signing.SetHeaders(req.Header, [][]byte{key}, "evt_slow", time.Now(), body)
		resp, err := srv.Client().Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		return resp.StatusCode, b.String(), nil
	}
	if _, _, err := post(100 * time.Millisecond); err == nil {
		t.Fatal("first attempt did not time out")
	}
	code, body, err := post(time.Second)
	if err != nil || code != 200 || !strings.Contains(body, "duplicate") {
		t.Fatalf("retry: %d %q %v", code, body, err)
	}
}

func TestSetup(t *testing.T) {
	pool := testdb.New(t, delivery.Migrate)
	st := store.New(pool)
	ctx := context.Background()
	stray, err := st.CreateEndpoint(ctx, "http://192.168.1.1/hook", []string{"*"})
	if err != nil {
		t.Fatal(err)
	}
	// Earlier versions subscribed the presets to every type.
	old, err := st.CreateEndpoint(ctx, "http://127.0.0.1:9100/healthy", []string{"*"})
	if err != nil {
		t.Fatal(err)
	}
	subSecret, err := signing.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	sub := Subscriber{URL: "http://pulse:8088/hooks/relay", Secret: subSecret, EventTypes: PulseEventTypes, Label: web.Label{Name: "pulse"}}
	_, labels, err := Setup(ctx, st, "http://127.0.0.1:9100/", sub)
	if err != nil {
		t.Fatal(err)
	}
	first, err := st.ListEndpoints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != len(Presets)+2 || len(labels) != len(Presets)+1 {
		t.Fatalf("endpoints %d, labels %d", len(first), len(labels))
	}
	for _, ep := range first {
		switch {
		case ep.ID == stray.ID:
			if ep.Active {
				t.Fatal("an endpoint outside the demo stayed active")
			}
		case ep.URL == sub.URL:
			if !ep.Active || ep.Secret != subSecret || !slices.Equal(ep.EventTypes, PulseEventTypes) || labels[ep.URL].Name != "pulse" {
				t.Fatalf("subscriber endpoint %+v", ep)
			}
		default:
			if !ep.Active || !strings.HasPrefix(ep.URL, "http://127.0.0.1:9100/") || labels[ep.URL].Name == "" ||
				!slices.Equal(ep.EventTypes, web.DemoEventTypes) {
				t.Fatalf("demo endpoint %+v", ep)
			}
			if ep.ID == old.ID && ep.Secret != old.Secret {
				t.Fatal("resubscribing a preset changed its secret")
			}
		}
	}
	// A restart reuses the endpoints and their secrets, and re-enables them;
	// a changed subscriber secret is taken over.
	if err = st.SetEndpointActive(ctx, first[2].ID, false); err != nil {
		t.Fatal(err)
	}
	if sub.Secret, err = signing.GenerateSecret(); err != nil {
		t.Fatal(err)
	}
	if _, _, err = Setup(ctx, st, "http://127.0.0.1:9100", sub); err != nil {
		t.Fatal(err)
	}
	again, err := st.ListEndpoints(ctx)
	if err != nil || len(again) != len(first) {
		t.Fatalf("restart: %d endpoints, %v", len(again), err)
	}
	for i := range again {
		want := first[i].Secret
		if again[i].URL == sub.URL {
			want = sub.Secret
		}
		if again[i].Secret != want || again[i].Active != first[i].Active {
			t.Fatalf("endpoint %d changed on restart", again[i].ID)
		}
	}
	// Without the subscriber, its endpoint is disabled.
	if _, _, err = Setup(ctx, st, "http://127.0.0.1:9100"); err != nil {
		t.Fatal(err)
	}
	eps, err := st.ListEndpoints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range eps {
		if ep.URL == sub.URL && ep.Active {
			t.Fatal("a removed subscriber stayed active")
		}
	}
	bad := Subscriber{URL: "http://x/", Secret: "", EventTypes: PulseEventTypes}
	if _, _, err = Setup(ctx, st, "http://127.0.0.1:9100", bad); err == nil {
		t.Fatal("a subscriber without a secret was accepted")
	}
}

// End to end: relay delivers one event to all five receivers over real HTTP.
func TestDemoEndToEnd(t *testing.T) {
	pool := testdb.New(t, delivery.Migrate)
	st := store.New(pool)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv := httptest.NewUnstartedServer(nil)
	base := "http://" + srv.Listener.Addr().String()
	r, _, err := Setup(ctx, st, base)
	if err != nil {
		t.Fatal(err)
	}
	r.SlowDelay, r.OutageFor = 400*time.Millisecond, 600*time.Millisecond
	r.random = func() float64 { return 0.9 } // flaky succeeds
	srv.Config.Handler = r
	srv.Start()
	t.Cleanup(srv.Close)

	e, err := delivery.New(pool, st, delivery.Config{
		Policy:   delivery.Policy{Schedule: []time.Duration{200 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}, Timeout: 200 * time.Millisecond},
		Conveyor: conveyor.Config{RescueInterval: 50 * time.Millisecond},
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, ds, _, err := e.Publish(ctx, store.NewEvent{Type: "order.paid", Data: []byte(`{}`)})
	if err != nil || len(ds) != len(Presets) {
		t.Fatalf("publish: %d deliveries, %v", len(ds), err)
	}
	runCtx, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { _ = e.Run(runCtx); close(stopped) }()
	t.Cleanup(func() { stop(); <-stopped })

	want := map[string]string{"healthy": "succeeded", "flaky": "succeeded", "slow": "succeeded", "outage": "succeeded", "wrong-secret": "dead"}
	for {
		_, ds, err = st.EventByPublicID(ctx, ev.PublicID)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		done := true
		for _, d := range ds {
			ep, err := st.Endpoint(ctx, d.EndpointID)
			if err != nil {
				t.Fatal(err)
			}
			got[ep.URL[len(base)+1:]] = d.State
			done = done && d.State != store.StatePending
		}
		if done {
			for preset, state := range want {
				if got[preset] != state {
					t.Fatalf("%s: %s, want %s (all: %v)", preset, got[preset], state, got)
				}
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("deliveries still pending: %v", got)
		case <-time.After(100 * time.Millisecond):
		}
	}
	attempts, err := st.EventAttempts(ctx, ev.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range ds {
		as := attempts[d.ID]
		last := as[len(as)-1]
		ep, _ := st.Endpoint(ctx, d.EndpointID)
		switch preset := ep.URL[len(base)+1:]; preset {
		case "slow":
			if len(as) < 2 || !strings.Contains(as[0].Error, "timeout") || !strings.Contains(last.Response, "duplicate") {
				t.Fatalf("slow: %+v", as)
			}
		case "outage":
			if len(as) < 2 || as[0].StatusCode != 503 || last.StatusCode != 200 {
				t.Fatalf("outage: %+v", as)
			}
		case "wrong-secret":
			if len(as) != 1 || as[0].StatusCode != 401 {
				t.Fatalf("wrong secret: %+v", as)
			}
		}
	}
}
