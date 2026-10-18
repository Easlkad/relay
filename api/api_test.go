package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Easlkad/relay/delivery"
	"github.com/Easlkad/relay/internal/testdb"
	"github.com/Easlkad/relay/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

const key = "test-key"

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// The engine only enqueues here; no worker runs.
func setup(t *testing.T) (*httptest.Server, *pgxpool.Pool) {
	t.Helper()
	pool := testdb.New(t, delivery.Migrate)
	st := store.New(pool)
	e, err := delivery.New(pool, st, delivery.Config{Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st, e, key, quiet))
	t.Cleanup(srv.Close)
	return srv, pool
}

type call struct {
	method, path, body string
	header             map[string]string
}

// do sends c with the API key and decodes a JSON response into out.
func do(t *testing.T, srv *httptest.Server, c call, out any) *http.Response {
	t.Helper()
	req, err := http.NewRequest(c.method, srv.URL+c.path, strings.NewReader(c.body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	for k, v := range c.header {
		req.Header.Set(k, v)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("%s %s: %d %s: %v", c.method, c.path, resp.StatusCode, body, err)
		}
	}
	return resp
}

func status(t *testing.T, srv *httptest.Server, c call) int {
	t.Helper()
	var e map[string]string
	resp := do(t, srv, c, &e)
	if resp.StatusCode >= 400 && e["error"] == "" {
		t.Fatalf("%s %s: %d without error message", c.method, c.path, resp.StatusCode)
	}
	return resp.StatusCode
}

func TestAuthentication(t *testing.T) {
	srv, _ := setup(t)
	for _, auth := range []string{"", "Bearer wrong", "Basic " + key, key} {
		req, _ := http.NewRequest("GET", srv.URL+"/api/endpoints", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
			t.Fatalf("auth %q: %d", auth, resp.StatusCode)
		}
	}
	disabled := httptest.NewServer(New(nil, nil, "", quiet))
	defer disabled.Close()
	resp, err := disabled.Client().Get(disabled.URL + "/api/endpoints")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("API without key: %d", resp.StatusCode)
	}
}

func TestEndpointsAndEvents(t *testing.T) {
	srv, pool := setup(t)
	ctx := context.Background()

	var ep Endpoint
	if resp := do(t, srv, call{method: "POST", path: "/api/endpoints", body: `{"url":"http://receiver.invalid/hook","event_types":["order.paid"]}`}, &ep); resp.StatusCode != 201 {
		t.Fatalf("create endpoint: %d", resp.StatusCode)
	}
	if !strings.HasPrefix(ep.Secret, "whsec_") || ep.Circuit.State != store.CircuitClosed || !ep.Active {
		t.Fatalf("endpoint = %+v", ep)
	}
	for _, body := range []string{`{"url":"ftp://x","event_types":["*"]}`, `{"url":"http://x"}`, `{"url":"http://x","event_types":[""]}`, `{"url":"http://x","event_types":["*"],"extra":1}`} {
		if code := status(t, srv, call{method: "POST", path: "/api/endpoints", body: body}); code != 422 && code != 400 {
			t.Fatalf("create endpoint %s: %d", body, code)
		}
	}
	var list struct{ Endpoints []Endpoint }
	do(t, srv, call{method: "GET", path: "/api/endpoints"}, &list)
	if len(list.Endpoints) != 1 || list.Endpoints[0].Secret != "" {
		t.Fatalf("list leaks or misses endpoints: %+v", list)
	}

	send := call{method: "POST", path: "/api/events", body: `{"type":"order.paid","data":{"order_id":42}}`, header: map[string]string{"Idempotency-Key": "k1"}}
	var ev Event
	if resp := do(t, srv, send, &ev); resp.StatusCode != 201 {
		t.Fatalf("create event: %d", resp.StatusCode)
	}
	if !strings.HasPrefix(ev.ID, "evt_") || len(ev.Deliveries) != 1 || ev.Deliveries[0].State != store.StatePending {
		t.Fatalf("event = %+v", ev)
	}
	var payload struct {
		Type string
		Data map[string]int
	}
	if err := json.Unmarshal(ev.Payload, &payload); err != nil || payload.Type != "order.paid" || payload.Data["order_id"] != 42 {
		t.Fatalf("payload = %s", ev.Payload)
	}
	var replay Event
	if resp := do(t, srv, send, &replay); resp.StatusCode != 200 || resp.Header.Get("Idempotent-Replayed") != "true" || replay.ID != ev.ID {
		t.Fatalf("replay: %d %+v", resp.StatusCode, replay)
	}
	send.body = `{"type":"order.paid","data":{"order_id":43}}`
	if code := status(t, srv, send); code != 409 {
		t.Fatalf("conflicting replay: %d", code)
	}
	if code := status(t, srv, call{method: "POST", path: "/api/events", body: `{"data":{}}`}); code != 422 {
		t.Fatalf("event without type: %d", code)
	}
	big := `{"type":"x","data":"` + strings.Repeat("a", maxBody) + `"}`
	if code := status(t, srv, call{method: "POST", path: "/api/events", body: big}); code != 413 {
		t.Fatalf("oversized event: %d", code)
	}

	var got Event
	if resp := do(t, srv, call{method: "GET", path: "/api/events/" + ev.ID}, &got); resp.StatusCode != 200 || len(got.Deliveries) != 1 {
		t.Fatalf("get event: %d %+v", resp.StatusCode, got)
	}
	if code := status(t, srv, call{method: "GET", path: "/api/events/evt_missing"}); code != 404 {
		t.Fatalf("missing event: %d", code)
	}

	id := ev.Deliveries[0].ID
	var ds struct{ Deliveries []Delivery }
	do(t, srv, call{method: "GET", path: "/api/deliveries?state=pending"}, &ds)
	if len(ds.Deliveries) != 1 || ds.Deliveries[0].EventID != ev.ID || ds.Deliveries[0].EndpointURL != ep.URL {
		t.Fatalf("deliveries = %+v", ds)
	}
	if code := status(t, srv, call{method: "GET", path: "/api/deliveries?state=lost"}); code != 400 {
		t.Fatalf("bad state filter: %d", code)
	}
	path := "/api/deliveries/" + itoa(id)
	if code := status(t, srv, call{method: "POST", path: path + "/resend"}); code != 409 {
		t.Fatalf("resend pending: %d", code)
	}
	if _, err := pool.Exec(ctx, `UPDATE relay_deliveries SET state='dead', attempts=1 WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	var resent Delivery
	if resp := do(t, srv, call{method: "POST", path: path + "/resend"}, &resent); resp.StatusCode != 202 || resent.State != store.StatePending || resent.BudgetStart != 1 {
		t.Fatalf("resend dead: %d %+v", resp.StatusCode, resent)
	}
	var detail Delivery
	if resp := do(t, srv, call{method: "GET", path: path}, &detail); resp.StatusCode != 200 || detail.EventType != "order.paid" {
		t.Fatalf("get delivery: %d %+v", resp.StatusCode, detail)
	}
	if code := status(t, srv, call{method: "GET", path: "/api/deliveries/abc"}); code != 404 {
		t.Fatalf("bad delivery id: %d", code)
	}

	epPath := "/api/endpoints/" + itoa(ep.ID)
	var rotated Endpoint
	if resp := do(t, srv, call{method: "POST", path: epPath + "/rotate"}, &rotated); resp.StatusCode != 200 || rotated.Secret == ep.Secret || rotated.PreviousSecretExpiresAt == nil {
		t.Fatalf("rotate: %d %+v", resp.StatusCode, rotated)
	}
	if left := time.Until(*rotated.PreviousSecretExpiresAt); left < 23*time.Hour || left > 25*time.Hour {
		t.Fatalf("default grace leaves %s", left)
	}
	var immediate Endpoint
	if do(t, srv, call{method: "POST", path: epPath + "/rotate", body: `{"grace_seconds":0}`}, &immediate); immediate.Secret == "" || immediate.PreviousSecretExpiresAt != nil {
		t.Fatalf("rotate without grace: %+v", immediate)
	}
	if code := status(t, srv, call{method: "POST", path: epPath + "/rotate", body: `{"grace_seconds":-1}`}); code != 422 {
		t.Fatalf("negative grace: %d", code)
	}
	var updated Endpoint
	if resp := do(t, srv, call{method: "PATCH", path: epPath, body: `{"active":false}`}, &updated); resp.StatusCode != 200 || updated.Active {
		t.Fatalf("disable: %d %+v", resp.StatusCode, updated)
	}
	if code := status(t, srv, call{method: "PATCH", path: "/api/endpoints/999", body: `{"active":true}`}); code != 404 {
		t.Fatalf("missing endpoint: %d", code)
	}
	if code := status(t, srv, call{method: "GET", path: "/api/nothing"}); code != 404 {
		t.Fatalf("unknown route: %d", code)
	}
}

func itoa(id int64) string { return strconv.FormatInt(id, 10) }

func TestPublisher(t *testing.T) {
	pool := testdb.New(t, delivery.Migrate)
	st := store.New(pool)
	e, err := delivery.New(pool, st, delivery.Config{Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewPublisher(st, e, key, quiet))
	t.Cleanup(srv.Close)

	var ev Event
	resp := do(t, srv, call{method: "POST", path: "/api/events", body: `{"type":"pulse.incident.opened","data":{"n":1}}`,
		header: map[string]string{"Idempotency-Key": "k1"}}, &ev)
	if resp.StatusCode != http.StatusCreated || ev.ID == "" {
		t.Fatalf("publish: %d %+v", resp.StatusCode, ev)
	}
	var back Event
	if resp := do(t, srv, call{method: "GET", path: "/api/events/" + ev.ID}, &back); resp.StatusCode != http.StatusOK || back.ID != ev.ID {
		t.Fatalf("read back: %d %+v", resp.StatusCode, back)
	}
	for _, c := range []call{
		{method: "GET", path: "/api/endpoints"},
		{method: "POST", path: "/api/endpoints", body: `{"url":"http://10.0.0.1/","event_types":["*"]}`},
		{method: "PATCH", path: "/api/endpoints/1", body: `{"active":true}`},
		{method: "POST", path: "/api/endpoints/1/rotate"},
		{method: "GET", path: "/api/deliveries"},
		{method: "POST", path: "/api/deliveries/1/resend"},
	} {
		if code := status(t, srv, c); code != http.StatusNotFound {
			t.Fatalf("%s %s on the publisher: %d", c.method, c.path, code)
		}
	}
	req, _ := http.NewRequest("POST", srv.URL+"/api/events", strings.NewReader(`{"type":"x"}`))
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("publish without key: %d", resp.StatusCode)
	}
}
