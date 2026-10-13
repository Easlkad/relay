package web

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Easlkad/relay/delivery"
	"github.com/Easlkad/relay/internal/testdb"
	"github.com/Easlkad/relay/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func setup(t *testing.T) (*httptest.Server, *pgxpool.Pool, *store.Store) {
	t.Helper()
	pool := testdb.New(t, delivery.Migrate)
	st := store.New(pool)
	e, err := delivery.New(pool, st, delivery.Config{Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st, e, quiet, Options{}))
	t.Cleanup(srv.Close)
	return srv, pool, st
}

// fetch makes a same-origin request and returns the status and body.
func fetch(t *testing.T, srv *httptest.Server, method, path string, form url.Values) (int, string) {
	t.Helper()
	resp, body := do(t, srv, method, path, form, nil)
	return resp.StatusCode, body
}

// post makes a same-origin form post and returns the status and Location.
func post(t *testing.T, srv *httptest.Server, path string, form url.Values) (int, string) {
	t.Helper()
	resp, _ := do(t, srv, "POST", path, form, nil)
	return resp.StatusCode, resp.Header.Get("Location")
}

func do(t *testing.T, srv *httptest.Server, method, path string, form url.Values, header http.Header) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, srv.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	client := *srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func mustContain(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(body, p) {
			t.Fatalf("page lacks %q:\n%s", p, body)
		}
	}
}

func TestDashboardFlow(t *testing.T) {
	srv, pool, st := setup(t)
	ctx := context.Background()

	resp, err := srv.Client().Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("index: %d, CSP %q", resp.StatusCode, resp.Header.Get("Content-Security-Policy"))
	}

	code, body := fetch(t, srv, "POST", "/endpoints", url.Values{"url": {"javascript:alert(1)"}, "types": {"*"}})
	if code != 422 {
		t.Fatalf("invalid endpoint: %d", code)
	}
	code, body = fetch(t, srv, "POST", "/endpoints", url.Values{"url": {"http://receiver.invalid/hook"}, "types": {"order.paid, order.refunded"}})
	if code != 200 {
		t.Fatalf("add endpoint: %d", code)
	}
	mustContain(t, body, "Endpoint #1 added", `class="secret">whsec_`, "order.paid, order.refunded")

	code, location := post(t, srv, "/events", url.Values{"type": {"order.paid"}, "data": {`{"order_id": 7}`}, "key": {"k"}})
	if code != 303 || !strings.HasPrefix(location, "/events/evt_") || !strings.HasSuffix(location, "?published=1") {
		t.Fatalf("publish: %d %q", code, location)
	}
	_, body = fetch(t, srv, "GET", location, nil)
	mustContain(t, body, "Published evt_", "to 1 endpoint.", `href="/deliveries/1"`, "first attempt queued", `hx-trigger="every 1s"`,
		"Publish again with the same idempotency key", `name="key" value="k"`)
	code, again := post(t, srv, "/events", url.Values{"type": {"order.paid"}, "data": {`{"order_id":7}`}, "key": {"k"}})
	if code != 303 || again != strings.Split(location, "?")[0]+"?matched=1" {
		t.Fatalf("idempotent publish: %d %q", code, again)
	}
	_, body = fetch(t, srv, "GET", again, nil)
	mustContain(t, body, "The idempotency key matched")
	if code, _ = fetch(t, srv, "POST", "/events", url.Values{"type": {"order.paid"}, "data": {`{"order_id":8}`}, "key": {"k"}}); code != 422 {
		t.Fatalf("key reused for another event: %d", code)
	}
	if code, _ = fetch(t, srv, "POST", "/events", url.Values{"type": {"order.paid"}, "data": {`{oops`}}); code != 422 {
		t.Fatalf("invalid JSON: %d", code)
	}

	_, body = fetch(t, srv, "GET", "/live?state=pending", nil)
	mustContain(t, body, `hx-get="/live?state=pending"`, `href="/deliveries/1"`, "circuit closed")

	_, body = fetch(t, srv, "GET", "/deliveries/1", nil)
	mustContain(t, body, "Delivery #1", `hx-trigger="every 1s"`, "First attempt is queued", "&#34;order_id&#34;: 7")

	// Receiver text is shown escaped.
	if _, err = st.RecordAttempt(ctx, store.Attempt{DeliveryID: 1, Attempt: 1, StartedAt: time.Now(), StatusCode: 500,
		Response: "<script>alert(1)</script>", Outcome: store.OutcomeDead}, time.Time{}, store.Breaker{},
		func(context.Context, pgx.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	_, body = fetch(t, srv, "GET", "/deliveries/1/live", nil)
	mustContain(t, body, "Attempt 1", "HTTP 500", "&lt;script&gt;alert(1)&lt;/script&gt;", "Resend")
	if strings.Contains(body, "hx-trigger") || strings.Contains(body, "<script>") {
		t.Fatalf("dead delivery still polls or leaks markup:\n%s", body)
	}
	_, body = fetch(t, srv, "GET", strings.Split(location, "?")[0]+"/live", nil)
	mustContain(t, body, "#1</span> HTTP 500", "&lt;script&gt;alert(1)&lt;/script&gt;", `data-state="dead"`)
	if strings.Contains(body, "hx-trigger") || strings.Contains(body, "<script>") {
		t.Fatalf("finished event still polls or leaks markup:\n%s", body)
	}

	code, body = fetch(t, srv, "POST", "/deliveries/1/resend", url.Values{})
	if code != 200 {
		t.Fatalf("resend: %d", code)
	}
	mustContain(t, body, "fresh retry budget", `hx-trigger="every 1s"`)
	if code, _ = fetch(t, srv, "POST", "/deliveries/1/resend", url.Values{}); code != 409 {
		t.Fatalf("second resend: %d", code)
	}
	if _, err = st.RecordAttempt(ctx, store.Attempt{DeliveryID: 1, Attempt: 2, StartedAt: time.Now(), StatusCode: 200,
		Outcome: store.OutcomeSuccess, AfterResend: true}, time.Time{}, store.Breaker{},
		func(context.Context, pgx.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	_, body = fetch(t, srv, "GET", "/deliveries/1", nil)
	mustContain(t, body, "Manual resend", "1 of 9")

	code, body = fetch(t, srv, "POST", "/endpoints/1/rotate", url.Values{"grace": {"86400"}})
	if code != 200 {
		t.Fatalf("rotate: %d", code)
	}
	mustContain(t, body, "Both secrets sign", "old secret signs in 2")
	if code, _ = fetch(t, srv, "POST", "/endpoints/1/active", url.Values{"active": {"false"}}); code != 303 {
		t.Fatalf("disable: %d", code)
	}
	_, body = fetch(t, srv, "GET", "/", nil)
	mustContain(t, body, `data-state="disabled"`, ">Enable<")
	var active bool
	if err = pool.QueryRow(ctx, `SELECT active FROM relay_endpoints WHERE id=1`).Scan(&active); err != nil || active {
		t.Fatalf("endpoint active=%v err=%v", active, err)
	}

	for _, path := range []string{"/deliveries/999", "/deliveries/x", "/nothing"} {
		if code, _ = fetch(t, srv, "GET", path, nil); code != 404 {
			t.Fatalf("%s: %d", path, code)
		}
	}
	if code, body = fetch(t, srv, "GET", "/static/htmx.min.js", nil); code != 200 || !regexp.MustCompile(`version:"2\.`).MatchString(body) {
		t.Fatalf("htmx: %d", code)
	}
}

func TestCrossOriginPostRejected(t *testing.T) {
	srv, pool, _ := setup(t)
	req, _ := http.NewRequest("POST", srv.URL+"/endpoints", strings.NewReader("url=http://evil.invalid&types=*"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var n int
	if err = pool.QueryRow(context.Background(), `SELECT count(*) FROM relay_endpoints`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden || n != 0 {
		t.Fatalf("cross-site post: %d, endpoints=%d", resp.StatusCode, n)
	}
}

func TestDemoMode(t *testing.T) {
	pool := testdb.New(t, delivery.Migrate)
	st := store.New(pool)
	e, err := delivery.New(pool, st, delivery.Config{Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	ep, err := st.CreateEndpoint(context.Background(), "http://127.0.0.1:9100/flaky", []string{"*"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st, e, quiet, Options{Demo: true, SiteURL: "https://lab.example",
		Labels:       map[string]Label{ep.URL: {Name: "Flaky", Description: "Fails half the time."}},
		PublishLimit: Limit{Max: 3, Window: time.Minute}, ClientIPHeader: "X-Real-IP"}))
	t.Cleanup(srv.Close)

	_, body := fetch(t, srv, "GET", "/", nil)
	mustContain(t, body, "relay<span>/demo", "Send event", "<option selected>order.paid</option>", "Flaky", "Fails half the time.",
		`href="https://lab.example/projects/relay"`)
	key := regexp.MustCompile(`name="key" value="(demo_[a-z0-9]{16})"`).FindStringSubmatch(body)
	if key == nil {
		t.Fatalf("no idempotency key in the form:\n%s", body)
	}
	for _, hidden := range []string{"Add an endpoint", "whsec_", "Rotate", "Disable"} {
		if strings.Contains(body, hidden) {
			t.Fatalf("demo page shows %q", hidden)
		}
	}
	// Endpoints cannot be added, disabled or rotated.
	for _, path := range []string{"/endpoints", "/endpoints/1/active", "/endpoints/1/rotate"} {
		if code, _ := fetch(t, srv, "POST", path, url.Values{"url": {"http://192.168.1.1/"}, "types": {"*"}, "active": {"false"}}); code < 400 {
			t.Fatalf("POST %s: %d", path, code)
		}
	}
	got, err := st.ListEndpoints(context.Background())
	if err != nil || len(got) != 1 || !got[0].Active || got[0].Secret != ep.Secret {
		t.Fatalf("endpoints changed: %+v %v", got, err)
	}

	// Visitors pick a type; the payload is derived from it and the key.
	for _, form := range []url.Values{{"type": {"admin.delete"}, "key": {key[1]}}, {"type": {"order.paid"}, "key": {"x"}}} {
		if code, _ := post(t, srv, "/events", form); code != 422 {
			t.Fatalf("invalid demo event %v: %d", form, code)
		}
	}
	form := url.Values{"type": {"order.paid"}, "key": {key[1]}, "data": {`{"injected": true}`}}
	code, location := post(t, srv, "/events", form)
	if code != 303 {
		t.Fatalf("publish: %d", code)
	}
	resp, body := do(t, srv, "GET", location, nil, http.Header{"Hx-Request": {"true"}})
	mustContain(t, body, "to 1 endpoint", "Flaky", "&#34;order_id&#34;: &#34;ord_", "&#34;currency&#34;: &#34;EUR&#34;")
	if strings.Contains(body, "injected") || resp.Header.Get("HX-Push-Url") != strings.Split(location, "?")[0] {
		t.Fatalf("payload or history: push %q\n%s", resp.Header.Get("HX-Push-Url"), body)
	}
	// The same form again is the same request: the original event comes back.
	if code, again := post(t, srv, "/events", form); code != 303 || !strings.HasSuffix(again, "?matched=1") {
		t.Fatalf("repeat: %d %q", code, again)
	}
	// Two posts used up a limit of three for this client; others are unaffected.
	other := url.Values{"type": {"invoice.created"}, "key": {"demo_otherclient01"}}
	if code, _ := post(t, srv, "/events", other); code != 303 {
		t.Fatalf("third post: %d", code)
	}
	if code, _ := post(t, srv, "/events", other); code != 429 {
		t.Fatalf("over the limit: %d", code)
	}
	resp, _ = do(t, srv, "POST", "/events", other, http.Header{"X-Real-Ip": {"203.0.113.9"}})
	if resp.StatusCode != 303 {
		t.Fatalf("another client: %d", resp.StatusCode)
	}
	var events int
	if err = pool.QueryRow(context.Background(), `SELECT count(*) FROM relay_events`).Scan(&events); err != nil || events != 2 {
		t.Fatalf("events=%d err=%v", events, err)
	}
	if code, body := fetch(t, srv, "GET", "/healthz", nil); code != 200 || body != "ok\n" {
		t.Fatalf("healthz: %d %q", code, body)
	}
}

func TestDemoDataIsStable(t *testing.T) {
	for _, typ := range DemoEventTypes {
		a, b := demoData(typ, "demo_abc12345"), demoData(typ, "demo_abc12345")
		if a != b || a == demoData(typ, "demo_abc12346") || !json.Valid([]byte(a)) {
			t.Fatalf("%s: %s / %s", typ, a, b)
		}
	}
}
