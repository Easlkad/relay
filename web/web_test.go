package web

import (
	"context"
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
	srv := httptest.NewServer(New(st, e, quiet))
	t.Cleanup(srv.Close)
	return srv, pool, st
}

// fetch makes a same-origin request and returns the status and body.
func fetch(t *testing.T, srv *httptest.Server, method, path string, form url.Values) (int, string) {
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
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	client := *srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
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

	code, body = fetch(t, srv, "POST", "/events", url.Values{"type": {"order.paid"}, "data": {`{"order_id": 7}`}, "key": {"k"}})
	if code != 200 {
		t.Fatalf("publish: %d", code)
	}
	mustContain(t, body, "Published evt_", "to 1 endpoint.", `href="/deliveries/1"`)
	_, body = fetch(t, srv, "POST", "/events", url.Values{"type": {"order.paid"}, "data": {`{"order_id":7}`}, "key": {"k"}})
	mustContain(t, body, "Idempotency key matched")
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
