// Package web is relay's dashboard: endpoints, recent deliveries, each
// event's fan-out and each delivery's attempt timeline, refreshed live with
// htmx. It has no login; serve it on a trusted network only, or with
// Options.Demo as a public demo.
package web

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Easlkad/relay/delivery"
	"github.com/Easlkad/relay/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Options adapt the dashboard. The zero value is the private dashboard.
type Options struct {
	// Demo serves a public, shared dashboard: endpoints are fixed (they
	// cannot be added, disabled or rotated) and their secrets are never
	// shown, event payloads are generated instead of typed, and publishing
	// and resending are rate limited per client.
	Demo bool
	// Labels name endpoints by URL, such as the demo receivers' behaviors.
	Labels map[string]Label
	// ClientIPHeader is the header in which the edge proxy passes the
	// client's IP (CF-Connecting-IP). Empty uses the connection's address.
	// Set it only when every request comes through that proxy.
	ClientIPHeader string
	// PublishLimit and ResendLimit bound form posts per client IP. The zero
	// value is unlimited.
	PublishLimit, ResendLimit Limit
	// MaxPending, when positive, refuses new events while that many
	// deliveries are pending.
	MaxPending int
	// SiteURL, when set, is linked from every page (the showcase site).
	SiteURL string
}

// Label describes an endpoint in the dashboard.
type Label struct{ Name, Description string }

// Limit allows Max posts per Window.
type Limit struct {
	Max    int
	Window time.Duration
}

// DemoEventTypes are the event types a demo visitor can send.
var DemoEventTypes = []string{"order.paid", "invoice.created", "customer.created"}

type handler struct {
	store   *store.Store
	engine  *delivery.Engine
	logger  *slog.Logger
	opts    Options
	pages   map[string]*template.Template
	publish *limiter
	resend  *limiter
}

func formatDuration(d time.Duration) string {
	switch {
	case d <= 0:
		return "0ms"
	case d < time.Second:
		return d.Round(time.Millisecond).String()
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	default:
		return d.Round(time.Second).String()
	}
}

// New returns the dashboard handler. Forms are protected against cross-origin
// posts; every page is served with a strict Content-Security-Policy.
func New(st *store.Store, engine *delivery.Engine, logger *slog.Logger, opts Options) http.Handler {
	h := &handler{store: st, engine: engine, logger: logger, opts: opts, pages: map[string]*template.Template{},
		publish: newLimiter(opts.PublishLimit), resend: newLimiter(opts.ResendLimit)}
	static, _ := fs.Sub(staticFS, "static")
	funcs := template.FuncMap{
		"clock": func(t time.Time) string { return t.UTC().Format("15:04:05.000") },
		"stamp": func(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) },
		"dur":   formatDuration,
		"until": func(t time.Time) string {
			if d := time.Until(t); d > 0 {
				return "in " + formatDuration(d)
			}
			return "now"
		},
		"mask": func(secret string) string {
			if len(secret) < 10 {
				return "whsec_…"
			}
			return "whsec_…" + secret[len(secret)-4:]
		},
		"short": func(s string, n int) string {
			if r := []rune(s); len(r) > n {
				return string(r[:n-1]) + "…"
			}
			return s
		},
		"join":   strings.Join,
		"states": func() []string { return []string{store.StatePending, store.StateSucceeded, store.StateDead} },
		"asset":  assetVersions(static),
		"demo":   func() bool { return opts.Demo },
		"site":   func() string { return opts.SiteURL },
	}
	base := template.Must(template.New("").Funcs(funcs).ParseFS(templateFS, "templates/layout.html"))
	for _, page := range []string{"index.html", "event.html", "delivery.html"} {
		h.pages[page] = template.Must(template.Must(base.Clone()).ParseFS(templateFS, "templates/"+page))
	}
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheFor(365*24*time.Hour, http.FileServerFS(static))))
	mux.HandleFunc("GET /healthz", h.healthz)
	mux.HandleFunc("GET /{$}", h.index)
	mux.HandleFunc("GET /live", h.indexLive)
	mux.HandleFunc("GET /events/{id}", h.event)
	mux.HandleFunc("GET /events/{id}/live", h.eventLive)
	mux.HandleFunc("GET /deliveries/{id}", h.delivery)
	mux.HandleFunc("GET /deliveries/{id}/live", h.deliveryLive)
	mux.HandleFunc("POST /events", h.sendEvent)
	mux.HandleFunc("POST /deliveries/{id}/resend", h.resendDelivery)
	if !opts.Demo {
		mux.HandleFunc("POST /endpoints", h.createEndpoint)
		mux.HandleFunc("POST /endpoints/{id}/active", h.setActive)
		mux.HandleFunc("POST /endpoints/{id}/rotate", h.rotate)
	}
	return secure(limitBody(http.NewCrossOriginProtection().Handler(mux)))
}

// assetVersions returns the asset template function: a static file's path
// with a content hash, so a changed file is never served from a stale cache.
func assetVersions(static fs.FS) func(string) string {
	versions := map[string]string{}
	_ = fs.WalkDir(static, ".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, err := fs.ReadFile(static, path); err == nil {
				sum := sha256.Sum256(b)
				versions[path] = hex.EncodeToString(sum[:4])
			}
		}
		return nil
	})
	return func(name string) string { return "/static/" + name + "?v=" + versions[name] }
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// limitBody caps form posts; the largest is an event's JSON data.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		next.ServeHTTP(w, r)
	})
}

func cacheFor(d time.Duration, next http.Handler) http.Handler {
	value := "public, max-age=" + strconv.Itoa(int(d.Seconds()))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", value)
		next.ServeHTTP(w, r)
	})
}

func (h *handler) healthz(w http.ResponseWriter, r *http.Request) {
	if err := h.store.Ping(r.Context()); err != nil {
		h.logger.Error("health check", "err", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte("ok\n"))
}

// flash is the result of a form post, shown once above the page.
type flash struct {
	Error   bool
	Message string
	// Secret is shown in full only right after it was generated.
	Secret string
}

type eventForm struct{ Type, Data, Key string }

var defaultForm = eventForm{Type: "order.paid", Data: `{"order_id": 42}`}

// demoKey is the shape of the idempotency keys demo forms carry.
var demoKey = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// newEventForm is the empty form; a demo form carries a fresh idempotency
// key, so sending it twice publishes once.
func (h *handler) newEventForm() eventForm {
	if !h.opts.Demo {
		return defaultForm
	}
	return eventForm{Type: DemoEventTypes[0], Key: "demo_" + strings.ToLower(rand.Text()[:16])}
}

// demoData derives a demo event's payload from its type and idempotency key,
// so a repeated post with the same key is the same request.
func demoData(typ, key string) string {
	sum := sha256.Sum256([]byte(typ + "\x00" + key))
	n := binary.BigEndian.Uint32(sum[:4])
	ref := hex.EncodeToString(sum[4:10])
	switch typ {
	case "order.paid":
		return fmt.Sprintf(`{"order_id":"ord_%s","amount":"%d.%02d","currency":"EUR"}`, ref, 5+n%195, n%100)
	case "invoice.created":
		return fmt.Sprintf(`{"invoice_id":"inv_%s","customer_id":"cus_%s","due_days":%d}`, ref, ref[:6], 7+n%23)
	default:
		return fmt.Sprintf(`{"customer_id":"cus_%s","plan":%q}`, ref, []string{"free", "team", "business"}[n%3])
	}
}

type indexData struct {
	Flash *flash
	Event eventForm
	Types []string
	Live  *liveData
}

type liveData struct {
	State      string
	Counts     map[string]int
	Endpoints  []endpointView
	Deliveries []deliveryRow
}

type endpointView struct {
	store.Endpoint
	Label    *Label
	Circuit  string
	Rotating bool
}

type deliveryRow struct {
	store.DeliveryRow
	Label *Label
}

func (h *handler) label(url string) *Label {
	if l, ok := h.opts.Labels[url]; ok {
		return &l
	}
	return nil
}

func (h *handler) endpointView(ep store.Endpoint, now time.Time) endpointView {
	return endpointView{Endpoint: ep, Label: h.label(ep.URL), Circuit: ep.Circuit(now), Rotating: ep.Rotating(now)}
}

func (h *handler) loadLive(r *http.Request) (*liveData, error) {
	state := r.URL.Query().Get("state")
	if state != store.StatePending && state != store.StateSucceeded && state != store.StateDead {
		state = ""
	}
	live := &liveData{State: state}
	var err error
	if live.Counts, err = h.store.DeliveryCounts(r.Context()); err != nil {
		return nil, err
	}
	eps, err := h.store.ListEndpoints(r.Context())
	if err != nil {
		return nil, err
	}
	now := time.Now()
	for _, ep := range eps {
		live.Endpoints = append(live.Endpoints, h.endpointView(ep, now))
	}
	rows, err := h.store.ListDeliveries(r.Context(), store.DeliveryFilter{State: state, Limit: 25})
	for _, row := range rows {
		live.Deliveries = append(live.Deliveries, deliveryRow{DeliveryRow: row, Label: h.label(row.EndpointURL)})
	}
	return live, err
}

func (h *handler) index(w http.ResponseWriter, r *http.Request) {
	h.renderIndex(w, r, http.StatusOK, nil, h.newEventForm())
}

func (h *handler) renderIndex(w http.ResponseWriter, r *http.Request, status int, f *flash, form eventForm) {
	live, err := h.loadLive(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		// A boosted form post would otherwise leave its action in the address bar.
		w.Header().Set("HX-Replace-Url", "/")
	}
	h.render(w, r, status, "index.html", "page", indexData{Flash: f, Event: form, Types: DemoEventTypes, Live: live})
}

func (h *handler) indexLive(w http.ResponseWriter, r *http.Request) {
	live, err := h.loadLive(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.render(w, r, http.StatusOK, "index.html", "live", live)
}

func (h *handler) sendEvent(w http.ResponseWriter, r *http.Request) {
	form := eventForm{Type: strings.TrimSpace(r.PostFormValue("type")), Data: r.PostFormValue("data"), Key: strings.TrimSpace(r.PostFormValue("key"))}
	if h.opts.Demo {
		if !slices.Contains(DemoEventTypes, form.Type) || !demoKey.MatchString(form.Key) {
			h.renderIndex(w, r, http.StatusUnprocessableEntity, &flash{Error: true, Message: "Choose one of the listed event types."}, h.newEventForm())
			return
		}
		form.Data = demoData(form.Type, form.Key)
	}
	if strings.TrimSpace(form.Data) == "" {
		form.Data = "{}"
	}
	if !h.publish.Allow(clientIP(r, h.opts.ClientIPHeader)) {
		h.renderIndex(w, r, http.StatusTooManyRequests, &flash{Error: true, Message: "You have sent a lot of events in the last few minutes. Please wait a little before sending more."}, h.newEventForm())
		return
	}
	if h.opts.MaxPending > 0 {
		counts, err := h.store.DeliveryCounts(r.Context())
		if err != nil {
			h.fail(w, r, err)
			return
		}
		if counts[store.StatePending] >= h.opts.MaxPending {
			h.renderIndex(w, r, http.StatusServiceUnavailable, &flash{Error: true, Message: "Many deliveries are still in flight right now. Please try again in a minute."}, h.newEventForm())
			return
		}
	}
	ev, ds, created, err := h.engine.Publish(r.Context(), store.NewEvent{Type: form.Type, Data: json.RawMessage(form.Data), IdempotencyKey: form.Key})
	var f *flash
	switch {
	case errors.Is(err, store.ErrInvalidEvent):
		f = &flash{Error: true, Message: "Event type is required and data must be valid JSON."}
	case errors.Is(err, store.ErrIdempotencyConflict):
		f = &flash{Error: true, Message: "That idempotency key was already used for a different event."}
	case err != nil:
		h.fail(w, r, err)
		return
	default:
		q := url.Values{"published": {strconv.Itoa(len(ds))}}
		if !created {
			q = url.Values{"matched": {"1"}}
		}
		http.Redirect(w, r, "/events/"+url.PathEscape(ev.PublicID)+"?"+q.Encode(), http.StatusSeeOther)
		return
	}
	if h.opts.Demo {
		form = h.newEventForm()
	}
	h.renderIndex(w, r, http.StatusUnprocessableEntity, f, form)
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

func (h *handler) createEndpoint(w http.ResponseWriter, r *http.Request) {
	var types []string
	for _, t := range strings.Split(r.PostFormValue("types"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			types = append(types, t)
		}
	}
	ep, err := h.store.CreateEndpoint(r.Context(), strings.TrimSpace(r.PostFormValue("url")), types)
	var f *flash
	switch {
	case errors.Is(err, store.ErrInvalidEndpoint):
		f = &flash{Error: true, Message: "Use an absolute http(s) URL and at least one event type (* for all)."}
	case err != nil:
		h.fail(w, r, err)
		return
	default:
		f = &flash{Message: "Endpoint #" + strconv.FormatInt(ep.ID, 10) + " added. Copy its signing secret now; it is not shown again.", Secret: ep.Secret}
	}
	status := http.StatusOK
	if f.Error {
		status = http.StatusUnprocessableEntity
	}
	h.renderIndex(w, r, status, f, defaultForm)
}

func (h *handler) setActive(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.store.SetEndpointActive(r.Context(), id, r.PostFormValue("active") == "true"); err != nil {
		h.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *handler) rotate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	grace := 24 * time.Hour
	if r.PostFormValue("grace") == "0" {
		grace = 0
	}
	ep, err := h.store.RotateSecret(r.Context(), id, grace)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	msg := "Secret rotated. The old one stops signing now."
	if grace > 0 {
		msg = "Secret rotated. Both secrets sign for the next 24 hours."
	}
	h.renderIndex(w, r, http.StatusOK, &flash{Message: "Endpoint #" + strconv.FormatInt(ep.ID, 10) + ": " + msg, Secret: ep.Secret},
		defaultForm)
}

type attemptView struct {
	store.Attempt
	// Waited is the gap since the previous attempt ended, or since the
	// delivery was created for the first one.
	Waited time.Duration
	// N counts attempts within the current retry budget.
	N int
}

func attemptViews(created time.Time, as []store.Attempt) []attemptView {
	var views []attemptView
	prev, budget := created, 0
	for _, a := range as {
		if a.AfterResend {
			budget = a.Attempt - 1
		}
		views = append(views, attemptView{Attempt: a, Waited: a.StartedAt.Sub(prev), N: a.Attempt - budget})
		prev = a.StartedAt.Add(a.Duration)
	}
	return views
}

type eventData struct {
	Flash *flash
	Live  *eventLive
	Body  string
	// Data is the event's payload, for the form that posts it again.
	Data string
}

type eventLive struct {
	Event       *store.Event
	Deliveries  []eventDelivery
	MaxAttempts int
	Pending     bool
}

type eventDelivery struct {
	store.Delivery
	Endpoint endpointView
	Attempts []attemptView
}

func (h *handler) loadEvent(w http.ResponseWriter, r *http.Request) (*eventLive, bool) {
	ev, ds, err := h.store.EventByPublicID(r.Context(), r.PathValue("id"))
	if err != nil {
		h.fail(w, r, err)
		return nil, false
	}
	attempts, err := h.store.EventAttempts(r.Context(), ev.ID)
	if err != nil {
		h.fail(w, r, err)
		return nil, false
	}
	eps, err := h.store.ListEndpoints(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return nil, false
	}
	now := time.Now()
	live := &eventLive{Event: ev, MaxAttempts: h.engine.Policy().MaxAttempts()}
	for _, d := range ds {
		ed := eventDelivery{Delivery: d, Attempts: attemptViews(d.CreatedAt, attempts[d.ID])}
		if i := slices.IndexFunc(eps, func(ep store.Endpoint) bool { return ep.ID == d.EndpointID }); i >= 0 {
			ed.Endpoint = h.endpointView(eps[i], now)
		}
		live.Pending = live.Pending || d.State == store.StatePending
		live.Deliveries = append(live.Deliveries, ed)
	}
	return live, true
}

func (h *handler) event(w http.ResponseWriter, r *http.Request) {
	live, ok := h.loadEvent(w, r)
	if !ok {
		return
	}
	var f *flash
	q := r.URL.Query()
	if n, err := strconv.Atoi(q.Get("published")); err == nil {
		f = &flash{Message: "Published " + live.Event.PublicID + " to " + plural(n, "endpoint") + "."}
	} else if q.Get("matched") != "" {
		f = &flash{Message: "The idempotency key matched " + live.Event.PublicID + ", so nothing new was published. These are its original deliveries."}
	}
	if f != nil && r.Header.Get("HX-Request") != "" {
		// The notice is shown once; keep it out of the history entry.
		w.Header().Set("HX-Push-Url", "/events/"+url.PathEscape(live.Event.PublicID))
	}
	var envelope struct{ Data json.RawMessage }
	_ = json.Unmarshal(live.Event.Body, &envelope)
	h.render(w, r, http.StatusOK, "event.html", "page", eventData{Flash: f, Live: live, Body: prettyJSON(live.Event.Body), Data: string(envelope.Data)})
}

func (h *handler) eventLive(w http.ResponseWriter, r *http.Request) {
	if live, ok := h.loadEvent(w, r); ok {
		h.render(w, r, http.StatusOK, "event.html", "live", live)
	}
}

func prettyJSON(b []byte) string {
	var pretty bytes.Buffer
	if json.Indent(&pretty, b, "", "  ") == nil {
		return pretty.String()
	}
	return string(b)
}

type deliveryData struct {
	Flash *flash
	Live  *deliveryLive
	Body  string
}

type deliveryLive struct {
	Target      *store.Target
	Label       *Label
	Attempts    []attemptView
	MaxAttempts int
	Circuit     string
	Pending     bool
}

func (h *handler) loadDelivery(w http.ResponseWriter, r *http.Request) (*deliveryLive, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return nil, false
	}
	t, err := h.store.Target(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return nil, false
	}
	as, err := h.store.Attempts(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return nil, false
	}
	return &deliveryLive{Target: t, Label: h.label(t.Endpoint.URL), Attempts: attemptViews(t.Delivery.CreatedAt, as),
		MaxAttempts: h.engine.Policy().MaxAttempts(), Circuit: t.Endpoint.Circuit(time.Now()),
		Pending: t.Delivery.State == store.StatePending}, true
}

func (h *handler) delivery(w http.ResponseWriter, r *http.Request) {
	h.renderDelivery(w, r, http.StatusOK, nil)
}

func (h *handler) renderDelivery(w http.ResponseWriter, r *http.Request, status int, f *flash) {
	live, ok := h.loadDelivery(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		w.Header().Set("HX-Replace-Url", "/deliveries/"+r.PathValue("id"))
	}
	h.render(w, r, status, "delivery.html", "page", deliveryData{Flash: f, Live: live, Body: prettyJSON(live.Target.Event.Body)})
}

func (h *handler) deliveryLive(w http.ResponseWriter, r *http.Request) {
	if live, ok := h.loadDelivery(w, r); ok {
		h.render(w, r, http.StatusOK, "delivery.html", "live", live)
	}
}

func (h *handler) resendDelivery(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if !h.resend.Allow(clientIP(r, h.opts.ClientIPHeader)) {
		h.renderDelivery(w, r, http.StatusTooManyRequests, &flash{Error: true, Message: "You have resent a lot of deliveries in the last few minutes. Please wait a little."})
		return
	}
	_, err := h.engine.Resend(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotDead):
		h.renderDelivery(w, r, http.StatusConflict, &flash{Error: true, Message: "Only dead deliveries can be resent."})
	case errors.Is(err, store.ErrEndpointDisabled):
		h.renderDelivery(w, r, http.StatusConflict, &flash{Error: true, Message: "The endpoint is disabled. Enable it before resending."})
	case err != nil:
		h.fail(w, r, err)
	default:
		h.renderDelivery(w, r, http.StatusOK, &flash{Message: "Queued again with a fresh retry budget."})
	}
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return 0, false
	}
	return id, true
}

// render executes into a buffer first so a template error never sends half a page.
func (h *handler) render(w http.ResponseWriter, r *http.Request, status int, page, name string, data any) {
	var buf bytes.Buffer
	if err := h.pages[page].ExecuteTemplate(&buf, name, data); err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func (h *handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	h.logger.Error("dashboard", "method", r.Method, "path", r.URL.Path, "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}
