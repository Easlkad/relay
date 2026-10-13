// Package web is relay's dashboard: endpoints, recent deliveries and each
// delivery's attempt timeline, refreshed live with htmx. It has no login;
// serve it on a trusted network only.
package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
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

type handler struct {
	store  *store.Store
	engine *delivery.Engine
	logger *slog.Logger
	pages  map[string]*template.Template
}

var funcs = template.FuncMap{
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
	"join":   strings.Join,
	"states": func() []string { return []string{store.StatePending, store.StateSucceeded, store.StateDead} },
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
func New(st *store.Store, engine *delivery.Engine, logger *slog.Logger) http.Handler {
	h := &handler{store: st, engine: engine, logger: logger, pages: map[string]*template.Template{}}
	base := template.Must(template.New("").Funcs(funcs).ParseFS(templateFS, "templates/layout.html"))
	for _, page := range []string{"index.html", "delivery.html"} {
		h.pages[page] = template.Must(template.Must(base.Clone()).ParseFS(templateFS, "templates/"+page))
	}
	static, _ := fs.Sub(staticFS, "static")
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheFor(time.Hour, http.FileServerFS(static))))
	mux.HandleFunc("GET /{$}", h.index)
	mux.HandleFunc("GET /live", h.indexLive)
	mux.HandleFunc("GET /deliveries/{id}", h.delivery)
	mux.HandleFunc("GET /deliveries/{id}/live", h.deliveryLive)
	mux.HandleFunc("POST /events", h.sendEvent)
	mux.HandleFunc("POST /endpoints", h.createEndpoint)
	mux.HandleFunc("POST /endpoints/{id}/active", h.setActive)
	mux.HandleFunc("POST /endpoints/{id}/rotate", h.rotate)
	mux.HandleFunc("POST /deliveries/{id}/resend", h.resend)
	return secure(http.NewCrossOriginProtection().Handler(mux))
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

func cacheFor(d time.Duration, next http.Handler) http.Handler {
	value := "public, max-age=" + strconv.Itoa(int(d.Seconds()))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", value)
		next.ServeHTTP(w, r)
	})
}

// flash is the result of a form post, shown once above the page.
type flash struct {
	Error   bool
	Message string
	// Secret is shown in full only right after it was generated.
	Secret string
	Links  []link
}

type link struct{ Href, Text string }

type eventForm struct{ Type, Data, Key string }

var defaultForm = eventForm{Type: "order.paid", Data: `{"order_id": 42}`}

type indexData struct {
	Flash *flash
	Event eventForm
	Live  *liveData
}

type liveData struct {
	State      string
	Counts     map[string]int
	Endpoints  []endpointView
	Deliveries []store.DeliveryRow
}

type endpointView struct {
	store.Endpoint
	Circuit  string
	Rotating bool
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
		live.Endpoints = append(live.Endpoints, endpointView{Endpoint: ep, Circuit: ep.Circuit(now), Rotating: ep.Rotating(now)})
	}
	live.Deliveries, err = h.store.ListDeliveries(r.Context(), store.DeliveryFilter{State: state, Limit: 25})
	return live, err
}

func (h *handler) index(w http.ResponseWriter, r *http.Request) {
	h.renderIndex(w, r, http.StatusOK, nil, defaultForm)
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
	h.render(w, r, status, "index.html", "page", indexData{Flash: f, Event: form, Live: live})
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
	if strings.TrimSpace(form.Data) == "" {
		form.Data = "{}"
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
		f = &flash{Message: "Published " + ev.PublicID + " to " + plural(len(ds), "endpoint") + "."}
		if !created {
			f.Message = "Idempotency key matched " + ev.PublicID + "; nothing new was published."
		}
		for _, d := range ds {
			f.Links = append(f.Links, link{Href: "/deliveries/" + strconv.FormatInt(d.ID, 10), Text: "delivery #" + strconv.FormatInt(d.ID, 10)})
		}
		form.Key = ""
	}
	status := http.StatusOK
	if f.Error {
		status = http.StatusUnprocessableEntity
	}
	h.renderIndex(w, r, status, f, form)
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

type deliveryData struct {
	Flash *flash
	Live  *deliveryLive
	Body  string
}

type deliveryLive struct {
	Target      *store.Target
	Attempts    []attemptView
	MaxAttempts int
	Circuit     string
	Pending     bool
}

type attemptView struct {
	store.Attempt
	// Waited is the gap since the previous attempt ended, or since the
	// delivery was created for the first one.
	Waited time.Duration
	// N counts attempts within the current retry budget.
	N int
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
	live := &deliveryLive{Target: t, MaxAttempts: h.engine.Policy().MaxAttempts(), Circuit: t.Endpoint.Circuit(time.Now()),
		Pending: t.Delivery.State == store.StatePending}
	prev, budget := t.Delivery.CreatedAt, 0
	for _, a := range as {
		if a.AfterResend {
			budget = a.Attempt - 1
		}
		live.Attempts = append(live.Attempts, attemptView{Attempt: a, Waited: a.StartedAt.Sub(prev), N: a.Attempt - budget})
		prev = a.StartedAt.Add(a.Duration)
	}
	return live, true
}

func (h *handler) delivery(w http.ResponseWriter, r *http.Request) {
	h.renderDelivery(w, r, http.StatusOK, nil)
}

func (h *handler) renderDelivery(w http.ResponseWriter, r *http.Request, status int, f *flash) {
	live, ok := h.loadDelivery(w, r)
	if !ok {
		return
	}
	body := live.Target.Event.Body
	var pretty bytes.Buffer
	if json.Indent(&pretty, body, "", "  ") == nil {
		body = pretty.Bytes()
	}
	if r.Method == http.MethodPost {
		w.Header().Set("HX-Replace-Url", "/deliveries/"+r.PathValue("id"))
	}
	h.render(w, r, status, "delivery.html", "page", deliveryData{Flash: f, Live: live, Body: string(body)})
}

func (h *handler) deliveryLive(w http.ResponseWriter, r *http.Request) {
	if live, ok := h.loadDelivery(w, r); ok {
		h.render(w, r, http.StatusOK, "delivery.html", "live", live)
	}
}

func (h *handler) resend(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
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
	h.logger.Error("dashboard", "method", r.Method, "path", r.URL.Path, "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}
