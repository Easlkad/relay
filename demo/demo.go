// Package demo is relay's public demo: five receivers, each failing in its
// own fixed way, served in-process on a loopback address, and the endpoints
// that point at them. Visitors choose what to send, never where: the demo
// delivers to these receivers and to subscribers set by the operator only.
package demo

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Easlkad/relay/signing"
	"github.com/Easlkad/relay/store"
	"github.com/Easlkad/relay/verify"
	"github.com/Easlkad/relay/web"
)

// Preset is one demo receiver.
type Preset struct {
	Path        string // URL path, also the preset's id
	Name        string
	Description string
}

// Presets are the demo receivers in the order they are created.
var Presets = []Preset{
	{"healthy", "Healthy", "Checks the signature and answers 200 at once."},
	{"flaky", "Flaky", "Answers 500 to half of all requests, at random."},
	{"slow", "Slow", "Needs 5 s for a new message, longer than relay waits (3 s). It still processes it, so the retry is a duplicate it acknowledges without doing the work again."},
	{"outage", "Outage", "Down for maintenance (503) for 10 s after a message first arrives, then accepts it."},
	{"wrong-secret", "Wrong secret", "Checks signatures with a different secret, so every request is rejected with 401 and dead-lettered at once."},
}

// Receiver serves the presets. Its state is per message, so visitors do not
// affect each other's deliveries; only the endpoints' circuit breakers are
// shared, as they would be for real.
type Receiver struct {
	SlowDelay time.Duration
	OutageFor time.Duration
	FailRate  float64

	verifiers map[string]*verify.Verifier
	mu        sync.Mutex
	seen      map[string]*message // by preset and message id
	now       func() time.Time
	random    func() float64
}

type message struct {
	first     time.Time
	processed bool
}

// NewReceiver verifies each preset's requests with secrets[preset path].
func NewReceiver(secrets map[string]string) (*Receiver, error) {
	r := &Receiver{SlowDelay: 5 * time.Second, OutageFor: 10 * time.Second, FailRate: 0.5,
		verifiers: map[string]*verify.Verifier{}, seen: map[string]*message{}, now: time.Now, random: rand.Float64}
	for _, p := range Presets {
		v, err := verify.New(secrets[p.Path])
		if err != nil {
			return nil, fmt.Errorf("demo receiver %s: %w", p.Path, err)
		}
		r.verifiers[p.Path] = v
	}
	return r, nil
}

// Subscriber is an endpoint outside the demo that also receives events,
// such as pulse's incident receiver. Its secret is configured on both
// sides, so either one can restart without the other.
type Subscriber struct {
	URL        string
	Secret     string // whsec_...
	EventTypes []string
	Label      web.Label
}

// PulseEventTypes are the events pulse publishes when an incident opens,
// changes severity and resolves.
var PulseEventTypes = []string{"pulse.incident.opened", "pulse.incident.updated", "pulse.incident.resolved"}

// Setup makes sure an active endpoint exists for each preset under baseURL,
// subscribed to the event types visitors can send, and one for each
// subscriber, and disables every other endpoint so the demo delivers
// nowhere else. It returns the receiver for the preset endpoints and the
// dashboard's labels.
func Setup(ctx context.Context, st *store.Store, baseURL string, subs ...Subscriber) (*Receiver, map[string]web.Label, error) {
	eps, err := st.ListEndpoints(ctx)
	if err != nil {
		return nil, nil, err
	}
	byURL := map[string]store.Endpoint{}
	for _, ep := range eps {
		byURL[ep.URL] = ep
	}
	// ensure makes url's endpoint active with exactly types and, if set,
	// secret.
	ensure := func(url string, types []string, secret string) (store.Endpoint, error) {
		ep, ok := byURL[url]
		if !ok {
			created, err := st.CreateEndpoint(ctx, url, types)
			if err != nil {
				return ep, err
			}
			ep = *created
		} else if !ep.Active {
			if err := st.SetEndpointActive(ctx, ep.ID, true); err != nil {
				return ep, err
			}
		}
		if !slices.Equal(ep.EventTypes, types) || (secret != "" && ep.Secret != secret) {
			if err := st.ConfigureEndpoint(ctx, ep.ID, types, secret); err != nil {
				return ep, err
			}
		}
		return ep, nil
	}
	secrets, labels := map[string]string{}, map[string]web.Label{}
	for _, p := range Presets {
		url := strings.TrimSuffix(baseURL, "/") + "/" + p.Path
		ep, err := ensure(url, web.DemoEventTypes, "")
		if err != nil {
			return nil, nil, err
		}
		secrets[p.Path] = ep.Secret
		labels[url] = web.Label{Name: p.Name, Description: p.Description}
	}
	for _, sub := range subs {
		if sub.Secret == "" {
			return nil, nil, fmt.Errorf("demo subscriber %s: a secret is required", sub.URL)
		}
		if _, err := ensure(sub.URL, sub.EventTypes, sub.Secret); err != nil {
			return nil, nil, fmt.Errorf("demo subscriber %s: %w", sub.URL, err)
		}
		labels[sub.URL] = sub.Label
	}
	for _, ep := range eps {
		if _, wanted := labels[ep.URL]; ep.Active && !wanted {
			if err = st.SetEndpointActive(ctx, ep.ID, false); err != nil {
				return nil, nil, err
			}
		}
	}
	// The wrong-secret receiver checks against a secret relay never had.
	other, err := signing.GenerateSecret()
	if err != nil {
		return nil, nil, err
	}
	secrets["wrong-secret"] = other
	r, err := NewReceiver(secrets)
	return r, labels, err
}

func (rc *Receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	preset := strings.TrimPrefix(r.URL.Path, "/")
	v, ok := rc.verifiers[preset]
	if !ok || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "could not read the body", http.StatusBadRequest)
		return
	}
	// An outage happens before any application code runs.
	if preset == "outage" {
		if left := rc.outageLeft(r.Header.Get(signing.HeaderID)); left > 0 {
			http.Error(w, fmt.Sprintf("down for maintenance, back in %s", left.Round(time.Second)), http.StatusServiceUnavailable)
			return
		}
	}
	id, err := v.Verify(r.Header, body)
	if err != nil {
		http.Error(w, "signature check failed: "+strings.TrimPrefix(err.Error(), "verify: "), http.StatusUnauthorized)
		return
	}
	if preset == "flaky" && rc.random() < rc.FailRate {
		http.Error(w, "signature ok · simulated failure", http.StatusInternalServerError)
		return
	}
	// At-least-once delivery: deduplicate by message id. The work is
	// recorded as soon as it starts, so a retry that arrives while or after
	// it runs is acknowledged without doing it again.
	if !rc.process(preset, id) {
		fmt.Fprintln(w, "signature ok · duplicate: already processed, acknowledged without doing it again")
		return
	}
	if preset == "slow" {
		select {
		case <-time.After(rc.SlowDelay):
		case <-r.Context().Done():
			return // the sender gave up; the work itself is done
		}
	}
	fmt.Fprintln(w, "signature ok · processed")
}

func (rc *Receiver) lookup(preset, id string) *message {
	key := preset + "\x00" + id
	m := rc.seen[key]
	if m == nil {
		now := rc.now()
		if len(rc.seen) >= 10000 {
			for k, old := range rc.seen {
				if now.Sub(old.first) > time.Hour {
					delete(rc.seen, k)
				}
			}
		}
		m = &message{first: now}
		rc.seen[key] = m
	}
	return m
}

// outageLeft is how long the outage receiver stays down for a message.
func (rc *Receiver) outageLeft(id string) time.Duration {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.lookup("outage", id).first.Add(rc.OutageFor).Sub(rc.now())
}

// process marks a message processed and reports whether it was new.
func (rc *Receiver) process(preset, id string) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	m := rc.lookup(preset, id)
	if m.processed {
		return false
	}
	m.processed = true
	return true
}
