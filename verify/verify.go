// Package verify is the receiver side of relay webhooks: it checks the
// Standard Webhooks signature and rejects timestamps outside a replay window.
//
// A valid signature proves the sender knows the secret. It does not make a
// delivery unique: relay delivers at least once, so receivers should
// deduplicate by the returned message id (the webhook-id header).
package verify

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/Easlkad/relay/signing"
)

// DefaultTolerance matches the Standard Webhooks recommendation.
const DefaultTolerance = 5 * time.Minute

var (
	ErrMissingHeaders = errors.New("verify: missing webhook headers")
	ErrBadTimestamp   = errors.New("verify: malformed timestamp")
	ErrTooOld         = errors.New("verify: timestamp too old")
	ErrTooNew         = errors.New("verify: timestamp too far in the future")
	ErrNoMatch        = errors.New("verify: no matching signature")
)

type Verifier struct {
	key []byte
	// Tolerance bounds the clock difference in both directions.
	Tolerance time.Duration
	// Now is used for the replay window; nil means time.Now.
	Now func() time.Time
}

// New creates a verifier for a whsec_ secret.
func New(secret string) (*Verifier, error) {
	key, err := signing.ParseSecret(secret)
	if err != nil {
		return nil, err
	}
	return &Verifier{key: key, Tolerance: DefaultTolerance}, nil
}

// Verify checks the headers against the exact raw body and returns the
// message id. The timestamp is checked before the signature so stale
// replays are rejected even when they carry a valid signature.
func (v *Verifier) Verify(h http.Header, body []byte) (string, error) {
	id, ts, sig := h.Get(signing.HeaderID), h.Get(signing.HeaderTimestamp), h.Get(signing.HeaderSignature)
	if id == "" || ts == "" || sig == "" {
		return "", ErrMissingHeaders
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return "", ErrBadTimestamp
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	diff := now().Sub(time.Unix(unix, 0))
	if diff > v.Tolerance {
		return "", ErrTooOld
	}
	if diff < -v.Tolerance {
		return "", ErrTooNew
	}
	if !signing.Matches(v.key, id, unix, body, sig) {
		return "", ErrNoMatch
	}
	return id, nil
}
