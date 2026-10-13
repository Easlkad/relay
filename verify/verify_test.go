package verify

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Easlkad/relay/signing"
)

func TestVerify(t *testing.T) {
	secret, _ := signing.GenerateSecret()
	key, _ := signing.ParseSecret(secret)
	v, err := New(secret)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	v.Now = func() time.Time { return now }
	body := []byte(`{"type":"order.paid"}`)

	signed := func(ts time.Time) http.Header {
		h := http.Header{}
		signing.SetHeaders(h, [][]byte{key}, "evt_1", ts, body)
		return h
	}
	id, err := v.Verify(signed(now.Add(-time.Minute)), body)
	if err != nil || id != "evt_1" {
		t.Fatalf("valid message: id=%q err=%v", id, err)
	}

	cases := []struct {
		name string
		h    http.Header
		body []byte
		want error
	}{
		{"replay outside window", signed(now.Add(-6 * time.Minute)), body, ErrTooOld},
		{"future timestamp", signed(now.Add(6 * time.Minute)), body, ErrTooNew},
		{"modified body", signed(now), []byte(`{"type":"order.refunded"}`), ErrNoMatch},
		{"missing headers", http.Header{}, body, ErrMissingHeaders},
	}
	for _, c := range cases {
		if _, err := v.Verify(c.h, c.body); !errors.Is(err, c.want) {
			t.Errorf("%s: err=%v, want %v", c.name, err, c.want)
		}
	}

	bad := signed(now)
	bad.Set(signing.HeaderTimestamp, "yesterday")
	if _, err := v.Verify(bad, body); !errors.Is(err, ErrBadTimestamp) {
		t.Errorf("malformed timestamp: err=%v", err)
	}
	// A timestamp moved back into the window still fails: it is signed.
	shifted := signed(now.Add(-6 * time.Minute))
	shifted.Set(signing.HeaderTimestamp, "1700000000")
	if _, err := v.Verify(shifted, body); !errors.Is(err, ErrNoMatch) {
		t.Errorf("rewritten timestamp: err=%v", err)
	}
}
