package delivery

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestPolicyDelay(t *testing.T) {
	p := Policy{Schedule: []time.Duration{time.Second, 10 * time.Second, time.Minute}, Jitter: 0.2}
	if p.MaxAttempts() != 4 {
		t.Fatalf("MaxAttempts = %d", p.MaxAttempts())
	}
	for range 200 {
		for attempt, base := range map[int]time.Duration{1: time.Second, 2: 10 * time.Second, 3: time.Minute, 9: time.Minute} {
			d := p.Delay(attempt, 0)
			if d < base*8/10 || d > base*12/10 {
				t.Fatalf("attempt %d: delay %s outside ±20%% of %s", attempt, d, base)
			}
		}
	}
	// Retry-After lengthens the wait but is capped by the longest step.
	if d := p.Delay(1, 30*time.Second); d != 30*time.Second {
		t.Fatalf("Retry-After 30s: %s", d)
	}
	if d := p.Delay(1, time.Hour); d != time.Minute {
		t.Fatalf("Retry-After 1h: %s", d)
	}
	if (Policy{}).Delay(1, time.Hour) != 0 {
		t.Fatal("empty schedule should not delay")
	}
}

func TestResultClassification(t *testing.T) {
	cases := []struct {
		r                  Result
		success, permanent bool
	}{
		{Result{StatusCode: 200}, true, false},
		{Result{StatusCode: 204}, true, false},
		{Result{StatusCode: 301}, false, false},
		{Result{StatusCode: 400}, false, true},
		{Result{StatusCode: 410}, false, true},
		{Result{StatusCode: 408}, false, false},
		{Result{StatusCode: 429}, false, false},
		{Result{StatusCode: 500}, false, false},
		{Result{Err: errors.New("refused")}, false, false},
	}
	for _, c := range cases {
		if c.r.Success() != c.success || c.r.Permanent() != c.permanent {
			t.Errorf("%+v: success=%v permanent=%v", c.r, c.r.Success(), c.r.Permanent())
		}
	}
}

func TestRetryAfterHeader(t *testing.T) {
	now := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	cases := map[string]time.Duration{
		"":     0,
		"120":  2 * time.Minute,
		"-5":   0,
		"soon": 0,
		now.Add(90 * time.Second).Format(http.TimeFormat): 90 * time.Second,
		now.Add(-time.Minute).Format(http.TimeFormat):     0,
	}
	for v, want := range cases {
		if got := retryAfter(v, now); got != want {
			t.Errorf("retryAfter(%q) = %s, want %s", v, got, want)
		}
	}
}
