package delivery

import (
	"math/rand/v2"
	"time"
)

// Policy decides when a failed delivery is tried again.
type Policy struct {
	// Schedule[i] is the delay after attempt i+1 fails. A delivery gets
	// len(Schedule)+1 attempts before it is dead-lettered.
	Schedule []time.Duration
	// Jitter spreads each delay by ±Jitter (0.2 = ±20%) so receivers that
	// recover are not hit by every queued retry at the same moment.
	Jitter float64
	// Timeout bounds one HTTP attempt, including reading the response.
	Timeout time.Duration
}

// DefaultPolicy retries for roughly eleven hours over nine attempts.
var DefaultPolicy = Policy{
	Schedule: []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute,
		30 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour},
	Jitter:  0.2,
	Timeout: 10 * time.Second,
}

func (p Policy) MaxAttempts() int { return len(p.Schedule) + 1 }

// Delay returns the wait after a failed attempt (1-based). A receiver's
// Retry-After can lengthen the wait, but never beyond the longest step.
func (p Policy) Delay(attempt int, retryAfter time.Duration) time.Duration {
	if len(p.Schedule) == 0 {
		return 0
	}
	i := min(max(attempt, 1), len(p.Schedule)) - 1
	d := p.Schedule[i]
	if p.Jitter > 0 {
		d = time.Duration(float64(d) * (1 - p.Jitter + 2*p.Jitter*rand.Float64()))
	}
	if retryAfter > d {
		d = min(retryAfter, p.Schedule[len(p.Schedule)-1])
	}
	return d
}
