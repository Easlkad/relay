package delivery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Easlkad/relay/signing"
	"github.com/Easlkad/relay/store"
)

const responseLimit = 1024

// Result is what one HTTP attempt observed.
type Result struct {
	StatusCode int // 0 when no response arrived
	Duration   time.Duration
	Err        error
	Response   string // first bytes of the response body
	RetryAfter time.Duration
}

func (r Result) Success() bool { return r.Err == nil && r.StatusCode >= 200 && r.StatusCode < 300 }

// Permanent reports a client error that retrying will not fix. 408 and 429
// are transient by definition; everything else in 4xx dead-letters at once
// and waits for a manual resend after the receiver is fixed.
func (r Result) Permanent() bool {
	return r.Err == nil && r.StatusCode >= 400 && r.StatusCode < 500 &&
		r.StatusCode != http.StatusRequestTimeout && r.StatusCode != http.StatusTooManyRequests
}

// ErrorText is a short description of a failed attempt.
func (r Result) ErrorText() string {
	if r.Err == nil {
		return ""
	}
	var ne net.Error
	if errors.Is(r.Err, context.DeadlineExceeded) || (errors.As(r.Err, &ne) && ne.Timeout()) {
		return fmt.Sprintf("timeout after %s", r.Duration.Round(time.Millisecond))
	}
	// url.Error repeats the method and URL, which the attempt already shows.
	var ue *url.Error
	if errors.As(r.Err, &ue) {
		return ue.Err.Error()
	}
	return r.Err.Error()
}

type Sender struct {
	Client    *http.Client
	UserAgent string
}

func NewSender() *Sender {
	return &Sender{
		Client: &http.Client{
			// A redirect is a failed delivery, not a hint to post elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		UserAgent: "relay/0.1",
	}
}

// Send posts the event body to the endpoint, signed at send time so the
// receiver's replay window applies to each attempt, not to the event.
func (s *Sender) Send(ctx context.Context, t *store.Target, timeout time.Duration) Result {
	start := time.Now()
	r := s.send(ctx, t, timeout, start)
	r.Duration = time.Since(start)
	return r
}

func (s *Sender) send(ctx context.Context, t *store.Target, timeout time.Duration, now time.Time) Result {
	// During a secret rotation both secrets sign, so receivers holding
	// either one accept the delivery.
	var keys [][]byte
	for _, secret := range t.Endpoint.SigningSecrets(now) {
		key, err := signing.ParseSecret(secret)
		if err != nil {
			return Result{Err: err}
		}
		keys = append(keys, key)
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.Endpoint.URL, bytes.NewReader(t.Event.Body))
	if err != nil {
		return Result{Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", s.UserAgent)
	signing.SetHeaders(req.Header, keys, t.Event.PublicID, now, t.Event.Body)
	resp, err := s.Client.Do(req)
	if err != nil {
		return Result{Err: err}
	}
	defer resp.Body.Close()
	r := Result{StatusCode: resp.StatusCode, RetryAfter: retryAfter(resp.Header.Get("Retry-After"), now)}
	snippet, err := io.ReadAll(io.LimitReader(resp.Body, responseLimit))
	r.Response = string(snippet)
	if err != nil {
		// The status counts; a body cut short by the timeout is still noted.
		r.Response += " [body read error: " + err.Error() + "]"
	}
	// Drain a little more so the connection can be reused.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return r
}

// retryAfter accepts delay-seconds or an HTTP date.
func retryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if at, err := http.ParseTime(v); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return 0
}
