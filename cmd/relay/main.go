// Command relay runs the delivery worker and manages endpoints and events.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/Easlkad/relay/api"
	"github.com/Easlkad/relay/delivery"
	"github.com/Easlkad/relay/store"
	"github.com/Easlkad/relay/verify"
	"github.com/Easlkad/relay/web"
	"github.com/jackc/pgx/v5/pgxpool"
)

const usage = `usage: relay <command> [flags]

  migrate                                   create relay and conveyor tables
  endpoint add -url URL -types a,b|*        register an endpoint, print its secret
  endpoint list
  endpoint enable|disable ID
  endpoint rotate ID [-grace 24h]           new secret; the old one signs too for -grace
  send -type T [-data JSON] [-key K]        publish an event
  deliveries [-state S] [-limit N]          list recent deliveries
  attempts DELIVERY_ID                      show a delivery's attempts
  resend DELIVERY_ID                        queue a dead delivery again with a fresh retry budget
  worker [-schedule 5s,30s,...] [-timeout 10s] [-concurrency 8] [-breaker 5] [-cooldown 30s]
  serve [-addr 127.0.0.1:8084] [worker flags]
                                            worker + JSON API (/api/, needs RELAY_API_KEY) + dashboard
  receiver -secret whsec_... [-addr :9000] [-fail 0.3] [-slow 0s]
                                            local test receiver that verifies signatures

Database: DATABASE_URL environment variable. API key: RELAY_API_KEY.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "relay:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cmd string, args []string) error {
	if cmd == "receiver" {
		return receiver(ctx, args)
	}
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		return errors.New("DATABASE_URL is not set")
	}
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	st := store.New(pool)
	switch cmd {
	case "migrate":
		return delivery.Migrate(ctx, pool)
	case "endpoint":
		return endpointCmd(ctx, st, args)
	case "send":
		return send(ctx, pool, st, args)
	case "deliveries":
		return deliveries(ctx, st, args)
	case "attempts":
		return attempts(ctx, st, args)
	case "resend":
		return resend(ctx, pool, st, args)
	case "serve":
		return serve(ctx, pool, st, args)
	case "worker":
		return worker(ctx, pool, st, args)
	}
	return fmt.Errorf("unknown command %q\n%s", cmd, usage)
}

func endpointCmd(ctx context.Context, st *store.Store, args []string) error {
	if len(args) == 0 {
		return errors.New("endpoint: add, list, rotate, enable or disable")
	}
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("endpoint add", flag.ContinueOnError)
		url := fs.String("url", "", "receiver URL")
		types := fs.String("types", "*", "comma-separated event types, * for all")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		ep, err := st.CreateEndpoint(ctx, *url, strings.Split(*types, ","))
		if err != nil {
			return err
		}
		fmt.Printf("endpoint %d\nsecret   %s\n", ep.ID, ep.Secret)
		return nil
	case "list":
		eps, err := st.ListEndpoints(ctx)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tACTIVE\tTYPES\tURL")
		for _, ep := range eps {
			fmt.Fprintf(w, "%d\t%v\t%s\t%s\n", ep.ID, ep.Active, strings.Join(ep.EventTypes, ","), ep.URL)
		}
		return w.Flush()
	case "rotate":
		fs := flag.NewFlagSet("endpoint rotate", flag.ContinueOnError)
		grace := fs.Duration("grace", 24*time.Hour, "how long the old secret keeps signing")
		if len(args) < 2 {
			return errors.New("endpoint rotate ID [-grace 24h]")
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return err
		}
		if err = fs.Parse(args[2:]); err != nil {
			return err
		}
		ep, err := st.RotateSecret(ctx, id, *grace)
		if err != nil {
			return err
		}
		fmt.Printf("endpoint %d\nsecret   %s\n", ep.ID, ep.Secret)
		return nil
	case "enable", "disable":
		if len(args) != 2 {
			return errors.New("endpoint " + args[0] + " ID")
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return err
		}
		return st.SetEndpointActive(ctx, id, args[0] == "enable")
	}
	return fmt.Errorf("endpoint: unknown subcommand %q", args[0])
}

func send(ctx context.Context, pool *pgxpool.Pool, st *store.Store, args []string) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	typ := fs.String("type", "", "event type")
	data := fs.String("data", "{}", "JSON payload")
	key := fs.String("key", "", "idempotency key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Publishing only enqueues; the worker command does the sending.
	e, err := delivery.New(pool, st, delivery.Config{})
	if err != nil {
		return err
	}
	ev, ds, created, err := e.Publish(ctx, store.NewEvent{Type: *typ, Data: json.RawMessage(*data), IdempotencyKey: *key})
	if err != nil {
		return err
	}
	note := ""
	if !created {
		note = " (existing event for this idempotency key)"
	}
	fmt.Printf("event %s%s\n", ev.PublicID, note)
	for _, d := range ds {
		fmt.Printf("  delivery %d -> endpoint %d\n", d.ID, d.EndpointID)
	}
	return nil
}

func deliveries(ctx context.Context, st *store.Store, args []string) error {
	fs := flag.NewFlagSet("deliveries", flag.ContinueOnError)
	state := fs.String("state", "", "pending, succeeded or dead")
	limit := fs.Int("limit", 20, "rows")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rows, err := st.ListDeliveries(ctx, store.DeliveryFilter{State: *state, Limit: *limit})
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tSTATE\tATTEMPTS\tNEXT\tEVENT\tTYPE\tURL\tLAST ERROR")
	for _, r := range rows {
		next, lastErr := "-", ""
		if r.NextAttemptAt != nil {
			next = time.Until(*r.NextAttemptAt).Round(time.Second).String()
		}
		if r.LastError != nil {
			lastErr = *r.LastError
		}
		fmt.Fprintf(w, "%d\t%s\t%d\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.State, r.Attempts, next, r.EventPublicID, r.EventType, r.EndpointURL, lastErr)
	}
	return w.Flush()
}

func attempts(ctx context.Context, st *store.Store, args []string) error {
	if len(args) != 1 {
		return errors.New("attempts DELIVERY_ID")
	}
	id, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return err
	}
	as, err := st.Attempts(ctx, id)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "#\tSTARTED\tDURATION\tSTATUS\tOUTCOME\tERROR\tRESPONSE")
	for _, a := range as {
		fmt.Fprintf(w, "%d\t%s\t%s\t%d\t%s\t%s\t%.60q\n", a.Attempt, a.StartedAt.Local().Format(time.TimeOnly), a.Duration, a.StatusCode, a.Outcome, a.Error, a.Response)
	}
	return w.Flush()
}

// engineFlags registers the delivery tuning flags shared by worker and serve.
func engineFlags(fs *flag.FlagSet) func(context.Context, *pgxpool.Pool, *store.Store) (*delivery.Engine, error) {
	schedule := fs.String("schedule", "", "retry delays, e.g. 1s,2s,4s (default: production schedule)")
	timeout := fs.Duration("timeout", delivery.DefaultPolicy.Timeout, "HTTP timeout per attempt")
	concurrency := fs.Int("concurrency", 8, "parallel deliveries")
	threshold := fs.Int("breaker", delivery.DefaultBreaker.Threshold, "consecutive failures that open an endpoint's circuit, 0 to disable")
	cooldown := fs.Duration("cooldown", delivery.DefaultBreaker.Cooldown, "first circuit cooldown, doubled per failed probe")
	return func(ctx context.Context, pool *pgxpool.Pool, st *store.Store) (*delivery.Engine, error) {
		policy := delivery.Policy{Timeout: *timeout, Jitter: delivery.DefaultPolicy.Jitter}
		if *schedule != "" {
			for _, s := range strings.Split(*schedule, ",") {
				d, err := time.ParseDuration(s)
				if err != nil {
					return nil, err
				}
				policy.Schedule = append(policy.Schedule, d)
			}
		}
		breaker := store.Breaker{Threshold: *threshold, Cooldown: *cooldown, MaxCooldown: max(*cooldown, delivery.DefaultBreaker.MaxCooldown)}
		if *threshold <= 0 {
			breaker = store.Breaker{Threshold: -1}
		}
		if err := delivery.Migrate(ctx, pool); err != nil {
			return nil, err
		}
		slog.Info("delivery engine", "schedule", cmp.Or(*schedule, "default"), "breaker", *threshold)
		return delivery.New(pool, st, delivery.Config{Policy: policy, Breaker: breaker, Concurrency: *concurrency})
	}
}

func worker(ctx context.Context, pool *pgxpool.Pool, st *store.Store, args []string) error {
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	start := engineFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	e, err := start(ctx, pool, st)
	if err != nil {
		return err
	}
	if err = e.Run(ctx); errors.Is(err, context.Canceled) {
		err = nil
	}
	return err
}

// serve runs the worker, the JSON API and the dashboard in one process.
func serve(ctx context.Context, pool *pgxpool.Pool, st *store.Store, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8084", "listen address")
	start := engineFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	e, err := start(ctx, pool, st)
	if err != nil {
		return err
	}
	key := os.Getenv("RELAY_API_KEY")
	if key == "" {
		slog.Warn("RELAY_API_KEY is not set; the JSON API is disabled")
	}
	mux := http.NewServeMux()
	mux.Handle("/api/", api.New(st, e, key, slog.Default()))
	mux.Handle("/", web.New(st, e, slog.Default()))
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	engineDone := make(chan error, 1)
	go func() {
		err := e.Run(ctx)
		cancel() // a failed worker stops the server too
		engineDone <- err
	}()
	go func() {
		<-ctx.Done()
		shutdown, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		_ = srv.Shutdown(shutdown)
	}()
	slog.Info("relay listening", "addr", *addr)
	err = srv.ListenAndServe()
	cancel()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	if engineErr := <-engineDone; err == nil && !errors.Is(engineErr, context.Canceled) {
		err = engineErr
	}
	return err
}

func resend(ctx context.Context, pool *pgxpool.Pool, st *store.Store, args []string) error {
	if len(args) != 1 {
		return errors.New("resend DELIVERY_ID")
	}
	id, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return err
	}
	e, err := delivery.New(pool, st, delivery.Config{})
	if err != nil {
		return err
	}
	d, err := e.Resend(ctx, id)
	if err != nil {
		return err
	}
	fmt.Printf("delivery %d queued again as attempt %d\n", d.ID, d.Attempts+1)
	return nil
}

func receiver(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("receiver", flag.ContinueOnError)
	secret := fs.String("secret", "", "endpoint secret (whsec_...)")
	addr := fs.String("addr", "127.0.0.1:9000", "listen address")
	fail := fs.Float64("fail", 0, "fraction of requests answered with 500")
	slow := fs.Duration("slow", 0, "delay before answering")
	if err := fs.Parse(args); err != nil {
		return err
	}
	v, err := verify.New(*secret)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	seen := map[string]int{}
	srv := &http.Server{Addr: *addr, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		id, err := v.Verify(r.Header, body)
		if err != nil {
			slog.Warn("rejected", "err", err)
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		select {
		case <-time.After(*slow):
		case <-r.Context().Done():
			return
		}
		if rand.Float64() < *fail {
			slog.Info("failing on purpose", "id", id)
			http.Error(w, "simulated failure", http.StatusInternalServerError)
			return
		}
		// At-least-once: a receiver deduplicates by message id.
		mu.Lock()
		seen[id]++
		duplicate := seen[id] > 1
		mu.Unlock()
		slog.Info("accepted", "id", id, "duplicate", duplicate, "body", string(body))
	})}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	slog.Info("receiver listening", "addr", *addr)
	if err = srv.ListenAndServe(); errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}
