package pushapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/time/rate"
)

// The tests in this file run in a synctest bubble, where time is simulated: a
// wait for the pace passes at once, and how long a run took is exact rather
// than measured. The client talks to its handler in memory, since a bubble
// cannot wait on a real connection.

// inMemory serves the client's requests with a handler directly.
type inMemory struct{ h http.Handler }

func (m inMemory) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	m.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

// usagePlan answers as the API does behind its usage plan's throttle: 10
// requests a second for each API key, in bursts of up to 20, and 429 for any
// request over that. It serves one key, which no other plan uses.
type usagePlan struct {
	key             string
	throttle        *rate.Limiter
	served, refused atomic.Int32
	answer          int // the status a request within the plan gets
}

var plans atomic.Int32

// newUsagePlan must be called inside the bubble, so that the throttle keeps
// the bubble's time.
func newUsagePlan(answer int) *usagePlan {
	return &usagePlan{
		key:      fmt.Sprintf("psak_plan%d", plans.Add(1)),
		throttle: rate.NewLimiter(10, 20),
		answer:   answer,
	}
}

func (p *usagePlan) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if !p.throttle.Allow() {
		p.refused.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"message":"Too Many Requests"}`))
		return
	}
	p.served.Add(1)
	w.WriteHeader(p.answer)
	_, _ = w.Write([]byte(`{}`))
}

// pacedClient is a client as New makes it, pace included, sending its
// requests to plan. Retries are off unless a test turns them on, so that a 429
// fails the request rather than being retried out of sight.
//
// It uses the plan's key, so that every client sending to the plan shares a
// pace that was made in the plan's bubble and that no other bubble has used.
func pacedClient(t *testing.T, plan *usagePlan) *Client {
	t.Helper()
	c, err := New("http://localhost", plan.key,
		WithHTTPClient(&http.Client{Transport: inMemory{plan}}), WithMaxRetries(0))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	c.sleep = noWait
	return c
}

// sendAtOnce sends n GETs through c, Terraform's default of ten at a time,
// and returns the first error.
func sendAtOnce(c *Client, n int) error {
	var (
		next   atomic.Int64
		wg     sync.WaitGroup
		mu     sync.Mutex
		failed error
	)
	for range 10 {
		wg.Go(func() {
			for next.Add(1) <= int64(n) {
				if err := c.get(context.Background(), "/v1/x", nil); err != nil {
					mu.Lock()
					if failed == nil {
						failed = err
					}
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	return failed
}

// within fails the test unless got is want, give or take the rounding of the
// pace's arithmetic.
func within(t *testing.T, what string, got, want time.Duration) {
	t.Helper()
	if d := got - want; d < -time.Millisecond || d > time.Millisecond {
		t.Errorf("%s took %v, want %v", what, got, want)
	}
}

func TestPaceStaysWithinTheUsagePlan(t *testing.T) {
	// A hundred requests, ten at a time from one client, as an apply of a
	// configuration covering the whole tenant sends them. None may go over
	// the plan.
	synctest.Test(t, func(t *testing.T) {
		plan := newUsagePlan(http.StatusOK)
		c := pacedClient(t, plan)

		start := time.Now()
		if err := sendAtOnce(c, 100); err != nil {
			t.Fatalf("a request failed: %v", err)
		}
		if n := plan.refused.Load(); n != 0 {
			t.Errorf("the API throttled %d of 100 requests", n)
		}
		// Five at once, then five a second.
		within(t, "100 requests", time.Since(start), 19*time.Second)
	})
}

func TestClientsWithOneKeyShareAPace(t *testing.T) {
	// The provider makes a new Client each time Terraform configures it. Ten
	// of them, one straight after another, each send a burst as large as the
	// pace allows. Had each its own pace, fifty requests would arrive at once.
	synctest.Test(t, func(t *testing.T) {
		plan := newUsagePlan(http.StatusOK)

		start := time.Now()
		for range 10 {
			if err := sendAtOnce(pacedClient(t, plan), requestBurst); err != nil {
				t.Fatalf("a request failed: %v", err)
			}
		}
		if n := plan.refused.Load(); n != 0 {
			t.Errorf("the API throttled %d of 50 requests", n)
		}
		within(t, "50 requests", time.Since(start), 9*time.Second)
	})
}

func TestClientsPaceApartByKeyAndBaseURL(t *testing.T) {
	// The API throttles each key on its own, and the two regions are
	// separate APIs.
	pace := func(baseURL, apiKey string) *rate.Limiter {
		t.Helper()
		c, err := New(baseURL, apiKey)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return c.pace
	}
	eu, us := "https://api.example.com", "https://us1.api.example.com"
	if pace(eu, "psak_one") != pace(eu+"/", "psak_one") {
		t.Error("two clients for the same key and base URL pace apart")
	}
	if pace(eu, "psak_one") == pace(eu, "psak_two") {
		t.Error("two keys share a pace")
	}
	if pace(eu, "psak_one") == pace(us, "psak_one") {
		t.Error("two base URLs share a pace")
	}
}

func TestUnpacedClientGoesOverTheUsagePlan(t *testing.T) {
	// The check above holds only if this stand-in for the API refuses what
	// goes over its plan. The same burst without the pace does.
	synctest.Test(t, func(t *testing.T) {
		plan := newUsagePlan(http.StatusOK)
		c := pacedClient(t, plan)
		c.pace = rate.NewLimiter(rate.Inf, 0)

		err := sendAtOnce(c, 100)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("err = %v, want a 429", err)
		}
		if got := plan.served.Load(); got != 20 {
			t.Errorf("the API served %d requests, want the plan's burst of 20", got)
		}
	})
}

func TestPaceCoversRetries(t *testing.T) {
	// A retry is another request against the same budget: nine attempts at a
	// request the API keeps failing take as long as nine requests.
	synctest.Test(t, func(t *testing.T) {
		plan := newUsagePlan(http.StatusServiceUnavailable)
		c := pacedClient(t, plan)
		c.maxRetries = 8

		start := time.Now()
		err := c.get(context.Background(), "/v1/x", nil)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("err = %v, want the last 503", err)
		}
		if got := plan.served.Load(); got != 9 {
			t.Errorf("the API answered %d attempts, want 9", got)
		}
		// Five at once, then one every fifth of a second.
		within(t, "9 attempts", time.Since(start), 800*time.Millisecond)
	})
}

func TestPaceGivesUpWithTheContext(t *testing.T) {
	t.Run("before the first attempt", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			plan := newUsagePlan(http.StatusOK)
			c := pacedClient(t, plan)
			if err := sendAtOnce(c, requestBurst); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(100*time.Millisecond, cancel)

			err := c.get(ctx, "/v1/x", nil)
			if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "GET /v1/x") {
				t.Errorf("err = %v, want the cancellation, naming the request", err)
			}
			if got := plan.served.Load(); got != requestBurst {
				t.Errorf("the API answered %d requests, want only the %d before", got, requestBurst)
			}
		})
	})

	t.Run("before a retry", func(t *testing.T) {
		// As with a cancellation during the backoff, the failure that caused
		// the retry is what explains the error, not the cancellation.
		synctest.Test(t, func(t *testing.T) {
			plan := newUsagePlan(http.StatusServiceUnavailable)
			c := pacedClient(t, plan)
			c.maxRetries = 8
			ctx, cancel := context.WithCancel(context.Background())
			// The burst goes at once and the next two attempts by 0.4s; the
			// one after would go at 0.6s.
			time.AfterFunc(500*time.Millisecond, cancel)

			err := c.get(ctx, "/v1/x", nil)
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable {
				t.Errorf("err = %v, want the 503 that caused the retry", err)
			}
			if got := plan.served.Load(); got != 7 {
				t.Errorf("the API answered %d attempts, want 7", got)
			}
		})
	})

	t.Run("at a deadline the wait would overrun", func(t *testing.T) {
		// The pace refuses at once a wait that would end after the deadline,
		// while the context is still live. That must not be taken for a
		// failed request and retried.
		synctest.Test(t, func(t *testing.T) {
			plan := newUsagePlan(http.StatusOK)
			c := pacedClient(t, plan)
			c.maxRetries = 8
			if err := sendAtOnce(c, requestBurst); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()

			start := time.Now()
			if err := c.get(ctx, "/v1/x", nil); err == nil {
				t.Fatal("the request was sent")
			}
			if got := plan.served.Load(); got != requestBurst {
				t.Errorf("the API answered %d requests, want only the %d before", got, requestBurst)
			}
			within(t, "giving up", time.Since(start), 0)
		})
	})
}
