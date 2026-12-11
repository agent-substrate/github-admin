// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rulesets

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewClientBaseURLValidation(t *testing.T) {
	valid := []string{
		"",
		"https://api.github.com",
		"https://github.example.com/api/v3",
		"http://127.0.0.1:8080",
		"http://localhost:8080",
		"http://[::1]:8080",
	}
	for _, u := range valid {
		if _, err := NewClient("tok", u); err != nil {
			t.Errorf("NewClient(%q) unexpected error: %v", u, err)
		}
	}

	invalid := []string{
		"http://api.github.com",
		"http://example.com:8080",
		"ftp://api.github.com",
		"https://user:pass@api.github.com",
		"https:///missing-host",
	}
	for _, u := range invalid {
		if _, err := NewClient("tok", u); err == nil {
			t.Errorf("NewClient(%q) expected error, got nil", u)
		}
	}
}

func TestListRulesetsPaginationAndLimit(t *testing.T) {
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.RequestURI() {
		case "/repos/o/r/rulesets?includes_parents=false&per_page=100":
			w.Header().Set("Link", fmt.Sprintf(`<%s/repos/o/r/rulesets?includes_parents=false&per_page=100&page=2>; rel="next"`, srvURL))
			_, _ = w.Write([]byte(`[{"id":1}]`))
		case "/repos/o/r/rulesets?includes_parents=false&per_page=100&page=2":
			_, _ = w.Write([]byte(`[{"id":2}]`))
		case "/repos/o/r/rulesets/1":
			_, _ = w.Write([]byte(`{"id":1,"name":"rs-1"}`))
		case "/repos/o/r/rulesets/2":
			_, _ = w.Write([]byte(`{"id":2,"name":"rs-2"}`))
		case "/repos/o/loop/rulesets?includes_parents=false&per_page=100":
			w.Header().Set("Link", fmt.Sprintf(`<%s/repos/o/loop/rulesets?includes_parents=false&per_page=100>; rel="next"`, srvURL))
			_, _ = w.Write([]byte(`[]`))
		case "/repos/o/xorigin/rulesets?includes_parents=false&per_page=100":
			w.Header().Set("Link", `<https://evil.example/next>; rel="next"`)
			_, _ = w.Write([]byte(`[]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	client, err := NewClient("tok", srv.URL)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	got, err := client.ListRulesets(context.Background(), "o", "r")
	if err != nil {
		t.Fatalf("ListRulesets failed: %v", err)
	}
	if len(got) != 2 || got[0].ID != 1 || got[1].ID != 2 {
		t.Fatalf("unexpected rulesets: %+v", got)
	}
	if _, err := client.ListRulesets(context.Background(), "o", "loop"); err == nil {
		t.Fatal("expected error when pagination exceeds page cap")
	}
	if _, err := client.ListRulesets(context.Background(), "o", "xorigin"); err == nil {
		t.Fatal("expected error on cross-origin pagination link")
	}
}

func TestClientRejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"name":"` + strings.Repeat("a", 64) + `"}`))
	}))
	defer srv.Close()

	client, err := NewClient("tok", srv.URL)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	client.maxResponseBytes = 32
	if _, err := client.GetRuleset(context.Background(), "o", "r", 1); err == nil {
		t.Fatal("expected oversized response error, got nil")
	}
}

func TestClientRedirectSameOriginOnly(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"id":1,"name":"other"}`))
	}))
	defer other.Close()

	var crossOriginCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/rulesets/1":
			http.Redirect(w, r, "/repos/o/r/rulesets/2", http.StatusFound)
		case "/repos/o/r/rulesets/2":
			_, _ = w.Write([]byte(`{"id":2,"name":"same-origin"}`))
		case "/repos/o/r/rulesets/3":
			crossOriginCalls.Add(1)
			http.Redirect(w, r, other.URL+"/repos/o/r/rulesets/3", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient("tok", srv.URL)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	client.sleep = func(context.Context, time.Duration) error { return nil }
	rs, err := client.GetRuleset(context.Background(), "o", "r", 1)
	if err != nil {
		t.Fatalf("same-origin redirect failed: %v", err)
	}
	if rs.Name != "same-origin" {
		t.Errorf("got name %q, want same-origin", rs.Name)
	}
	if _, err := client.GetRuleset(context.Background(), "o", "r", 3); err == nil {
		t.Fatal("expected cross-origin redirect to be rejected")
	}
	if crossOriginCalls.Load() != 1 {
		t.Errorf("cross-origin redirect must not retry: got %d calls", crossOriginCalls.Load())
	}
}

func TestClientRetryGetOnly(t *testing.T) {
	var getCalls atomic.Int32
	var failCalls atomic.Int32
	var postCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/repos/o/r/rulesets/1" {
			n := getCalls.Add(1)
			if n == 1 {
				w.Header().Set("Retry-After", "2")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			if n == 2 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = w.Write([]byte(`{"id":1,"name":"ok"}`))
			return
		}
		if r.Method == http.MethodPost {
			postCalls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		failCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client, err := NewClient("tok", srv.URL)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	var delays []time.Duration
	client.sleep = func(_ context.Context, d time.Duration) error {
		delays = append(delays, d)
		return nil
	}

	rs, err := client.GetRuleset(context.Background(), "o", "r", 1)
	if err != nil {
		t.Fatalf("expected GET retry to succeed, got: %v", err)
	}
	if rs.Name != "ok" || getCalls.Load() != 3 {
		t.Fatalf("got rs=%+v calls=%d, want name=ok calls=3", rs, getCalls.Load())
	}
	if len(delays) != 2 || delays[0] != 2*time.Second || delays[1] != 400*time.Millisecond {
		t.Errorf("unexpected retry delays: %v", delays)
	}

	if _, err := client.CreateRuleset(context.Background(), "o", "r", Ruleset{Name: "x"}); err == nil {
		t.Fatal("expected POST 503 to fail")
	}
	if postCalls.Load() != 1 {
		t.Errorf("POST must not retry: got %d calls", postCalls.Load())
	}

	if _, err := client.GetRuleset(context.Background(), "o", "r", 99); err == nil {
		t.Fatal("expected persistent GET 503 to fail")
	}
	if failCalls.Load() != maxGetAttempts {
		t.Errorf("expected %d GET attempts, got %d", maxGetAttempts, failCalls.Load())
	}
}

func TestClientRetryForbiddenWithRetryAfter(t *testing.T) {
	var retryableCalls atomic.Int32
	var plainCalls atomic.Int32
	var postCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/o/r/rulesets/1":
			if retryableCalls.Add(1) == 1 {
				w.Header().Set("Retry-After", "3")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(`{"id":1,"name":"ok"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/o/r/rulesets/2":
			plainCalls.Add(1)
			w.WriteHeader(http.StatusForbidden)
		case r.Method == http.MethodPost:
			postCalls.Add(1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient("tok", srv.URL)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	var delays []time.Duration
	client.sleep = func(_ context.Context, d time.Duration) error {
		delays = append(delays, d)
		return nil
	}

	if _, err := client.GetRuleset(context.Background(), "o", "r", 1); err != nil {
		t.Fatalf("expected GET 403 with Retry-After to succeed, got: %v", err)
	}
	if retryableCalls.Load() != 2 || len(delays) != 1 || delays[0] != 3*time.Second {
		t.Errorf("unexpected retry behavior: calls=%d delays=%v", retryableCalls.Load(), delays)
	}
	if _, err := client.GetRuleset(context.Background(), "o", "r", 2); err == nil {
		t.Fatal("expected GET 403 without Retry-After to fail")
	}
	if plainCalls.Load() != 1 {
		t.Errorf("GET 403 without Retry-After must not retry: got %d calls", plainCalls.Load())
	}
	if _, err := client.CreateRuleset(context.Background(), "o", "r", Ruleset{Name: "x"}); err == nil {
		t.Fatal("expected POST 403 with Retry-After to fail")
	}
	if postCalls.Load() != 1 {
		t.Errorf("POST 403 with Retry-After must not retry: got %d calls", postCalls.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestClientRetryTransportErrors(t *testing.T) {
	client, err := NewClient("tok", "https://api.github.com")
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	var delays []time.Duration
	client.sleep = func(_ context.Context, d time.Duration) error {
		delays = append(delays, d)
		return nil
	}

	var calls atomic.Int32
	client.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) < 3 {
			return nil, errors.New("connection reset")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"id":1,"name":"ok"}`)),
		}, nil
	})
	if _, err := client.GetRuleset(context.Background(), "o", "r", 1); err != nil {
		t.Fatalf("expected transient GET transport error to retry and succeed, got: %v", err)
	}
	if calls.Load() != 3 || len(delays) != 2 || delays[0] != 200*time.Millisecond || delays[1] != 400*time.Millisecond {
		t.Errorf("unexpected transport retry behavior: calls=%d delays=%v", calls.Load(), delays)
	}

	for _, nonRetryable := range []error{context.Canceled, context.DeadlineExceeded} {
		calls.Store(0)
		client.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			return nil, nonRetryable
		})
		if _, err := client.GetRuleset(context.Background(), "o", "r", 1); !errors.Is(err, nonRetryable) {
			t.Fatalf("got err %v, want %v", err, nonRetryable)
		}
		if calls.Load() != 1 {
			t.Errorf("%v must not retry: got %d calls", nonRetryable, calls.Load())
		}
	}

	calls.Store(0)
	client.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("connection reset")
	})
	if _, err := client.CreateRuleset(context.Background(), "o", "r", Ruleset{Name: "x"}); err == nil {
		t.Fatal("expected POST transport error to fail")
	}
	if calls.Load() != 1 {
		t.Errorf("POST transport error must not retry: got %d calls", calls.Load())
	}
}
