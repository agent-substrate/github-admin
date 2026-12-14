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

// Package rulesets reconciles GitHub repository branch rulesets from declarative config
package rulesets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultBaseURL   = "https://api.github.com"
	apiVersion       = "2022-11-28"
	userAgent        = "agent-substrate-github-admin"
	maxPages         = 50
	maxResponseBytes = 10 << 20
	maxGetAttempts   = 4
	baseRetryDelay   = 200 * time.Millisecond
	maxRetryDelay    = 30 * time.Second
)

// BypassActor describes an actor allowed to bypass a ruleset
type BypassActor struct {
	ActorID    int64  `json:"actor_id"`
	ActorType  string `json:"actor_type"`
	BypassMode string `json:"bypass_mode"`
}

// RefNameCondition describes included and excluded git ref patterns
type RefNameCondition struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}

// Conditions wraps ruleset target conditions
type Conditions struct {
	RefName RefNameCondition `json:"ref_name"`
}

// Rule represents one rule inside a GitHub ruleset
type Rule struct {
	Type       string          `json:"type"`
	Parameters json.RawMessage `json:"parameters,omitempty"`
}

// Ruleset represents a GitHub repository ruleset
type Ruleset struct {
	ID           int64         `json:"id,omitempty"`
	Name         string        `json:"name"`
	Target       string        `json:"target"`
	Enforcement  string        `json:"enforcement"`
	BypassActors []BypassActor `json:"bypass_actors"`
	Conditions   Conditions    `json:"conditions"`
	Rules        []Rule        `json:"rules"`
}

// Client talks to GitHub's branches and rulesets REST APIs
type Client struct {
	httpClient       *http.Client
	baseURL          string
	base             *url.URL
	token            string
	maxResponseBytes int64
	sleep            func(context.Context, time.Duration) error
}

var errRedirectRefused = errors.New("redirect refused")

// APIError records a non-2xx HTTP response from the GitHub API
type APIError struct {
	Method     string
	URL        string
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("github api %s %s returned %d: %s", e.Method, e.URL, e.StatusCode, e.Body)
}

// IsNotFound reports whether err is a GitHub API 404 response
func IsNotFound(err error) bool {
	return IsStatus(err, http.StatusNotFound)
}

// IsStatus reports whether err is a GitHub API response with HTTP status code
func IsStatus(err error, code int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == code
}

// NewClient constructs a GitHub rulesets API client.
// Non-loopback base URLs must use https.
func NewClient(token string, baseURL string) (*Client, error) {
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	trimmed := strings.TrimRight(baseURL, "/")
	base, err := parseBaseURL(trimmed)
	if err != nil {
		return nil, err
	}
	return &Client{
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return fmt.Errorf("%w: stopped after 10 redirects", errRedirectRefused)
				}
				if !sameOrigin(req.URL, base) {
					return fmt.Errorf("%w: cross-origin redirect to %q", errRedirectRefused, req.URL.String())
				}
				return nil
			},
		},
		baseURL:          trimmed,
		base:             base,
		token:            token,
		maxResponseBytes: maxResponseBytes,
		sleep:            sleepContext,
	}, nil
}

func parseBaseURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid github api url %q: %w", rawURL, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("invalid github api url %q: host is required", rawURL)
	}
	if u.User != nil {
		return nil, fmt.Errorf("invalid github api url %q: userinfo is not allowed", rawURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u, nil
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return nil, fmt.Errorf("github api url %q must use https for non-loopback hosts", rawURL)
		}
		return u, nil
	default:
		return nil, fmt.Errorf("unsupported github api url scheme %q: must be https", u.Scheme)
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func shouldRetry(method string, status int, hdr http.Header, retryableErr bool) bool {
	if method != http.MethodGet {
		return false
	}
	if retryableErr || status == http.StatusTooManyRequests || (status >= 500 && status <= 599) {
		return true
	}
	return status == http.StatusForbidden && strings.TrimSpace(hdr.Get("Retry-After")) != ""
}

func isRetryableTransportError(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	return !errors.Is(err, context.Canceled) &&
		!errors.Is(err, context.DeadlineExceeded) &&
		!errors.Is(err, errRedirectRefused)
}

func retryDelay(retryAfter string, attempt int, now time.Time) time.Duration {
	if s := strings.TrimSpace(retryAfter); s != "" {
		if secs, err := strconv.Atoi(s); err == nil {
			if secs <= 0 {
				return 0
			}
			return min(time.Duration(secs)*time.Second, maxRetryDelay)
		}
		if t, err := http.ParseTime(s); err == nil {
			d := t.Sub(now)
			if d <= 0 {
				return 0
			}
			return min(d, maxRetryDelay)
		}
	}
	return min(baseRetryDelay<<(attempt-1), maxRetryDelay)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) doJSON(ctx context.Context, method, rawURL string, reqBody, out any) (http.Header, error) {
	var encoded []byte
	if reqBody != nil {
		var err error
		encoded, err = json.Marshal(reqBody)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request: %w", err)
		}
	}
	attempts := 1
	if method == http.MethodGet {
		attempts = maxGetAttempts
	}
	for attempt := 1; ; attempt++ {
		hdr, status, retryableErr, err := c.doJSONOnce(ctx, method, rawURL, encoded, out)
		if err == nil || attempt >= attempts || !shouldRetry(method, status, hdr, retryableErr) {
			return hdr, err
		}
		if sleepErr := c.sleep(ctx, retryDelay(hdr.Get("Retry-After"), attempt, time.Now())); sleepErr != nil {
			return hdr, sleepErr
		}
	}
}

func (c *Client) doJSONOnce(ctx context.Context, method, rawURL string, encoded []byte, out any) (http.Header, int, bool, error) {
	var body io.Reader
	if encoded != nil {
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, 0, false, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, isRetryableTransportError(ctx, err), err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if err != nil {
		return resp.Header, 0, false, fmt.Errorf("failed to read response: %w", err)
	}
	if int64(len(data)) > c.maxResponseBytes {
		return resp.Header, 0, false, fmt.Errorf("github api %s %s response exceeded %d bytes", method, rawURL, c.maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.Header, resp.StatusCode, false, &APIError{
			Method:     method,
			URL:        rawURL,
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(string(data)),
		}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.Header, resp.StatusCode, false, fmt.Errorf("failed to decode response from %s: %w", rawURL, err)
		}
	}
	return resp.Header, resp.StatusCode, false, nil
}

var nextLinkRE = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

func parseNextLink(linkHeader string, base *url.URL) (string, error) {
	m := nextLinkRE.FindStringSubmatch(linkHeader)
	if len(m) < 2 {
		return "", nil
	}
	nextURL, err := url.Parse(m[1])
	if err != nil {
		return "", err
	}
	if !sameOrigin(nextURL, base) {
		return "", fmt.Errorf("refusing cross-origin pagination link %q", m[1])
	}
	return nextURL.String(), nil
}

// ListBranches returns all branch names in owner/repo
func (c *Client) ListBranches(ctx context.Context, owner, repo string) ([]string, error) {
	next := fmt.Sprintf("%s/repos/%s/%s/branches?per_page=100", c.baseURL, url.PathEscape(owner), url.PathEscape(repo))
	var names []string
	for page := 0; next != ""; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("branch pagination exceeded %d pages", maxPages)
		}
		var batch []struct {
			Name string `json:"name"`
		}
		hdr, err := c.doJSON(ctx, http.MethodGet, next, nil, &batch)
		if err != nil {
			return nil, err
		}
		for _, b := range batch {
			names = append(names, b.Name)
		}
		next, err = parseNextLink(hdr.Get("Link"), c.base)
		if err != nil {
			return nil, err
		}
	}
	return names, nil
}

// ListRulesets returns all full repository ruleset definitions (excluding inherited org rulesets)
func (c *Client) ListRulesets(ctx context.Context, owner, repo string) ([]Ruleset, error) {
	next := fmt.Sprintf("%s/repos/%s/%s/rulesets?includes_parents=false&per_page=100", c.baseURL, url.PathEscape(owner), url.PathEscape(repo))
	var summaries []struct {
		ID int64 `json:"id"`
	}
	for page := 0; next != ""; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("ruleset pagination exceeded %d pages", maxPages)
		}
		var batch []struct {
			ID int64 `json:"id"`
		}
		hdr, err := c.doJSON(ctx, http.MethodGet, next, nil, &batch)
		if err != nil {
			return nil, err
		}
		summaries = append(summaries, batch...)
		next, err = parseNextLink(hdr.Get("Link"), c.base)
		if err != nil {
			return nil, err
		}
	}
	out := make([]Ruleset, 0, len(summaries))
	for _, s := range summaries {
		rs, err := c.GetRuleset(ctx, owner, repo, s.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, *rs)
	}
	return out, nil
}

// GetRuleset fetches a single repository ruleset by ID
func (c *Client) GetRuleset(ctx context.Context, owner, repo string, id int64) (*Ruleset, error) {
	u := fmt.Sprintf("%s/repos/%s/%s/rulesets/%d", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), id)
	var rs Ruleset
	if _, err := c.doJSON(ctx, http.MethodGet, u, nil, &rs); err != nil {
		return nil, err
	}
	return &rs, nil
}

// CreateRuleset creates a repository ruleset
func (c *Client) CreateRuleset(ctx context.Context, owner, repo string, rs Ruleset) (*Ruleset, error) {
	u := fmt.Sprintf("%s/repos/%s/%s/rulesets", c.baseURL, url.PathEscape(owner), url.PathEscape(repo))
	var created Ruleset
	if _, err := c.doJSON(ctx, http.MethodPost, u, rs, &created); err != nil {
		return nil, err
	}
	return &created, nil
}

// UpdateRuleset updates an existing repository ruleset by ID
func (c *Client) UpdateRuleset(ctx context.Context, owner, repo string, id int64, rs Ruleset) (*Ruleset, error) {
	u := fmt.Sprintf("%s/repos/%s/%s/rulesets/%d", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), id)
	var updated Ruleset
	if _, err := c.doJSON(ctx, http.MethodPut, u, rs, &updated); err != nil {
		return nil, err
	}
	return &updated, nil
}

// DeleteRuleset deletes a repository ruleset by ID
func (c *Client) DeleteRuleset(ctx context.Context, owner, repo string, id int64) error {
	u := fmt.Sprintf("%s/repos/%s/%s/rulesets/%d", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), id)
	_, err := c.doJSON(ctx, http.MethodDelete, u, nil, nil)
	return err
}
