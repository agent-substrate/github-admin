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

package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIHelpAndErrors(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := run(context.Background(), []string{"help"}, &out, &errBuf); err != nil {
		t.Fatalf("unexpected error for help: %v", err)
	}
	if !strings.Contains(out.String(), "plan") || !strings.Contains(out.String(), "apply") || !strings.Contains(out.String(), "onboard") || !strings.Contains(out.String(), "audit") {
		t.Errorf("expected plan, apply, onboard, and audit in help output, got:\n%s", out.String())
	}
	if err := run(context.Background(), []string{"plan"}, &out, &errBuf); err == nil {
		t.Fatal("expected error when --config is omitted")
	}
	if err := run(context.Background(), []string{"plan", "--config=config/substrate.yaml", "--dry-run=false"}, &out, &errBuf); err == nil {
		t.Fatal("expected error when --dry-run is passed to plan")
	}
	if err := run(context.Background(), []string{"audit", "--org-config=config/orgs/agent-substrate.yaml", "--dry-run=false"}, &out, &errBuf); err == nil {
		t.Fatal("expected error when --dry-run=false is passed to audit without --fix")
	}
	if err := run(context.Background(), []string{"onboard", "--org-config=config/orgs/agent-substrate.yaml", "--repo=foo", "--include-pr-gate=maybe"}, &out, &errBuf); err == nil {
		t.Fatal("expected error for invalid --include-pr-gate")
	}
}

func TestCLIPlanEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/agent-substrate/substrate/branches":
			_, _ = w.Write([]byte(`[{"name":"main"},{"name":"release-1.0"},{"name":"release-1.1"}]`))
		case "/repos/agent-substrate/substrate/rulesets":
			_, _ = w.Write([]byte(`[]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("GITHUB_API_URL", srv.URL)
	t.Setenv("GITHUB_TOKEN", "tok")

	cfgPath := filepath.Join("..", "..", "config", "substrate.yaml")
	var out, errBuf bytes.Buffer
	if err := run(context.Background(), []string{"plan", "--config=" + cfgPath}, &out, &errBuf); err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	if !strings.Contains(out.String(), "create merge-queue-release-1.1") {
		t.Errorf("expected create merge-queue-release-1.1 in output, got:\n%s", out.String())
	}
	if strings.Contains(out.String(), "release-1.0") {
		t.Errorf("expected frozen release-1.0 to be excluded, got:\n%s", out.String())
	}

	out.Reset()
	err := run(context.Background(), []string{"plan", "--config=" + cfgPath, "--fail-on-drift"}, &out, &errBuf)
	if !errors.Is(err, errDriftDetected) {
		t.Fatalf("expected errDriftDetected, got: %v", err)
	}
}

func TestCLIPlanFailOnDriftCleanAndInvalidAPIURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/agent-substrate/substrate/branches":
			_, _ = w.Write([]byte(`[{"name":"main"},{"name":"release-1.1"}]`))
		case "/repos/agent-substrate/substrate/rulesets":
			_, _ = w.Write([]byte(`[{"id":10}]`))
		case "/repos/agent-substrate/substrate/rulesets/10":
			_, _ = w.Write([]byte(`{"id":10,"name":"merge-queue-release-1.1","target":"branch","enforcement":"active","bypass_actors":[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"always"}],"conditions":{"ref_name":{"include":["refs/heads/release-1.1"],"exclude":[]}},"rules":[{"type":"merge_queue","parameters":{"check_response_timeout_minutes":60,"grouping_strategy":"ALLGREEN","max_entries_to_build":5,"max_entries_to_merge":5,"merge_method":"SQUASH","min_entries_to_merge":1,"min_entries_to_merge_wait_minutes":5}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfgPath := filepath.Join("..", "..", "config", "substrate.yaml")
	var out, errBuf bytes.Buffer
	t.Setenv("GITHUB_API_URL", srv.URL)
	t.Setenv("GITHUB_TOKEN", "tok")
	if err := run(context.Background(), []string{"plan", "--config=" + cfgPath, "--fail-on-drift"}, &out, &errBuf); err != nil {
		t.Fatalf("expected nil without drift, got: %v", err)
	}
	if !strings.Contains(out.String(), "noop") {
		t.Errorf("expected noop output, got:\n%s", out.String())
	}

	t.Setenv("GITHUB_API_URL", "http://api.github.com")
	if err := run(context.Background(), []string{"plan", "--config=" + cfgPath}, &out, &errBuf); err == nil {
		t.Fatal("expected error for non-loopback http GITHUB_API_URL")
	}

	t.Setenv("GITHUB_API_URL", srv.URL)
	if err := run(context.Background(), []string{"plan", "--config=" + cfgPath, "--expected-repo=substrate"}, &out, &errBuf); err != nil {
		t.Fatalf("expected matching --expected-repo to succeed, got: %v", err)
	}
	for _, sub := range []string{"plan", "apply"} {
		if err := run(context.Background(), []string{sub, "--config=" + cfgPath, "--expected-repo=other"}, &out, &errBuf); err == nil {
			t.Errorf("%s: expected error for mismatched --expected-repo", sub)
		}
	}
}

func TestCLIResolve(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	cfgDir := filepath.Join(dir, "config")
	if err := os.MkdirAll(filepath.Join(cfgDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(cfgDir, "dir.yaml"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(rel, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("config/b.yaml", "owner: org\nrepo: repo-b\n")
	write("config/a.yaml", "# comment\n---\nowner: org\nrepo: repo-a\n")
	write("config/sandbox-x.yaml", "owner: other\nrepo: sandbox\n")
	write("config/sub/nested.yaml", "owner: org\nrepo: nested\n")
	write("outside.yaml", "owner: org\nrepo: outside\n")
	if err := os.Symlink("a.yaml", filepath.Join(cfgDir, "link.yaml")); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if err := run(context.Background(), []string{"resolve", "--config=config/a.yaml", "--expected-owner=org"}, &out, &errBuf); err != nil {
		t.Fatalf("resolve --config failed: %v", err)
	}
	if out.String() != "repo-a\n" {
		t.Errorf("got %q, want %q", out.String(), "repo-a\n")
	}

	out.Reset()
	if err := run(context.Background(), []string{"resolve", "--list-schedule", "--expected-owner=org"}, &out, &errBuf); err != nil {
		t.Fatalf("resolve --list-schedule failed: %v", err)
	}
	wantJSON := "[\"config/a.yaml\",\"config/b.yaml\"]\n"
	if out.String() != wantJSON {
		t.Errorf("got %q, want %q", out.String(), wantJSON)
	}

	write("config/bad-repo.yaml", "owner: org\nrepo: 'a,b'\n")
	write("config/multi.yaml", "owner: org\nrepo: r1\n---\nowner: org\nrepo: r2\n")
	write("config/empty-repo.yaml", "owner: org\nrepo: ''\n")

	badArgs := [][]string{
		{"resolve", "--config=config/a.yaml", "--expected-owner=other"},
		{"resolve", "--config=config/sub/nested.yaml", "--expected-owner=org"},
		{"resolve", "--config=config/../outside.yaml", "--expected-owner=org"},
		{"resolve", "--config=/etc/passwd", "--expected-owner=org"},
		{"resolve", "--config=config/link.yaml", "--expected-owner=org"},
		{"resolve", "--config=config/dir.yaml", "--expected-owner=org"},
		{"resolve", "--config=config/missing.yaml", "--expected-owner=org"},
		{"resolve", "--config=config/a.yml", "--expected-owner=org"},
		{"resolve", "--config=config/bad-repo.yaml", "--expected-owner=org"},
		{"resolve", "--config=config/multi.yaml", "--expected-owner=org"},
		{"resolve", "--config=config/empty-repo.yaml", "--expected-owner=org"},
		{"resolve", "--config=config/a.yaml"},
		{"resolve", "--expected-owner=org"},
		{"resolve", "--config=config/a.yaml", "--list-schedule", "--expected-owner=org"},
	}
	for _, args := range badArgs {
		out.Reset()
		if err := run(context.Background(), args, &out, &errBuf); err == nil {
			t.Errorf("expected error for args %v, got stdout=%q", args, out.String())
		}
	}

	emptyDir := t.TempDir()
	t.Chdir(emptyDir)
	if err := os.Mkdir(filepath.Join(emptyDir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(emptyDir, "config", "sandbox-only.yaml"), []byte("owner: org\nrepo: s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"resolve", "--list-schedule", "--expected-owner=org"}, &out, &errBuf); err == nil {
		t.Fatal("expected error when no non-sandbox config files exist")
	}

	symDir := t.TempDir()
	t.Chdir(symDir)
	if err := os.Symlink(cfgDir, filepath.Join(symDir, "config")); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"resolve", "--config=config/a.yaml", "--expected-owner=org"}, &out, &errBuf); err == nil {
		t.Fatal("expected error when config directory is a symlink")
	}
}
