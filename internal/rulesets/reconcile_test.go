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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/agent-substrate/github-admin/internal/config"
)

func TestPlanAndApplyOverHTTP(t *testing.T) {
	var created []Ruleset
	var updated []Ruleset
	var deleted []string

	existingMQ, _ := json.Marshal(config.MergeQueueParameters{
		CheckResponseTimeoutMinutes: 30, // drifted from 60
		GroupingStrategy:            "ALLGREEN",
		MaxEntriesToBuild:           5,
		MaxEntriesToMerge:           5,
		MergeMethod:                 "SQUASH",
		MinEntriesToMerge:           1,
		MinEntriesToMergeWaitMins:   5,
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/agent-substrate/substrate/branches":
			_, _ = w.Write([]byte(`[{"name":"main"},{"name":"release-0.6"},{"name":"release-1.0"},{"name":"release-1.1"},{"name":"release-1.2"}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/agent-substrate/substrate/rulesets":
			_, _ = w.Write([]byte(`[{"id":10},{"id":11},{"id":12},{"id":13}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/agent-substrate/substrate/rulesets/10":
			_ = json.NewEncoder(w).Encode(Ruleset{
				ID: 10, Name: "merge-queue-release-1.1", Target: "branch", Enforcement: "active",
				BypassActors: []BypassActor{{ActorID: 5, ActorType: "RepositoryRole", BypassMode: "always"}},
				Conditions:   Conditions{RefName: RefNameCondition{Include: []string{"refs/heads/release-1.1"}, Exclude: []string{}}},
				Rules:        []Rule{{Type: "merge_queue", Parameters: existingMQ}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/agent-substrate/substrate/rulesets/11":
			_ = json.NewEncoder(w).Encode(Ruleset{
				ID: 11, Name: "merge-queue-release-0.9", Target: "branch", Enforcement: "active",
				Rules: []Rule{{Type: "merge_queue", Parameters: existingMQ}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/agent-substrate/substrate/rulesets/12":
			_ = json.NewEncoder(w).Encode(Ruleset{
				ID: 12, Name: "merge-queue-main", Target: "branch", Enforcement: "active",
				Rules: []Rule{{Type: "merge_queue", Parameters: existingMQ}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/agent-substrate/substrate/rulesets/13":
			_ = json.NewEncoder(w).Encode(Ruleset{
				ID: 13, Name: "merge-queue-release-0.8", Target: "branch", Enforcement: "active",
				Rules: []Rule{{Type: "deletion"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/agent-substrate/substrate/rulesets":
			var rs Ruleset
			_ = json.NewDecoder(r.Body).Decode(&rs)
			created = append(created, rs)
			_ = json.NewEncoder(w).Encode(rs)
		case r.Method == http.MethodPut && r.URL.Path == "/repos/agent-substrate/substrate/rulesets/10":
			var rs Ruleset
			_ = json.NewDecoder(r.Body).Decode(&rs)
			updated = append(updated, rs)
			_ = json.NewEncoder(w).Encode(rs)
		case r.Method == http.MethodDelete && r.URL.Path == "/repos/agent-substrate/substrate/rulesets/11":
			deleted = append(deleted, "11")
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := &config.RepoConfig{
		Owner:       "agent-substrate",
		Repo:        "substrate",
		AdminBypass: true,
		ReleaseMergeQueues: config.ReleaseMergeQueueConfig{
			Enabled:         true,
			RulesetPrefix:   "merge-queue-",
			BranchPattern:   `^release-[0-9]+\.[0-9]+$`,
			ExcludeBranches: []string{"release-0.*", "release-1.0"},
			PruneDeleted:    true,
			Parameters: config.MergeQueueParameters{
				CheckResponseTimeoutMinutes: 60,
				GroupingStrategy:            "ALLGREEN",
				MaxEntriesToBuild:           5,
				MaxEntriesToMerge:           5,
				MergeMethod:                 "SQUASH",
				MinEntriesToMerge:           1,
				MinEntriesToMergeWaitMins:   5,
			},
		},
		RequireOwners: config.RequireOwnersConfig{
			Enabled:       true,
			RulesetName:   "require-owners",
			Context:       "owners",
			IntegrationID: 999001,
			Include:       []string{"~DEFAULT_BRANCH", "refs/heads/release-*"},
			Exclude:       []string{"refs/heads/release-0.*", "refs/heads/release-1.0"},
		},
	}

	client, err := NewClient("tok", srv.URL)
	if err != nil {
		t.Fatalf("unexpected NewClient error: %v", err)
	}
	actions, err := Plan(context.Background(), client, cfg)
	if err != nil {
		t.Fatalf("unexpected error planning: %v", err)
	}

	// expect: update release-1.1, create release-1.2, create require-owners, delete release-0.9
	byName := map[string]ActionKind{}
	for _, a := range actions {
		byName[a.Name] = a.Kind
	}
	want := map[string]ActionKind{
		"merge-queue-release-1.1": ActionUpdate,
		"merge-queue-release-1.2": ActionCreate,
		"require-owners":          ActionCreate,
		"merge-queue-release-0.9": ActionDelete,
	}
	if len(byName) != len(want) {
		t.Fatalf("unexpected action count: got %v, want %v", byName, want)
	}
	for k, w := range want {
		if byName[k] != w {
			t.Errorf("expected %s=%s, but got %s", k, w, byName[k])
		}
	}

	// dry-run should not mutate
	if err := Apply(context.Background(), client, cfg.Owner, cfg.Repo, actions, true); err != nil {
		t.Fatalf("unexpected dry-run error: %v", err)
	}
	if len(created) != 0 || len(updated) != 0 || len(deleted) != 0 {
		t.Fatalf("dry-run mutated server: created=%d updated=%d deleted=%d", len(created), len(updated), len(deleted))
	}

	// real apply executes all 4
	if err := Apply(context.Background(), client, cfg.Owner, cfg.Repo, actions, false); err != nil {
		t.Fatalf("unexpected apply error: %v", err)
	}
	if len(created) != 2 || len(updated) != 1 || len(deleted) != 1 {
		t.Fatalf("expected 2 created, 1 updated, 1 deleted; got created=%d updated=%d deleted=%d", len(created), len(updated), len(deleted))
	}
}

type fakeAPI struct {
	branches []string
	rulesets []Ruleset
}

func (f *fakeAPI) ListBranches(context.Context, string, string) ([]string, error) {
	return f.branches, nil
}
func (f *fakeAPI) ListRulesets(context.Context, string, string) ([]Ruleset, error) {
	return f.rulesets, nil
}
func (f *fakeAPI) CreateRuleset(context.Context, string, string, Ruleset) (*Ruleset, error) {
	return nil, nil
}
func (f *fakeAPI) UpdateRuleset(context.Context, string, string, int64, Ruleset) (*Ruleset, error) {
	return nil, nil
}
func (f *fakeAPI) DeleteRuleset(context.Context, string, string, int64) error {
	return nil
}

func TestPlanDuplicateManagedRulesets(t *testing.T) {
	cfg := &config.RepoConfig{
		Owner: "o",
		Repo:  "r",
		ReleaseMergeQueues: config.ReleaseMergeQueueConfig{
			Enabled:       true,
			RulesetPrefix: "merge-queue-",
			BranchPattern: `^release-[0-9]+\.[0-9]+$`,
			PruneDeleted:  true,
		},
	}

	t.Run("duplicate desired fails", func(t *testing.T) {
		api := &fakeAPI{
			branches: []string{"release-1.1"},
			rulesets: []Ruleset{
				{ID: 1, Name: "merge-queue-release-1.1"},
				{ID: 2, Name: "merge-queue-release-1.1"},
			},
		}
		if _, err := Plan(context.Background(), api, cfg); err == nil {
			t.Fatal("expected error on duplicate desired ruleset")
		}
	})

	t.Run("duplicate prunable fails", func(t *testing.T) {
		api := &fakeAPI{
			rulesets: []Ruleset{
				{ID: 1, Name: "merge-queue-release-0.9", Rules: []Rule{{Type: "merge_queue"}}},
				{ID: 2, Name: "merge-queue-release-0.9"},
			},
		}
		if _, err := Plan(context.Background(), api, cfg); err == nil {
			t.Fatal("expected error on duplicate prunable ruleset")
		}
	})

	t.Run("duplicate unmanaged ignored", func(t *testing.T) {
		api := &fakeAPI{
			rulesets: []Ruleset{
				{ID: 1, Name: "other"},
				{ID: 2, Name: "other"},
			},
		}
		if _, err := Plan(context.Background(), api, cfg); err != nil {
			t.Fatalf("unexpected error for duplicate unmanaged rulesets: %v", err)
		}
	})
}

func TestPlanAnchorsPatternAndEscapesFnmatch(t *testing.T) {
	cfg := &config.RepoConfig{
		Owner: "o",
		Repo:  "r",
		ReleaseMergeQueues: config.ReleaseMergeQueueConfig{
			Enabled:       true,
			RulesetPrefix: "merge-queue-",
			BranchPattern: `release-.+`,
		},
	}
	api := &fakeAPI{
		branches: []string{"prefix-release-1.0", `release-1.0[*?]{a}\b`},
	}
	actions, err := Plan(context.Background(), api, cfg)
	if err != nil {
		t.Fatalf("Plan failed: %v", err)
	}
	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	got := actions[0].Desired.Conditions.RefName.Include[0]
	want := `refs/heads/release-1.0\[\*\?\]\{a\}\\b`
	if got != want {
		t.Errorf("include pattern: got %q, want %q", got, want)
	}
}

func TestBuildRequireOwnersSkipsEnforceOnCreate(t *testing.T) {
	cfg := &config.RepoConfig{
		AdminBypass: true,
		RequireOwners: config.RequireOwnersConfig{
			Enabled:       true,
			RulesetName:   "require-owners",
			Context:       "owners",
			IntegrationID: 42,
			Include:       []string{"~DEFAULT_BRANCH"},
		},
	}
	rs, err := buildRequireOwnersRuleset(cfg)
	if err != nil {
		t.Fatalf("buildRequireOwnersRuleset failed: %v", err)
	}
	var params map[string]any
	if err := json.Unmarshal(rs.Rules[0].Parameters, &params); err != nil {
		t.Fatalf("unmarshal parameters: %v", err)
	}
	if v, ok := params["do_not_enforce_on_create"].(bool); !ok || !v {
		t.Errorf("do_not_enforce_on_create: got %v (present=%v), want true", v, ok)
	}
	if len(rs.BypassActors) != 1 || rs.BypassActors[0].BypassMode != "always" {
		t.Errorf("unexpected bypass actors: %+v", rs.BypassActors)
	}
}

func TestRulesetsEqualNormalization(t *testing.T) {
	desired := Ruleset{
		Name:        "require-owners",
		Target:      "branch",
		Enforcement: "active",
		BypassActors: []BypassActor{
			{ActorID: 5, ActorType: "RepositoryRole", BypassMode: "always"},
			{ActorID: 9, ActorType: "Integration", BypassMode: "pull_request"},
		},
		Conditions: Conditions{
			RefName: RefNameCondition{
				Include: []string{"~DEFAULT_BRANCH", "refs/heads/release-*"},
				Exclude: []string{"refs/heads/release-0.*", "refs/heads/release-1.0"},
			},
		},
		Rules: []Rule{{
			Type: "required_status_checks",
			Parameters: json.RawMessage(`{
				"do_not_enforce_on_create": false,
				"strict_required_status_checks_policy": false,
				"required_status_checks": [
					{"context": "owners", "integration_id": 100},
					{"context": "verify", "integration_id": 200}
				]
			}`),
		}},
	}
	reorderedWithDefaults := Ruleset{
		Name:        "require-owners",
		Target:      "branch",
		Enforcement: "active",
		BypassActors: []BypassActor{
			{ActorID: 9, ActorType: "Integration", BypassMode: "pull_request"},
			{ActorID: 5, ActorType: "RepositoryRole", BypassMode: "always"},
		},
		Conditions: Conditions{
			RefName: RefNameCondition{
				Include: []string{"refs/heads/release-*", "~DEFAULT_BRANCH"},
				Exclude: []string{"refs/heads/release-1.0", "refs/heads/release-0.*"},
			},
		},
		Rules: []Rule{{
			Type: "required_status_checks",
			Parameters: json.RawMessage(`{
				"server_default_flag": true,
				"do_not_enforce_on_create": false,
				"strict_required_status_checks_policy": false,
				"required_status_checks": [
					{"context": "verify", "integration_id": 200, "extra": "ignored"},
					{"context": "owners", "integration_id": 100}
				]
			}`),
		}},
	}
	same, err := RulesetsEqual(reorderedWithDefaults, desired)
	if err != nil {
		t.Fatalf("RulesetsEqual failed: %v", err)
	}
	if !same {
		t.Fatal("expected reordered ruleset with extra server defaults to match")
	}

	drifted := reorderedWithDefaults
	drifted.Rules = []Rule{{
		Type: "required_status_checks",
		Parameters: json.RawMessage(`{
			"do_not_enforce_on_create": false,
			"strict_required_status_checks_policy": false,
			"required_status_checks": [
				{"context": "verify", "integration_id": 200},
				{"context": "owners"}
			]
		}`),
	}}
	same, err = RulesetsEqual(drifted, desired)
	if err != nil {
		t.Fatalf("RulesetsEqual failed: %v", err)
	}
	if same {
		t.Fatal("expected missing integration_id to report drift")
	}

	missingField := reorderedWithDefaults
	missingField.Rules = []Rule{{
		Type: "required_status_checks",
		Parameters: json.RawMessage(`{
			"strict_required_status_checks_policy": false,
			"required_status_checks": [
				{"context": "verify", "integration_id": 200},
				{"context": "owners", "integration_id": 100}
			]
		}`),
	}}
	same, err = RulesetsEqual(missingField, desired)
	if err != nil {
		t.Fatalf("RulesetsEqual failed: %v", err)
	}
	if same {
		t.Fatal("expected omitted managed parameter key to report drift")
	}
}

func TestApplyUnknownActionKind(t *testing.T) {
	err := Apply(context.Background(), &fakeAPI{}, "o", "r", []PlannedAction{{Kind: ActionKind("bogus"), Name: "x"}}, false)
	if err == nil {
		t.Fatal("expected error for unknown action kind")
	}
}

func TestBaselineProtectTags(t *testing.T) {
	rs := BaselineProtectTags(true)
	if rs.Name != "protect-tags" || rs.Target != "tag" || rs.Enforcement != "active" {
		t.Fatalf("unexpected protect-tags metadata: %+v", rs)
	}
	if len(rs.Conditions.RefName.Include) != 1 || rs.Conditions.RefName.Include[0] != "refs/tags/v*" {
		t.Fatalf("unexpected protect-tags ref_name include: %+v", rs.Conditions.RefName)
	}
	gotRules := make(map[string]bool, len(rs.Rules))
	for _, r := range rs.Rules {
		gotRules[r.Type] = true
	}
	for _, want := range []string{"update", "deletion", "non_fast_forward"} {
		if !gotRules[want] {
			t.Errorf("expected rule %q in protect-tags, got %+v", want, rs.Rules)
		}
	}
	if gotRules["creation"] {
		t.Errorf("protect-tags baseline must not include creation rule")
	}
	if len(rs.BypassActors) != 1 || rs.BypassActors[0].ActorType != "RepositoryRole" || rs.BypassActors[0].ActorID != 5 {
		t.Fatalf("unexpected bypass actors: %+v", rs.BypassActors)
	}
	noBypass := BaselineProtectTags(false)
	if len(noBypass.BypassActors) != 0 {
		t.Fatalf("expected empty bypass actors when adminBypass=false, got %+v", noBypass.BypassActors)
	}
}
