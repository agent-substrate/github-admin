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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOrgClientMethods(t *testing.T) {
	var srvURL string
	var gotSetRepos []int64
	var gotEnableWF bool
	var gotEnablePVR bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/r1":
			_, _ = w.Write([]byte(`{"id":42,"name":"r1","default_branch":"main","allow_squash_merge":true,"allow_merge_commit":false,"allow_rebase_merge":false,"delete_branch_on_merge":true}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/org/r1":
			_, _ = w.Write([]byte(`{"id":42,"name":"r1","default_branch":"main","allow_squash_merge":true,"allow_merge_commit":false,"allow_rebase_merge":false,"delete_branch_on_merge":true}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/org/repo-template/generate":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["private"] != false {
				http.Error(w, "expected private=false", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":99,"name":"new-repo","default_branch":"main","private":false}`))
		case r.Method == http.MethodGet && r.URL.RequestURI() == "/orgs/org/repos?type=public&per_page=100":
			w.Header().Set("Link", fmt.Sprintf(`<%s/orgs/org/repos?type=public&per_page=100&page=2>; rel="next"`, srvURL))
			_, _ = w.Write([]byte(`[{"id":1,"name":"a"}]`))
		case r.Method == http.MethodGet && r.URL.RequestURI() == "/orgs/org/repos?type=public&per_page=100&page=2":
			_, _ = w.Write([]byte(`[{"id":2,"name":"b"}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/r1/git/ref/heads/main":
			_, _ = w.Write([]byte(`{"object":{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`))
		case r.Method == http.MethodGet && r.URL.RequestURI() == "/repos/org/r1/git/trees/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa?recursive=1":
			_, _ = w.Write([]byte(`{"tree":[{"path":"OWNERS","mode":"100644","type":"blob","sha":"111"}],"truncated":false}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/r1/contents/OWNERS":
			enc := base64.StdEncoding.EncodeToString([]byte("approvers:\n  - alice\n"))
			_, _ = fmt.Fprintf(w, `{"type":"file","encoding":"base64","content":%q,"path":"OWNERS"}`, enc)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/r1/contents/dir":
			_, _ = w.Write([]byte(`[{"name":"a"}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/r1/contents/link":
			_, _ = w.Write([]byte(`{"type":"symlink","path":"link"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/r1/private-vulnerability-reporting":
			_, _ = w.Write([]byte(`{"enabled":false}`))
		case r.Method == http.MethodPut && r.URL.Path == "/repos/org/r1/private-vulnerability-reporting":
			gotEnablePVR = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.RequestURI() == "/repos/org/r1/actions/policies?per_page=100":
			_, _ = w.Write([]byte(`{"total_count":1,"policies":[{"id":10}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/r1/actions/policies/10":
			_, _ = w.Write([]byte(`{"id":10,"name":"allow-automation-pull-request-target","target":"actions","enforcement":"active","conditions":{"workflow_path":{"include":[".github/workflows/automation-nudge.yaml"],"exclude":[]}},"rules":[{"type":"restrict_action_events","parameters":{"allowed_events":["pull_request_target"]}}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/r1/actions/workflows/sweep.yaml":
			_, _ = w.Write([]byte(`{"id":77,"name":"sweep","path":".github/workflows/sweep.yaml","state":"disabled_inactivity"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/repos/org/r1/actions/workflows/77/enable":
			gotEnableWF = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/orgs/org/actions/secrets/AUTOMATION_NUDGE_CLIENT_ID":
			_, _ = w.Write([]byte(`{"name":"AUTOMATION_NUDGE_CLIENT_ID","visibility":"selected"}`))
		case r.Method == http.MethodGet && r.URL.RequestURI() == "/orgs/org/actions/secrets/AUTOMATION_NUDGE_CLIENT_ID/repositories?per_page=100":
			_, _ = w.Write([]byte(`{"total_count":1,"repositories":[{"id":42,"name":"r1"}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/orgs/org/actions/secrets/AUTOMATION_NUDGE_CLIENT_ID/repositories":
			var body struct {
				SelectedRepositoryIDs []int64 `json:"selected_repository_ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotSetRepos = body.SelectedRepositoryIDs
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/r1/branches/main/protection":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Branch not protected"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/r1/branches/missing/protection":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/r1/branches/legacy/protection":
			_, _ = w.Write([]byte(`{"url":"..."}`))
		case r.Method == http.MethodGet && r.URL.RequestURI() == "/orgs/org/rulesets?per_page=100":
			_, _ = w.Write([]byte(`[{"id":500}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/orgs/org/rulesets/500":
			_, _ = w.Write([]byte(`{"id":500,"name":"enforce-DCO","target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["~ALL"],"exclude":[]},"repository_property":{"include":[{"name":"visibility","source":"system","property_values":["public"]}],"exclude":[]}},"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"DCO","integration_id":974774}]}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	c, err := NewClient("tok", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	repo, err := c.GetRepository(ctx, "org", "r1")
	if err != nil || repo.ID != 42 || repo.AllowSquashMerge == nil || !*repo.AllowSquashMerge {
		t.Fatalf("GetRepository got %+v, err=%v", repo, err)
	}
	created, err := c.CreateRepoFromTemplate(ctx, "org", "repo-template", "org", "new-repo", "desc")
	if err != nil || created.ID != 99 {
		t.Fatalf("CreateRepoFromTemplate got %+v, err=%v", created, err)
	}
	repos, err := c.ListPublicOrgRepos(ctx, "org")
	if err != nil || len(repos) != 2 {
		t.Fatalf("ListPublicOrgRepos got %+v, err=%v", repos, err)
	}
	sha, err := c.GetBranchHeadSHA(ctx, "org", "r1", "main")
	if err != nil || len(sha) != 40 {
		t.Fatalf("GetBranchHeadSHA got %q, err=%v", sha, err)
	}
	entries, truncated, err := c.ListTree(ctx, "org", "r1", sha)
	if err != nil || truncated || len(entries) != 1 {
		t.Fatalf("ListTree got %+v truncated=%v err=%v", entries, truncated, err)
	}
	cf, err := c.GetContent(ctx, "org", "r1", sha, "OWNERS")
	if err != nil {
		t.Fatalf("GetContent OWNERS: %v", err)
	}
	raw, err := cf.DecodeBytes()
	if err != nil || string(raw) != "approvers:\n  - alice\n" {
		t.Fatalf("DecodeBytes got %q err=%v", string(raw), err)
	}
	dirEntry, err := c.GetContent(ctx, "org", "r1", sha, "dir")
	if err != nil || dirEntry.Type != "dir" {
		t.Fatalf("GetContent dir got %+v err=%v", dirEntry, err)
	}
	if _, err := dirEntry.DecodeBytes(); err == nil {
		t.Fatal("expected DecodeBytes on dir to fail")
	}
	linkEntry, err := c.GetContent(ctx, "org", "r1", sha, "link")
	if err != nil || linkEntry.Type != "symlink" {
		t.Fatalf("GetContent link got %+v err=%v", linkEntry, err)
	}
	if _, err := linkEntry.DecodeBytes(); err == nil {
		t.Fatal("expected DecodeBytes on symlink to fail")
	}
	if _, err := c.GetContent(ctx, "org", "r1", sha, "missing"); !IsNotFound(err) {
		t.Fatalf("expected IsNotFound for missing file, got %v", err)
	}
	pvr, err := c.GetPrivateVulnerabilityReporting(ctx, "org", "r1")
	if err != nil || pvr {
		t.Fatalf("GetPVR got %v err=%v", pvr, err)
	}
	if err := c.EnablePrivateVulnerabilityReporting(ctx, "org", "r1"); err != nil || !gotEnablePVR {
		t.Fatalf("EnablePVR err=%v called=%v", err, gotEnablePVR)
	}
	policies, err := c.ListActionsPolicies(ctx, "org", "r1")
	if err != nil || len(policies) != 1 || policies[0].Name != "allow-automation-pull-request-target" {
		t.Fatalf("ListActionsPolicies got %+v err=%v", policies, err)
	}
	wf, err := c.GetWorkflow(ctx, "org", "r1", "sweep.yaml")
	if err != nil || wf.State != "disabled_inactivity" {
		t.Fatalf("GetWorkflow got %+v err=%v", wf, err)
	}
	if err := c.EnableWorkflow(ctx, "org", "r1", wf.ID); err != nil || !gotEnableWF {
		t.Fatalf("EnableWorkflow err=%v called=%v", err, gotEnableWF)
	}
	sec, err := c.GetOrgSecret(ctx, "org", "AUTOMATION_NUDGE_CLIENT_ID")
	if err != nil || sec.Visibility != "selected" {
		t.Fatalf("GetOrgSecret got %+v err=%v", sec, err)
	}
	secRepos, err := c.ListOrgSecretRepos(ctx, "org", "AUTOMATION_NUDGE_CLIENT_ID")
	if err != nil || len(secRepos) != 1 || secRepos[0].ID != 42 {
		t.Fatalf("ListOrgSecretRepos got %+v err=%v", secRepos, err)
	}
	if err := c.SetOrgSecretRepos(ctx, "org", "AUTOMATION_NUDGE_CLIENT_ID", []int64{42, 99}); err != nil {
		t.Fatalf("SetOrgSecretRepos: %v", err)
	}
	if len(gotSetRepos) != 2 || gotSetRepos[0] != 42 || gotSetRepos[1] != 99 {
		t.Fatalf("unexpected set repos payload: %v", gotSetRepos)
	}
	hasClassic, err := c.HasClassicBranchProtection(ctx, "org", "r1", "main")
	if err != nil || hasClassic {
		t.Fatalf("HasClassicBranchProtection(main) = %v, %v", hasClassic, err)
	}
	if _, err := c.HasClassicBranchProtection(ctx, "org", "r1", "missing"); err == nil {
		t.Fatal("expected generic 404 Not Found on branch protection to fail closed")
	}
	hasClassic, err = c.HasClassicBranchProtection(ctx, "org", "r1", "legacy")
	if err != nil || !hasClassic {
		t.Fatalf("HasClassicBranchProtection(legacy) = %v, %v", hasClassic, err)
	}
	orgRS, err := c.ListOrgRulesets(ctx, "org")
	if err != nil || len(orgRS) != 1 || orgRS[0].Name != "enforce-DCO" {
		t.Fatalf("ListOrgRulesets got %+v err=%v", orgRS, err)
	}
}

func TestBaselineRulesetsCompare(t *testing.T) {
	pm, err := BaselineProtectMain(true)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate GitHub returning extra server-defaulted pull_request fields.
	liveJSON := `{
		"id": 123,
		"name": "protect-main",
		"target": "branch",
		"enforcement": "active",
		"bypass_actors": [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}],
		"conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
		"rules": [
			{"type": "deletion"},
			{"type": "non_fast_forward"},
			{"type": "pull_request", "parameters": {
				"required_approving_review_count": 0,
				"dismiss_stale_reviews_on_push": true,
				"required_reviewers": [],
				"require_code_owner_review": false,
				"dismissal_restriction": {"enabled": false, "allowed_actors": []},
				"require_last_push_approval": false,
				"required_review_thread_resolution": false,
				"require_extra_approval_for_unattributed_changes": true,
				"allowed_merge_methods": ["squash"]
			}},
			{"type": "merge_queue", "parameters": {
				"merge_method": "SQUASH",
				"max_entries_to_build": 5,
				"min_entries_to_merge": 1,
				"max_entries_to_merge": 5,
				"min_entries_to_merge_wait_minutes": 5,
				"grouping_strategy": "ALLGREEN",
				"check_response_timeout_minutes": 60
			}}
		]
	}`
	var live Ruleset
	if err := json.Unmarshal([]byte(liveJSON), &live); err != nil {
		t.Fatal(err)
	}
	same, err := RulesetsEqual(live, pm)
	if err != nil || !same {
		t.Fatalf("expected live repo-template protect-main to equal BaselineProtectMain, got same=%v err=%v", same, err)
	}

	ro, err := BaselineRequireOwners(true, 6176653)
	if err != nil {
		t.Fatal(err)
	}
	if ro.Name != "require-owners" || len(ro.Rules) != 1 {
		t.Fatalf("unexpected BaselineRequireOwners: %+v", ro)
	}
	if _, err := BaselineRequireOwners(true, 0); err == nil {
		t.Fatal("expected error for zero integrationID")
	}
}
