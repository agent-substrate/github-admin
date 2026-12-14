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

package orgadmin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agent-substrate/github-admin/internal/config"
	"github.com/agent-substrate/github-admin/internal/rulesets"
)

func testOrgConfig() *config.OrgConfig {
	return &config.OrgConfig{
		Owner:               "example-org",
		RunnerRepo:          "automation-runner",
		TemplateRepo:        "repo-template",
		AdminBypass:         true,
		OwnersAppID:         6176653,
		OwnersBotLogin:      "example-owners-bot[bot]",
		MergeBotLogin:       "example-merge-bot[bot]",
		DCOAppID:            974774,
		ReservedRepos:       []string{"automation-runner", "github-admin", "github-automation"},
		CustomRulesetsRepos: []string{"core"},
	}
}

func validNudgeYAML(ownersBot, mergeBot string) string {
	return fmt.Sprintf(`name: automation-nudge
on:
  pull_request_target:
    types: [opened]
  merge_group:
    types: [checks_requested]
permissions: {}
jobs:
  nudge:
    if: github.actor != '%s' && github.actor != '%s'
    uses: agent-substrate/github-automation/.github/workflows/nudge.yaml@v1
`, ownersBot, mergeBot)
}

func validSweepNudgeYAML() string {
	return `name: automation-sweep-nudge
on:
  schedule:
    - cron: '17 7 * * *'
permissions: {}
jobs:
  sweep-nudge:
    uses: agent-substrate/github-automation/.github/workflows/nudge.yaml@v1
`
}

func validReviewTriggerYAML() string {
	return `name: owners-review-trigger
on:
  pull_request_review:
    types: [submitted, dismissed]
permissions: {}
jobs:
  trigger:
    runs-on: ubuntu-latest
    steps:
      - run: "true"
`
}

func validRetestYAML(ownersBot, mergeBot string) string {
	return fmt.Sprintf(`name: retest
on:
  issue_comment:
    types: [created]
jobs:
  retest:
    if: github.actor != '%s' && github.actor != '%s'
    uses: agent-substrate/github-automation/.github/workflows/retest.yaml@v1
`, ownersBot, mergeBot)
}

type mockRepoState struct {
	repo       rulesets.Repository
	pvr        bool
	headSHA    string
	tree       []rulesets.TreeEntry
	truncated  bool
	files      map[string]rulesets.ContentFile
	policies   []rulesets.ActionsPolicy
	rulesets   []rulesets.Ruleset
	workflows  map[string]rulesets.Workflow
	hasClassic bool
}

type mockAPI struct {
	org        string
	repos      map[string]*mockRepoState
	orgRules   []rulesets.OrgRuleset
	secrets    map[string]rulesets.OrgSecret
	secretRepo map[string][]rulesets.Repository

	nextID          int64
	updatedSettings []string
	enabledPVR      []string
	createdPolicies []string
	updatedPolicies []string
	createdRulesets []string
	updatedRulesets []string
	enabledWFs      []string
	setSecretCalls  map[string][]int64
	createdFromTpl  []string
}

func newMockAPI(org *config.OrgConfig) *mockAPI {
	dcoID := org.DCOAppID
	dcoParams, _ := json.Marshal(rulesets.RequiredStatusChecksParameters{
		DoNotEnforceOnCreate: true,
		RequiredStatusChecks: []rulesets.StatusCheck{{Context: "DCO", IntegrationID: &dcoID}},
	})
	m := &mockAPI{
		org:            org.Owner,
		repos:          make(map[string]*mockRepoState),
		secrets:        make(map[string]rulesets.OrgSecret),
		secretRepo:     make(map[string][]rulesets.Repository),
		setSecretCalls: make(map[string][]int64),
		nextID:         1000,
		orgRules: []rulesets.OrgRuleset{{
			ID:          1,
			Name:        "enforce-DCO",
			Target:      "branch",
			Enforcement: "active",
			Conditions: rulesets.OrgRulesetConditions{
				RefName: rulesets.RefNameCondition{Include: []string{"~ALL"}, Exclude: []string{}},
				RepositoryProperty: &rulesets.RepositoryPropertyCondition{
					Include: []rulesets.RepositoryPropertyTarget{{
						Name:           "visibility",
						Source:         "system",
						PropertyValues: []string{"public"},
					}},
					Exclude: []rulesets.RepositoryPropertyTarget{},
				},
			},
			Rules: []rulesets.Rule{{Type: "required_status_checks", Parameters: dcoParams}},
		}},
	}
	m.secrets[NudgeClientIDSecret] = rulesets.OrgSecret{Name: NudgeClientIDSecret, Visibility: "selected"}
	m.secrets[NudgePrivateKeySecret] = rulesets.OrgSecret{Name: NudgePrivateKeySecret, Visibility: "selected"}

	m.repos[org.RunnerRepo] = &mockRepoState{
		repo:    rulesets.Repository{ID: 10, Name: org.RunnerRepo, DefaultBranch: "main"},
		headSHA: strings.Repeat("a", 40),
		files: map[string]rulesets.ContentFile{
			"repos.json": makeFile("repos.json", `{"default":{"branches":"main"},"enrolled":{"repo-a":{}}}`),
		},
		workflows: map[string]rulesets.Workflow{
			"sweep.yaml":     {ID: 1, Name: "sweep", Path: ".github/workflows/sweep.yaml", State: "active"},
			"reconcile.yaml": {ID: 2, Name: "reconcile", Path: ".github/workflows/reconcile.yaml", State: "active"},
		},
	}
	return m
}

func makeFile(p, content string) rulesets.ContentFile {
	return rulesets.ContentFile{
		Type:     "file",
		Encoding: "base64",
		Content:  base64.StdEncoding.EncodeToString([]byte(content)),
		Path:     p,
	}
}

func (m *mockAPI) addHealthyRepo(org *config.OrgConfig, id int64, name string, includePRGate bool) *mockRepoState {
	pm, _ := rulesets.BaselineProtectMain(org.AdminBypass)
	pm.ID = id*10 + 1
	ro, _ := rulesets.BaselineRequireOwners(org.AdminBypass, org.OwnersAppID)
	ro.ID = id*10 + 2
	pol, _ := BaselineActionsPolicy(includePRGate)
	pol.ID = id*10 + 3

	files := map[string]rulesets.ContentFile{
		"OWNERS":                  makeFile("OWNERS", "approvers:\n  - alice\n"),
		nudgeWorkflowPath:         makeFile(nudgeWorkflowPath, validNudgeYAML(org.OwnersBotLogin, org.MergeBotLogin)),
		sweepNudgeWorkflowPath:    makeFile(sweepNudgeWorkflowPath, validSweepNudgeYAML()),
		reviewTriggerWorkflowPath: makeFile(reviewTriggerWorkflowPath, validReviewTriggerYAML()),
		retestWorkflowPath:        makeFile(retestWorkflowPath, validRetestYAML(org.OwnersBotLogin, org.MergeBotLogin)),
	}
	if includePRGate {
		files[prGateWorkflowPath] = makeFile(prGateWorkflowPath, "name: pr-gate\non: pull_request_target\n")
	}

	st := &mockRepoState{
		repo: rulesets.Repository{
			ID:                  id,
			Name:                name,
			DefaultBranch:       "main",
			AllowSquashMerge:    boolPtr(true),
			AllowMergeCommit:    boolPtr(false),
			AllowRebaseMerge:    boolPtr(false),
			DeleteBranchOnMerge: boolPtr(true),
		},
		pvr:      true,
		headSHA:  strings.Repeat("b", 40),
		tree:     []rulesets.TreeEntry{{Path: "OWNERS", Mode: "100644", Type: "blob"}},
		files:    files,
		policies: []rulesets.ActionsPolicy{pol},
		rulesets: []rulesets.Ruleset{pm, ro},
		workflows: map[string]rulesets.Workflow{
			"automation-nudge.yaml":       {ID: id*10 + 4, Name: "automation-nudge", State: "active"},
			"automation-sweep-nudge.yaml": {ID: id*10 + 5, Name: "automation-sweep-nudge", State: "active"},
		},
	}
	m.repos[name] = st
	return st
}

func notFoundErr(path string) error {
	return &rulesets.APIError{Method: http.MethodGet, URL: path, StatusCode: http.StatusNotFound, Body: "Not Found"}
}

func (m *mockAPI) GetRepository(_ context.Context, _, repo string) (*rulesets.Repository, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, notFoundErr(repo)
	}
	r := st.repo
	return &r, nil
}

func (m *mockAPI) UpdateRepositorySettings(_ context.Context, _, repo string, patch rulesets.RepositorySettingsPatch) (*rulesets.Repository, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, notFoundErr(repo)
	}
	if patch.AllowSquashMerge != nil {
		st.repo.AllowSquashMerge = patch.AllowSquashMerge
	}
	if patch.AllowMergeCommit != nil {
		st.repo.AllowMergeCommit = patch.AllowMergeCommit
	}
	if patch.AllowRebaseMerge != nil {
		st.repo.AllowRebaseMerge = patch.AllowRebaseMerge
	}
	if patch.DeleteBranchOnMerge != nil {
		st.repo.DeleteBranchOnMerge = patch.DeleteBranchOnMerge
	}
	m.updatedSettings = append(m.updatedSettings, repo)
	r := st.repo
	return &r, nil
}

func (m *mockAPI) CreateRepoFromTemplate(_ context.Context, _, _, _, targetRepo, _ string) (*rulesets.Repository, error) {
	m.nextID++
	id := m.nextID
	m.createdFromTpl = append(m.createdFromTpl, targetRepo)
	org := testOrgConfig()
	st := &mockRepoState{
		repo: rulesets.Repository{
			ID:                  id,
			Name:                targetRepo,
			DefaultBranch:       "main",
			AllowSquashMerge:    boolPtr(true),
			AllowMergeCommit:    boolPtr(true),
			AllowRebaseMerge:    boolPtr(true),
			DeleteBranchOnMerge: boolPtr(false),
		},
		pvr:     false,
		headSHA: strings.Repeat("c", 40),
		tree:    []rulesets.TreeEntry{{Path: "OWNERS", Mode: "100644", Type: "blob"}},
		files: map[string]rulesets.ContentFile{
			"OWNERS":                  makeFile("OWNERS", "approvers:\n  - alice\n"),
			nudgeWorkflowPath:         makeFile(nudgeWorkflowPath, validNudgeYAML(org.OwnersBotLogin, org.MergeBotLogin)),
			sweepNudgeWorkflowPath:    makeFile(sweepNudgeWorkflowPath, validSweepNudgeYAML()),
			reviewTriggerWorkflowPath: makeFile(reviewTriggerWorkflowPath, validReviewTriggerYAML()),
			retestWorkflowPath:        makeFile(retestWorkflowPath, validRetestYAML(org.OwnersBotLogin, org.MergeBotLogin)),
		},
		workflows: map[string]rulesets.Workflow{
			"automation-nudge.yaml":       {ID: id*10 + 1, State: "active"},
			"automation-sweep-nudge.yaml": {ID: id*10 + 2, State: "active"},
		},
	}
	m.repos[targetRepo] = st
	r := st.repo
	return &r, nil
}

func (m *mockAPI) ListPublicOrgRepos(_ context.Context, _ string) ([]rulesets.Repository, error) {
	out := make([]rulesets.Repository, 0, len(m.repos))
	for _, st := range m.repos {
		if st.repo.Private {
			continue
		}
		// Match live GitHub org repo list behavior: merge settings are nil.
		out = append(out, rulesets.Repository{
			ID:            st.repo.ID,
			Name:          st.repo.Name,
			Private:       st.repo.Private,
			Archived:      st.repo.Archived,
			Disabled:      st.repo.Disabled,
			DefaultBranch: st.repo.DefaultBranch,
		})
	}
	return out, nil
}

func (m *mockAPI) GetBranchHeadSHA(_ context.Context, _, repo, _ string) (string, error) {
	st, ok := m.repos[repo]
	if !ok || st.headSHA == "" {
		return "", notFoundErr(repo)
	}
	return st.headSHA, nil
}

func (m *mockAPI) ListTree(_ context.Context, _, repo, _ string) ([]rulesets.TreeEntry, bool, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, false, notFoundErr(repo)
	}
	return st.tree, st.truncated, nil
}

func (m *mockAPI) GetContent(_ context.Context, _, repo, _, filePath string) (*rulesets.ContentFile, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, notFoundErr(repo + "/" + filePath)
	}
	cf, ok := st.files[filePath]
	if !ok {
		return nil, notFoundErr(repo + "/" + filePath)
	}
	cp := cf
	return &cp, nil
}

func (m *mockAPI) GetPrivateVulnerabilityReporting(_ context.Context, _, repo string) (bool, error) {
	st, ok := m.repos[repo]
	if !ok {
		return false, notFoundErr(repo)
	}
	return st.pvr, nil
}

func (m *mockAPI) EnablePrivateVulnerabilityReporting(_ context.Context, _, repo string) error {
	st, ok := m.repos[repo]
	if !ok {
		return notFoundErr(repo)
	}
	st.pvr = true
	m.enabledPVR = append(m.enabledPVR, repo)
	return nil
}

func (m *mockAPI) ListActionsPolicies(_ context.Context, _, repo string) ([]rulesets.ActionsPolicy, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, notFoundErr(repo)
	}
	return slices.Clone(st.policies), nil
}

func (m *mockAPI) CreateActionsPolicy(_ context.Context, _, repo string, policy rulesets.ActionsPolicy) (*rulesets.ActionsPolicy, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, notFoundErr(repo)
	}
	m.nextID++
	policy.ID = m.nextID
	st.policies = append(st.policies, policy)
	m.createdPolicies = append(m.createdPolicies, repo+":"+policy.Name)
	return &policy, nil
}

func (m *mockAPI) UpdateActionsPolicy(_ context.Context, _, repo string, id int64, policy rulesets.ActionsPolicy) (*rulesets.ActionsPolicy, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, notFoundErr(repo)
	}
	policy.ID = id
	for i := range st.policies {
		if st.policies[i].ID == id {
			st.policies[i] = policy
		}
	}
	m.updatedPolicies = append(m.updatedPolicies, repo+":"+policy.Name)
	return &policy, nil
}

func (m *mockAPI) GetWorkflow(_ context.Context, _, repo, workflowFile string) (*rulesets.Workflow, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, notFoundErr(repo + "/" + workflowFile)
	}
	wf, ok := st.workflows[workflowFile]
	if !ok {
		return nil, notFoundErr(repo + "/" + workflowFile)
	}
	cp := wf
	return &cp, nil
}

func (m *mockAPI) EnableWorkflow(_ context.Context, _, repo string, workflowID int64) error {
	st, ok := m.repos[repo]
	if !ok {
		return notFoundErr(repo)
	}
	for k, wf := range st.workflows {
		if wf.ID == workflowID {
			wf.State = "active"
			st.workflows[k] = wf
			m.enabledWFs = append(m.enabledWFs, repo+":"+k)
		}
	}
	return nil
}

func (m *mockAPI) GetOrgSecret(_ context.Context, _, secretName string) (*rulesets.OrgSecret, error) {
	sec, ok := m.secrets[secretName]
	if !ok {
		return nil, notFoundErr(secretName)
	}
	cp := sec
	return &cp, nil
}

func (m *mockAPI) ListOrgSecretRepos(_ context.Context, _, secretName string) ([]rulesets.Repository, error) {
	return slices.Clone(m.secretRepo[secretName]), nil
}

func (m *mockAPI) SetOrgSecretRepos(_ context.Context, _, secretName string, repoIDs []int64) error {
	m.setSecretCalls[secretName] = slices.Clone(repoIDs)
	var updated []rulesets.Repository
	for _, id := range repoIDs {
		for _, st := range m.repos {
			if st.repo.ID == id {
				updated = append(updated, st.repo)
			}
		}
	}
	m.secretRepo[secretName] = updated
	return nil
}

func (m *mockAPI) HasClassicBranchProtection(_ context.Context, _, repo, _ string) (bool, error) {
	st, ok := m.repos[repo]
	if !ok {
		return false, notFoundErr(repo)
	}
	return st.hasClassic, nil
}

func (m *mockAPI) ListRulesets(_ context.Context, _, repo string) ([]rulesets.Ruleset, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, notFoundErr(repo)
	}
	return slices.Clone(st.rulesets), nil
}

func (m *mockAPI) CreateRuleset(_ context.Context, _, repo string, rs rulesets.Ruleset) (*rulesets.Ruleset, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, notFoundErr(repo)
	}
	m.nextID++
	rs.ID = m.nextID
	st.rulesets = append(st.rulesets, rs)
	m.createdRulesets = append(m.createdRulesets, repo+":"+rs.Name)
	return &rs, nil
}

func (m *mockAPI) UpdateRuleset(_ context.Context, _, repo string, id int64, rs rulesets.Ruleset) (*rulesets.Ruleset, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, notFoundErr(repo)
	}
	rs.ID = id
	for i := range st.rulesets {
		if st.rulesets[i].ID == id {
			st.rulesets[i] = rs
		}
	}
	m.updatedRulesets = append(m.updatedRulesets, repo+":"+rs.Name)
	return &rs, nil
}

func (m *mockAPI) ListOrgRulesets(_ context.Context, _ string) ([]rulesets.OrgRuleset, error) {
	return slices.Clone(m.orgRules), nil
}

func TestParseReposJSON(t *testing.T) {
	org := testOrgConfig()
	cfg, err := ParseReposJSON([]byte(`{"default":{"branches":"main"},"enrolled":{"repo-a":{},"repo-b":{"branches":"main,release-*","auto_merge":true}}}`), org)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !slices.Equal(cfg.EnrolledNames(), []string{"repo-a", "repo-b"}) {
		t.Fatalf("unexpected enrolled names: %v", cfg.EnrolledNames())
	}
	if cfg.Enrolled["repo-a"].Branches != "main" || cfg.Enrolled["repo-a"].MergeMethod != "SQUASH" || cfg.Enrolled["repo-a"].DefaultBranch != "main" {
		t.Fatalf("unexpected repo-a config: %+v", cfg.Enrolled["repo-a"])
	}
	if !cfg.Enrolled["repo-b"].AutoMerge || cfg.Enrolled["repo-b"].Branches != "main,release-*" {
		t.Fatalf("unexpected repo-b config: %+v", cfg.Enrolled["repo-b"])
	}

	invalid := []struct {
		name string
		raw  string
	}{
		{"legacy repos key", `{"default":{"branches":"main"},"repos":{}}`},
		{"legacy exclude key", `{"default":{"branches":"main"},"enrolled":{},"exclude":[]}`},
		{"reserved repo", `{"default":{"branches":"main"},"enrolled":{"github-admin":{}}}`},
		{"runner repo case insensitive", `{"default":{"branches":"main"},"enrolled":{"Automation-Runner":{}}}`},
		{"duplicate repo casing", `{"default":{"branches":"main"},"enrolled":{"Foo":{},"foo":{}}}`},
		{"null field", `{"default":{"branches":"main"},"enrolled":{"a":{"branches":null}}}`},
		{"trailing token", `{"default":{"branches":"main"},"enrolled":{}}{}`},
		{"bad merge method", `{"default":{"branches":"main"},"enrolled":{"a":{"merge_method":"FAST"}}}`},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseReposJSON([]byte(tc.raw), org); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestParseOwnersStrict(t *testing.T) {
	cfg, err := ParseOwners([]byte("approvers:\n  - Alice\n  - bob\nreviewers: [carol]\noptions:\n  no_parent_owners: true\n"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !slices.Equal(cfg.Approvers, []string{"alice", "bob"}) || !slices.Equal(cfg.Reviewers, []string{"carol"}) || !cfg.NoParentOwners {
		t.Fatalf("unexpected parsed owners: %+v", cfg)
	}

	bad := []string{
		"approvers:\n  - null\n",
		"approvers:\n\t- alice\n",
		"approvers:\n  - @alice\n",
		"approvers:\n  - org/team\n",
		"approvers:\n  - alice\nunknown: []\n",
		"approvers: []\noptions:\n  no_parent_owners: true\n",
		"approvers:\n  - alice\n---\napprovers:\n  - bob\n",
	}
	for _, raw := range bad {
		if _, err := ParseOwners([]byte(raw)); err == nil {
			t.Errorf("expected ParseOwners error for %q", raw)
		}
	}
}

func TestAuditCleanAndFixDrift(t *testing.T) {
	org := testOrgConfig()
	m := newMockAPI(org)
	st := m.addHealthyRepo(org, 101, "repo-a", true)
	m.secretRepo[NudgeClientIDSecret] = []rulesets.Repository{st.repo}
	m.secretRepo[NudgePrivateKeySecret] = []rulesets.Repository{st.repo}

	res, err := Audit(context.Background(), m, AuditOptions{Org: org, DryRun: true})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if res.HasDrift() {
		t.Fatalf("expected clean audit, got findings: %+v", res.Findings)
	}

	// Introduce auto-fixable drift across runner, org secrets, settings, PVR, Actions policy, rulesets, and sweep-nudge.
	m.repos[org.RunnerRepo].workflows["sweep.yaml"] = rulesets.Workflow{ID: 1, Name: "sweep", State: "disabled_inactivity"}
	m.secretRepo[NudgeClientIDSecret] = nil
	st.repo.AllowMergeCommit = boolPtr(true)
	st.repo.DeleteBranchOnMerge = boolPtr(false)
	st.pvr = false
	st.policies = nil
	st.rulesets = nil
	st.workflows["automation-sweep-nudge.yaml"] = rulesets.Workflow{ID: 55, State: "disabled_inactivity"}

	// Dry-run --fix must not mutate anything.
	dryRes, err := Audit(context.Background(), m, AuditOptions{Org: org, Fix: true, DryRun: true})
	if err != nil {
		t.Fatalf("Audit dry-run failed: %v", err)
	}
	if !dryRes.HasDrift() || dryRes.AutoFixableDriftCount() < 7 {
		t.Fatalf("expected >=7 auto-fixable drift items, got %d (%+v)", dryRes.AutoFixableDriftCount(), dryRes.Findings)
	}
	if len(m.updatedSettings) != 0 || len(m.enabledPVR) != 0 || len(m.createdPolicies) != 0 || len(m.createdRulesets) != 0 || len(m.enabledWFs) != 0 || len(m.setSecretCalls) != 0 {
		t.Fatal("dry-run must not mutate API state")
	}

	// Apply --fix --dry-run=false repairs all auto-fixable drift.
	fixRes, err := Audit(context.Background(), m, AuditOptions{Org: org, Fix: true, DryRun: false})
	if err != nil {
		t.Fatalf("Audit fix failed: %v", err)
	}
	if fixRes.HasDrift() {
		t.Fatalf("expected zero remaining drift after fix, got: %+v", fixRes.Findings)
	}

	// Re-running audit must now be completely clean.
	recheck, err := Audit(context.Background(), m, AuditOptions{Org: org, DryRun: true})
	if err != nil {
		t.Fatalf("Audit recheck failed: %v", err)
	}
	if recheck.HasDrift() {
		t.Fatalf("expected clean audit after fix, got: %+v", recheck.Findings)
	}
}

func TestAuditDetectsSecurityAndManualDrift(t *testing.T) {
	org := testOrgConfig()
	m := newMockAPI(org)
	st := m.addHealthyRepo(org, 101, "repo-a", false)
	m.secretRepo[NudgeClientIDSecret] = []rulesets.Repository{st.repo}
	m.secretRepo[NudgePrivateKeySecret] = []rulesets.Repository{st.repo}

	// Manually disabled workflow must NOT be auto-re-enabled.
	m.repos[org.RunnerRepo].workflows["reconcile.yaml"] = rulesets.Workflow{ID: 2, State: "disabled_manually"}
	// Wrong org bot slug and on.schedule inside automation-nudge.yaml.
	st.files[nudgeWorkflowPath] = makeFile(nudgeWorkflowPath, "name: automation-nudge\non:\n  schedule:\n    - cron: '0 0 * * *'\n  pull_request_target:\n    types: [opened]\njobs:\n  nudge:\n    if: github.actor != 'other-owners-bot[bot]'\n    uses: agent-substrate/github-automation/.github/workflows/nudge.yaml@v1\n")
	// Root OWNERS_ALIASES and symlink subdir OWNERS.
	st.tree = append(st.tree,
		rulesets.TreeEntry{Path: "OWNERS_ALIASES", Mode: "100644", Type: "blob"},
		rulesets.TreeEntry{Path: "pkg/OWNERS", Mode: "120000", Type: "blob"},
		rulesets.TreeEntry{Path: "vendor/dep/OWNERS", Mode: "120000", Type: "blob"}, // ignored
	)
	// Classic branch protection and stray pull_request_target Actions policy.
	st.hasClassic = true
	strayParams, _ := json.Marshal(rulesets.RestrictActionEventsParameters{AllowedEvents: []string{"pull_request_target"}})
	st.policies = append(st.policies, rulesets.ActionsPolicy{
		ID:          999,
		Name:        "stray-policy",
		Target:      "actions",
		Enforcement: "active",
		Rules:       []rulesets.Rule{{Type: "restrict_action_events", Parameters: strayParams}},
	})
	// Unpinned required status check.
	unpinnedParams, _ := json.Marshal(rulesets.RequiredStatusChecksParameters{
		RequiredStatusChecks: []rulesets.StatusCheck{{Context: "ci", IntegrationID: nil}},
	})
	st.rulesets = append(st.rulesets, rulesets.Ruleset{
		ID:          888,
		Name:        "require-ci",
		Target:      "branch",
		Enforcement: "active",
		Conditions:  rulesets.Conditions{RefName: rulesets.RefNameCondition{Include: []string{"~DEFAULT_BRANCH"}}},
		Rules:       []rulesets.Rule{{Type: "required_status_checks", Parameters: unpinnedParams}},
	})
	// Org secret with visibility "all".
	m.secrets[NudgePrivateKeySecret] = rulesets.OrgSecret{Name: NudgePrivateKeySecret, Visibility: "all"}

	res, err := Audit(context.Background(), m, AuditOptions{Org: org, Fix: true, DryRun: false})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if len(m.enabledWFs) != 0 {
		t.Fatalf("disabled_manually workflow must not be auto-enabled, got: %v", m.enabledWFs)
	}

	wantSubstrings := []string{
		`state is "disabled_manually"`,
		`visibility is "all"`,
		"unexpected active Actions policy",
		"classic branch protection",
		"unpinned required status check",
		"OWNERS_ALIASES",
		"pkg/OWNERS has git mode",
		"must not define on.schedule",
		"missing org owners bot filter",
	}
	var combined strings.Builder
	for _, f := range res.Findings {
		if f.Status == StatusDrift {
			combined.WriteString(f.Check + ": " + f.Message + "\n")
		}
	}
	got := combined.String()
	for _, want := range wantSubstrings {
		if !strings.Contains(got, want) {
			t.Errorf("expected drift message containing %q, got:\n%s", want, got)
		}
	}
	if strings.Contains(got, "vendor/dep/OWNERS") {
		t.Errorf("vendored OWNERS should be ignored, got:\n%s", got)
	}
}

func TestAuditSkipsSecretFixWhenEnrolledRepoMissing(t *testing.T) {
	org := testOrgConfig()
	m := newMockAPI(org)
	// repos.json enrolls "repo-a" which does not exist in m.repos.
	m.secretRepo[NudgeClientIDSecret] = []rulesets.Repository{{ID: 999, Name: "old-repo"}}
	m.secretRepo[NudgePrivateKeySecret] = []rulesets.Repository{{ID: 999, Name: "old-repo"}}

	res, err := Audit(context.Background(), m, AuditOptions{Org: org, Fix: true, DryRun: false})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if !res.HasDrift() {
		t.Fatal("expected drift for missing enrolled repo")
	}
	if len(m.setSecretCalls) != 0 {
		t.Fatalf("expected secret sync to fail closed when enrolled repo is missing, got calls: %+v", m.setSecretCalls)
	}
}

func TestOnboardCreateAndExisting(t *testing.T) {
	org := testOrgConfig()
	m := newMockAPI(org)

	// Reserved repo rejected.
	if _, err := Onboard(context.Background(), m, OnboardOptions{Org: org, Repo: "github-admin", DryRun: true}); err == nil {
		t.Fatal("expected error onboarding reserved repo")
	}

	// Non-existent repo without --create-from-template rejected.
	if _, err := Onboard(context.Background(), m, OnboardOptions{Org: org, Repo: "new-plugin", DryRun: true}); err == nil {
		t.Fatal("expected error for missing repo without --create-from-template")
	}

	// Dry-run create from template does not mutate.
	dryRes, err := Onboard(context.Background(), m, OnboardOptions{
		Org:                org,
		Repo:               "new-plugin",
		CreateFromTemplate: true,
		DryRun:             true,
	})
	if err != nil {
		t.Fatalf("dry-run onboard failed: %v", err)
	}
	if !dryRes.HasDrift() || len(m.createdFromTpl) != 0 {
		t.Fatalf("expected planned drift with zero mutations, got findings=%+v created=%v", dryRes.Findings, m.createdFromTpl)
	}

	// Apply create from template configures everything cleanly.
	applyRes, err := Onboard(context.Background(), m, OnboardOptions{
		Org:                org,
		Repo:               "new-plugin",
		CreateFromTemplate: true,
		Description:        "example plugin",
		DryRun:             false,
		WaitTimeout:        time.Second,
		Sleep:              func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatalf("apply onboard failed: %v", err)
	}
	if applyRes.HasDrift() {
		t.Fatalf("expected zero remaining drift after onboard, got: %+v", applyRes.Findings)
	}
	if len(m.createdFromTpl) != 1 || len(m.updatedSettings) != 1 || len(m.enabledPVR) != 1 || len(m.createdPolicies) != 1 || len(m.createdRulesets) != 2 {
		t.Fatalf("unexpected mutation counts: tpl=%v settings=%v pvr=%v pol=%v rs=%v",
			m.createdFromTpl, m.updatedSettings, m.enabledPVR, m.createdPolicies, m.createdRulesets)
	}

	// Custom rulesets repo ("core") skips baseline ruleset overwrite and checks invariants instead.
	core := m.addHealthyRepo(org, 202, "core", false)
	core.rulesets = nil
	coreRes, err := Onboard(context.Background(), m, OnboardOptions{Org: org, Repo: "core", DryRun: false})
	if err != nil {
		t.Fatalf("onboard custom repo failed: %v", err)
	}
	if !coreRes.HasDrift() {
		t.Fatal("expected custom repo missing required rulesets to report manual drift")
	}
	for _, cr := range m.createdRulesets {
		if strings.HasPrefix(cr, "core:") {
			t.Fatalf("custom_rulesets_repos entry must not have baseline rulesets created, got %v", m.createdRulesets)
		}
	}
}
