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
  workflow_run:
    workflows: [owners-review-trigger]
    types: [completed]
  issue_comment:
    types: [created]
  push:
    branches: [main]
permissions: {}
jobs:
  nudge:
    if: github.actor != '%s' && github.actor != '%s'
    uses: agent-substrate/github-automation/.github/workflows/nudge.yaml@v1
    secrets:
      AUTOMATION_NUDGE_CLIENT_ID: ${{ secrets.AUTOMATION_NUDGE_CLIENT_ID }}
      AUTOMATION_NUDGE_PRIVATE_KEY: ${{ secrets.AUTOMATION_NUDGE_PRIVATE_KEY }}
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
    secrets:
      AUTOMATION_NUDGE_CLIENT_ID: ${{ secrets.AUTOMATION_NUDGE_CLIENT_ID }}
      AUTOMATION_NUDGE_PRIVATE_KEY: ${{ secrets.AUTOMATION_NUDGE_PRIVATE_KEY }}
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
    with:
      automation_ref: v1
`, ownersBot, mergeBot)
}

func validPRGateYAML(ownersBot, mergeBot string) string {
	return fmt.Sprintf(`name: pr-gate
on:
  pull_request_target:
    types: [opened, edited, reopened, labeled]
jobs:
  pr-gate:
    if: github.actor != '%s' && github.actor != '%s'
    uses: agent-substrate/github-automation/.github/workflows/pr-gate.yaml@v1
    with:
      automation_ref: v1
      dry_run: true
`, ownersBot, mergeBot)
}

type mockRepoState struct {
	repo          rulesets.Repository
	pvr           bool
	headSHA       string
	branchHeadSHA map[string]string
	branches      []string
	tree          []rulesets.TreeEntry
	branchTrees   map[string][]rulesets.TreeEntry
	nonRecTree    map[string][]rulesets.TreeEntry
	truncated     bool
	files         map[string]rulesets.ContentFile
	branchFiles   map[string]map[string]rulesets.ContentFile
	policies      []rulesets.ActionsPolicy
	rulesets      []rulesets.Ruleset
	workflows     map[string]rulesets.Workflow
	hasClassic    map[string]bool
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
			BypassActors: []rulesets.BypassActor{
				{ActorID: 29110, ActorType: "Integration", BypassMode: "exempt"},
				{ActorID: 262318, ActorType: "Integration", BypassMode: "exempt"},
			},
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
		repo:    rulesets.Repository{ID: 10, Name: org.RunnerRepo, Owner: rulesets.RepositoryOwner{Login: org.Owner}, DefaultBranch: "main"},
		headSHA: strings.Repeat("a", 40),
		files: map[string]rulesets.ContentFile{
			"repos.json": makeFile("repos.json", `{"default":{"branches":"main"},"enrolled":{"repo-a":{}}}`),
		},
		workflows: map[string]rulesets.Workflow{
			"sweep.yaml":     {ID: 1, Name: "sweep", Path: ".github/workflows/sweep.yaml", State: "active"},
			"reconcile.yaml": {ID: 2, Name: "reconcile", Path: ".github/workflows/reconcile.yaml", State: "active"},
			"verify.yaml":    {ID: 3, Name: "verify", Path: ".github/workflows/verify.yaml", State: "active"},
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

func defaultTree(includePRGate bool) []rulesets.TreeEntry {
	entries := []rulesets.TreeEntry{
		{Path: "OWNERS", Mode: "100644", Type: "blob"},
		{Path: nudgeWorkflowPath, Mode: "100644", Type: "blob"},
		{Path: sweepNudgeWorkflowPath, Mode: "100644", Type: "blob"},
		{Path: reviewTriggerWorkflowPath, Mode: "100644", Type: "blob"},
		{Path: retestWorkflowPath, Mode: "100644", Type: "blob"},
	}
	if includePRGate {
		entries = append(entries, rulesets.TreeEntry{Path: prGateWorkflowPath, Mode: "100644", Type: "blob"})
	}
	return entries
}

func (m *mockAPI) addHealthyRepo(org *config.OrgConfig, id int64, name string, includePRGate bool) *mockRepoState {
	pm, _ := rulesets.BaselineProtectMain(org.AdminBypass)
	pm.ID = id*10 + 1
	ro, _ := rulesets.BaselineRequireOwners(org.AdminBypass, org.OwnersAppID)
	ro.ID = id*10 + 2
	pt := rulesets.BaselineProtectTags(org.AdminBypass)
	pt.ID = id*10 + 8
	pol, _ := BaselineActionsPolicy(includePRGate)
	pol.ID = id*10 + 3
	pol.SourceType = "Repository"

	files := map[string]rulesets.ContentFile{
		"OWNERS":                  makeFile("OWNERS", "approvers:\n  - alice\n"),
		nudgeWorkflowPath:         makeFile(nudgeWorkflowPath, validNudgeYAML(org.OwnersBotLogin, org.MergeBotLogin)),
		sweepNudgeWorkflowPath:    makeFile(sweepNudgeWorkflowPath, validSweepNudgeYAML()),
		reviewTriggerWorkflowPath: makeFile(reviewTriggerWorkflowPath, validReviewTriggerYAML()),
		retestWorkflowPath:        makeFile(retestWorkflowPath, validRetestYAML(org.OwnersBotLogin, org.MergeBotLogin)),
	}
	workflows := map[string]rulesets.Workflow{
		"automation-nudge.yaml":       {ID: id*10 + 4, Name: "automation-nudge", State: "active"},
		"automation-sweep-nudge.yaml": {ID: id*10 + 5, Name: "automation-sweep-nudge", State: "active"},
		"owners-review-trigger.yaml":  {ID: id*10 + 6, Name: "owners-review-trigger", State: "active"},
		"retest.yaml":                 {ID: id*10 + 7, Name: "retest", State: "active"},
	}
	if includePRGate {
		files[prGateWorkflowPath] = makeFile(prGateWorkflowPath, validPRGateYAML(org.OwnersBotLogin, org.MergeBotLogin))
		workflows["pr-gate.yaml"] = rulesets.Workflow{ID: id*10 + 9, Name: "pr-gate", State: "active"}
	}

	st := &mockRepoState{
		repo: rulesets.Repository{
			ID:                  id,
			Name:                name,
			Owner:               rulesets.RepositoryOwner{Login: org.Owner},
			DefaultBranch:       "main",
			AllowSquashMerge:    boolPtr(true),
			AllowMergeCommit:    boolPtr(false),
			AllowRebaseMerge:    boolPtr(false),
			DeleteBranchOnMerge: boolPtr(true),
		},
		pvr:       true,
		headSHA:   strings.Repeat("b", 40),
		tree:      defaultTree(includePRGate),
		files:     files,
		policies:  []rulesets.ActionsPolicy{pol},
		rulesets:  []rulesets.Ruleset{pm, ro, pt},
		workflows: workflows,
	}
	m.repos[name] = st
	return st
}

func notFoundErr(p string) error {
	return &rulesets.APIError{Method: http.MethodGet, URL: p, StatusCode: http.StatusNotFound, Body: "Not Found"}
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

func (m *mockAPI) CreateRepoFromTemplate(_ context.Context, _, _, targetOwner, targetRepo, _ string) (*rulesets.Repository, error) {
	m.nextID++
	id := m.nextID
	m.createdFromTpl = append(m.createdFromTpl, targetRepo)
	org := testOrgConfig()
	st := &mockRepoState{
		repo: rulesets.Repository{
			ID:                  id,
			Name:                targetRepo,
			Owner:               rulesets.RepositoryOwner{Login: targetOwner},
			DefaultBranch:       "main",
			AllowSquashMerge:    boolPtr(true),
			AllowMergeCommit:    boolPtr(true),
			AllowRebaseMerge:    boolPtr(true),
			DeleteBranchOnMerge: boolPtr(false),
		},
		pvr:     false,
		headSHA: strings.Repeat("c", 40),
		tree:    defaultTree(false),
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
			"owners-review-trigger.yaml":  {ID: id*10 + 3, State: "active"},
			"retest.yaml":                 {ID: id*10 + 4, State: "active"},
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
			Owner:         st.repo.Owner,
			Private:       st.repo.Private,
			Archived:      st.repo.Archived,
			Disabled:      st.repo.Disabled,
			DefaultBranch: st.repo.DefaultBranch,
		})
	}
	return out, nil
}

func (m *mockAPI) GetBranchHeadSHA(_ context.Context, _, repo, branch string) (string, error) {
	st, ok := m.repos[repo]
	if !ok {
		return "", notFoundErr(repo)
	}
	if sha, exists := st.branchHeadSHA[branch]; exists && sha != "" {
		return sha, nil
	}
	if st.headSHA == "" {
		return "", notFoundErr(repo)
	}
	return st.headSHA, nil
}

func (m *mockAPI) ListBranches(_ context.Context, _, repo string) ([]string, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, notFoundErr(repo)
	}
	if len(st.branches) > 0 {
		return slices.Clone(st.branches), nil
	}
	if st.repo.DefaultBranch != "" {
		return []string{st.repo.DefaultBranch}, nil
	}
	return nil, nil
}

func (m *mockAPI) ListTree(_ context.Context, _, repo, ref string) ([]rulesets.TreeEntry, bool, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, false, notFoundErr(repo)
	}
	if entries, exists := st.branchTrees[ref]; exists {
		return entries, st.truncated, nil
	}
	return st.tree, st.truncated, nil
}

func (m *mockAPI) ListTreeNonRecursive(_ context.Context, _, repo, treeSHA string) ([]rulesets.TreeEntry, bool, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, false, notFoundErr(repo)
	}
	if entries, exists := st.nonRecTree[treeSHA]; exists {
		return entries, false, nil
	}
	return nil, false, notFoundErr(repo + ":" + treeSHA)
}

func (m *mockAPI) GetContent(_ context.Context, _, repo, ref, filePath string) (*rulesets.ContentFile, error) {
	st, ok := m.repos[repo]
	if !ok {
		return nil, notFoundErr(repo + "/" + filePath)
	}
	if bf, exists := st.branchFiles[ref]; exists {
		cf, ok := bf[filePath]
		if !ok {
			return nil, notFoundErr(repo + "@" + ref + "/" + filePath)
		}
		cp := cf
		return &cp, nil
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
	policy.SourceType = "Repository"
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
	policy.SourceType = "Repository"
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

func (m *mockAPI) HasClassicBranchProtection(_ context.Context, _, repo, branch string) (bool, error) {
	st, ok := m.repos[repo]
	if !ok {
		return false, notFoundErr(repo)
	}
	return st.hasClassic[branch], nil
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
	cfg, err := ParseReposJSON([]byte(`{"default":{"branches":"main"},"enrolled":{"repo-a":{},"repo-b":{"branches":"main,release-*,!release-0.*","auto_merge":true,"enqueue":false}}}`), org)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !slices.Equal(cfg.EnrolledNames(), []string{"repo-a", "repo-b"}) {
		t.Fatalf("unexpected enrolled names: %v", cfg.EnrolledNames())
	}
	if cfg.Enrolled["repo-a"].Branches != "main" || cfg.Enrolled["repo-a"].MergeMethod != "SQUASH" || cfg.Enrolled["repo-a"].DefaultBranch != "main" || !cfg.Enrolled["repo-a"].Enqueue {
		t.Fatalf("unexpected repo-a config: %+v", cfg.Enrolled["repo-a"])
	}
	if cfg.Enrolled["repo-b"].Enqueue {
		t.Fatalf("expected repo-b enqueue=false, got %+v", cfg.Enrolled["repo-b"])
	}

	defFalse, err := ParseReposJSON([]byte(`{"default":{"branches":"main","enqueue":false},"enrolled":{"repo-a":{},"repo-b":{"enqueue":true}}}`), org)
	if err != nil {
		t.Fatalf("unexpected error parsing default enqueue=false: %v", err)
	}
	if defFalse.Enrolled["repo-a"].Enqueue || !defFalse.Enrolled["repo-b"].Enqueue {
		t.Fatalf("unexpected enqueue inheritance: a=%v b=%v", defFalse.Enrolled["repo-a"].Enqueue, defFalse.Enrolled["repo-b"].Enqueue)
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
		{"null enqueue", `{"default":{"branches":"main"},"enrolled":{"a":{"enqueue":null}}}`},
		{"non-bool enqueue", `{"default":{"branches":"main"},"enrolled":{"a":{"enqueue":"false"}}}`},
		{"trailing token", `{"default":{"branches":"main"},"enrolled":{}}{}`},
		{"bad merge method", `{"default":{"branches":"main"},"enrolled":{"a":{"merge_method":"FAST"}}}`},
		{"exclude only branches", `{"default":{"branches":"!release-1.0"},"enrolled":{}}`},
		{"bare bang", `{"default":{"branches":"main,!"},"enrolled":{}}`},
		{"double bang", `{"default":{"branches":"main,!!release-1.0"},"enrolled":{}}`},
		{"whitespace in pattern", `{"default":{"branches":"main,release 1"},"enrolled":{}}`},
		{"unicode line sep", "{\"default\":{\"branches\":\"main\u2028foo\"},\"enrolled\":{}}"},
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
	cfg, err := ParseOwners([]byte("approvers:\n  - Alice\n  - bob\nreviewers: [carol]\nemeritus_approvers:\n  - OldLead\nemeritus_reviewers: [FormerRev]\noptions:\n  no_parent_owners: true\n"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !slices.Equal(cfg.Approvers, []string{"alice", "bob"}) || !slices.Equal(cfg.Reviewers, []string{"carol"}) ||
		!slices.Equal(cfg.EmeritusApprovers, []string{"oldlead"}) || !slices.Equal(cfg.EmeritusReviewers, []string{"formerrev"}) || !cfg.NoParentOwners {
		t.Fatalf("unexpected parsed owners: %+v", cfg)
	}

	bad := []string{
		"approvers:\n  - null\n",
		"approvers:\n\t- alice\n",
		"approvers:\n  - @alice\n",
		"approvers:\n  - org/team\n",
		"approvers:\n  - alice\nunknown: []\n",
		"approvers: []\noptions:\n  no_parent_owners: true\n",
		"emeritus_approvers:\n  - old\noptions:\n  no_parent_owners: true\n",
		"emeritus_approvers:\n  - @bad\n",
		"emeritus_reviewers:\n  - a\nemeritus_reviewers:\n  - b\n",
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

	// Existing repos with extra merge methods enabled or delete_branch_on_merge=false must remain clean
	// as long as the configured merge method (SQUASH) is enabled.
	st.repo.AllowMergeCommit = boolPtr(true)
	st.repo.AllowRebaseMerge = boolPtr(true)
	st.repo.DeleteBranchOnMerge = boolPtr(false)
	res, err := Audit(context.Background(), m, AuditOptions{Org: org, DryRun: true})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if res.HasDrift() {
		t.Fatalf("expected clean audit (allowing extra merge modes on existing repo), got findings: %+v", res.Findings)
	}

	// Introduce auto-fixable drift: missing squash merge, missing protect-main/protect-tags, and unpinned require-owners.
	m.repos[org.RunnerRepo].workflows["sweep.yaml"] = rulesets.Workflow{ID: 1, Name: "sweep", State: "disabled_inactivity"}
	m.secretRepo[NudgeClientIDSecret] = nil
	st.repo.AllowSquashMerge = boolPtr(false)
	st.pvr = false
	st.policies = nil
	unpinnedParams, _ := json.Marshal(rulesets.RequiredStatusChecksParameters{
		DoNotEnforceOnCreate: true,
		RequiredStatusChecks: []rulesets.StatusCheck{{Context: "owners", IntegrationID: nil}},
	})
	st.rulesets = []rulesets.Ruleset{{
		ID:           500,
		Name:         "require-owners",
		Target:       "branch",
		Enforcement:  "active",
		BypassActors: []rulesets.BypassActor{{ActorID: 5, ActorType: "RepositoryRole", BypassMode: "always"}},
		Conditions:   rulesets.Conditions{RefName: rulesets.RefNameCondition{Include: []string{"~DEFAULT_BRANCH"}, Exclude: []string{}}},
		Rules:        []rulesets.Rule{{Type: "required_status_checks", Parameters: unpinnedParams}},
	}}
	st.workflows["automation-sweep-nudge.yaml"] = rulesets.Workflow{ID: 55, State: "disabled_inactivity"}

	// Dry-run --fix must not mutate anything.
	dryRes, err := Audit(context.Background(), m, AuditOptions{Org: org, Fix: true, DryRun: true})
	if err != nil {
		t.Fatalf("Audit dry-run failed: %v", err)
	}
	if !dryRes.HasDrift() || dryRes.AutoFixableDriftCount() < 8 {
		t.Fatalf("expected >=8 auto-fixable drift items, got %d (%+v)", dryRes.AutoFixableDriftCount(), dryRes.Findings)
	}
	if len(m.updatedSettings) != 0 || len(m.enabledPVR) != 0 || len(m.createdPolicies) != 0 || len(m.createdRulesets) != 0 || len(m.updatedRulesets) != 0 || len(m.enabledWFs) != 0 || len(m.setSecretCalls) != 0 {
		t.Fatal("dry-run must not mutate API state")
	}

	// Apply --fix --dry-run=false repairs all auto-fixable drift, with zero stale unpinned-check drift.
	fixRes, err := Audit(context.Background(), m, AuditOptions{Org: org, Fix: true, DryRun: false})
	if err != nil {
		t.Fatalf("Audit fix failed: %v", err)
	}
	if fixRes.HasDrift() {
		t.Fatalf("expected zero remaining drift after fix (including post-fix check-pin scan), got: %+v", fixRes.Findings)
	}
	// Existing repo settings fix must only enable allow_squash_merge without disabling rebase/merge or toggling delete_branch_on_merge.
	if !*st.repo.AllowSquashMerge || !*st.repo.AllowRebaseMerge || !*st.repo.AllowMergeCommit || *st.repo.DeleteBranchOnMerge {
		t.Fatalf("unexpected existing-repo settings after fix: squash=%v merge=%v rebase=%v delete=%v",
			*st.repo.AllowSquashMerge, *st.repo.AllowMergeCommit, *st.repo.AllowRebaseMerge, *st.repo.DeleteBranchOnMerge)
	}

	// Audit --fix must also recreate a deleted require-owners ruleset on an already-enrolled repo.
	st.rulesets = slices.DeleteFunc(st.rulesets, func(rs rulesets.Ruleset) bool { return rs.Name == "require-owners" })
	recreateRes, err := Audit(context.Background(), m, AuditOptions{Org: org, Fix: true, DryRun: false})
	if err != nil {
		t.Fatalf("Audit recreate require-owners failed: %v", err)
	}
	if recreateRes.HasDrift() || !slices.Contains(m.createdRulesets, "repo-a:require-owners") {
		t.Fatalf("expected audit --fix to recreate require-owners, findings=%+v created=%v", recreateRes.Findings, m.createdRulesets)
	}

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
	st := m.addHealthyRepo(org, 101, "repo-a", true)
	m.secretRepo[NudgeClientIDSecret] = []rulesets.Repository{st.repo}
	m.secretRepo[NudgePrivateKeySecret] = []rulesets.Repository{st.repo}

	// Invalid pr-gate.yaml must NOT be added to allow-automation-pull-request-target.
	st.files[prGateWorkflowPath] = makeFile(prGateWorkflowPath, "name: pr-gate\non: pull_request_target\njobs:\n  evil:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo pwn\n")
	st.policies = nil

	// Inherited org policy named allow-automation-pull-request-target must not collide with repo-owned policy lookup,
	// and unreadable policy params must fail closed.
	st.policies = []rulesets.ActionsPolicy{
		{
			ID:          701,
			Name:        ActionsPolicyName,
			Target:      "actions",
			SourceType:  "Organization",
			Enforcement: "active",
			Rules:       []rulesets.Rule{{Type: "restrict_action_events", Parameters: json.RawMessage(`{"allowed_events":["pull_request_target"]}`)}},
		},
		{
			ID:          702,
			Name:        "corrupt-policy",
			Target:      "actions",
			SourceType:  "Repository",
			Enforcement: "active",
			Rules:       []rulesets.Rule{{Type: "restrict_action_events", Parameters: json.RawMessage(`"not-an-object"`)}},
		},
	}

	// Manually disabled workflow must NOT be auto-re-enabled.
	m.repos[org.RunnerRepo].workflows["reconcile.yaml"] = rulesets.Workflow{ID: 2, State: "disabled_manually"}

	// automation-nudge.yaml with on.schedule, @main ref, secrets: inherit, and inverted == bot check.
	st.files[nudgeWorkflowPath] = makeFile(nudgeWorkflowPath, "name: automation-nudge\non:\n  schedule:\n    - cron: '0 0 * * *'\n  pull_request_target:\n    types: [opened]\npermissions:\n  contents: write\njobs:\n  nudge:\n    if: github.actor == 'example-owners-bot[bot]'\n    uses: agent-substrate/github-automation/.github/workflows/nudge.yaml@main\n    secrets: inherit\n")

	// Root OWNERS_ALIASES and symlink subdir OWNERS; bad-mode root OWNERS should NOT emit "missing".
	st.tree = append(st.tree,
		rulesets.TreeEntry{Path: "OWNERS_ALIASES", Mode: "100644", Type: "blob"},
		rulesets.TreeEntry{Path: "pkg/OWNERS", Mode: "120000", Type: "blob"},
		rulesets.TreeEntry{Path: "vendor/dep/OWNERS", Mode: "120000", Type: "blob"},
	)
	st.tree[0].Mode = "100755"

	// Classic branch protection and extra non-baseline rule on protect-main (must refuse overwrite).
	st.hasClassic = map[string]bool{"main": true}
	st.workflows["retest.yaml"] = rulesets.Workflow{ID: 777, Name: "retest", State: "disabled_manually"}
	st.rulesets[0].Rules = append(st.rulesets[0].Rules, rulesets.Rule{
		Type:       "required_status_checks",
		Parameters: json.RawMessage(`{"required_status_checks":[{"context":"ci"}]}`),
	})

	// Org secret with visibility "all".
	m.secrets[NudgePrivateKeySecret] = rulesets.OrgSecret{Name: NudgePrivateKeySecret, Visibility: "all"}

	// Org enforce-DCO narrowed by extra property must fail checkOrgEnforceDCO.
	m.orgRules[0].Conditions.RepositoryProperty.Include = append(m.orgRules[0].Conditions.RepositoryProperty.Include,
		rulesets.RepositoryPropertyTarget{Name: "team", Source: "custom", PropertyValues: []string{"only-one"}},
	)

	res, err := Audit(context.Background(), m, AuditOptions{Org: org, Fix: true, DryRun: false})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if len(m.enabledWFs) != 0 {
		t.Fatalf("disabled_manually workflow must not be auto-enabled, got: %v", m.enabledWFs)
	}
	// Invalid automation-nudge.yaml must block creating allow-automation-pull-request-target completely.
	if len(m.createdPolicies) != 0 || len(m.updatedPolicies) != 0 {
		t.Fatalf("invalid automation-nudge.yaml must prevent creating/updating Actions policy, got created=%v updated=%v", m.createdPolicies, m.updatedPolicies)
	}
	// protect-main with extra rule must NOT have been overwritten.
	if slices.Contains(m.updatedRulesets, "repo-a:protect-main") {
		t.Fatal("protect-main with extra rules must refuse automatic overwrite")
	}

	var combined strings.Builder
	for _, f := range res.Findings {
		if f.Status == StatusDrift {
			combined.WriteString(f.Check + ": " + f.Message + "\n")
		}
	}
	got := combined.String()
	wantSubstrings := []string{
		`state is "disabled_manually"`,
		`workflow-state:retest.yaml: state is "disabled_manually"`,
		`visibility is "all"`,
		"pr-gate.yaml failed validation",
		"refusing to enable allow-automation-pull-request-target",
		"unexpected active Actions policy",
		"unreadable rules",
		"classic branch protection",
		"refusing automatic overwrite",
		"unpinned required status check",
		"OWNERS_ALIASES",
		"OWNERS has git mode \"100755\"",
		"pkg/OWNERS has git mode",
		"must not define on.schedule",
		"top-level permissions must be {}",
		"no active org ruleset pins DCO",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(got, want) {
			t.Errorf("expected drift message containing %q, got:\n%s", want, got)
		}
	}
	if strings.Contains(got, "root OWNERS file is missing") {
		t.Errorf("bad-mode root OWNERS should not also emit missing error, got:\n%s", got)
	}
	if strings.Contains(got, "vendor/dep/OWNERS") {
		t.Errorf("vendored OWNERS should be ignored, got:\n%s", got)
	}
}

func TestAuditNonBaselineReposJSONRefusesBaselineRulesetOverwrite(t *testing.T) {
	org := testOrgConfig()
	m := newMockAPI(org)
	m.repos[org.RunnerRepo].files["repos.json"] = makeFile("repos.json", `{"default":{"branches":"main"},"enrolled":{"repo-a":{"branches":"main,release-*"}}}`)
	st := m.addHealthyRepo(org, 101, "repo-a", false)
	st.rulesets = nil
	m.secretRepo[NudgeClientIDSecret] = []rulesets.Repository{st.repo}
	m.secretRepo[NudgePrivateKeySecret] = []rulesets.Repository{st.repo}

	res, err := Audit(context.Background(), m, AuditOptions{Org: org, Fix: true, DryRun: false})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if len(m.createdRulesets) != 0 {
		t.Fatalf("non-baseline repo outside custom_rulesets_repos must not have baseline rulesets written, got %v", m.createdRulesets)
	}
	if !res.HasDrift() {
		t.Fatal("expected manual drift directing custom_rulesets_repos enrollment")
	}
}

func TestAuditTruncatedTreeAndTransferredRepoAndNilSettings(t *testing.T) {
	org := testOrgConfig()
	m := newMockAPI(org)
	st := m.addHealthyRepo(org, 101, "repo-a", false)
	m.secretRepo[NudgeClientIDSecret] = []rulesets.Repository{st.repo}
	m.secretRepo[NudgePrivateKeySecret] = []rulesets.Repository{st.repo}

	// Truncated tree checks non-recursive root + .github/workflows and emits drift for unscanned subdirs.
	st.truncated = true
	st.nonRecTree = map[string][]rulesets.TreeEntry{
		st.headSHA: {
			{Path: "OWNERS", Mode: "100644", Type: "blob"},
			{Path: ".github", Mode: "040000", Type: "tree", SHA: "ghdir"},
		},
		"ghdir": {
			{Path: "workflows", Mode: "040000", Type: "tree", SHA: "wfdir"},
		},
		"wfdir": {
			{Path: "automation-nudge.yaml", Mode: "120000", Type: "blob"}, // symlink!
			{Path: "automation-sweep-nudge.yaml", Mode: "100644", Type: "blob"},
			{Path: "owners-review-trigger.yaml", Mode: "100644", Type: "blob"},
			{Path: "retest.yaml", Mode: "100644", Type: "blob"},
		},
	}
	res, err := Audit(context.Background(), m, AuditOptions{Org: org, DryRun: true})
	if err != nil {
		t.Fatalf("Audit on truncated tree failed: %v", err)
	}
	var driftText strings.Builder
	for _, f := range res.Findings {
		if f.Status == StatusDrift {
			driftText.WriteString(f.Message + "\n")
		}
	}
	if !strings.Contains(driftText.String(), "git tree truncated") || !strings.Contains(driftText.String(), "mode=\"120000\"") {
		t.Fatalf("expected truncated tree + workflow symlink drift, got:\n%s", driftText.String())
	}

	// Transferred-repo redirect (owner mismatch) fails closed.
	st.repo.Owner.Login = "other-org"
	if _, err := Audit(context.Background(), m, AuditOptions{Org: org, DryRun: true}); err == nil || !strings.Contains(err.Error(), "transferred-repo") {
		t.Fatalf("expected transferred-repo error, got %v", err)
	}
	st.repo.Owner.Login = org.Owner

	// Nil merge settings fail closed.
	st.repo.AllowMergeCommit = nil
	if _, err := Audit(context.Background(), m, AuditOptions{Org: org, DryRun: true}); err == nil || !strings.Contains(err.Error(), "omitted merge settings") {
		t.Fatalf("expected omitted merge settings error, got %v", err)
	}
}

func TestRulesetGlobExcludeAndPullRequestInvariant(t *testing.T) {
	pm, _ := rulesets.BaselineProtectMain(true)
	for _, exc := range []string{"refs/heads/m*", "refs/heads/**", "refs/heads/{main,x}", "refs/heads/[!x]ain", `refs/heads/m\ain`} {
		pm.Conditions.RefName.Exclude = []string{exc}
		if rulesetCoversDefaultBranch(pm, "main") {
			t.Fatalf("expected exclude %q to fail closed and exclude main", exc)
		}
	}

	// Custom repo without pull_request rule must report drift.
	ro, _ := rulesets.BaselineRequireOwners(true, 6176653)
	pmNoPR, _ := rulesets.BaselineProtectMain(true)
	pmNoPR.Rules = slices.DeleteFunc(pmNoPR.Rules, func(r rulesets.Rule) bool { return r.Type == "pull_request" })
	findings := checkCustomRepoRulesetInvariants("org/core", []rulesets.Ruleset{pmNoPR, ro}, "main", "main", 6176653, true)
	if len(findings) != 1 || findings[0].Status != StatusDrift || !strings.Contains(findings[0].Message, "missing pull_request rule") {
		t.Fatalf("expected missing pull_request rule drift, got %+v", findings)
	}

	// Custom repo merge_queue with MERGE instead of SQUASH must report drift.
	pmMergeMQ, _ := rulesets.BaselineProtectMain(true)
	badMQParams, _ := json.Marshal(config.MergeQueueParameters{MergeMethod: "MERGE"})
	for i := range pmMergeMQ.Rules {
		if pmMergeMQ.Rules[i].Type == "merge_queue" {
			pmMergeMQ.Rules[i].Parameters = badMQParams
		}
	}
	mqFindings := checkCustomRepoRulesetInvariants("org/core", []rulesets.Ruleset{pmMergeMQ, ro}, "main", "main", 6176653, true)
	if len(mqFindings) != 1 || mqFindings[0].Status != StatusDrift || !strings.Contains(mqFindings[0].Message, `merge_queue merge_method on "main" must be "SQUASH"`) {
		t.Fatalf("expected SQUASH merge_queue invariant drift, got %+v", mqFindings)
	}

	// Custom repo invariant ruleset with unexpected bypass actor must report drift,
	// while a non-invariant ruleset (creation-only) with a custom bypass actor is ignored.
	roBadBypass := ro
	roBadBypass.BypassActors = append(slices.Clone(ro.BypassActors), rulesets.BypassActor{ActorID: 4, ActorType: "RepositoryRole", BypassMode: "always"})
	pmClean, _ := rulesets.BaselineProtectMain(true)
	creationOnly := rulesets.Ruleset{
		Name:         "block-release-branch-creation",
		Target:       "branch",
		Enforcement:  "active",
		BypassActors: []rulesets.BypassActor{{ActorID: 123, ActorType: "Team", BypassMode: "always"}},
		Conditions:   rulesets.Conditions{RefName: rulesets.RefNameCondition{Include: []string{"~DEFAULT_BRANCH"}}},
		Rules:        []rulesets.Rule{{Type: "creation"}},
	}
	bypassFindings := checkCustomRepoRulesetInvariants("org/core", []rulesets.Ruleset{pmClean, roBadBypass, creationOnly}, "main", "main", 6176653, true)
	if len(bypassFindings) != 1 || bypassFindings[0].Status != StatusDrift || !strings.Contains(bypassFindings[0].Message, "unexpected bypass_actors") {
		t.Fatalf("expected unexpected bypass_actors drift, got %+v", bypassFindings)
	}
	cleanFindings := checkCustomRepoRulesetInvariants("org/core", []rulesets.Ruleset{pmClean, ro, creationOnly}, "main", "main", 6176653, true)
	if len(cleanFindings) != 1 || cleanFindings[0].Status != StatusOK {
		t.Fatalf("expected clean custom rulesets with non-invariant creation ruleset, got %+v", cleanFindings)
	}

	// Extra required_status_checks context, stricter params, and wider ref_name include must refuse automatic overwrite.
	roExtra := ro
	roExtra.Conditions.RefName.Include = []string{"~DEFAULT_BRANCH", "refs/heads/release-*"}
	id := int64(6176653)
	extraParams, _ := json.Marshal(rulesets.RequiredStatusChecksParameters{
		StrictRequiredStatusChecksPolicy: true,
		DoNotEnforceOnCreate:             false,
		RequiredStatusChecks: []rulesets.StatusCheck{
			{Context: "owners", IntegrationID: &id},
			{Context: "run-tests", IntegrationID: &id},
		},
	})
	roExtra.Rules = []rulesets.Rule{{Type: "required_status_checks", Parameters: extraParams}}
	reason := extraRulesetConfigReason(roExtra, ro)
	for _, want := range []string{"run-tests", "refs/heads/release-*", "strict_required_status_checks_policy=true", "do_not_enforce_on_create=false"} {
		if !strings.Contains(reason, want) {
			t.Fatalf("expected %q in extraRulesetConfigReason, got %q", want, reason)
		}
	}

	// Custom merge_queue parameters or extra allowed_merge_methods on protect-main must refuse automatic overwrite.
	pmCustomMQ, _ := rulesets.BaselineProtectMain(true)
	customMQ, _ := json.Marshal(config.MergeQueueParameters{
		CheckResponseTimeoutMinutes: 120,
		GroupingStrategy:            "ALLGREEN",
		MaxEntriesToBuild:           10,
		MaxEntriesToMerge:           5,
		MergeMethod:                 "SQUASH",
		MinEntriesToMerge:           1,
		MinEntriesToMergeWaitMins:   5,
	})
	for i := range pmCustomMQ.Rules {
		if pmCustomMQ.Rules[i].Type == "merge_queue" {
			pmCustomMQ.Rules[i].Parameters = customMQ
		}
		if pmCustomMQ.Rules[i].Type == "pull_request" {
			var prP rulesets.PullRequestParameters
			_ = json.Unmarshal(pmCustomMQ.Rules[i].Parameters, &prP)
			prP.AllowedMergeMethods = []string{"squash", "rebase"}
			pmCustomMQ.Rules[i].Parameters, _ = json.Marshal(prP)
		}
	}
	pmReason := extraRulesetConfigReason(pmCustomMQ, pmClean)
	if !strings.Contains(pmReason, "custom merge_queue parameters") || !strings.Contains(pmReason, "allowed_merge_methods+=rebase") {
		t.Fatalf("expected custom merge_queue and allowed_merge_methods reason, got %q", pmReason)
	}

	// Target mismatch (e.g. branch ruleset named protect-tags) and stricter empty bypass_actors must refuse overwrite.
	pt := rulesets.BaselineProtectTags(true)
	ptWrongTarget := pt
	ptWrongTarget.Target = "branch"
	if got := extraRulesetConfigReason(ptWrongTarget, pt); !strings.Contains(got, `target="branch"`) {
		t.Fatalf("expected target mismatch reason, got %q", got)
	}
	ptNoBypass := pt
	ptNoBypass.BypassActors = nil
	if got := extraRulesetConfigReason(ptNoBypass, pt); !strings.Contains(got, "fewer bypass_actors") {
		t.Fatalf("expected fewer bypass_actors reason, got %q", got)
	}

	// Multiple active merge_queue rulesets on one branch: a valid SQUASH ruleset must not mask a non-SQUASH one.
	bothMQFindings := checkCustomRepoRulesetInvariants("org/core", []rulesets.Ruleset{pmClean, pmMergeMQ, ro}, "main", "main", 6176653, true)
	if len(bothMQFindings) != 1 || bothMQFindings[0].Status != StatusDrift || !strings.Contains(bothMQFindings[0].Message, `merge_queue merge_method on "main" must be "SQUASH"`) {
		t.Fatalf("expected mixed SQUASH/MERGE merge_queue rulesets to report drift, got %+v", bothMQFindings)
	}

	// on.push.branches edge cases: branches-ignore, tags-only, single-branch wrong filter, and sequence on:.
	orgPush := testOrgConfig()
	baseNudgeBody := fmt.Sprintf(`permissions: {}
jobs:
  nudge:
    if: github.actor != '%s' && github.actor != '%s'
    uses: agent-substrate/github-automation/.github/workflows/nudge.yaml@v1
    secrets:
      AUTOMATION_NUDGE_CLIENT_ID: ${{ secrets.AUTOMATION_NUDGE_CLIENT_ID }}
      AUTOMATION_NUDGE_PRIVATE_KEY: ${{ secrets.AUTOMATION_NUDGE_PRIVATE_KEY }}
`, orgPush.OwnersBotLogin, orgPush.MergeBotLogin)
	if errs := validateAutomationNudgeWorkflow([]byte("name: automation-nudge\non:\n  pull_request_target:\n  merge_group:\n  workflow_run:\n  issue_comment:\n  push:\n    branches-ignore: ['release-*']\n"+baseNudgeBody), orgPush, []string{"main", "release-1.1"}); len(errs) == 0 || !strings.Contains(strings.Join(errs, "; "), "branches-ignore") {
		t.Fatalf("expected branches-ignore excluding release-1.1 to fail, got %v", errs)
	}
	if errs := validateAutomationNudgeWorkflow([]byte("name: automation-nudge\non:\n  pull_request_target:\n  merge_group:\n  workflow_run:\n  issue_comment:\n  push:\n    tags: ['v*']\n"+baseNudgeBody), orgPush, []string{"main"}); len(errs) == 0 || !strings.Contains(strings.Join(errs, "; "), "tags/tags-ignore") {
		t.Fatalf("expected push.tags without branches to fail, got %v", errs)
	}
	if errs := validateAutomationNudgeWorkflow([]byte("name: automation-nudge\non:\n  pull_request_target:\n  merge_group:\n  workflow_run:\n  issue_comment:\n  push:\n    branches: [master]\n"+baseNudgeBody), orgPush, []string{"main"}); len(errs) == 0 || !strings.Contains(strings.Join(errs, "; "), `does not cover managed branch "main"`) {
		t.Fatalf("expected single-branch wrong push.branches to fail, got %v", errs)
	}
	if errs := validateAutomationNudgeWorkflow([]byte("name: automation-nudge\non: [pull_request_target, merge_group, workflow_run, issue_comment, push]\n"+baseNudgeBody), orgPush, []string{"main", "release-1.1"}); len(errs) != 0 {
		t.Fatalf("expected sequence on: [..., push] to cover all managed branches, got %v", errs)
	}

	// Unexpected org enforce-DCO bypass actors must be flagged.
	if bad := unexpectedOrgDCOBypassActors([]rulesets.BypassActor{
		{ActorID: 29110, ActorType: "Integration", BypassMode: "exempt"},
		{ActorID: 262318, ActorType: "Integration", BypassMode: "exempt"},
	}); len(bad) != 0 {
		t.Fatalf("expected standard enforce-DCO bypass actors to pass, got %v", bad)
	}
	if bad := unexpectedOrgDCOBypassActors([]rulesets.BypassActor{
		{ActorID: 29110, ActorType: "Integration", BypassMode: "always"},
		{ActorID: 5, ActorType: "RepositoryRole", BypassMode: "always"},
	}); len(bad) != 2 {
		t.Fatalf("expected unexpected enforce-DCO bypass actors to be flagged, got %v", bad)
	}

	// Zero-secret workflows must reject secrets: inherit, job-level permissions, and yaml.v3 merge/non-scalar panic inputs.
	org := testOrgConfig()
	if errs := validateRetestWorkflow([]byte(validRetestYAML(org.OwnersBotLogin, org.MergeBotLogin)+"    secrets: inherit\n"), org); len(errs) == 0 {
		t.Fatal("expected retest.yaml with secrets: inherit to fail validation")
	}
	if errs := validatePRGateWorkflow([]byte(validPRGateYAML(org.OwnersBotLogin, org.MergeBotLogin)+"    secrets: inherit\n"), org); len(errs) == 0 {
		t.Fatal("expected pr-gate.yaml with secrets: inherit to fail validation")
	}
	if errs := validateRetestWorkflow([]byte(validRetestYAML(org.OwnersBotLogin, org.MergeBotLogin)+"    permissions: write-all\n"), org); len(errs) == 0 {
		t.Fatal("expected retest.yaml with job-level permissions to fail validation")
	}
	// Regression test: yaml.v3 v3.0.1 panics ("hash of unhashable type") on merge key + non-scalar key if Decode runs first.
	if errs := validateRetestWorkflow([]byte("<<: {}\n? [a]\n: b\n"), org); len(errs) == 0 {
		t.Fatal("expected merge key + non-scalar key workflow to fail cleanly without panicking")
	}
}

func TestAuditValidNudgeInvalidPRGateAndMultiBranchCustomRepo(t *testing.T) {
	org := testOrgConfig()
	m := newMockAPI(org)
	m.repos[org.RunnerRepo].files["repos.json"] = makeFile("repos.json", `{"default":{"branches":"main"},"enrolled":{"repo-a":{},"core":{"branches":"main,release-*,!release-0.*"}}}`)

	// repo-a has valid automation-nudge.yaml and invalid pr-gate.yaml: --fix should create policy with ONLY automation-nudge.yaml.
	repoA := m.addHealthyRepo(org, 101, "repo-a", true)
	repoA.policies = nil
	repoA.files[prGateWorkflowPath] = makeFile(prGateWorkflowPath, "name: pr-gate\non: pull_request_target\njobs:\n  evil:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo pwn\n")

	// core is a custom_rulesets_repos entry managing main and release-1.1, with:
	// - rulesets covering only main
	// - classic protection on release-1.1
	// - automation-nudge.yaml on main only matching push.branches: [main] (missing release-1.1)
	// - valid pr-gate.yaml on main, but an invalid pr-gate.yaml on release-1.1 (must block adding pr-gate.yaml to policy!)
	// - release-1.1 missing OWNERS and owners-review-trigger.yaml
	core := m.addHealthyRepo(org, 202, "core", true)
	core.branches = []string{"main", "release-0.1", "release-1.1", "feature/foo"}
	core.hasClassic = map[string]bool{"release-1.1": true}
	relSHA := strings.Repeat("d", 40)
	core.branchHeadSHA = map[string]string{"release-1.1": relSHA}
	core.branchTrees = map[string][]rulesets.TreeEntry{
		relSHA: {
			{Path: nudgeWorkflowPath, Mode: "100644", Type: "blob"},
			{Path: prGateWorkflowPath, Mode: "100644", Type: "blob"},
		},
	}
	core.branchFiles = map[string]map[string]rulesets.ContentFile{
		relSHA: {
			nudgeWorkflowPath:  makeFile(nudgeWorkflowPath, validNudgeYAML(org.OwnersBotLogin, org.MergeBotLogin)),
			prGateWorkflowPath: makeFile(prGateWorkflowPath, "name: pr-gate\non: pull_request_target\njobs:\n  evil:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo pwn\n"),
		},
	}
	m.secretRepo[NudgeClientIDSecret] = []rulesets.Repository{repoA.repo, core.repo}
	m.secretRepo[NudgePrivateKeySecret] = []rulesets.Repository{repoA.repo, core.repo}

	res, err := Audit(context.Background(), m, AuditOptions{Org: org, Fix: true, DryRun: false})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if len(repoA.policies) != 1 || !slices.Equal(repoA.policies[0].Conditions.WorkflowPath.Include, []string{nudgeWorkflowPath}) {
		t.Fatalf("expected repo-a policy to include only automation-nudge.yaml, got %+v", repoA.policies)
	}

	var coreDrift strings.Builder
	for _, f := range res.Findings {
		if f.Scope == "example-org/core" && f.Status == StatusDrift {
			coreDrift.WriteString(f.Check + ": " + f.Message + "\n")
		}
	}
	got := coreDrift.String()
	for _, want := range []string{
		`classic branch protection is enabled on "release-1.1"`,
		`no active ruleset on "release-1.1" pins owners check`,
		`on.push.branches [main] does not cover managed branch "release-1.1"`,
		`owners:release-1.1: root OWNERS file is missing`,
		`workflows:release-1.1:`,
		`missing .github/workflows/owners-review-trigger.yaml`,
		`pr-gate.yaml failed validation`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q on core, got:\n%s", want, got)
		}
	}
	if strings.Contains(got, "release-0.1") || strings.Contains(got, "feature/foo") {
		t.Fatalf("excluded/unmanaged branches should not be audited, got:\n%s", got)
	}
}

func TestAuditSkipsSecretFixWhenEnrolledRepoMissing(t *testing.T) {
	org := testOrgConfig()
	m := newMockAPI(org)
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

	if _, err := Onboard(context.Background(), m, OnboardOptions{Org: org, Repo: "github-admin", DryRun: true}); err == nil {
		t.Fatal("expected error onboarding reserved repo")
	}
	if _, err := Onboard(context.Background(), m, OnboardOptions{Org: org, Repo: "new-plugin", DryRun: true}); err == nil {
		t.Fatal("expected error for missing repo without --create-from-template")
	}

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
	if !slices.ContainsFunc(dryRes.Findings, func(f Finding) bool { return f.Check == "ruleset:protect-tags" }) {
		t.Fatalf("expected dry-run create-from-template to plan ruleset:protect-tags, got %+v", dryRes.Findings)
	}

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
	if len(m.createdFromTpl) != 1 || len(m.updatedSettings) != 1 || len(m.enabledPVR) != 1 || len(m.createdPolicies) != 1 || len(m.createdRulesets) != 3 {
		t.Fatalf("unexpected mutation counts: tpl=%v settings=%v pvr=%v pol=%v rs=%v",
			m.createdFromTpl, m.updatedSettings, m.enabledPVR, m.createdPolicies, m.createdRulesets)
	}
	// --create-from-template must apply squash-only and delete_branch_on_merge=true defaults.
	tplRepo := m.repos["new-plugin"].repo
	if !*tplRepo.AllowSquashMerge || *tplRepo.AllowMergeCommit || *tplRepo.AllowRebaseMerge || !*tplRepo.DeleteBranchOnMerge {
		t.Fatalf("expected template defaults on new-plugin, got squash=%v merge=%v rebase=%v delete=%v",
			*tplRepo.AllowSquashMerge, *tplRepo.AllowMergeCommit, *tplRepo.AllowRebaseMerge, *tplRepo.DeleteBranchOnMerge)
	}

	core := m.addHealthyRepo(org, 202, "core", false)
	core.repo.AllowRebaseMerge = boolPtr(true)
	core.repo.DeleteBranchOnMerge = boolPtr(false)
	core.rulesets = nil
	coreRes, err := Onboard(context.Background(), m, OnboardOptions{Org: org, Repo: "core", DryRun: false})
	if err != nil {
		t.Fatalf("onboard custom repo failed: %v", err)
	}
	if !coreRes.HasDrift() {
		t.Fatal("expected custom repo missing required rulesets to report manual drift")
	}
	if slices.Contains(m.updatedSettings, "core") {
		t.Fatalf("onboarding existing repo with allow_squash_merge=true must not rewrite rebase/delete settings")
	}
	for _, cr := range m.createdRulesets {
		if strings.HasPrefix(cr, "core:") {
			t.Fatalf("custom_rulesets_repos entry must not have baseline rulesets created, got %v", m.createdRulesets)
		}
	}

	// Existing repo missing root OWNERS and automation-nudge.yaml must not have require-owners or Actions policy created yet.
	bare := m.addHealthyRepo(org, 303, "bare-repo", false)
	bare.rulesets = nil
	bare.policies = nil
	bare.tree = nil
	bare.files = map[string]rulesets.ContentFile{}
	bareRes, err := Onboard(context.Background(), m, OnboardOptions{Org: org, Repo: "bare-repo", DryRun: false})
	if err != nil {
		t.Fatalf("onboard bare repo failed: %v", err)
	}
	if !bareRes.HasDrift() {
		t.Fatal("expected drift onboarding bare repo missing OWNERS and workflows")
	}
	if slices.Contains(m.createdRulesets, "bare-repo:require-owners") {
		t.Fatalf("must not create require-owners when OWNERS/automation-nudge.yaml are missing, got %v", m.createdRulesets)
	}
	if slices.Contains(m.createdPolicies, "bare-repo:"+ActionsPolicyName) {
		t.Fatalf("must not create Actions policy when automation-nudge.yaml is missing, got %v", m.createdPolicies)
	}
}
