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

// Package orgadmin implements org-admin repository onboarding and drift auditing
package orgadmin

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/agent-substrate/github-admin/internal/rulesets"
)

const (
	// ActionsPolicyName is the repo Actions policy name allowing scoped pull_request_target
	ActionsPolicyName = "allow-automation-pull-request-target"

	// NudgeClientIDSecret and NudgePrivateKeySecret are the org doorbell App secrets
	NudgeClientIDSecret   = "AUTOMATION_NUDGE_CLIENT_ID"
	NudgePrivateKeySecret = "AUTOMATION_NUDGE_PRIVATE_KEY"
)

var nudgeSecretNames = []string{
	NudgeClientIDSecret,
	NudgePrivateKeySecret,
}

var baselineAllowedEvents = []string{
	"pull_request_target",
	"merge_group",
	"workflow_run",
	"issue_comment",
	"push",
}

// API is the GitHub REST interface needed by onboard and audit
type API interface {
	GetRepository(ctx context.Context, owner, repo string) (*rulesets.Repository, error)
	UpdateRepositorySettings(ctx context.Context, owner, repo string, patch rulesets.RepositorySettingsPatch) (*rulesets.Repository, error)
	CreateRepoFromTemplate(ctx context.Context, templateOwner, templateRepo, targetOwner, targetRepo, description string) (*rulesets.Repository, error)
	ListPublicOrgRepos(ctx context.Context, org string) ([]rulesets.Repository, error)
	ListBranches(ctx context.Context, owner, repo string) ([]string, error)
	GetBranchHeadSHA(ctx context.Context, owner, repo, branch string) (string, error)
	ListTree(ctx context.Context, owner, repo, sha string) ([]rulesets.TreeEntry, bool, error)
	ListTreeNonRecursive(ctx context.Context, owner, repo, treeSHA string) ([]rulesets.TreeEntry, bool, error)
	GetContent(ctx context.Context, owner, repo, ref, filePath string) (*rulesets.ContentFile, error)
	GetPrivateVulnerabilityReporting(ctx context.Context, owner, repo string) (bool, error)
	EnablePrivateVulnerabilityReporting(ctx context.Context, owner, repo string) error
	ListActionsPolicies(ctx context.Context, owner, repo string) ([]rulesets.ActionsPolicy, error)
	CreateActionsPolicy(ctx context.Context, owner, repo string, policy rulesets.ActionsPolicy) (*rulesets.ActionsPolicy, error)
	UpdateActionsPolicy(ctx context.Context, owner, repo string, id int64, policy rulesets.ActionsPolicy) (*rulesets.ActionsPolicy, error)
	GetWorkflow(ctx context.Context, owner, repo, workflowFile string) (*rulesets.Workflow, error)
	EnableWorkflow(ctx context.Context, owner, repo string, workflowID int64) error
	GetOrgSecret(ctx context.Context, org, secretName string) (*rulesets.OrgSecret, error)
	ListOrgSecretRepos(ctx context.Context, org, secretName string) ([]rulesets.Repository, error)
	SetOrgSecretRepos(ctx context.Context, org, secretName string, repoIDs []int64) error
	HasClassicBranchProtection(ctx context.Context, owner, repo, branch string) (bool, error)
	ListRulesets(ctx context.Context, owner, repo string) ([]rulesets.Ruleset, error)
	CreateRuleset(ctx context.Context, owner, repo string, rs rulesets.Ruleset) (*rulesets.Ruleset, error)
	UpdateRuleset(ctx context.Context, owner, repo string, id int64, rs rulesets.Ruleset) (*rulesets.Ruleset, error)
	ListOrgRulesets(ctx context.Context, org string) ([]rulesets.OrgRuleset, error)
}

// BaselineActionsPolicy builds the scoped Actions policy for automation-nudge (and optional pr-gate)
func BaselineActionsPolicy(includePRGate bool) (rulesets.ActionsPolicy, error) {
	include := []string{".github/workflows/automation-nudge.yaml"}
	if includePRGate {
		include = append(include, ".github/workflows/pr-gate.yaml")
	}
	params, err := json.Marshal(rulesets.RestrictActionEventsParameters{
		AllowedEvents: slices.Clone(baselineAllowedEvents),
	})
	if err != nil {
		return rulesets.ActionsPolicy{}, err
	}
	return rulesets.ActionsPolicy{
		Name:        ActionsPolicyName,
		Target:      "actions",
		Enforcement: "active",
		Conditions: rulesets.ActionsPolicyConditions{
			WorkflowPath: rulesets.WorkflowPathCondition{
				Include: include,
				Exclude: []string{},
			},
		},
		Rules: []rulesets.Rule{
			{
				Type:       "restrict_action_events",
				Parameters: params,
			},
		},
	}, nil
}

func actionsPoliciesEqual(cur, want rulesets.ActionsPolicy) (bool, error) {
	if cur.Name != want.Name || cur.Target != want.Target || cur.Enforcement != want.Enforcement {
		return false, nil
	}
	if !stringSetsEqual(cur.Conditions.WorkflowPath.Include, want.Conditions.WorkflowPath.Include) {
		return false, nil
	}
	if !stringSetsEqual(cur.Conditions.WorkflowPath.Exclude, want.Conditions.WorkflowPath.Exclude) {
		return false, nil
	}
	if len(cur.Rules) != len(want.Rules) {
		return false, nil
	}
	if len(want.Rules) != 1 || cur.Rules[0].Type != want.Rules[0].Type {
		return false, nil
	}
	var curParams, wantParams rulesets.RestrictActionEventsParameters
	if err := json.Unmarshal(cur.Rules[0].Parameters, &curParams); err != nil {
		return false, fmt.Errorf("failed to parse actions policy rule parameters: %w", err)
	}
	if err := json.Unmarshal(want.Rules[0].Parameters, &wantParams); err != nil {
		return false, err
	}
	return stringSetsEqual(curParams.AllowedEvents, wantParams.AllowedEvents), nil
}

func policyAllowsEvent(p rulesets.ActionsPolicy, event string) (bool, error) {
	if p.Enforcement != "active" {
		return false, nil
	}
	for _, r := range p.Rules {
		if r.Type != "restrict_action_events" {
			continue
		}
		var params rulesets.RestrictActionEventsParameters
		if err := json.Unmarshal(r.Parameters, &params); err != nil {
			return false, fmt.Errorf("unreadable restrict_action_events parameters: %w", err)
		}
		if slices.Contains(params.AllowedEvents, event) {
			return true, nil
		}
	}
	return false, nil
}

func stringSetsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	sa := slices.Clone(a)
	sb := slices.Clone(b)
	slices.Sort(sa)
	slices.Sort(sb)
	return slices.Equal(sa, sb)
}

func boolPtr(v bool) *bool {
	return &v
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
