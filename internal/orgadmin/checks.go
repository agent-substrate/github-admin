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
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/agent-substrate/github-admin/internal/config"
	"github.com/agent-substrate/github-admin/internal/rulesets"
)

// FindingStatus classifies one check outcome from onboard or audit
type FindingStatus string

const (
	StatusOK    FindingStatus = "ok"
	StatusDrift FindingStatus = "drift"
	StatusFixed FindingStatus = "fixed"
)

// Finding records the outcome of one configuration or policy check
type Finding struct {
	Scope       string
	Check       string
	Status      FindingStatus
	AutoFixable bool
	Message     string
}

func checkAndFixRepoSettings(ctx context.Context, api API, owner string, repo *rulesets.Repository, mergeMethod string, apply bool) (Finding, error) {
	scope := owner + "/" + repo.Name
	var issues []string
	var patch rulesets.RepositorySettingsPatch

	if mergeMethod == "" || mergeMethod == "SQUASH" {
		if !boolVal(repo.AllowSquashMerge) {
			issues = append(issues, "allow_squash_merge=false")
		}
		if boolVal(repo.AllowMergeCommit) {
			issues = append(issues, "allow_merge_commit=true")
		}
		if boolVal(repo.AllowRebaseMerge) {
			issues = append(issues, "allow_rebase_merge=true")
		}
		if !boolVal(repo.DeleteBranchOnMerge) {
			issues = append(issues, "delete_branch_on_merge=false")
		}
		patch = rulesets.RepositorySettingsPatch{
			AllowSquashMerge:    boolPtr(true),
			AllowMergeCommit:    boolPtr(false),
			AllowRebaseMerge:    boolPtr(false),
			DeleteBranchOnMerge: boolPtr(true),
		}
	} else {
		switch mergeMethod {
		case "MERGE":
			if !boolVal(repo.AllowMergeCommit) {
				issues = append(issues, "allow_merge_commit=false")
				patch.AllowMergeCommit = boolPtr(true)
			}
		case "REBASE":
			if !boolVal(repo.AllowRebaseMerge) {
				issues = append(issues, "allow_rebase_merge=false")
				patch.AllowRebaseMerge = boolPtr(true)
			}
		}
		if !boolVal(repo.DeleteBranchOnMerge) {
			issues = append(issues, "delete_branch_on_merge=false")
			patch.DeleteBranchOnMerge = boolPtr(true)
		}
	}

	if len(issues) == 0 {
		return Finding{
			Scope:   scope,
			Check:   "repo-settings",
			Status:  StatusOK,
			Message: "merge and auto-delete settings up to date",
		}, nil
	}
	if apply {
		if _, err := api.UpdateRepositorySettings(ctx, owner, repo.Name, patch); err != nil {
			return Finding{}, fmt.Errorf("update repo settings for %s: %w", scope, err)
		}
		return Finding{
			Scope:       scope,
			Check:       "repo-settings",
			Status:      StatusFixed,
			AutoFixable: true,
			Message:     "updated settings (was: " + strings.Join(issues, ", ") + ")",
		}, nil
	}
	return Finding{
		Scope:       scope,
		Check:       "repo-settings",
		Status:      StatusDrift,
		AutoFixable: true,
		Message:     "settings drift: " + strings.Join(issues, ", "),
	}, nil
}

func checkAndFixPVR(ctx context.Context, api API, owner, repo string, apply bool) (Finding, error) {
	scope := owner + "/" + repo
	enabled, err := api.GetPrivateVulnerabilityReporting(ctx, owner, repo)
	if err != nil {
		return Finding{}, fmt.Errorf("get private vulnerability reporting for %s: %w", scope, err)
	}
	if enabled {
		return Finding{
			Scope:   scope,
			Check:   "private-vulnerability-reporting",
			Status:  StatusOK,
			Message: "enabled",
		}, nil
	}
	if apply {
		if err := api.EnablePrivateVulnerabilityReporting(ctx, owner, repo); err != nil {
			return Finding{}, fmt.Errorf("enable private vulnerability reporting for %s: %w", scope, err)
		}
		return Finding{
			Scope:       scope,
			Check:       "private-vulnerability-reporting",
			Status:      StatusFixed,
			AutoFixable: true,
			Message:     "enabled private vulnerability reporting",
		}, nil
	}
	return Finding{
		Scope:       scope,
		Check:       "private-vulnerability-reporting",
		Status:      StatusDrift,
		AutoFixable: true,
		Message:     "private vulnerability reporting is disabled",
	}, nil
}

func detectPRGateWorkflow(ctx context.Context, api API, owner, repo, ref string) (bool, *Finding, error) {
	scope := owner + "/" + repo
	cf, err := api.GetContent(ctx, owner, repo, ref, prGateWorkflowPath)
	if err != nil {
		if rulesets.IsNotFound(err) {
			return false, nil, nil
		}
		return false, nil, fmt.Errorf("check %s in %s: %w", prGateWorkflowPath, scope, err)
	}
	if cf.Type != "file" {
		return false, &Finding{
			Scope:   scope,
			Check:   "workflows",
			Status:  StatusDrift,
			Message: fmt.Sprintf("%s has type %q, expected regular file", prGateWorkflowPath, cf.Type),
		}, nil
	}
	return true, nil, nil
}

func checkAndFixActionsPolicies(ctx context.Context, api API, owner, repo string, includePRGate, apply bool) ([]Finding, error) {
	scope := owner + "/" + repo
	policies, err := api.ListActionsPolicies(ctx, owner, repo)
	if err != nil {
		return nil, fmt.Errorf("list actions policies for %s: %w", scope, err)
	}
	want, err := BaselineActionsPolicy(includePRGate)
	if err != nil {
		return nil, err
	}

	var matched []rulesets.ActionsPolicy
	var findings []Finding
	for _, p := range policies {
		if p.Name == ActionsPolicyName {
			matched = append(matched, p)
			continue
		}
		if policyAllowsEvent(p, "pull_request_target") {
			findings = append(findings, Finding{
				Scope:   scope,
				Check:   "actions-policy",
				Status:  StatusDrift,
				Message: fmt.Sprintf("unexpected active Actions policy %q allows pull_request_target", p.Name),
			})
		}
	}

	switch len(matched) {
	case 0:
		if apply {
			if _, err := api.CreateActionsPolicy(ctx, owner, repo, want); err != nil {
				return nil, fmt.Errorf("create actions policy %q in %s: %w", ActionsPolicyName, scope, err)
			}
			findings = append(findings, Finding{
				Scope:       scope,
				Check:       "actions-policy",
				Status:      StatusFixed,
				AutoFixable: true,
				Message:     fmt.Sprintf("created %s (%s)", ActionsPolicyName, strings.Join(want.Conditions.WorkflowPath.Include, ", ")),
			})
		} else {
			findings = append(findings, Finding{
				Scope:       scope,
				Check:       "actions-policy",
				Status:      StatusDrift,
				AutoFixable: true,
				Message:     fmt.Sprintf("missing %s (%s)", ActionsPolicyName, strings.Join(want.Conditions.WorkflowPath.Include, ", ")),
			})
		}
	case 1:
		same, err := actionsPoliciesEqual(matched[0], want)
		if err != nil {
			return nil, fmt.Errorf("compare actions policy %q in %s: %w", ActionsPolicyName, scope, err)
		}
		if same {
			findings = append(findings, Finding{
				Scope:   scope,
				Check:   "actions-policy",
				Status:  StatusOK,
				Message: fmt.Sprintf("%s up to date (%s)", ActionsPolicyName, strings.Join(want.Conditions.WorkflowPath.Include, ", ")),
			})
		} else if apply {
			if _, err := api.UpdateActionsPolicy(ctx, owner, repo, matched[0].ID, want); err != nil {
				return nil, fmt.Errorf("update actions policy %q in %s: %w", ActionsPolicyName, scope, err)
			}
			findings = append(findings, Finding{
				Scope:       scope,
				Check:       "actions-policy",
				Status:      StatusFixed,
				AutoFixable: true,
				Message:     fmt.Sprintf("updated %s (%s)", ActionsPolicyName, strings.Join(want.Conditions.WorkflowPath.Include, ", ")),
			})
		} else {
			findings = append(findings, Finding{
				Scope:       scope,
				Check:       "actions-policy",
				Status:      StatusDrift,
				AutoFixable: true,
				Message:     fmt.Sprintf("%s drifted (want: %s)", ActionsPolicyName, strings.Join(want.Conditions.WorkflowPath.Include, ", ")),
			})
		}
	default:
		findings = append(findings, Finding{
			Scope:   scope,
			Check:   "actions-policy",
			Status:  StatusDrift,
			Message: fmt.Sprintf("multiple Actions policies named %q exist (%d found)", ActionsPolicyName, len(matched)),
		})
	}
	return findings, nil
}

func checkClassicBranchProtection(ctx context.Context, api API, owner, repo, branch string) (Finding, error) {
	scope := owner + "/" + repo
	hasClassic, err := api.HasClassicBranchProtection(ctx, owner, repo, branch)
	if err != nil {
		return Finding{}, fmt.Errorf("check classic branch protection on %s (%s): %w", scope, branch, err)
	}
	if hasClassic {
		return Finding{
			Scope:   scope,
			Check:   "classic-branch-protection",
			Status:  StatusDrift,
			Message: fmt.Sprintf("classic branch protection is enabled on %q (migrate to rulesets and delete)", branch),
		}, nil
	}
	return Finding{
		Scope:   scope,
		Check:   "classic-branch-protection",
		Status:  StatusOK,
		Message: fmt.Sprintf("none on %q", branch),
	}, nil
}

func checkAndFixRepoRulesets(ctx context.Context, api API, org *config.OrgConfig, repo, defaultBranch, mergeMethod string, apply bool) ([]Finding, error) {
	scope := org.Owner + "/" + repo
	existing, err := api.ListRulesets(ctx, org.Owner, repo)
	if err != nil {
		return nil, fmt.Errorf("list rulesets for %s: %w", scope, err)
	}

	var findings []Finding
	if org.HasCustomRulesets(repo) {
		findings = append(findings, checkCustomRepoRulesetInvariants(scope, existing, defaultBranch, mergeMethod, org.OwnersAppID)...)
	} else {
		wantProtect, err := rulesets.BaselineProtectMain(org.AdminBypass)
		if err != nil {
			return nil, err
		}
		wantOwners, err := rulesets.BaselineRequireOwners(org.AdminBypass, org.OwnersAppID)
		if err != nil {
			return nil, err
		}
		for _, want := range []rulesets.Ruleset{wantProtect, wantOwners} {
			f, err := reconcileOneRuleset(ctx, api, org.Owner, repo, existing, want, apply)
			if err != nil {
				return nil, err
			}
			findings = append(findings, f)
		}
	}

	// Verify no active branch ruleset has unpinned required status checks.
	for _, rs := range existing {
		if rs.Target != "branch" || rs.Enforcement != "active" {
			continue
		}
		for _, r := range rs.Rules {
			if r.Type != "required_status_checks" {
				continue
			}
			var params rulesets.RequiredStatusChecksParameters
			if err := json.Unmarshal(r.Parameters, &params); err != nil {
				findings = append(findings, Finding{
					Scope:   scope,
					Check:   "ruleset-check-pins",
					Status:  StatusDrift,
					Message: fmt.Sprintf("ruleset %q has unreadable required_status_checks parameters: %v", rs.Name, err),
				})
				continue
			}
			for _, sc := range params.RequiredStatusChecks {
				if sc.IntegrationID == nil || *sc.IntegrationID <= 0 {
					findings = append(findings, Finding{
						Scope:   scope,
						Check:   "ruleset-check-pins",
						Status:  StatusDrift,
						Message: fmt.Sprintf("ruleset %q has unpinned required status check %q", rs.Name, sc.Context),
					})
				}
			}
		}
	}
	return findings, nil
}

func reconcileOneRuleset(ctx context.Context, api API, owner, repo string, existing []rulesets.Ruleset, want rulesets.Ruleset, apply bool) (Finding, error) {
	scope := owner + "/" + repo
	var matches []rulesets.Ruleset
	for _, rs := range existing {
		if rs.Name == want.Name {
			matches = append(matches, rs)
		}
	}
	switch len(matches) {
	case 0:
		if apply {
			if _, err := api.CreateRuleset(ctx, owner, repo, want); err != nil {
				return Finding{}, fmt.Errorf("create ruleset %q in %s: %w", want.Name, scope, err)
			}
			return Finding{
				Scope:       scope,
				Check:       "ruleset:" + want.Name,
				Status:      StatusFixed,
				AutoFixable: true,
				Message:     "created ruleset " + want.Name,
			}, nil
		}
		return Finding{
			Scope:       scope,
			Check:       "ruleset:" + want.Name,
			Status:      StatusDrift,
			AutoFixable: true,
			Message:     "missing ruleset " + want.Name,
		}, nil
	case 1:
		same, err := rulesets.RulesetsEqual(matches[0], want)
		if err != nil {
			return Finding{}, fmt.Errorf("compare ruleset %q in %s: %w", want.Name, scope, err)
		}
		if same {
			return Finding{
				Scope:   scope,
				Check:   "ruleset:" + want.Name,
				Status:  StatusOK,
				Message: "up to date",
			}, nil
		}
		if apply {
			if _, err := api.UpdateRuleset(ctx, owner, repo, matches[0].ID, want); err != nil {
				return Finding{}, fmt.Errorf("update ruleset %q in %s: %w", want.Name, scope, err)
			}
			return Finding{
				Scope:       scope,
				Check:       "ruleset:" + want.Name,
				Status:      StatusFixed,
				AutoFixable: true,
				Message:     "updated ruleset " + want.Name,
			}, nil
		}
		return Finding{
			Scope:       scope,
			Check:       "ruleset:" + want.Name,
			Status:      StatusDrift,
			AutoFixable: true,
			Message:     "configuration drift on ruleset " + want.Name,
		}, nil
	default:
		return Finding{
			Scope:   scope,
			Check:   "ruleset:" + want.Name,
			Status:  StatusDrift,
			Message: fmt.Sprintf("multiple rulesets named %q exist (%d found)", want.Name, len(matches)),
		}, nil
	}
}

func rulesetCoversDefaultBranch(rs rulesets.Ruleset, defaultBranch string) bool {
	if rs.Target != "branch" || rs.Enforcement != "active" {
		return false
	}
	branchRef := "refs/heads/" + defaultBranch
	if slices.Contains(rs.Conditions.RefName.Exclude, "~DEFAULT_BRANCH") ||
		slices.Contains(rs.Conditions.RefName.Exclude, branchRef) ||
		slices.Contains(rs.Conditions.RefName.Exclude, "~ALL") {
		return false
	}
	return slices.Contains(rs.Conditions.RefName.Include, "~DEFAULT_BRANCH") ||
		slices.Contains(rs.Conditions.RefName.Include, "~ALL") ||
		slices.Contains(rs.Conditions.RefName.Include, branchRef)
}

func checkCustomRepoRulesetInvariants(scope string, existing []rulesets.Ruleset, defaultBranch, mergeMethod string, ownersAppID int64) []Finding {
	var (
		hasPinnedOwners bool
		hasDeletion     bool
		hasNonFF        bool
		hasMergeQueue   bool
		mergeQueueOK    bool
	)
	for _, rs := range existing {
		if !rulesetCoversDefaultBranch(rs, defaultBranch) {
			continue
		}
		for _, r := range rs.Rules {
			switch r.Type {
			case "deletion":
				hasDeletion = true
			case "non_fast_forward":
				hasNonFF = true
			case "merge_queue":
				hasMergeQueue = true
				var mq config.MergeQueueParameters
				if err := json.Unmarshal(r.Parameters, &mq); err == nil {
					if mergeMethod == "" || mq.MergeMethod == mergeMethod {
						mergeQueueOK = true
					}
				}
			case "required_status_checks":
				var params rulesets.RequiredStatusChecksParameters
				if err := json.Unmarshal(r.Parameters, &params); err != nil {
					continue
				}
				for _, sc := range params.RequiredStatusChecks {
					if sc.Context == "owners" && sc.IntegrationID != nil && *sc.IntegrationID == ownersAppID {
						hasPinnedOwners = true
					}
				}
			}
		}
	}

	var issues []string
	if !hasPinnedOwners {
		issues = append(issues, fmt.Sprintf("no active default-branch ruleset pins owners check to integration_id %d", ownersAppID))
	}
	if !hasDeletion {
		issues = append(issues, "missing deletion protection on default branch")
	}
	if !hasNonFF {
		issues = append(issues, "missing non_fast_forward protection on default branch")
	}
	if !hasMergeQueue {
		issues = append(issues, "missing merge_queue on default branch")
	} else if !mergeQueueOK {
		issues = append(issues, fmt.Sprintf("merge_queue merge_method does not match configured %q", mergeMethod))
	}
	if len(issues) == 0 {
		return []Finding{{
			Scope:   scope,
			Check:   "rulesets:custom",
			Status:  StatusOK,
			Message: "custom rulesets satisfy owners pin, deletion, non_fast_forward, and merge_queue invariants",
		}}
	}
	return []Finding{{
		Scope:   scope,
		Check:   "rulesets:custom",
		Status:  StatusDrift,
		Message: strings.Join(issues, "; "),
	}}
}

func checkOwnersTree(ctx context.Context, api API, owner, repo, headSHA string) (Finding, error) {
	scope := owner + "/" + repo
	entries, truncated, err := api.ListTree(ctx, owner, repo, headSHA)
	if err != nil {
		return Finding{}, fmt.Errorf("list git tree for %s at %s: %w", scope, headSHA, err)
	}
	if truncated {
		return checkRootOwnersOnly(ctx, api, owner, repo, headSHA, "git tree truncated, validated root OWNERS only")
	}

	var ownersPaths []string
	var issues []string
	for _, entry := range entries {
		if entry.Type == "tree" {
			continue
		}
		if isRootOwnersAliasesPath(entry.Path) {
			issues = append(issues, fmt.Sprintf("unsupported root %q exists", entry.Path))
			continue
		}
		if !isOwnersEntryPath(entry.Path) {
			continue
		}
		clean, err := cleanRepoPath(entry.Path)
		if err != nil {
			issues = append(issues, fmt.Sprintf("invalid OWNERS path %q: %v", entry.Path, err))
			continue
		}
		if isIgnoredOwnersDir(path.Dir(clean)) {
			continue
		}
		if entry.Mode != "100644" {
			issues = append(issues, fmt.Sprintf("%s has git mode %q, expected 100644", clean, entry.Mode))
			continue
		}
		ownersPaths = append(ownersPaths, clean)
	}
	slices.Sort(ownersPaths)

	hasRoot := false
	for _, p := range ownersPaths {
		cf, err := api.GetContent(ctx, owner, repo, headSHA, p)
		if err != nil {
			return Finding{}, fmt.Errorf("read %s from %s: %w", p, scope, err)
		}
		data, err := cf.DecodeBytes()
		if err != nil {
			issues = append(issues, fmt.Sprintf("%s: %v", p, err))
			continue
		}
		cfg, err := ParseOwners(data)
		if err != nil {
			issues = append(issues, fmt.Sprintf("%s: %v", p, err))
			continue
		}
		if p == "OWNERS" {
			hasRoot = true
			if len(cfg.Approvers) == 0 {
				issues = append(issues, "root OWNERS must list at least one approver")
			}
		}
	}
	if !hasRoot {
		issues = append(issues, "root OWNERS file is missing")
	}
	if len(issues) > 0 {
		return Finding{
			Scope:   scope,
			Check:   "owners",
			Status:  StatusDrift,
			Message: strings.Join(issues, "; "),
		}, nil
	}
	return Finding{
		Scope:   scope,
		Check:   "owners",
		Status:  StatusOK,
		Message: fmt.Sprintf("validated %d OWNERS file(s)", len(ownersPaths)),
	}, nil
}

func checkRootOwnersOnly(ctx context.Context, api API, owner, repo, ref, note string) (Finding, error) {
	scope := owner + "/" + repo
	var issues []string
	if aliasEntry, err := api.GetContent(ctx, owner, repo, ref, "OWNERS_ALIASES"); err == nil {
		if aliasEntry.Type != "dir" {
			issues = append(issues, fmt.Sprintf("unsupported root OWNERS_ALIASES (%s) exists", aliasEntry.Type))
		}
	} else if !rulesets.IsNotFound(err) {
		return Finding{}, fmt.Errorf("check OWNERS_ALIASES in %s: %w", scope, err)
	}

	cf, err := api.GetContent(ctx, owner, repo, ref, "OWNERS")
	if err != nil {
		if rulesets.IsNotFound(err) {
			issues = append(issues, "root OWNERS file is missing")
		} else {
			return Finding{}, fmt.Errorf("read OWNERS in %s: %w", scope, err)
		}
	} else {
		data, err := cf.DecodeBytes()
		if err != nil {
			issues = append(issues, fmt.Sprintf("OWNERS: %v", err))
		} else if cfg, err := ParseOwners(data); err != nil {
			issues = append(issues, fmt.Sprintf("OWNERS: %v", err))
		} else if len(cfg.Approvers) == 0 {
			issues = append(issues, "root OWNERS must list at least one approver")
		}
	}
	if len(issues) > 0 {
		return Finding{
			Scope:   scope,
			Check:   "owners",
			Status:  StatusDrift,
			Message: strings.Join(issues, "; "),
		}, nil
	}
	return Finding{
		Scope:   scope,
		Check:   "owners",
		Status:  StatusOK,
		Message: note,
	}, nil
}

func checkCallerWorkflows(ctx context.Context, api API, org *config.OrgConfig, repo, ref string) ([]Finding, error) {
	scope := org.Owner + "/" + repo
	checks := []struct {
		path     string
		validate func([]byte) []string
	}{
		{
			path:     nudgeWorkflowPath,
			validate: func(b []byte) []string { return validateAutomationNudgeWorkflow(b, org) },
		},
		{
			path:     sweepNudgeWorkflowPath,
			validate: validateSweepNudgeWorkflow,
		},
		{
			path:     reviewTriggerWorkflowPath,
			validate: validateReviewTriggerWorkflow,
		},
		{
			path:     retestWorkflowPath,
			validate: func(b []byte) []string { return validateRetestWorkflow(b, org) },
		},
	}

	var issues []string
	for _, c := range checks {
		cf, err := api.GetContent(ctx, org.Owner, repo, ref, c.path)
		if err != nil {
			if rulesets.IsNotFound(err) {
				issues = append(issues, "missing "+c.path)
				continue
			}
			return nil, fmt.Errorf("read %s from %s: %w", c.path, scope, err)
		}
		data, err := cf.DecodeBytes()
		if err != nil {
			issues = append(issues, fmt.Sprintf("%s: %v", c.path, err))
			continue
		}
		for _, msg := range c.validate(data) {
			issues = append(issues, fmt.Sprintf("%s: %s", c.path, msg))
		}
	}
	if len(issues) > 0 {
		return []Finding{{
			Scope:   scope,
			Check:   "workflows",
			Status:  StatusDrift,
			Message: strings.Join(issues, "; "),
		}}, nil
	}
	return []Finding{{
		Scope:   scope,
		Check:   "workflows",
		Status:  StatusOK,
		Message: "required caller workflows valid for " + org.Owner,
	}}, nil
}

func checkWorkflowActive(ctx context.Context, api API, owner, repo, workflowFile string, apply bool) (Finding, error) {
	scope := owner + "/" + repo
	wf, err := api.GetWorkflow(ctx, owner, repo, workflowFile)
	if err != nil {
		if rulesets.IsNotFound(err) {
			return Finding{
				Scope:   scope,
				Check:   "workflow-state:" + workflowFile,
				Status:  StatusDrift,
				Message: fmt.Sprintf("workflow %s not registered in GitHub Actions", workflowFile),
			}, nil
		}
		return Finding{}, fmt.Errorf("get workflow %s in %s: %w", workflowFile, scope, err)
	}
	if wf.State == "active" {
		return Finding{
			Scope:   scope,
			Check:   "workflow-state:" + workflowFile,
			Status:  StatusOK,
			Message: "active",
		}, nil
	}
	// Only auto-re-enable inactivity disables so manual incident disables are respected.
	if wf.State == "disabled_inactivity" {
		if apply {
			if err := api.EnableWorkflow(ctx, owner, repo, wf.ID); err != nil {
				return Finding{}, fmt.Errorf("enable workflow %s in %s: %w", workflowFile, scope, err)
			}
			return Finding{
				Scope:       scope,
				Check:       "workflow-state:" + workflowFile,
				Status:      StatusFixed,
				AutoFixable: true,
				Message:     "re-enabled after disabled_inactivity",
			}, nil
		}
		return Finding{
			Scope:       scope,
			Check:       "workflow-state:" + workflowFile,
			Status:      StatusDrift,
			AutoFixable: true,
			Message:     "state is disabled_inactivity",
		}, nil
	}
	return Finding{
		Scope:   scope,
		Check:   "workflow-state:" + workflowFile,
		Status:  StatusDrift,
		Message: fmt.Sprintf("state is %q (expected active)", wf.State),
	}, nil
}

func checkOrgEnforceDCO(ctx context.Context, api API, org *config.OrgConfig) (Finding, error) {
	orgRulesets, err := api.ListOrgRulesets(ctx, org.Owner)
	if err != nil {
		return Finding{}, fmt.Errorf("list org rulesets for %s: %w", org.Owner, err)
	}
	var unpinned []string
	foundDCO := false
	for _, rs := range orgRulesets {
		if rs.Target != "branch" || rs.Enforcement != "active" {
			continue
		}
		coversAllRefs := slices.Contains(rs.Conditions.RefName.Include, "~ALL") && len(rs.Conditions.RefName.Exclude) == 0
		coversPublicRepos := orgRulesetCoversPublicRepos(rs.Conditions)
		for _, r := range rs.Rules {
			if r.Type != "required_status_checks" {
				continue
			}
			var params rulesets.RequiredStatusChecksParameters
			if err := json.Unmarshal(r.Parameters, &params); err != nil {
				continue
			}
			for _, sc := range params.RequiredStatusChecks {
				if sc.IntegrationID == nil || *sc.IntegrationID <= 0 {
					unpinned = append(unpinned, fmt.Sprintf("%s:%s", rs.Name, sc.Context))
				}
				if coversAllRefs && coversPublicRepos && sc.Context == "DCO" && sc.IntegrationID != nil && *sc.IntegrationID == org.DCOAppID {
					foundDCO = true
				}
			}
		}
	}
	var issues []string
	if !foundDCO {
		issues = append(issues, fmt.Sprintf("no active org ruleset pins DCO to integration_id %d across public repos (~ALL)", org.DCOAppID))
	}
	if len(unpinned) > 0 {
		slices.Sort(unpinned)
		issues = append(issues, "unpinned org required status checks: "+strings.Join(unpinned, ", "))
	}
	if len(issues) > 0 {
		return Finding{
			Scope:   org.Owner,
			Check:   "org-ruleset:enforce-DCO",
			Status:  StatusDrift,
			Message: strings.Join(issues, "; "),
		}, nil
	}
	return Finding{
		Scope:   org.Owner,
		Check:   "org-ruleset:enforce-DCO",
		Status:  StatusOK,
		Message: fmt.Sprintf("active on public repos (~ALL), DCO pinned to %d", org.DCOAppID),
	}, nil
}

func orgRulesetCoversPublicRepos(c rulesets.OrgRulesetConditions) bool {
	if c.RepositoryName != nil &&
		slices.Contains(c.RepositoryName.Include, "~ALL") &&
		len(c.RepositoryName.Exclude) == 0 {
		return true
	}
	if c.RepositoryProperty != nil && len(c.RepositoryProperty.Exclude) == 0 {
		for _, prop := range c.RepositoryProperty.Include {
			if prop.Name == "visibility" && prop.Source == "system" && slices.Contains(prop.PropertyValues, "public") {
				return true
			}
		}
	}
	return false
}
