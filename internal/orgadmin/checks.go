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

type repoTreeSnapshot struct {
	headSHA   string
	truncated bool
	entries   []rulesets.TreeEntry
	byPath    map[string]rulesets.TreeEntry
}

func loadRepoTreeSnapshot(ctx context.Context, api API, owner, repo, headSHA string) (*repoTreeSnapshot, error) {
	scope := owner + "/" + repo
	entries, truncated, err := api.ListTree(ctx, owner, repo, headSHA)
	if err != nil {
		return nil, fmt.Errorf("list git tree for %s at %s: %w", scope, headSHA, err)
	}
	snap := &repoTreeSnapshot{
		headSHA:   headSHA,
		truncated: truncated,
		entries:   entries,
		byPath:    make(map[string]rulesets.TreeEntry, len(entries)),
	}
	if !truncated {
		for _, e := range entries {
			snap.byPath[e.Path] = e
		}
		return snap, nil
	}

	// On truncated trees, walk root and .github/workflows non-recursively to inspect exact git modes.
	rootEntries, rootTrunc, err := api.ListTreeNonRecursive(ctx, owner, repo, headSHA)
	if err != nil {
		return nil, fmt.Errorf("list root git tree for %s at %s: %w", scope, headSHA, err)
	}
	if rootTrunc {
		return nil, fmt.Errorf("root git tree for %s at %s was truncated", scope, headSHA)
	}
	var ghDirSHA string
	for _, e := range rootEntries {
		snap.byPath[e.Path] = e
		if e.Path == ".github" && e.Type == "tree" {
			ghDirSHA = e.SHA
		}
	}
	if ghDirSHA != "" {
		ghEntries, ghTrunc, err := api.ListTreeNonRecursive(ctx, owner, repo, ghDirSHA)
		if err != nil {
			return nil, fmt.Errorf("list .github git tree for %s at %s: %w", scope, headSHA, err)
		}
		if ghTrunc {
			return nil, fmt.Errorf(".github git tree for %s at %s was truncated", scope, headSHA)
		}
		var wfDirSHA string
		for _, e := range ghEntries {
			snap.byPath[".github/"+e.Path] = e
			if e.Path == "workflows" && e.Type == "tree" {
				wfDirSHA = e.SHA
			}
		}
		if wfDirSHA != "" {
			wfEntries, wfTrunc, err := api.ListTreeNonRecursive(ctx, owner, repo, wfDirSHA)
			if err != nil {
				return nil, fmt.Errorf("list .github/workflows git tree for %s at %s: %w", scope, headSHA, err)
			}
			if wfTrunc {
				return nil, fmt.Errorf(".github/workflows git tree for %s at %s was truncated", scope, headSHA)
			}
			for _, e := range wfEntries {
				snap.byPath[".github/workflows/"+e.Path] = e
			}
		}
	}
	return snap, nil
}

func isRegularBlobEntry(e rulesets.TreeEntry) bool {
	return e.Type == "blob" && (e.Mode == "100644" || e.Mode == "100755")
}

func checkRepoOwner(org *config.OrgConfig, repo *rulesets.Repository) error {
	if repo.Owner.Login == "" {
		return fmt.Errorf("repository %q response omitted owner.login", repo.Name)
	}
	if !strings.EqualFold(repo.Owner.Login, org.Owner) {
		return fmt.Errorf("repository %q resolved to owner %q, expected %q (possible transferred-repo redirect)", repo.Name, repo.Owner.Login, org.Owner)
	}
	return nil
}

func checkAndFixRepoSettings(ctx context.Context, api API, owner string, repo *rulesets.Repository, mergeMethod string, enforceTemplateDefaults, apply bool) (Finding, error) {
	scope := owner + "/" + repo.Name
	if repo.AllowSquashMerge == nil || repo.AllowMergeCommit == nil || repo.AllowRebaseMerge == nil || repo.DeleteBranchOnMerge == nil {
		return Finding{}, fmt.Errorf("repository %s response omitted merge settings (admin read permission is required)", scope)
	}

	var issues []string
	var patch rulesets.RepositorySettingsPatch

	method := mergeMethod
	if method == "" {
		method = defaultMergeMethod
	}
	switch method {
	case "SQUASH":
		if !*repo.AllowSquashMerge {
			issues = append(issues, "allow_squash_merge=false")
			patch.AllowSquashMerge = boolPtr(true)
		}
		if enforceTemplateDefaults {
			if *repo.AllowMergeCommit {
				issues = append(issues, "allow_merge_commit=true")
				patch.AllowMergeCommit = boolPtr(false)
			}
			if *repo.AllowRebaseMerge {
				issues = append(issues, "allow_rebase_merge=true")
				patch.AllowRebaseMerge = boolPtr(false)
			}
		}
	case "MERGE":
		if !*repo.AllowMergeCommit {
			issues = append(issues, "allow_merge_commit=false")
			patch.AllowMergeCommit = boolPtr(true)
		}
	case "REBASE":
		if !*repo.AllowRebaseMerge {
			issues = append(issues, "allow_rebase_merge=false")
			patch.AllowRebaseMerge = boolPtr(true)
		}
	}
	if enforceTemplateDefaults && !*repo.DeleteBranchOnMerge {
		issues = append(issues, "delete_branch_on_merge=false")
		patch.DeleteBranchOnMerge = boolPtr(true)
	}

	if len(issues) == 0 {
		msg := fmt.Sprintf("required merge method (%s) enabled", method)
		if enforceTemplateDefaults {
			msg = "merge and auto-delete settings up to date"
		}
		return Finding{
			Scope:   scope,
			Check:   "repo-settings",
			Status:  StatusOK,
			Message: msg,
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

// detectAndValidatePRGateWorkflow checks whether pr-gate.yaml exists as a valid, org-scoped caller workflow.
// Fails closed (returns include=false with a drift finding) if pr-gate.yaml is a symlink or fails validation.
func detectAndValidatePRGateWorkflow(ctx context.Context, api API, org *config.OrgConfig, repo string, snap *repoTreeSnapshot) (bool, *Finding, error) {
	scope := org.Owner + "/" + repo
	entry, exists := snap.byPath[prGateWorkflowPath]
	if !exists {
		return false, nil, nil
	}
	if !isRegularBlobEntry(entry) {
		return false, &Finding{
			Scope:   scope,
			Check:   "workflow:pr-gate",
			Status:  StatusDrift,
			Message: fmt.Sprintf("%s has git type=%q mode=%q, expected regular file (not adding to pull_request_target policy)", prGateWorkflowPath, entry.Type, entry.Mode),
		}, nil
	}
	cf, err := api.GetContent(ctx, org.Owner, repo, snap.headSHA, prGateWorkflowPath)
	if err != nil {
		return false, nil, fmt.Errorf("read %s from %s: %w", prGateWorkflowPath, scope, err)
	}
	data, err := cf.DecodeBytes()
	if err != nil {
		return false, &Finding{
			Scope:   scope,
			Check:   "workflow:pr-gate",
			Status:  StatusDrift,
			Message: fmt.Sprintf("%s: %v (not adding to pull_request_target policy)", prGateWorkflowPath, err),
		}, nil
	}
	if errs := validatePRGateWorkflow(data, org); len(errs) > 0 {
		return false, &Finding{
			Scope:   scope,
			Check:   "workflow:pr-gate",
			Status:  StatusDrift,
			Message: fmt.Sprintf("%s failed validation: %s (not adding to pull_request_target policy)", prGateWorkflowPath, strings.Join(errs, "; ")),
		}, nil
	}
	return true, nil, nil
}

func checkAndFixActionsPolicies(ctx context.Context, api API, owner, repo string, nudgeValid, includePRGate, apply bool) ([]Finding, error) {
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
		isRepoOwned := p.SourceType == "" || strings.EqualFold(p.SourceType, "Repository")
		if isRepoOwned && p.Name == ActionsPolicyName {
			matched = append(matched, p)
			continue
		}
		allows, err := policyAllowsEvent(p, "pull_request_target")
		if err != nil {
			findings = append(findings, Finding{
				Scope:   scope,
				Check:   "actions-policy",
				Status:  StatusDrift,
				Message: fmt.Sprintf("active Actions policy %q (%s) has unreadable rules: %v", p.Name, p.SourceType, err),
			})
			continue
		}
		if allows {
			findings = append(findings, Finding{
				Scope:   scope,
				Check:   "actions-policy",
				Status:  StatusDrift,
				Message: fmt.Sprintf("unexpected active Actions policy %q allows pull_request_target", p.Name),
			})
		}
	}

	if !nudgeValid {
		findings = append(findings, Finding{
			Scope:   scope,
			Check:   "actions-policy",
			Status:  StatusDrift,
			Message: fmt.Sprintf("refusing to enable %s while %s is missing or invalid", ActionsPolicyName, nudgeWorkflowPath),
		})
		return findings, nil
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
			Message: fmt.Sprintf("multiple repo Actions policies named %q exist (%d found)", ActionsPolicyName, len(matched)),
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

func resolveManagedBranches(ctx context.Context, api API, owner, repo, defaultBranch, branchesSpec string) ([]string, error) {
	trimmed := strings.TrimSpace(branchesSpec)
	if trimmed == "" || trimmed == defaultBranch {
		return []string{defaultBranch}, nil
	}
	patterns := splitBranchPatterns(trimmed)
	liveBranches, err := api.ListBranches(ctx, owner, repo)
	if err != nil {
		return nil, fmt.Errorf("list branches for %s/%s: %w", owner, repo, err)
	}
	var matched []string
	for _, br := range liveBranches {
		if matchBranchPatterns(br, patterns) {
			matched = append(matched, br)
		}
	}
	slices.Sort(matched)
	if len(matched) == 0 {
		return []string{defaultBranch}, nil
	}
	return matched, nil
}

func checkAndFixRepoRulesets(ctx context.Context, api API, org *config.OrgConfig, repo, defaultBranch string, managedBranches []string, repoCfg EnrolledRepoConfig, allowCreateRequireOwners, apply bool) ([]Finding, error) {
	scope := org.Owner + "/" + repo
	existing, err := api.ListRulesets(ctx, org.Owner, repo)
	if err != nil {
		return nil, fmt.Errorf("list rulesets for %s: %w", scope, err)
	}

	var findings []Finding
	trimmedBranches := strings.TrimSpace(repoCfg.Branches)
	nonBaselineConfig := (trimmedBranches != "" && trimmedBranches != defaultBranch) ||
		(repoCfg.MergeMethod != "" && repoCfg.MergeMethod != defaultMergeMethod) ||
		repoCfg.AutoMerge

	switch {
	case org.HasCustomRulesets(repo):
		for _, br := range managedBranches {
			findings = append(findings, checkCustomRepoRulesetInvariants(scope, existing, br, defaultBranch, org.OwnersAppID, org.AdminBypass)...)
		}
	case nonBaselineConfig:
		findings = append(findings, Finding{
			Scope:   scope,
			Check:   "rulesets:baseline",
			Status:  StatusDrift,
			Message: fmt.Sprintf("repo uses non-baseline repos.json config (branches=%q, merge_method=%q, auto_merge=%v); add %q to custom_rulesets_repos instead of applying baseline rulesets", repoCfg.Branches, repoCfg.MergeMethod, repoCfg.AutoMerge, repo),
		})
		for _, br := range managedBranches {
			findings = append(findings, checkCustomRepoRulesetInvariants(scope, existing, br, defaultBranch, org.OwnersAppID, org.AdminBypass)...)
		}
	default:
		wantProtect, err := rulesets.BaselineProtectMain(org.AdminBypass)
		if err != nil {
			return nil, err
		}
		wantOwners, err := rulesets.BaselineRequireOwners(org.AdminBypass, org.OwnersAppID)
		if err != nil {
			return nil, err
		}
		wantTags := rulesets.BaselineProtectTags(org.AdminBypass)
		for _, want := range []rulesets.Ruleset{wantProtect, wantOwners, wantTags} {
			if want.Name == "require-owners" && !allowCreateRequireOwners {
				hasExisting := slices.ContainsFunc(existing, func(rs rulesets.Ruleset) bool { return rs.Name == want.Name })
				if !hasExisting {
					findings = append(findings, Finding{
						Scope:   scope,
						Check:   "ruleset:require-owners",
						Status:  StatusDrift,
						Message: "skipping require-owners creation until root OWNERS and automation-nudge.yaml are valid",
					})
					continue
				}
			}
			f, updated, err := reconcileOneRuleset(ctx, api, org.Owner, repo, existing, want, apply)
			if err != nil {
				return nil, err
			}
			existing = updated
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

// extraRulesetConfigReason returns a non-empty explanation when current has extra rules, bypass actors,
// ref patterns, required check contexts, or stricter pull_request settings beyond desired so --fix does
// not silently drop repo-specific protections.
func extraRulesetConfigReason(current, desired rulesets.Ruleset) string {
	if current.Target != desired.Target {
		return fmt.Sprintf("target=%q (expected %q)", current.Target, desired.Target)
	}
	wantRuleByType := make(map[string]rulesets.Rule, len(desired.Rules))
	for _, r := range desired.Rules {
		wantRuleByType[r.Type] = r
	}
	var extraRules []string
	var extraChecks []string
	var stricterPR []string
	var customParams []string
	for _, r := range current.Rules {
		wantRule, ok := wantRuleByType[r.Type]
		if !ok {
			extraRules = append(extraRules, r.Type)
			continue
		}
		switch r.Type {
		case "required_status_checks":
			var curP, wantP rulesets.RequiredStatusChecksParameters
			if err := json.Unmarshal(r.Parameters, &curP); err != nil {
				extraRules = append(extraRules, r.Type+"(unreadable)")
				continue
			}
			if err := json.Unmarshal(wantRule.Parameters, &wantP); err == nil {
				wantCtx := make(map[string]bool, len(wantP.RequiredStatusChecks))
				for _, sc := range wantP.RequiredStatusChecks {
					wantCtx[sc.Context] = true
				}
				for _, sc := range curP.RequiredStatusChecks {
					if !wantCtx[sc.Context] {
						extraChecks = append(extraChecks, sc.Context)
					}
				}
				if curP.StrictRequiredStatusChecksPolicy && !wantP.StrictRequiredStatusChecksPolicy {
					customParams = append(customParams, "strict_required_status_checks_policy=true")
				}
				if !curP.DoNotEnforceOnCreate && wantP.DoNotEnforceOnCreate {
					customParams = append(customParams, "do_not_enforce_on_create=false")
				}
			}
		case "pull_request":
			var curP, wantP rulesets.PullRequestParameters
			if err := json.Unmarshal(r.Parameters, &curP); err != nil {
				extraRules = append(extraRules, r.Type+"(unreadable)")
				continue
			}
			if err := json.Unmarshal(wantRule.Parameters, &wantP); err == nil {
				if curP.RequiredApprovingReviewCount > wantP.RequiredApprovingReviewCount {
					stricterPR = append(stricterPR, fmt.Sprintf("required_approving_review_count=%d", curP.RequiredApprovingReviewCount))
				}
				if curP.RequireCodeOwnerReview && !wantP.RequireCodeOwnerReview {
					stricterPR = append(stricterPR, "require_code_owner_review=true")
				}
				if curP.RequireLastPushApproval && !wantP.RequireLastPushApproval {
					stricterPR = append(stricterPR, "require_last_push_approval=true")
				}
				if curP.RequiredReviewThreadResolution && !wantP.RequiredReviewThreadResolution {
					stricterPR = append(stricterPR, "required_review_thread_resolution=true")
				}
				for _, m := range curP.AllowedMergeMethods {
					if !slices.Contains(wantP.AllowedMergeMethods, m) {
						customParams = append(customParams, "allowed_merge_methods+="+m)
					}
				}
			}
		case "merge_queue":
			var curP, wantP config.MergeQueueParameters
			if err := json.Unmarshal(r.Parameters, &curP); err != nil {
				extraRules = append(extraRules, r.Type+"(unreadable)")
				continue
			}
			if err := json.Unmarshal(wantRule.Parameters, &wantP); err == nil && curP != wantP {
				customParams = append(customParams, "custom merge_queue parameters")
			}
		}
	}
	var extraActors []string
	for _, a := range current.BypassActors {
		if !slices.Contains(desired.BypassActors, a) {
			extraActors = append(extraActors, fmt.Sprintf("%s:%d(%s)", a.ActorType, a.ActorID, a.BypassMode))
		}
	}
	if len(current.BypassActors) == 0 && len(desired.BypassActors) > 0 {
		customParams = append(customParams, "fewer bypass_actors (stricter than baseline)")
	}
	var extraRefs []string
	for _, inc := range current.Conditions.RefName.Include {
		if !slices.Contains(desired.Conditions.RefName.Include, inc) {
			extraRefs = append(extraRefs, "include:"+inc)
		}
	}
	for _, exc := range current.Conditions.RefName.Exclude {
		if !slices.Contains(desired.Conditions.RefName.Exclude, exc) {
			extraRefs = append(extraRefs, "exclude:"+exc)
		}
	}
	var parts []string
	if len(extraRules) > 0 {
		slices.Sort(extraRules)
		parts = append(parts, "extra rules ["+strings.Join(extraRules, ", ")+"]")
	}
	if len(extraChecks) > 0 {
		slices.Sort(extraChecks)
		parts = append(parts, "extra required checks ["+strings.Join(extraChecks, ", ")+"]")
	}
	if len(stricterPR) > 0 {
		slices.Sort(stricterPR)
		parts = append(parts, "stricter pull_request ["+strings.Join(stricterPR, ", ")+"]")
	}
	if len(customParams) > 0 {
		slices.Sort(customParams)
		parts = append(parts, "custom rule params ["+strings.Join(customParams, ", ")+"]")
	}
	if len(extraActors) > 0 {
		slices.Sort(extraActors)
		parts = append(parts, "extra bypass_actors ["+strings.Join(extraActors, ", ")+"]")
	}
	if len(extraRefs) > 0 {
		slices.Sort(extraRefs)
		parts = append(parts, "extra ref patterns ["+strings.Join(extraRefs, ", ")+"]")
	}
	return strings.Join(parts, "; ")
}

func reconcileOneRuleset(ctx context.Context, api API, owner, repo string, existing []rulesets.Ruleset, want rulesets.Ruleset, apply bool) (Finding, []rulesets.Ruleset, error) {
	scope := owner + "/" + repo
	var matchIdxs []int
	for i, rs := range existing {
		if rs.Name == want.Name {
			matchIdxs = append(matchIdxs, i)
		}
	}
	switch len(matchIdxs) {
	case 0:
		if apply {
			created, err := api.CreateRuleset(ctx, owner, repo, want)
			if err != nil {
				return Finding{}, existing, fmt.Errorf("create ruleset %q in %s: %w", want.Name, scope, err)
			}
			rs := want
			if created != nil && created.ID > 0 {
				rs = *created
			}
			existing = append(existing, rs)
			return Finding{
				Scope:       scope,
				Check:       "ruleset:" + want.Name,
				Status:      StatusFixed,
				AutoFixable: true,
				Message:     "created ruleset " + want.Name,
			}, existing, nil
		}
		return Finding{
			Scope:       scope,
			Check:       "ruleset:" + want.Name,
			Status:      StatusDrift,
			AutoFixable: true,
			Message:     "missing ruleset " + want.Name,
		}, existing, nil
	case 1:
		idx := matchIdxs[0]
		cur := existing[idx]
		same, err := rulesets.RulesetsEqual(cur, want)
		if err != nil {
			return Finding{}, existing, fmt.Errorf("compare ruleset %q in %s: %w", want.Name, scope, err)
		}
		if same {
			return Finding{
				Scope:   scope,
				Check:   "ruleset:" + want.Name,
				Status:  StatusOK,
				Message: "up to date",
			}, existing, nil
		}
		if extra := extraRulesetConfigReason(cur, want); extra != "" {
			return Finding{
				Scope:   scope,
				Check:   "ruleset:" + want.Name,
				Status:  StatusDrift,
				Message: fmt.Sprintf("ruleset %s has non-baseline config (%s); refusing automatic overwrite (add repo to custom_rulesets_repos or reconcile manually)", want.Name, extra),
			}, existing, nil
		}
		if apply {
			updated, err := api.UpdateRuleset(ctx, owner, repo, cur.ID, want)
			if err != nil {
				return Finding{}, existing, fmt.Errorf("update ruleset %q in %s: %w", want.Name, scope, err)
			}
			rs := want
			rs.ID = cur.ID
			if updated != nil && updated.ID > 0 {
				rs = *updated
			}
			existing[idx] = rs
			return Finding{
				Scope:       scope,
				Check:       "ruleset:" + want.Name,
				Status:      StatusFixed,
				AutoFixable: true,
				Message:     "updated ruleset " + want.Name,
			}, existing, nil
		}
		return Finding{
			Scope:       scope,
			Check:       "ruleset:" + want.Name,
			Status:      StatusDrift,
			AutoFixable: true,
			Message:     "configuration drift on ruleset " + want.Name,
		}, existing, nil
	default:
		return Finding{
			Scope:   scope,
			Check:   "ruleset:" + want.Name,
			Status:  StatusDrift,
			Message: fmt.Sprintf("multiple rulesets named %q exist (%d found)", want.Name, len(matchIdxs)),
		}, existing, nil
	}
}

func refExcludeMatchesBranch(pat, branchRef string, isDefault bool) bool {
	if (isDefault && pat == "~DEFAULT_BRANCH") || pat == "~ALL" || pat == branchRef {
		return true
	}
	// Fail closed on GitHub fnmatch syntax beyond simple single-segment globs.
	if strings.Contains(pat, "**") || strings.ContainsAny(pat, `{[\`) {
		return true
	}
	matched, err := path.Match(pat, branchRef)
	return err != nil || matched
}

func refIncludeMatchesBranch(pat, branchRef string, isDefault bool) bool {
	if (isDefault && pat == "~DEFAULT_BRANCH") || pat == "~ALL" || pat == branchRef {
		return true
	}
	if strings.Contains(pat, "**") || strings.ContainsAny(pat, `{[\`) {
		return false
	}
	matched, err := path.Match(pat, branchRef)
	return err == nil && matched
}

func rulesetCoversBranch(rs rulesets.Ruleset, branch, defaultBranch string) bool {
	if rs.Target != "branch" || rs.Enforcement != "active" {
		return false
	}
	isDefault := branch == defaultBranch
	branchRef := "refs/heads/" + branch
	for _, exc := range rs.Conditions.RefName.Exclude {
		if refExcludeMatchesBranch(exc, branchRef, isDefault) {
			return false
		}
	}
	for _, inc := range rs.Conditions.RefName.Include {
		if refIncludeMatchesBranch(inc, branchRef, isDefault) {
			return true
		}
	}
	return false
}

func rulesetCoversDefaultBranch(rs rulesets.Ruleset, defaultBranch string) bool {
	return rulesetCoversBranch(rs, defaultBranch, defaultBranch)
}

func unexpectedBypassActors(actors []rulesets.BypassActor, adminBypass bool) []string {
	var bad []string
	for _, a := range actors {
		if adminBypass && a.ActorType == "RepositoryRole" && a.ActorID == 5 && a.BypassMode == "always" {
			continue
		}
		bad = append(bad, fmt.Sprintf("%s:%d(%s)", a.ActorType, a.ActorID, a.BypassMode))
	}
	slices.Sort(bad)
	return bad
}

func checkCustomRepoRulesetInvariants(scope string, existing []rulesets.Ruleset, branch, defaultBranch string, ownersAppID int64, adminBypass bool) []Finding {
	var (
		hasPinnedOwners  bool
		hasDeletion      bool
		hasNonFF         bool
		hasPullRequest   bool
		hasMergeQueue    bool
		hasBadMergeQueue bool
		bypassIssues     []string
	)
	for _, rs := range existing {
		if !rulesetCoversBranch(rs, branch, defaultBranch) {
			continue
		}
		carriesInvariant := false
		for _, r := range rs.Rules {
			switch r.Type {
			case "deletion":
				hasDeletion = true
				carriesInvariant = true
			case "non_fast_forward":
				hasNonFF = true
				carriesInvariant = true
			case "pull_request":
				hasPullRequest = true
				carriesInvariant = true
			case "merge_queue":
				hasMergeQueue = true
				carriesInvariant = true
				var mq config.MergeQueueParameters
				if err := json.Unmarshal(r.Parameters, &mq); err != nil || mq.MergeMethod != "SQUASH" {
					// owners-check merge_group verification always requires single-parent SQUASH merge queues.
					hasBadMergeQueue = true
				}
			case "required_status_checks":
				var params rulesets.RequiredStatusChecksParameters
				if err := json.Unmarshal(r.Parameters, &params); err != nil {
					continue
				}
				for _, sc := range params.RequiredStatusChecks {
					if sc.Context == "owners" && sc.IntegrationID != nil && *sc.IntegrationID == ownersAppID {
						hasPinnedOwners = true
						carriesInvariant = true
					}
				}
			}
		}
		if carriesInvariant {
			if bad := unexpectedBypassActors(rs.BypassActors, adminBypass); len(bad) > 0 {
				bypassIssues = append(bypassIssues, fmt.Sprintf("ruleset %q has unexpected bypass_actors [%s]", rs.Name, strings.Join(bad, ", ")))
			}
		}
	}

	var issues []string
	if !hasPinnedOwners {
		issues = append(issues, fmt.Sprintf("no active ruleset on %q pins owners check to integration_id %d", branch, ownersAppID))
	}
	if !hasDeletion {
		issues = append(issues, fmt.Sprintf("missing deletion protection on %q", branch))
	}
	if !hasNonFF {
		issues = append(issues, fmt.Sprintf("missing non_fast_forward protection on %q", branch))
	}
	if !hasPullRequest {
		issues = append(issues, fmt.Sprintf("missing pull_request rule on %q", branch))
	}
	if !hasMergeQueue {
		issues = append(issues, fmt.Sprintf("missing merge_queue on %q", branch))
	} else if hasBadMergeQueue {
		issues = append(issues, fmt.Sprintf("merge_queue merge_method on %q must be \"SQUASH\"", branch))
	}
	if len(bypassIssues) > 0 {
		slices.Sort(bypassIssues)
		issues = append(issues, bypassIssues...)
	}

	checkName := "rulesets:custom"
	if branch != defaultBranch {
		checkName = "rulesets:custom:" + branch
	}
	if len(issues) == 0 {
		return []Finding{{
			Scope:   scope,
			Check:   checkName,
			Status:  StatusOK,
			Message: fmt.Sprintf("custom rulesets on %q satisfy owners pin, deletion, non_fast_forward, pull_request, merge_queue, and bypass invariants", branch),
		}}
	}
	return []Finding{{
		Scope:   scope,
		Check:   checkName,
		Status:  StatusDrift,
		Message: strings.Join(issues, "; "),
	}}
}

func checkOwnersTree(ctx context.Context, api API, owner, repo string, snap *repoTreeSnapshot) (Finding, error) {
	scope := owner + "/" + repo
	if snap.truncated {
		return checkTruncatedRootOwners(ctx, api, owner, repo, snap)
	}

	var (
		ownersPaths   []string
		issues        []string
		sawRootOwners bool
	)
	for _, entry := range snap.entries {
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
		if clean == "OWNERS" {
			sawRootOwners = true
		}
		if entry.Mode != "100644" {
			issues = append(issues, fmt.Sprintf("%s has git mode %q, expected 100644", clean, entry.Mode))
			continue
		}
		ownersPaths = append(ownersPaths, clean)
	}
	slices.Sort(ownersPaths)

	for _, p := range ownersPaths {
		cf, err := api.GetContent(ctx, owner, repo, snap.headSHA, p)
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
		if p == "OWNERS" && len(cfg.Approvers) == 0 {
			issues = append(issues, "root OWNERS must list at least one approver")
		}
	}
	if !sawRootOwners {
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

func checkTruncatedRootOwners(ctx context.Context, api API, owner, repo string, snap *repoTreeSnapshot) (Finding, error) {
	scope := owner + "/" + repo
	var issues []string
	if aliasEntry, ok := snap.byPath["OWNERS_ALIASES"]; ok && aliasEntry.Type != "tree" {
		issues = append(issues, fmt.Sprintf("unsupported root OWNERS_ALIASES (type=%q mode=%q) exists", aliasEntry.Type, aliasEntry.Mode))
	}
	rootEntry, hasRoot := snap.byPath["OWNERS"]
	switch {
	case !hasRoot || rootEntry.Type == "tree":
		issues = append(issues, "root OWNERS file is missing")
	case rootEntry.Mode != "100644":
		issues = append(issues, fmt.Sprintf("OWNERS has git mode %q, expected 100644", rootEntry.Mode))
	default:
		cf, err := api.GetContent(ctx, owner, repo, snap.headSHA, "OWNERS")
		if err != nil {
			return Finding{}, fmt.Errorf("read OWNERS in %s: %w", scope, err)
		}
		data, err := cf.DecodeBytes()
		if err != nil {
			issues = append(issues, fmt.Sprintf("OWNERS: %v", err))
		} else if cfg, err := ParseOwners(data); err != nil {
			issues = append(issues, fmt.Sprintf("OWNERS: %v", err))
		} else if len(cfg.Approvers) == 0 {
			issues = append(issues, "root OWNERS must list at least one approver")
		}
	}
	// Fail closed on truncated trees so unverified subdirectory OWNERS never pass silently.
	issues = append(issues, "git tree truncated: validated root OWNERS only (subdirectory OWNERS not scanned)")
	return Finding{
		Scope:   scope,
		Check:   "owners",
		Status:  StatusDrift,
		Message: strings.Join(issues, "; "),
	}, nil
}

func checkCallerWorkflows(ctx context.Context, api API, org *config.OrgConfig, repo string, snap *repoTreeSnapshot, managedBranches []string) ([]Finding, bool, error) {
	scope := org.Owner + "/" + repo
	checks := []struct {
		path     string
		validate func([]byte) []string
	}{
		{
			path:     nudgeWorkflowPath,
			validate: func(b []byte) []string { return validateAutomationNudgeWorkflow(b, org, managedBranches) },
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
	nudgeValid := false
	for _, c := range checks {
		entry, exists := snap.byPath[c.path]
		if !exists {
			issues = append(issues, "missing "+c.path)
			continue
		}
		if !isRegularBlobEntry(entry) {
			issues = append(issues, fmt.Sprintf("%s has git type=%q mode=%q, expected regular file", c.path, entry.Type, entry.Mode))
			continue
		}
		cf, err := api.GetContent(ctx, org.Owner, repo, snap.headSHA, c.path)
		if err != nil {
			return nil, false, fmt.Errorf("read %s from %s: %w", c.path, scope, err)
		}
		data, err := cf.DecodeBytes()
		if err != nil {
			issues = append(issues, fmt.Sprintf("%s: %v", c.path, err))
			continue
		}
		errs := c.validate(data)
		if len(errs) == 0 && c.path == nudgeWorkflowPath {
			nudgeValid = true
		}
		for _, msg := range errs {
			issues = append(issues, fmt.Sprintf("%s: %s", c.path, msg))
		}
	}
	if len(issues) > 0 {
		return []Finding{{
			Scope:   scope,
			Check:   "workflows",
			Status:  StatusDrift,
			Message: strings.Join(issues, "; "),
		}}, nudgeValid, nil
	}
	return []Finding{{
		Scope:   scope,
		Check:   "workflows",
		Status:  StatusOK,
		Message: "required caller workflows valid for " + org.Owner,
	}}, nudgeValid, nil
}

// checkReleaseBranchOwnersAndWorkflows validates OWNERS, automation-nudge.yaml, and
// owners-review-trigger.yaml on a non-default managed branch (merge_group and pull_request_review
// load workflows from the target branch, and owners-check reads OWNERS from the target branch tip).
func checkReleaseBranchOwnersAndWorkflows(ctx context.Context, api API, org *config.OrgConfig, repo, branch string, managedBranches []string) ([]Finding, bool, error) {
	scope := org.Owner + "/" + repo
	headSHA, err := api.GetBranchHeadSHA(ctx, org.Owner, repo, branch)
	if err != nil {
		return nil, false, fmt.Errorf("resolve %s branch %q: %w", scope, branch, err)
	}
	snap, err := loadRepoTreeSnapshot(ctx, api, org.Owner, repo, headSHA)
	if err != nil {
		return nil, false, err
	}
	fOwners, err := checkOwnersTree(ctx, api, org.Owner, repo, snap)
	if err != nil {
		return nil, false, err
	}
	fOwners.Check = "owners:" + branch

	branchChecks := []struct {
		path     string
		validate func([]byte) []string
	}{
		{
			path:     nudgeWorkflowPath,
			validate: func(b []byte) []string { return validateAutomationNudgeWorkflow(b, org, managedBranches) },
		},
		{
			path:     reviewTriggerWorkflowPath,
			validate: validateReviewTriggerWorkflow,
		},
	}
	var wfIssues []string
	for _, c := range branchChecks {
		entry, exists := snap.byPath[c.path]
		if !exists {
			wfIssues = append(wfIssues, "missing "+c.path)
			continue
		}
		if !isRegularBlobEntry(entry) {
			wfIssues = append(wfIssues, fmt.Sprintf("%s has git type=%q mode=%q, expected regular file", c.path, entry.Type, entry.Mode))
			continue
		}
		cf, err := api.GetContent(ctx, org.Owner, repo, snap.headSHA, c.path)
		if err != nil {
			return nil, false, fmt.Errorf("read %s (%s) from %s: %w", c.path, branch, scope, err)
		}
		data, err := cf.DecodeBytes()
		if err != nil {
			wfIssues = append(wfIssues, fmt.Sprintf("%s: %v", c.path, err))
			continue
		}
		for _, msg := range c.validate(data) {
			wfIssues = append(wfIssues, fmt.Sprintf("%s: %s", c.path, msg))
		}
	}
	// If pr-gate.yaml exists on this release branch, validate it too because the pull_request_target
	// Actions policy allows that workflow path across all branches.
	prGateOK := true
	if _, prGateFinding, err := detectAndValidatePRGateWorkflow(ctx, api, org, repo, snap); err != nil {
		return nil, false, err
	} else if prGateFinding != nil {
		prGateOK = false
		wfIssues = append(wfIssues, prGateFinding.Message)
	}
	fWF := Finding{
		Scope:   scope,
		Check:   "workflows:" + branch,
		Status:  StatusOK,
		Message: "branch caller workflows valid for " + org.Owner,
	}
	if len(wfIssues) > 0 {
		fWF.Status = StatusDrift
		fWF.Message = strings.Join(wfIssues, "; ")
	}
	return []Finding{fOwners, fWF}, prGateOK, nil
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

func unexpectedOrgDCOBypassActors(actors []rulesets.BypassActor) []string {
	var bad []string
	for _, a := range actors {
		// Allow only Dependabot (29110) and the GitHub-managed merge-queue integration (262318,
		// configured on live org enforce-DCO rulesets) in exempt mode.
		if a.ActorType == "Integration" && a.BypassMode == "exempt" && (a.ActorID == 29110 || a.ActorID == 262318) {
			continue
		}
		bad = append(bad, fmt.Sprintf("%s:%d(%s)", a.ActorType, a.ActorID, a.BypassMode))
	}
	slices.Sort(bad)
	return bad
}

func checkOrgEnforceDCO(ctx context.Context, api API, org *config.OrgConfig) (Finding, error) {
	orgRulesets, err := api.ListOrgRulesets(ctx, org.Owner)
	if err != nil {
		return Finding{}, fmt.Errorf("list org rulesets for %s: %w", org.Owner, err)
	}
	var (
		unpinned     []string
		unreadable   []string
		bypassIssues []string
		foundDCO     bool
	)
	for _, rs := range orgRulesets {
		if rs.Target != "branch" || rs.Enforcement != "active" {
			continue
		}
		coversAllRefs := slices.Contains(rs.Conditions.RefName.Include, "~ALL") && len(rs.Conditions.RefName.Exclude) == 0
		coversPublicRepos := orgRulesetCoversPublicRepos(rs.Conditions)
		carriesDCO := false
		for _, r := range rs.Rules {
			if r.Type != "required_status_checks" {
				continue
			}
			var params rulesets.RequiredStatusChecksParameters
			if err := json.Unmarshal(r.Parameters, &params); err != nil {
				unreadable = append(unreadable, fmt.Sprintf("%s: %v", rs.Name, err))
				continue
			}
			for _, sc := range params.RequiredStatusChecks {
				if sc.IntegrationID == nil || *sc.IntegrationID <= 0 {
					unpinned = append(unpinned, fmt.Sprintf("%s:%s", rs.Name, sc.Context))
				}
				if coversAllRefs && coversPublicRepos && sc.Context == "DCO" && sc.IntegrationID != nil && *sc.IntegrationID == org.DCOAppID {
					foundDCO = true
					carriesDCO = true
				}
			}
		}
		if carriesDCO {
			if bad := unexpectedOrgDCOBypassActors(rs.BypassActors); len(bad) > 0 {
				bypassIssues = append(bypassIssues, fmt.Sprintf("org ruleset %q has unexpected bypass_actors [%s]", rs.Name, strings.Join(bad, ", ")))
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
	if len(unreadable) > 0 {
		slices.Sort(unreadable)
		issues = append(issues, "unreadable org required_status_checks: "+strings.Join(unreadable, ", "))
	}
	issues = append(issues, bypassIssues...)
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
	if c.RepositoryName != nil && c.RepositoryProperty == nil {
		return len(c.RepositoryName.Include) == 1 &&
			c.RepositoryName.Include[0] == "~ALL" &&
			len(c.RepositoryName.Exclude) == 0
	}
	if c.RepositoryProperty != nil && c.RepositoryName == nil {
		if len(c.RepositoryProperty.Exclude) != 0 || len(c.RepositoryProperty.Include) != 1 {
			return false
		}
		prop := c.RepositoryProperty.Include[0]
		return prop.Name == "visibility" && prop.Source == "system" && slices.Contains(prop.PropertyValues, "public")
	}
	return false
}
