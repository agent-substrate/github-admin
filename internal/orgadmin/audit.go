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
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/agent-substrate/github-admin/internal/config"
	"github.com/agent-substrate/github-admin/internal/rulesets"
)

// AuditOptions configures an org-wide drift audit and optional repair pass
type AuditOptions struct {
	Org           *config.OrgConfig
	ReposJSONPath string // optional local repos.json; defaults to <org>/<runner_repo>@refs/heads/main:repos.json
	Fix           bool
	DryRun        bool
}

// AuditResult collects all org-level and per-repo audit findings
type AuditResult struct {
	Owner    string
	Enrolled []string
	Findings []Finding
}

// HasDrift reports whether any unfixed drift finding remains
func (r *AuditResult) HasDrift() bool {
	for _, f := range r.Findings {
		if f.Status == StatusDrift {
			return true
		}
	}
	return false
}

// AutoFixableDriftCount returns how many remaining drift findings can be repaired with --fix --dry-run=false
func (r *AuditResult) AutoFixableDriftCount() int {
	n := 0
	for _, f := range r.Findings {
		if f.Status == StatusDrift && f.AutoFixable {
			n++
		}
	}
	return n
}

func loadRemoteReposJSON(ctx context.Context, api API, org *config.OrgConfig) (*ReposConfig, error) {
	cf, err := api.GetContent(ctx, org.Owner, org.RunnerRepo, "refs/heads/"+defaultBranchName, "repos.json")
	if err != nil {
		return nil, fmt.Errorf("read %s/%s repos.json: %w", org.Owner, org.RunnerRepo, err)
	}
	data, err := cf.DecodeBytes()
	if err != nil {
		return nil, fmt.Errorf("decode %s/%s repos.json: %w", org.Owner, org.RunnerRepo, err)
	}
	return ParseReposJSON(data, org)
}

func loadReposJSON(ctx context.Context, api API, opts AuditOptions) (*ReposConfig, error) {
	if opts.ReposJSONPath != "" {
		data, err := os.ReadFile(opts.ReposJSONPath)
		if err != nil {
			return nil, fmt.Errorf("read %q: %w", opts.ReposJSONPath, err)
		}
		return ParseReposJSON(data, opts.Org)
	}
	return loadRemoteReposJSON(ctx, api, opts.Org)
}

// Audit checks org automation state against repos.json and optionally repairs auto-fixable drift.
// On error, returns any partial findings recorded before the failure.
func Audit(ctx context.Context, api API, opts AuditOptions) (*AuditResult, error) {
	if opts.Org == nil {
		return nil, errors.New("org config is required")
	}
	org := opts.Org
	apply := opts.Fix && !opts.DryRun

	reposCfg, err := loadReposJSON(ctx, api, opts)
	if err != nil {
		return nil, err
	}

	enrolledNames := reposCfg.EnrolledNames()
	res := &AuditResult{
		Owner:    org.Owner,
		Enrolled: enrolledNames,
	}

	// 1. Check automation-runner workflow states (catches 60-day schedule auto-disable or manual disable).
	for _, wf := range []string{"sweep.yaml", "reconcile.yaml", "verify.yaml"} {
		f, err := checkWorkflowActive(ctx, api, org.Owner, org.RunnerRepo, wf, apply)
		if err != nil {
			return res, err
		}
		res.Findings = append(res.Findings, f)
	}

	// 2. Check org enforce-DCO ruleset pins DCO across public repos.
	fDCO, err := checkOrgEnforceDCO(ctx, api, org)
	if err != nil {
		return res, err
	}
	res.Findings = append(res.Findings, fDCO)

	// 3. Resolve enrolled repos against active public org repositories.
	publicRepos, err := api.ListPublicOrgRepos(ctx, org.Owner)
	if err != nil {
		return res, fmt.Errorf("list public repos for %s: %w", org.Owner, err)
	}
	publicByName := make(map[string]rulesets.Repository, len(publicRepos))
	publicByLower := make(map[string]rulesets.Repository, len(publicRepos))
	for _, r := range publicRepos {
		publicByName[r.Name] = r
		publicByLower[strings.ToLower(r.Name)] = r
	}

	var activeEnrolled []string
	var activeEnrolledIDs []int64
	allEnrolledResolved := true
	for _, name := range enrolledNames {
		scope := org.Owner + "/" + name
		r, exact := publicByName[name]
		if !exact {
			allEnrolledResolved = false
			if other, ci := publicByLower[strings.ToLower(name)]; ci {
				res.Findings = append(res.Findings, Finding{
					Scope:   scope,
					Check:   "enrolled-repo",
					Status:  StatusDrift,
					Message: fmt.Sprintf("repos.json entry %q casing does not match GitHub repo %q", name, other.Name),
				})
			} else {
				res.Findings = append(res.Findings, Finding{
					Scope:   scope,
					Check:   "enrolled-repo",
					Status:  StatusDrift,
					Message: "enrolled repository not found among public org repositories",
				})
			}
			continue
		}
		if r.Private || r.Archived || r.Disabled {
			allEnrolledResolved = false
			res.Findings = append(res.Findings, Finding{
				Scope:   scope,
				Check:   "enrolled-repo",
				Status:  StatusDrift,
				Message: fmt.Sprintf("enrolled repository is not active public (private=%v archived=%v disabled=%v)", r.Private, r.Archived, r.Disabled),
			})
			continue
		}
		activeEnrolled = append(activeEnrolled, name)
		activeEnrolledIDs = append(activeEnrolledIDs, r.ID)
	}
	slices.Sort(activeEnrolledIDs)

	// 4. Verify AUTOMATION_NUDGE_* org secret visibility and selected repositories match enrolled repos.
	for _, secretName := range nudgeSecretNames {
		f, err := checkAndFixOrgSecret(ctx, api, org.Owner, secretName, activeEnrolledIDs, allEnrolledResolved, apply)
		if err != nil {
			return res, err
		}
		res.Findings = append(res.Findings, f)
	}

	// 5. Audit each active enrolled repository.
	for _, name := range activeEnrolled {
		repoCfg := reposCfg.Enrolled[name]
		repoFindings, err := auditEnrolledRepo(ctx, api, org, name, repoCfg, apply)
		res.Findings = append(res.Findings, repoFindings...)
		if err != nil {
			return res, err
		}
	}

	return res, nil
}

func checkAndFixOrgSecret(ctx context.Context, api API, org, secretName string, wantIDs []int64, allResolved, apply bool) (Finding, error) {
	checkName := "org-secret:" + secretName
	sec, err := api.GetOrgSecret(ctx, org, secretName)
	if err != nil {
		if rulesets.IsNotFound(err) {
			return Finding{
				Scope:   org,
				Check:   checkName,
				Status:  StatusDrift,
				Message: "org secret does not exist",
			}, nil
		}
		return Finding{}, fmt.Errorf("get org secret %s/%s: %w", org, secretName, err)
	}
	if sec.Visibility != "selected" {
		return Finding{
			Scope:   org,
			Check:   checkName,
			Status:  StatusDrift,
			Message: fmt.Sprintf("visibility is %q, expected \"selected\"", sec.Visibility),
		}, nil
	}
	curRepos, err := api.ListOrgSecretRepos(ctx, org, secretName)
	if err != nil {
		return Finding{}, fmt.Errorf("list selected repos for %s/%s: %w", org, secretName, err)
	}
	curIDs := make([]int64, 0, len(curRepos))
	curNames := make([]string, 0, len(curRepos))
	for _, r := range curRepos {
		curIDs = append(curIDs, r.ID)
		curNames = append(curNames, r.Name)
	}
	slices.Sort(curIDs)
	slices.Sort(curNames)

	if slices.Equal(curIDs, wantIDs) {
		return Finding{
			Scope:   org,
			Check:   checkName,
			Status:  StatusOK,
			Message: fmt.Sprintf("visibility=selected (%d repo(s))", len(curIDs)),
		}, nil
	}
	if !allResolved {
		return Finding{
			Scope:   org,
			Check:   checkName,
			Status:  StatusDrift,
			Message: fmt.Sprintf("selected repos drifted (current: [%s]); skipping auto-fix until all repos.json entries resolve", strings.Join(curNames, ", ")),
		}, nil
	}
	if apply {
		if err := api.SetOrgSecretRepos(ctx, org, secretName, wantIDs); err != nil {
			return Finding{}, fmt.Errorf("set selected repos for %s/%s: %w", org, secretName, err)
		}
		return Finding{
			Scope:       org,
			Check:       checkName,
			Status:      StatusFixed,
			AutoFixable: true,
			Message:     fmt.Sprintf("synced selected repos to %d enrolled repo(s)", len(wantIDs)),
		}, nil
	}
	return Finding{
		Scope:       org,
		Check:       checkName,
		Status:      StatusDrift,
		AutoFixable: true,
		Message:     fmt.Sprintf("selected repos drifted (current: [%s], want %d enrolled repo(s))", strings.Join(curNames, ", "), len(wantIDs)),
	}, nil
}

func auditEnrolledRepo(ctx context.Context, api API, org *config.OrgConfig, repoName string, repoCfg EnrolledRepoConfig, apply bool) ([]Finding, error) {
	scope := org.Owner + "/" + repoName
	// ListPublicOrgRepos omits merge settings (returns null), so fetch each repo directly.
	repo, err := api.GetRepository(ctx, org.Owner, repoName)
	if err != nil {
		return nil, fmt.Errorf("get repository %s: %w", scope, err)
	}
	if err := checkRepoOwner(org, repo); err != nil {
		return nil, err
	}

	var findings []Finding
	defaultBranch := repo.DefaultBranch
	if defaultBranch == "" {
		defaultBranch = defaultBranchName
	}
	if repoCfg.DefaultBranch != "" && defaultBranch != repoCfg.DefaultBranch {
		findings = append(findings, Finding{
			Scope:   scope,
			Check:   "default-branch",
			Status:  StatusDrift,
			Message: fmt.Sprintf("GitHub default_branch is %q, repos.json configures %q", defaultBranch, repoCfg.DefaultBranch),
		})
	}

	fSettings, err := checkAndFixRepoSettings(ctx, api, org.Owner, repo, repoCfg.MergeMethod, false, apply)
	if err != nil {
		return findings, err
	}
	findings = append(findings, fSettings)

	fPVR, err := checkAndFixPVR(ctx, api, org.Owner, repoName, apply)
	if err != nil {
		return findings, err
	}
	findings = append(findings, fPVR)

	managedBranches, err := resolveManagedBranches(ctx, api, org.Owner, repoName, defaultBranch, repoCfg.Branches)
	if err != nil {
		return findings, err
	}

	headSHA, err := api.GetBranchHeadSHA(ctx, org.Owner, repoName, defaultBranch)
	if err != nil {
		return findings, fmt.Errorf("resolve %s default branch %q: %w", scope, defaultBranch, err)
	}
	snap, err := loadRepoTreeSnapshot(ctx, api, org.Owner, repoName, headSHA)
	if err != nil {
		return findings, err
	}

	fOwners, err := checkOwnersTree(ctx, api, org.Owner, repoName, snap)
	if err != nil {
		return findings, err
	}
	findings = append(findings, fOwners)

	fWorkflows, nudgeValid, err := checkCallerWorkflows(ctx, api, org, repoName, snap, managedBranches)
	if err != nil {
		return findings, err
	}
	findings = append(findings, fWorkflows...)

	releasePRGateValid := true
	for _, br := range managedBranches {
		if br == defaultBranch {
			continue
		}
		fBranch, brPRGateOK, err := checkReleaseBranchOwnersAndWorkflows(ctx, api, org, repoName, br, managedBranches)
		if err != nil {
			return findings, err
		}
		if !brPRGateOK {
			releasePRGateValid = false
		}
		findings = append(findings, fBranch...)
	}

	includePRGate, prGateFinding, err := detectAndValidatePRGateWorkflow(ctx, api, org, repoName, snap)
	if err != nil {
		return findings, err
	}
	if prGateFinding != nil {
		findings = append(findings, *prGateFinding)
	}
	if !releasePRGateValid {
		includePRGate = false
	}

	fPolicies, err := checkAndFixActionsPolicies(ctx, api, org.Owner, repoName, nudgeValid, includePRGate, apply)
	if err != nil {
		return findings, err
	}
	findings = append(findings, fPolicies...)

	for _, br := range managedBranches {
		fClassic, err := checkClassicBranchProtection(ctx, api, org.Owner, repoName, br)
		if err != nil {
			return findings, err
		}
		findings = append(findings, fClassic)
	}

	// On already-enrolled repos, recreate missing require-owners so merges fail closed.
	fRulesets, err := checkAndFixRepoRulesets(ctx, api, org, repoName, defaultBranch, managedBranches, repoCfg, true, apply)
	if err != nil {
		return findings, err
	}
	findings = append(findings, fRulesets...)

	wfStates := []string{"automation-nudge.yaml", "automation-sweep-nudge.yaml", "owners-review-trigger.yaml", "retest.yaml"}
	if _, hasPRGate := snap.byPath[prGateWorkflowPath]; hasPRGate {
		wfStates = append(wfStates, "pr-gate.yaml")
	}
	for _, wf := range wfStates {
		fWF, err := checkWorkflowActive(ctx, api, org.Owner, repoName, wf, apply)
		if err != nil {
			return findings, err
		}
		findings = append(findings, fWF)
	}

	return findings, nil
}
