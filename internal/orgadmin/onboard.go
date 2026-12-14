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
	"time"

	"github.com/agent-substrate/github-admin/internal/config"
	"github.com/agent-substrate/github-admin/internal/rulesets"
)

const (
	defaultTemplateWaitTimeout = 30 * time.Second
	templatePollInterval       = 2 * time.Second
)

// OnboardOptions configures repository onboarding
type OnboardOptions struct {
	Org                *config.OrgConfig
	Repo               string
	CreateFromTemplate bool
	Description        string
	IncludePRGate      *bool // nil auto-detects .github/workflows/pr-gate.yaml
	DryRun             bool
	WaitTimeout        time.Duration
	Sleep              func(context.Context, time.Duration) error
}

// OnboardResult captures actions and validation findings from Onboard
type OnboardResult struct {
	Owner    string
	Repo     string
	Enrolled bool
	Findings []Finding
}

// HasDrift reports whether any non-fixed drift finding remains
func (r *OnboardResult) HasDrift() bool {
	for _, f := range r.Findings {
		if f.Status == StatusDrift {
			return true
		}
	}
	return false
}

// Onboard bootstraps a public repository with baseline settings, PVR, Actions policy, and rulesets,
// then validates OWNERS and caller workflows for the target org.
func Onboard(ctx context.Context, api API, opts OnboardOptions) (*OnboardResult, error) {
	if opts.Org == nil {
		return nil, errors.New("org config is required")
	}
	if err := config.ValidateBareName(opts.Repo); err != nil {
		return nil, fmt.Errorf("invalid repo name %q: %w", opts.Repo, err)
	}
	if opts.Org.IsReservedRepo(opts.Repo) {
		return nil, fmt.Errorf("reserved repository %q cannot be onboarded", opts.Repo)
	}

	org := opts.Org
	scope := org.Owner + "/" + opts.Repo
	apply := !opts.DryRun
	res := &OnboardResult{
		Owner: org.Owner,
		Repo:  opts.Repo,
	}

	repo, err := api.GetRepository(ctx, org.Owner, opts.Repo)
	if err != nil {
		if !rulesets.IsNotFound(err) {
			return nil, fmt.Errorf("get repository %s: %w", scope, err)
		}
		if !opts.CreateFromTemplate {
			return nil, fmt.Errorf("repository %s does not exist (pass --create-from-template to create it from %s/%s)", scope, org.Owner, org.TemplateRepo)
		}
		if !apply {
			prGateDesc := "auto (detected after creation)"
			if opts.IncludePRGate != nil {
				prGateDesc = fmt.Sprintf("%v", *opts.IncludePRGate)
			}
			res.Findings = append(res.Findings,
				Finding{Scope: scope, Check: "repository", Status: StatusDrift, AutoFixable: true, Message: fmt.Sprintf("would create public repo from %s/%s", org.Owner, org.TemplateRepo)},
				Finding{Scope: scope, Check: "repo-settings", Status: StatusDrift, AutoFixable: true, Message: "would enable squash-only merge and delete_branch_on_merge"},
				Finding{Scope: scope, Check: "private-vulnerability-reporting", Status: StatusDrift, AutoFixable: true, Message: "would enable private vulnerability reporting"},
				Finding{Scope: scope, Check: "actions-policy", Status: StatusDrift, AutoFixable: true, Message: fmt.Sprintf("would create %s (include_pr_gate=%s)", ActionsPolicyName, prGateDesc)},
			)
			if org.HasCustomRulesets(opts.Repo) {
				res.Findings = append(res.Findings, Finding{Scope: scope, Check: "rulesets:custom", Status: StatusOK, Message: "custom-managed rulesets (skipped baseline)"})
			} else {
				res.Findings = append(res.Findings,
					Finding{Scope: scope, Check: "ruleset:protect-main", Status: StatusDrift, AutoFixable: true, Message: "would create baseline protect-main"},
					Finding{Scope: scope, Check: "ruleset:require-owners", Status: StatusDrift, AutoFixable: true, Message: fmt.Sprintf("would create baseline require-owners (integration_id=%d)", org.OwnersAppID)},
				)
			}
			return res, nil
		}

		created, err := api.CreateRepoFromTemplate(ctx, org.Owner, org.TemplateRepo, org.Owner, opts.Repo, opts.Description)
		if err != nil {
			return nil, fmt.Errorf("create %s from template %s/%s: %w", scope, org.Owner, org.TemplateRepo, err)
		}
		res.Findings = append(res.Findings, Finding{
			Scope:       scope,
			Check:       "repository",
			Status:      StatusFixed,
			AutoFixable: true,
			Message:     fmt.Sprintf("created public repo from %s/%s", org.Owner, org.TemplateRepo),
		})
		repo, err = waitForTemplateRepo(ctx, api, org.Owner, created.Name, opts.WaitTimeout, opts.Sleep)
		if err != nil {
			return nil, fmt.Errorf("wait for %s template initialization: %w", scope, err)
		}
	} else {
		if opts.CreateFromTemplate {
			return nil, fmt.Errorf("repository %s already exists", scope)
		}
		if repo.Private {
			return nil, fmt.Errorf("repository %s is private (automation-runner supports active public repositories only)", scope)
		}
		if repo.Archived || repo.Disabled {
			return nil, fmt.Errorf("repository %s is archived or disabled", scope)
		}
		if repo.Name != opts.Repo {
			return nil, fmt.Errorf("repository casing mismatch: passed %q, canonical GitHub name is %q", opts.Repo, repo.Name)
		}
		res.Findings = append(res.Findings, Finding{
			Scope:   scope,
			Check:   "repository",
			Status:  StatusOK,
			Message: fmt.Sprintf("active public repo (id=%d, default_branch=%s)", repo.ID, repo.DefaultBranch),
		})
	}

	defaultBranch := repo.DefaultBranch
	if defaultBranch == "" {
		defaultBranch = defaultBranchName
	}

	// Best-effort check whether repo is already enrolled in automation-runner/repos.json.
	if reposCfg, err := loadRemoteReposJSON(ctx, api, org); err == nil {
		_, res.Enrolled = reposCfg.Enrolled[repo.Name]
	}

	fSettings, err := checkAndFixRepoSettings(ctx, api, org.Owner, repo, defaultMergeMethod, apply)
	if err != nil {
		return nil, err
	}
	res.Findings = append(res.Findings, fSettings)

	fPVR, err := checkAndFixPVR(ctx, api, org.Owner, repo.Name, apply)
	if err != nil {
		return nil, err
	}
	res.Findings = append(res.Findings, fPVR)

	headSHA, err := api.GetBranchHeadSHA(ctx, org.Owner, repo.Name, defaultBranch)
	if err != nil {
		return nil, fmt.Errorf("resolve %s default branch %q: %w", scope, defaultBranch, err)
	}

	var includePRGate bool
	if opts.IncludePRGate != nil {
		includePRGate = *opts.IncludePRGate
	} else {
		detected, wfFinding, err := detectPRGateWorkflow(ctx, api, org.Owner, repo.Name, headSHA)
		if err != nil {
			return nil, err
		}
		if wfFinding != nil {
			res.Findings = append(res.Findings, *wfFinding)
		}
		includePRGate = detected
	}

	fPolicies, err := checkAndFixActionsPolicies(ctx, api, org.Owner, repo.Name, includePRGate, apply)
	if err != nil {
		return nil, err
	}
	res.Findings = append(res.Findings, fPolicies...)

	fClassic, err := checkClassicBranchProtection(ctx, api, org.Owner, repo.Name, defaultBranch)
	if err != nil {
		return nil, err
	}
	res.Findings = append(res.Findings, fClassic)

	fRulesets, err := checkAndFixRepoRulesets(ctx, api, org, repo.Name, defaultBranch, defaultMergeMethod, apply)
	if err != nil {
		return nil, err
	}
	res.Findings = append(res.Findings, fRulesets...)

	fOwners, err := checkOwnersTree(ctx, api, org.Owner, repo.Name, headSHA)
	if err != nil {
		return nil, err
	}
	res.Findings = append(res.Findings, fOwners)

	fWorkflows, err := checkCallerWorkflows(ctx, api, org, repo.Name, headSHA)
	if err != nil {
		return nil, err
	}
	res.Findings = append(res.Findings, fWorkflows...)

	return res, nil
}

func waitForTemplateRepo(ctx context.Context, api API, owner, repo string, timeout time.Duration, sleep func(context.Context, time.Duration) error) (*rulesets.Repository, error) {
	if timeout <= 0 {
		timeout = defaultTemplateWaitTimeout
	}
	if sleep == nil {
		sleep = sleepContext
	}
	deadline := time.Now().Add(timeout)
	for {
		r, err := api.GetRepository(ctx, owner, repo)
		if err == nil && r.DefaultBranch != "" {
			if _, shaErr := api.GetBranchHeadSHA(ctx, owner, repo, r.DefaultBranch); shaErr == nil {
				return r, nil
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out after %s waiting for default branch to populate", timeout)
		}
		if err := sleep(ctx, templatePollInterval); err != nil {
			return nil, err
		}
	}
}
