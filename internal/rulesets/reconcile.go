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
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/agent-substrate/github-admin/internal/config"
)

// API is the GitHub interface required to plan and apply ruleset changes
type API interface {
	ListBranches(ctx context.Context, owner, repo string) ([]string, error)
	ListRulesets(ctx context.Context, owner, repo string) ([]Ruleset, error)
	CreateRuleset(ctx context.Context, owner, repo string, rs Ruleset) (*Ruleset, error)
	UpdateRuleset(ctx context.Context, owner, repo string, id int64, rs Ruleset) (*Ruleset, error)
	DeleteRuleset(ctx context.Context, owner, repo string, id int64) error
}

// ActionKind classifies a planned ruleset operation
type ActionKind string

const (
	ActionCreate ActionKind = "create"
	ActionUpdate ActionKind = "update"
	ActionDelete ActionKind = "delete"
	ActionNoop   ActionKind = "noop"
)

// PlannedAction represents one desired reconciliation step
type PlannedAction struct {
	Kind       ActionKind
	Name       string
	ExistingID int64
	Desired    *Ruleset
	Reason     string
}

// Plan computes the desired ruleset diff against live branches and rulesets without mutating GitHub
func Plan(ctx context.Context, api API, cfg *config.RepoConfig) ([]PlannedAction, error) {
	branches, err := api.ListBranches(ctx, cfg.Owner, cfg.Repo)
	if err != nil {
		return nil, fmt.Errorf("failed to list branches: %w", err)
	}
	existing, err := api.ListRulesets(ctx, cfg.Owner, cfg.Repo)
	if err != nil {
		return nil, fmt.Errorf("failed to list rulesets: %w", err)
	}

	existingByName := make(map[string][]Ruleset, len(existing))
	for _, rs := range existing {
		existingByName[rs.Name] = append(existingByName[rs.Name], rs)
	}

	desired := make(map[string]Ruleset)
	var branchRE *regexp.Regexp
	if cfg.ReleaseMergeQueues.Enabled {
		branchRE, err = config.CompileBranchPattern(cfg.ReleaseMergeQueues.BranchPattern)
		if err != nil {
			return nil, err
		}
		activeBranches, err := filterActiveReleaseBranches(branches, branchRE, cfg.ReleaseMergeQueues.ExcludeBranches)
		if err != nil {
			return nil, err
		}
		for _, br := range activeBranches {
			rs, err := buildReleaseMergeQueueRuleset(cfg, br)
			if err != nil {
				return nil, err
			}
			desired[rs.Name] = rs
		}
	}
	if cfg.RequireOwners.Enabled {
		rs, err := buildRequireOwnersRuleset(cfg)
		if err != nil {
			return nil, err
		}
		if _, dup := desired[rs.Name]; dup {
			return nil, fmt.Errorf("duplicate desired ruleset name %q", rs.Name)
		}
		desired[rs.Name] = rs
	}

	names := make([]string, 0, len(desired))
	for name := range desired {
		names = append(names, name)
	}
	slices.Sort(names)

	var actions []PlannedAction
	for _, name := range names {
		want := desired[name]
		matches := existingByName[name]
		if len(matches) > 1 {
			return nil, fmt.Errorf("multiple rulesets named %q exist (%d found)", name, len(matches))
		}
		if len(matches) == 0 {
			actions = append(actions, PlannedAction{
				Kind:    ActionCreate,
				Name:    name,
				Desired: &want,
				Reason:  "ruleset does not exist",
			})
			continue
		}
		cur := matches[0]
		same, err := RulesetsEqual(cur, want)
		if err != nil {
			return nil, fmt.Errorf("failed to compare ruleset %q: %w", name, err)
		}
		if same {
			actions = append(actions, PlannedAction{
				Kind:       ActionNoop,
				Name:       name,
				ExistingID: cur.ID,
				Desired:    &want,
				Reason:     "up to date",
			})
			continue
		}
		actions = append(actions, PlannedAction{
			Kind:       ActionUpdate,
			Name:       name,
			ExistingID: cur.ID,
			Desired:    &want,
			Reason:     "configuration drift detected",
		})
	}

	if cfg.ReleaseMergeQueues.Enabled && cfg.ReleaseMergeQueues.PruneDeleted {
		existingNames := make([]string, 0, len(existingByName))
		for name := range existingByName {
			existingNames = append(existingNames, name)
		}
		slices.Sort(existingNames)
		for _, name := range existingNames {
			if _, keep := desired[name]; keep {
				continue
			}
			matches := existingByName[name]
			managed := slices.ContainsFunc(matches, func(rs Ruleset) bool {
				return isManagedMergeQueueRuleset(rs, cfg.ReleaseMergeQueues.RulesetPrefix, branchRE)
			})
			if !managed {
				continue
			}
			if len(matches) > 1 {
				return nil, fmt.Errorf("multiple rulesets named %q exist (%d found)", name, len(matches))
			}
			actions = append(actions, PlannedAction{
				Kind:       ActionDelete,
				Name:       name,
				ExistingID: matches[0].ID,
				Reason:     "branch no longer active",
			})
		}
	}

	return actions, nil
}

// Apply executes planned ruleset actions (no-op when dryRun is true)
func Apply(ctx context.Context, api API, owner, repo string, actions []PlannedAction, dryRun bool) error {
	if dryRun {
		return nil
	}
	for _, a := range actions {
		switch a.Kind {
		case ActionNoop:
			continue
		case ActionCreate:
			if _, err := api.CreateRuleset(ctx, owner, repo, *a.Desired); err != nil {
				return fmt.Errorf("failed to create ruleset %q: %w", a.Name, err)
			}
		case ActionUpdate:
			if _, err := api.UpdateRuleset(ctx, owner, repo, a.ExistingID, *a.Desired); err != nil {
				return fmt.Errorf("failed to update ruleset %q (id %d): %w", a.Name, a.ExistingID, err)
			}
		case ActionDelete:
			if err := api.DeleteRuleset(ctx, owner, repo, a.ExistingID); err != nil {
				return fmt.Errorf("failed to delete ruleset %q (id %d): %w", a.Name, a.ExistingID, err)
			}
		default:
			return fmt.Errorf("unknown planned action kind %q for ruleset %q", a.Kind, a.Name)
		}
	}
	return nil
}

func isManagedMergeQueueRuleset(rs Ruleset, prefix string, branchRE *regexp.Regexp) bool {
	suffix, ok := strings.CutPrefix(rs.Name, prefix)
	if !ok || !branchRE.MatchString(suffix) {
		return false
	}
	return slices.ContainsFunc(rs.Rules, func(r Rule) bool {
		return r.Type == "merge_queue"
	})
}

func filterActiveReleaseBranches(branches []string, re *regexp.Regexp, excludeBranches []string) ([]string, error) {
	var out []string
	for _, b := range branches {
		if !re.MatchString(b) {
			continue
		}
		excluded := false
		for _, pat := range excludeBranches {
			matched, err := path.Match(pat, b)
			if err != nil {
				return nil, err
			}
			if matched {
				excluded = true
				break
			}
		}
		if !excluded {
			out = append(out, b)
		}
	}
	slices.Sort(out)
	return out, nil
}

var fnmatchEscaper = strings.NewReplacer(
	`\`, `\\`,
	`*`, `\*`,
	`?`, `\?`,
	`[`, `\[`,
	`]`, `\]`,
	`{`, `\{`,
	`}`, `\}`,
)

func adminBypassActors(enabled bool) []BypassActor {
	if !enabled {
		return []BypassActor{}
	}
	// RepositoryRole ID 5 is repository admin. Mode "always" avoids blocking reverts if owners-check breaks.
	return []BypassActor{{ActorID: 5, ActorType: "RepositoryRole", BypassMode: "always"}}
}

// StatusCheck represents one required status check entry in a ruleset
type StatusCheck struct {
	Context       string `json:"context"`
	IntegrationID *int64 `json:"integration_id"`
}

// RequiredStatusChecksParameters holds GitHub required_status_checks rule parameters
type RequiredStatusChecksParameters struct {
	DoNotEnforceOnCreate             bool          `json:"do_not_enforce_on_create"`
	StrictRequiredStatusChecksPolicy bool          `json:"strict_required_status_checks_policy"`
	RequiredStatusChecks             []StatusCheck `json:"required_status_checks"`
}

// PullRequestParameters holds the baseline GitHub pull_request rule parameters
type PullRequestParameters struct {
	RequiredApprovingReviewCount   int      `json:"required_approving_review_count"`
	DismissStaleReviewsOnPush      bool     `json:"dismiss_stale_reviews_on_push"`
	RequireCodeOwnerReview         bool     `json:"require_code_owner_review"`
	RequireLastPushApproval        bool     `json:"require_last_push_approval"`
	RequiredReviewThreadResolution bool     `json:"required_review_thread_resolution"`
	AllowedMergeMethods            []string `json:"allowed_merge_methods"`
}

// BaselineMergeQueueParameters returns the default SQUASH merge queue settings for onboarded repos
func BaselineMergeQueueParameters() config.MergeQueueParameters {
	return config.MergeQueueParameters{
		CheckResponseTimeoutMinutes: 60,
		GroupingStrategy:            "ALLGREEN",
		MaxEntriesToBuild:           5,
		MaxEntriesToMerge:           5,
		MergeMethod:                 "SQUASH",
		MinEntriesToMerge:           1,
		MinEntriesToMergeWaitMins:   5,
	}
}

// BaselineProtectMain returns the default protect-main ruleset matching repo-template
func BaselineProtectMain(adminBypass bool) (Ruleset, error) {
	prParams, err := json.Marshal(PullRequestParameters{
		RequiredApprovingReviewCount:   0,
		DismissStaleReviewsOnPush:      true,
		RequireCodeOwnerReview:         false,
		RequireLastPushApproval:        false,
		RequiredReviewThreadResolution: false,
		AllowedMergeMethods:            []string{"squash"},
	})
	if err != nil {
		return Ruleset{}, err
	}
	mqParams, err := json.Marshal(BaselineMergeQueueParameters())
	if err != nil {
		return Ruleset{}, err
	}
	return Ruleset{
		Name:         "protect-main",
		Target:       "branch",
		Enforcement:  "active",
		BypassActors: adminBypassActors(adminBypass),
		Conditions: Conditions{
			RefName: RefNameCondition{
				Include: []string{"~DEFAULT_BRANCH"},
				Exclude: []string{},
			},
		},
		Rules: []Rule{
			{Type: "deletion"},
			{Type: "non_fast_forward"},
			{Type: "pull_request", Parameters: prParams},
			{Type: "merge_queue", Parameters: mqParams},
		},
	}, nil
}

// BaselineRequireOwners returns the default require-owners ruleset pinned to integrationID
func BaselineRequireOwners(adminBypass bool, integrationID int64) (Ruleset, error) {
	if integrationID <= 0 {
		return Ruleset{}, fmt.Errorf("owners integration_id must be > 0, got %d", integrationID)
	}
	return buildRequireOwnersRuleset(&config.RepoConfig{
		AdminBypass: adminBypass,
		RequireOwners: config.RequireOwnersConfig{
			Enabled:       true,
			RulesetName:   "require-owners",
			Context:       "owners",
			IntegrationID: integrationID,
			Include:       []string{"~DEFAULT_BRANCH"},
			Exclude:       []string{},
		},
	})
}

// BaselineProtectTags returns the default tag-immutability ruleset on refs/tags/v*
// so Write maintainers can create new release tags while published tags cannot be overwritten or deleted.
func BaselineProtectTags(adminBypass bool) Ruleset {
	return Ruleset{
		Name:         "protect-tags",
		Target:       "tag",
		Enforcement:  "active",
		BypassActors: adminBypassActors(adminBypass),
		Conditions: Conditions{
			RefName: RefNameCondition{
				Include: []string{"refs/tags/v*"},
				Exclude: []string{},
			},
		},
		Rules: []Rule{
			{Type: "update"},
			{Type: "deletion"},
			{Type: "non_fast_forward"},
		},
	}
}

func buildReleaseMergeQueueRuleset(cfg *config.RepoConfig, branch string) (Ruleset, error) {
	params, err := json.Marshal(cfg.ReleaseMergeQueues.Parameters)
	if err != nil {
		return Ruleset{}, err
	}
	return Ruleset{
		Name:         cfg.ReleaseMergeQueues.RulesetPrefix + branch,
		Target:       "branch",
		Enforcement:  "active",
		BypassActors: adminBypassActors(cfg.AdminBypass),
		Conditions: Conditions{
			RefName: RefNameCondition{
				Include: []string{"refs/heads/" + fnmatchEscaper.Replace(branch)},
				Exclude: []string{},
			},
		},
		Rules: []Rule{{Type: "merge_queue", Parameters: params}},
	}, nil
}

func buildRequireOwnersRuleset(cfg *config.RepoConfig) (Ruleset, error) {
	integrationID := cfg.RequireOwners.IntegrationID
	params, err := json.Marshal(RequiredStatusChecksParameters{
		DoNotEnforceOnCreate:             true,
		StrictRequiredStatusChecksPolicy: false,
		RequiredStatusChecks: []StatusCheck{{
			Context:       cfg.RequireOwners.Context,
			IntegrationID: &integrationID,
		}},
	})
	if err != nil {
		return Ruleset{}, err
	}
	inc := slices.Clone(cfg.RequireOwners.Include)
	exc := slices.Clone(cfg.RequireOwners.Exclude)
	if exc == nil {
		exc = []string{}
	}
	return Ruleset{
		Name:         cfg.RequireOwners.RulesetName,
		Target:       "branch",
		Enforcement:  "active",
		BypassActors: adminBypassActors(cfg.AdminBypass),
		Conditions: Conditions{
			RefName: RefNameCondition{Include: inc, Exclude: exc},
		},
		Rules: []Rule{{Type: "required_status_checks", Parameters: params}},
	}, nil
}

// RulesetsEqual reports whether current matches desired for all managed ruleset fields
func RulesetsEqual(current, desired Ruleset) (bool, error) {
	if current.Name != desired.Name || current.Target != desired.Target || current.Enforcement != desired.Enforcement {
		return false, nil
	}
	if !slices.Equal(sortedStrings(current.Conditions.RefName.Include), sortedStrings(desired.Conditions.RefName.Include)) ||
		!slices.Equal(sortedStrings(current.Conditions.RefName.Exclude), sortedStrings(desired.Conditions.RefName.Exclude)) {
		return false, nil
	}
	if !slices.Equal(sortedBypassActors(current.BypassActors), sortedBypassActors(desired.BypassActors)) {
		return false, nil
	}
	if len(current.Rules) != len(desired.Rules) {
		return false, nil
	}
	curRules := sortedRules(current.Rules)
	wantRules := sortedRules(desired.Rules)
	for i := range wantRules {
		if curRules[i].Type != wantRules[i].Type {
			return false, nil
		}
		same, err := ruleParamsEqual(curRules[i].Parameters, wantRules[i].Parameters)
		if err != nil || !same {
			return same, err
		}
	}
	return true, nil
}

func sortedStrings(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

func sortedBypassActors(in []BypassActor) []BypassActor {
	out := slices.Clone(in)
	slices.SortFunc(out, func(a, b BypassActor) int {
		return cmp.Or(
			cmp.Compare(a.ActorType, b.ActorType),
			cmp.Compare(a.ActorID, b.ActorID),
			cmp.Compare(a.BypassMode, b.BypassMode),
		)
	})
	return out
}

func sortedRules(in []Rule) []Rule {
	out := slices.Clone(in)
	slices.SortFunc(out, func(a, b Rule) int {
		return cmp.Compare(a.Type, b.Type)
	})
	return out
}

func ruleParamsEqual(current, desired json.RawMessage) (bool, error) {
	if len(desired) == 0 {
		return len(current) == 0, nil
	}
	if len(current) == 0 {
		return false, nil
	}
	var curMap, wantMap map[string]json.RawMessage
	if err := json.Unmarshal(current, &curMap); err != nil {
		return false, err
	}
	if err := json.Unmarshal(desired, &wantMap); err != nil {
		return false, err
	}
	for k, wv := range wantMap {
		cv, ok := curMap[k]
		if !ok {
			return false, nil
		}
		if k == "required_status_checks" {
			same, err := statusChecksEqual(cv, wv)
			if err != nil || !same {
				return same, err
			}
			continue
		}
		same, err := jsonValuesEqual(cv, wv)
		if err != nil || !same {
			return same, err
		}
	}
	return true, nil
}

func statusChecksEqual(current, desired json.RawMessage) (bool, error) {
	var cur, want []StatusCheck
	if err := json.Unmarshal(current, &cur); err != nil {
		return false, err
	}
	if err := json.Unmarshal(desired, &want); err != nil {
		return false, err
	}
	cmpCheck := func(a, b StatusCheck) int {
		return cmp.Or(
			cmp.Compare(a.Context, b.Context),
			compareOptionalInt64(a.IntegrationID, b.IntegrationID),
		)
	}
	slices.SortFunc(cur, cmpCheck)
	slices.SortFunc(want, cmpCheck)
	return slices.EqualFunc(cur, want, func(a, b StatusCheck) bool {
		return cmpCheck(a, b) == 0
	}), nil
}

func compareOptionalInt64(a, b *int64) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	default:
		return cmp.Compare(*a, *b)
	}
}

func decodeJSONValue(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func jsonValuesEqual(a, b json.RawMessage) (bool, error) {
	va, err := decodeJSONValue(a)
	if err != nil {
		return false, err
	}
	vb, err := decodeJSONValue(b)
	if err != nil {
		return false, err
	}
	if na, ok := va.(json.Number); ok {
		if nb, ok := vb.(json.Number); ok {
			ia, erra := na.Int64()
			ib, errb := nb.Int64()
			if erra == nil && errb == nil {
				return ia == ib, nil
			}
		}
	}
	return reflect.DeepEqual(va, vb), nil
}
