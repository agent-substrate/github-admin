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
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/agent-substrate/github-admin/internal/config"
	"gopkg.in/yaml.v3"
)

const (
	nudgeWorkflowPath         = ".github/workflows/automation-nudge.yaml"
	sweepNudgeWorkflowPath    = ".github/workflows/automation-sweep-nudge.yaml"
	reviewTriggerWorkflowPath = ".github/workflows/owners-review-trigger.yaml"
	retestWorkflowPath        = ".github/workflows/retest.yaml"
	prGateWorkflowPath        = ".github/workflows/pr-gate.yaml"

	reusableNudgePrefix  = "agent-substrate/github-automation/.github/workflows/nudge.yaml@"
	reusableRetestPrefix = "agent-substrate/github-automation/.github/workflows/retest.yaml@"
	reusablePRGatePrefix = "agent-substrate/github-automation/.github/workflows/pr-gate.yaml@"
)

type parsedJob struct {
	If          string         `yaml:"if"`
	Uses        string         `yaml:"uses"`
	Permissions yaml.Node      `yaml:"permissions"`
	With        map[string]any `yaml:"with"`
	Secrets     yaml.Node      `yaml:"secrets"`
	Steps       yaml.Node      `yaml:"steps"`
}

type workflowDoc struct {
	Name        string               `yaml:"name"`
	On          yaml.Node            `yaml:"on"`
	Permissions yaml.Node            `yaml:"permissions"`
	Jobs        map[string]parsedJob `yaml:"jobs"`
}

func parseWorkflowStrict(data []byte) (*workflowDoc, map[string]bool, error) {
	var root yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&root); err != nil {
		return nil, nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("workflow must contain a single YAML document")
	}
	if err := checkUniqueYAMLKeys(&root); err != nil {
		return nil, nil, err
	}
	var doc workflowDoc
	if err := root.Decode(&doc); err != nil {
		return nil, nil, err
	}
	events, err := extractWorkflowEvents(doc.On)
	if err != nil {
		return nil, nil, err
	}
	return &doc, events, nil
}

func checkUniqueYAMLKeys(n *yaml.Node) error {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.AliasNode {
		return fmt.Errorf("YAML alias on line %d is not allowed", n.Line)
	}
	if n.Kind == yaml.MappingNode {
		seen := make(map[string]struct{}, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			// Reject non-scalar keys and merge keys before root.Decode so yaml.v3 cannot panic on unhashable keys.
			if k.Kind != yaml.ScalarNode {
				return fmt.Errorf("non-scalar YAML mapping key on line %d is not allowed", k.Line)
			}
			if k.Tag == "!!merge" || k.Value == "<<" {
				return fmt.Errorf("YAML merge key '<<' on line %d is not allowed", k.Line)
			}
			keyStr := k.Value
			if _, dup := seen[keyStr]; dup {
				return fmt.Errorf("duplicate YAML key %q on line %d", keyStr, k.Line)
			}
			seen[keyStr] = struct{}{}
			if err := checkUniqueYAMLKeys(n.Content[i+1]); err != nil {
				return err
			}
		}
		return nil
	}
	for _, c := range n.Content {
		if err := checkUniqueYAMLKeys(c); err != nil {
			return err
		}
	}
	return nil
}

func extractWorkflowEvents(n yaml.Node) (map[string]bool, error) {
	events := make(map[string]bool)
	switch n.Kind {
	case 0:
		return events, nil
	case yaml.ScalarNode:
		if n.Value != "" {
			events[n.Value] = true
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if item.Kind == yaml.ScalarNode && item.Value != "" {
				events[item.Value] = true
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Kind == yaml.ScalarNode && n.Content[i].Value != "" {
				events[n.Content[i].Value] = true
			}
		}
	default:
		return nil, fmt.Errorf("unexpected YAML node kind %d for 'on'", n.Kind)
	}
	return events, nil
}

func isEmptyPermissions(n yaml.Node) bool {
	return n.Kind == yaml.MappingNode && len(n.Content) == 0
}

func isLowerHex40(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validatePinnedAutomationRef(uses, prefix string) (string, bool) {
	ref, ok := strings.CutPrefix(uses, prefix)
	if !ok {
		return "", false
	}
	if ref == "v1" || isLowerHex40(ref) {
		return ref, true
	}
	return "", false
}

func hasActorNotEqual(expr, login string) bool {
	escaped := regexp.QuoteMeta(login)
	re := regexp.MustCompile(`github\.actor\s*!=\s*(?:'` + escaped + `'|"` + escaped + `")`)
	return re.MatchString(expr)
}

func hasExplicitNudgeSecrets(n yaml.Node) error {
	if n.Kind == yaml.ScalarNode && n.Value == "inherit" {
		return errors.New("secrets must pass explicit AUTOMATION_NUDGE_* keys instead of secrets: inherit")
	}
	if n.Kind != yaml.MappingNode {
		return errors.New("secrets must be an explicit mapping with AUTOMATION_NUDGE_CLIENT_ID and AUTOMATION_NUDGE_PRIVATE_KEY")
	}
	keys := make(map[string]bool, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		keys[n.Content[i].Value] = true
	}
	if !keys[NudgeClientIDSecret] || !keys[NudgePrivateKeySecret] {
		return errors.New("secrets mapping must declare AUTOMATION_NUDGE_CLIENT_ID and AUTOMATION_NUDGE_PRIVATE_KEY")
	}
	return nil
}

type pushBranchFilter struct {
	matchesAll     bool
	branches       []string
	branchesIgnore []string
	tagsOnly       bool
}

func extractPushBranchFilter(onNode yaml.Node) pushBranchFilter {
	if onNode.Kind == yaml.SequenceNode {
		for _, item := range onNode.Content {
			if item.Kind == yaml.ScalarNode && item.Value == "push" {
				return pushBranchFilter{matchesAll: true}
			}
		}
		return pushBranchFilter{}
	}
	if onNode.Kind != yaml.MappingNode {
		return pushBranchFilter{}
	}
	for i := 0; i+1 < len(onNode.Content); i += 2 {
		if onNode.Content[i].Value != "push" {
			continue
		}
		pushVal := onNode.Content[i+1]
		if pushVal.Kind != yaml.MappingNode {
			// bare "push:" with no filters triggers on all branches
			return pushBranchFilter{matchesAll: true}
		}
		var (
			hasBranches       bool
			hasBranchesIgnore bool
			hasTags           bool
			branches          []string
			branchesIgnore    []string
		)
		readSeq := func(n *yaml.Node) ([]string, bool) {
			if n.Kind != yaml.SequenceNode {
				return nil, false
			}
			var out []string
			for _, item := range n.Content {
				if item.Kind == yaml.ScalarNode && strings.TrimSpace(item.Value) != "" {
					out = append(out, strings.TrimSpace(item.Value))
				}
			}
			return out, true
		}
		for j := 0; j+1 < len(pushVal.Content); j += 2 {
			k := pushVal.Content[j].Value
			v := pushVal.Content[j+1]
			switch k {
			case "branches":
				hasBranches = true
				p, ok := readSeq(v)
				if !ok {
					return pushBranchFilter{}
				}
				branches = p
			case "branches-ignore":
				hasBranchesIgnore = true
				p, ok := readSeq(v)
				if !ok {
					return pushBranchFilter{}
				}
				branchesIgnore = p
			case "tags", "tags-ignore":
				hasTags = true
			}
		}
		switch {
		case hasBranches:
			return pushBranchFilter{branches: branches}
		case hasBranchesIgnore:
			return pushBranchFilter{branchesIgnore: branchesIgnore}
		case hasTags:
			// GitHub Actions disables branch pushes when tags/tags-ignore is set without branches.
			return pushBranchFilter{tagsOnly: true}
		default:
			return pushBranchFilter{matchesAll: true}
		}
	}
	return pushBranchFilter{}
}

func validateAutomationNudgeWorkflow(data []byte, org *config.OrgConfig, managedBranches []string) []string {
	doc, events, err := parseWorkflowStrict(data)
	if err != nil {
		return []string{fmt.Sprintf("invalid YAML: %v", err)}
	}
	var errs []string
	if events["schedule"] {
		errs = append(errs, "must not define on.schedule (use automation-sweep-nudge.yaml so 60-day schedule auto-disable does not pause PR nudges)")
	}
	for _, req := range []string{"pull_request_target", "merge_group", "workflow_run", "issue_comment", "push"} {
		if !events[req] {
			errs = append(errs, "missing on."+req+" trigger")
		}
	}
	if events["push"] && len(managedBranches) > 0 {
		pf := extractPushBranchFilter(doc.On)
		switch {
		case pf.matchesAll:
		case pf.tagsOnly:
			errs = append(errs, "on.push sets tags/tags-ignore without branches, disabling branch push triggers")
		case len(pf.branchesIgnore) > 0:
			for _, br := range managedBranches {
				if matchBranchPatterns(br, pf.branchesIgnore) {
					errs = append(errs, fmt.Sprintf("on.push.branches-ignore %v excludes managed branch %q", pf.branchesIgnore, br))
				}
			}
		default:
			for _, br := range managedBranches {
				if !matchBranchPatterns(br, pf.branches) {
					errs = append(errs, fmt.Sprintf("on.push.branches %v does not cover managed branch %q", pf.branches, br))
				}
			}
		}
	}
	if !isEmptyPermissions(doc.Permissions) {
		errs = append(errs, "top-level permissions must be {}")
	}
	if len(doc.Jobs) == 0 {
		return append(errs, "missing nudge job")
	}
	foundNudgeJob := false
	for _, name := range sortedJobNames(doc) {
		job := doc.Jobs[name]
		if job.Permissions.Kind != 0 {
			errs = append(errs, fmt.Sprintf("job %q must not declare job-level permissions", name))
		}
		if job.Steps.Kind != 0 {
			errs = append(errs, fmt.Sprintf("job %q must not define inline steps", name))
			continue
		}
		if _, ok := validatePinnedAutomationRef(job.Uses, reusableNudgePrefix); !ok {
			errs = append(errs, fmt.Sprintf("job %q uses %q must call %s<v1|40-hex-sha>", name, job.Uses, reusableNudgePrefix))
			continue
		}
		foundNudgeJob = true
		if err := hasExplicitNudgeSecrets(job.Secrets); err != nil {
			errs = append(errs, fmt.Sprintf("job %q: %v", name, err))
		}
		if !hasActorNotEqual(job.If, org.OwnersBotLogin) {
			errs = append(errs, fmt.Sprintf("job %q if: missing org owners bot filter %q", name, org.OwnersBotLogin))
		}
		if !hasActorNotEqual(job.If, org.MergeBotLogin) {
			errs = append(errs, fmt.Sprintf("job %q if: missing org merge bot filter %q", name, org.MergeBotLogin))
		}
	}
	if !foundNudgeJob {
		errs = append(errs, fmt.Sprintf("missing job calling %s<v1|40-hex-sha>", reusableNudgePrefix))
	}
	return errs
}

func validateSweepNudgeWorkflow(data []byte) []string {
	doc, events, err := parseWorkflowStrict(data)
	if err != nil {
		return []string{fmt.Sprintf("invalid YAML: %v", err)}
	}
	var errs []string
	if !events["schedule"] {
		errs = append(errs, "missing on.schedule trigger")
	}
	if events["pull_request_target"] {
		errs = append(errs, "must not define on.pull_request_target")
	}
	if !isEmptyPermissions(doc.Permissions) {
		errs = append(errs, "top-level permissions must be {}")
	}
	foundJob := false
	for _, name := range sortedJobNames(doc) {
		job := doc.Jobs[name]
		if job.Permissions.Kind != 0 {
			errs = append(errs, fmt.Sprintf("job %q must not declare job-level permissions", name))
		}
		if job.Steps.Kind != 0 {
			errs = append(errs, fmt.Sprintf("job %q must not define inline steps", name))
			continue
		}
		if _, ok := validatePinnedAutomationRef(job.Uses, reusableNudgePrefix); !ok {
			errs = append(errs, fmt.Sprintf("job %q uses %q must call %s<v1|40-hex-sha>", name, job.Uses, reusableNudgePrefix))
			continue
		}
		foundJob = true
		if err := hasExplicitNudgeSecrets(job.Secrets); err != nil {
			errs = append(errs, fmt.Sprintf("job %q: %v", name, err))
		}
	}
	if !foundJob {
		errs = append(errs, fmt.Sprintf("missing job calling %s<v1|40-hex-sha>", reusableNudgePrefix))
	}
	return errs
}

func validateReviewTriggerWorkflow(data []byte) []string {
	doc, events, err := parseWorkflowStrict(data)
	if err != nil {
		return []string{fmt.Sprintf("invalid YAML: %v", err)}
	}
	var errs []string
	if doc.Name != "owners-review-trigger" {
		errs = append(errs, fmt.Sprintf("name is %q, expected \"owners-review-trigger\"", doc.Name))
	}
	if !events["pull_request_review"] {
		errs = append(errs, "missing on.pull_request_review trigger")
	}
	if events["pull_request_target"] {
		errs = append(errs, "must not define on.pull_request_target")
	}
	if !isEmptyPermissions(doc.Permissions) {
		errs = append(errs, "top-level permissions must be {}")
	}
	hasStepJob := false
	for _, name := range sortedJobNames(doc) {
		job := doc.Jobs[name]
		if job.Permissions.Kind != 0 {
			errs = append(errs, fmt.Sprintf("job %q must not declare job-level permissions", name))
		}
		if job.Steps.Kind == yaml.SequenceNode && len(job.Steps.Content) > 0 {
			hasStepJob = true
		}
	}
	if !hasStepJob {
		errs = append(errs, "missing job with at least one step")
	}
	return errs
}

func validateRetestWorkflow(data []byte, org *config.OrgConfig) []string {
	doc, events, err := parseWorkflowStrict(data)
	if err != nil {
		return []string{fmt.Sprintf("invalid YAML: %v", err)}
	}
	var errs []string
	if !events["issue_comment"] {
		errs = append(errs, "missing on.issue_comment trigger")
	}
	if events["pull_request_target"] {
		errs = append(errs, "must not define on.pull_request_target")
	}
	foundJob := false
	for _, name := range sortedJobNames(doc) {
		job := doc.Jobs[name]
		if job.Permissions.Kind != 0 {
			errs = append(errs, fmt.Sprintf("job %q must not declare job-level permissions", name))
		}
		if job.Steps.Kind != 0 {
			errs = append(errs, fmt.Sprintf("job %q must not define inline steps", name))
			continue
		}
		ref, ok := validatePinnedAutomationRef(job.Uses, reusableRetestPrefix)
		if !ok {
			errs = append(errs, fmt.Sprintf("job %q uses %q must call %s<v1|40-hex-sha>", name, job.Uses, reusableRetestPrefix))
			continue
		}
		foundJob = true
		if job.Secrets.Kind != 0 {
			errs = append(errs, fmt.Sprintf("job %q must not pass secrets to retest.yaml", name))
		}
		if autoRef, _ := job.With["automation_ref"].(string); autoRef != ref {
			errs = append(errs, fmt.Sprintf("job %q with.automation_ref %q must match uses ref %q", name, autoRef, ref))
		}
		if !hasActorNotEqual(job.If, org.OwnersBotLogin) {
			errs = append(errs, fmt.Sprintf("job %q if: missing org owners bot filter %q", name, org.OwnersBotLogin))
		}
		if !hasActorNotEqual(job.If, org.MergeBotLogin) {
			errs = append(errs, fmt.Sprintf("job %q if: missing org merge bot filter %q", name, org.MergeBotLogin))
		}
	}
	if !foundJob {
		errs = append(errs, fmt.Sprintf("missing job calling %s<v1|40-hex-sha>", reusableRetestPrefix))
	}
	return errs
}

func validatePRGateWorkflow(data []byte, org *config.OrgConfig) []string {
	doc, events, err := parseWorkflowStrict(data)
	if err != nil {
		return []string{fmt.Sprintf("invalid YAML: %v", err)}
	}
	var errs []string
	if !events["pull_request_target"] {
		errs = append(errs, "missing on.pull_request_target trigger")
	}
	if events["schedule"] {
		errs = append(errs, "must not define on.schedule")
	}
	if len(doc.Jobs) == 0 {
		return append(errs, "missing pr-gate job")
	}
	foundJob := false
	for _, name := range sortedJobNames(doc) {
		job := doc.Jobs[name]
		if job.Permissions.Kind != 0 {
			errs = append(errs, fmt.Sprintf("job %q must not declare job-level permissions", name))
		}
		if job.Steps.Kind != 0 {
			errs = append(errs, fmt.Sprintf("job %q must not define inline steps", name))
			continue
		}
		ref, ok := validatePinnedAutomationRef(job.Uses, reusablePRGatePrefix)
		if !ok {
			errs = append(errs, fmt.Sprintf("job %q uses %q must call %s<v1|40-hex-sha>", name, job.Uses, reusablePRGatePrefix))
			continue
		}
		foundJob = true
		if job.Secrets.Kind != 0 {
			errs = append(errs, fmt.Sprintf("job %q must not pass secrets to pr-gate.yaml", name))
		}
		if autoRef, _ := job.With["automation_ref"].(string); autoRef != ref {
			errs = append(errs, fmt.Sprintf("job %q with.automation_ref %q must match uses ref %q", name, autoRef, ref))
		}
		if !hasActorNotEqual(job.If, org.OwnersBotLogin) {
			errs = append(errs, fmt.Sprintf("job %q if: missing org owners bot filter %q", name, org.OwnersBotLogin))
		}
		if !hasActorNotEqual(job.If, org.MergeBotLogin) {
			errs = append(errs, fmt.Sprintf("job %q if: missing org merge bot filter %q", name, org.MergeBotLogin))
		}
	}
	if !foundJob {
		errs = append(errs, fmt.Sprintf("missing job calling %s<v1|40-hex-sha>", reusablePRGatePrefix))
	}
	return errs
}

func sortedJobNames(doc *workflowDoc) []string {
	names := make([]string, 0, len(doc.Jobs))
	for name := range doc.Jobs {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
