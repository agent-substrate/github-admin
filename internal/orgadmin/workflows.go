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
	"fmt"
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
)

type workflowDoc struct {
	On   yaml.Node `yaml:"on"`
	Jobs map[string]struct {
		If   string `yaml:"if"`
		Uses string `yaml:"uses"`
	} `yaml:"jobs"`
}

func parseWorkflow(data []byte) (*workflowDoc, map[string]bool, error) {
	var doc workflowDoc
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}
	events, err := extractWorkflowEvents(doc.On)
	if err != nil {
		return nil, nil, err
	}
	return &doc, events, nil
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

func hasQuotedLogin(expr, login string) bool {
	return strings.Contains(expr, "'"+login+"'") || strings.Contains(expr, `"`+login+`"`)
}

func validateAutomationNudgeWorkflow(data []byte, org *config.OrgConfig) []string {
	doc, events, err := parseWorkflow(data)
	if err != nil {
		return []string{fmt.Sprintf("invalid YAML: %v", err)}
	}
	var errs []string
	if events["schedule"] {
		errs = append(errs, "must not define on.schedule (use automation-sweep-nudge.yaml so 60-day schedule auto-disable does not pause PR nudges)")
	}
	if !events["pull_request_target"] {
		errs = append(errs, "missing on.pull_request_target trigger")
	}
	foundNudgeJob := false
	for _, name := range sortedJobNames(doc) {
		job := doc.Jobs[name]
		if !strings.HasPrefix(job.Uses, reusableNudgePrefix) {
			continue
		}
		foundNudgeJob = true
		if !hasQuotedLogin(job.If, org.OwnersBotLogin) {
			errs = append(errs, fmt.Sprintf("job %q if: missing org owners bot filter %q", name, org.OwnersBotLogin))
		}
		if !hasQuotedLogin(job.If, org.MergeBotLogin) {
			errs = append(errs, fmt.Sprintf("job %q if: missing org merge bot filter %q", name, org.MergeBotLogin))
		}
	}
	if !foundNudgeJob {
		errs = append(errs, fmt.Sprintf("missing job calling %s<ref>", reusableNudgePrefix))
	}
	return errs
}

func validateSweepNudgeWorkflow(data []byte) []string {
	doc, events, err := parseWorkflow(data)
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
	foundJob := false
	for _, job := range doc.Jobs {
		if strings.HasPrefix(job.Uses, reusableNudgePrefix) {
			foundJob = true
			break
		}
	}
	if !foundJob {
		errs = append(errs, fmt.Sprintf("missing job calling %s<ref>", reusableNudgePrefix))
	}
	return errs
}

func validateReviewTriggerWorkflow(data []byte) []string {
	_, events, err := parseWorkflow(data)
	if err != nil {
		return []string{fmt.Sprintf("invalid YAML: %v", err)}
	}
	var errs []string
	if !events["pull_request_review"] {
		errs = append(errs, "missing on.pull_request_review trigger")
	}
	if events["pull_request_target"] {
		errs = append(errs, "must not define on.pull_request_target")
	}
	return errs
}

func validateRetestWorkflow(data []byte, org *config.OrgConfig) []string {
	doc, events, err := parseWorkflow(data)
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
		if !strings.HasPrefix(job.Uses, reusableRetestPrefix) {
			continue
		}
		foundJob = true
		if !hasQuotedLogin(job.If, org.OwnersBotLogin) {
			errs = append(errs, fmt.Sprintf("job %q if: missing org owners bot filter %q", name, org.OwnersBotLogin))
		}
		if !hasQuotedLogin(job.If, org.MergeBotLogin) {
			errs = append(errs, fmt.Sprintf("job %q if: missing org merge bot filter %q", name, org.MergeBotLogin))
		}
	}
	if !foundJob {
		errs = append(errs, fmt.Sprintf("missing job calling %s<ref>", reusableRetestPrefix))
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
