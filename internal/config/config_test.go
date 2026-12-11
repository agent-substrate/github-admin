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

package config

import (
	"path/filepath"
	"testing"
)

func TestLoadRepoConfigs(t *testing.T) {
	files := []struct {
		file             string
		owner            string
		repo             string
		wantMergeQueues  bool
		wantRequireOwner bool
	}{
		{file: "substrate.yaml", owner: "agent-substrate", repo: "substrate", wantMergeQueues: true, wantRequireOwner: false},
	}
	for _, tc := range files {
		t.Run(tc.file, func(t *testing.T) {
			cfg, err := LoadFile(filepath.Join("..", "..", "config", tc.file))
			if err != nil {
				t.Fatalf("failed to load config/%s: %v", tc.file, err)
			}
			if cfg.Owner != tc.owner || cfg.Repo != tc.repo {
				t.Errorf("unexpected owner/repo: got %s/%s, want %s/%s", cfg.Owner, cfg.Repo, tc.owner, tc.repo)
			}
			if cfg.ReleaseMergeQueues.Enabled != tc.wantMergeQueues {
				t.Errorf("release_merge_queues.enabled: got %v, want %v", cfg.ReleaseMergeQueues.Enabled, tc.wantMergeQueues)
			}
			if cfg.RequireOwners.Enabled != tc.wantRequireOwner {
				t.Errorf("require_owners.enabled: got %v, want %v", cfg.RequireOwners.Enabled, tc.wantRequireOwner)
			}
		})
	}
}

func TestParseValidation(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{
			name: "unknown field fails closed",
			yaml: "owner: a\nrepo: b\nextra: true\n",
		},
		{
			name: "require_owners enabled without integration_id fails",
			yaml: "owner: a\nrepo: b\nrequire_owners:\n  enabled: true\n  ruleset_name: require-owners\n  context: owners\n  include: ['~DEFAULT_BRANCH']\n",
		},
		{
			name: "invalid merge method fails",
			yaml: "owner: a\nrepo: b\nrelease_merge_queues:\n  enabled: true\n  ruleset_prefix: mq-\n  branch_pattern: '^release-[0-9]+\\.[0-9]+$'\n  parameters:\n    merge_method: FASTFORWARD\n    grouping_strategy: ALLGREEN\n    max_entries_to_build: 5\n    max_entries_to_merge: 5\n    min_entries_to_merge: 1\n    check_response_timeout_minutes: 60\n",
		},
		{
			name: "MERGE method rejected",
			yaml: "owner: a\nrepo: b\nrelease_merge_queues:\n  enabled: true\n  ruleset_prefix: mq-\n  branch_pattern: '^release-[0-9]+\\.[0-9]+$'\n  parameters:\n    merge_method: MERGE\n    grouping_strategy: ALLGREEN\n    max_entries_to_build: 5\n    max_entries_to_merge: 5\n    min_entries_to_merge: 1\n    check_response_timeout_minutes: 60\n",
		},
		{
			name: "REBASE method rejected",
			yaml: "owner: a\nrepo: b\nrelease_merge_queues:\n  enabled: true\n  ruleset_prefix: mq-\n  branch_pattern: '^release-[0-9]+\\.[0-9]+$'\n  parameters:\n    merge_method: REBASE\n    grouping_strategy: ALLGREEN\n    max_entries_to_build: 5\n    max_entries_to_merge: 5\n    min_entries_to_merge: 1\n    check_response_timeout_minutes: 60\n",
		},
		{
			name: "HEADGREEN grouping strategy rejected",
			yaml: "owner: a\nrepo: b\nrelease_merge_queues:\n  enabled: true\n  ruleset_prefix: mq-\n  branch_pattern: '^release-[0-9]+\\.[0-9]+$'\n  parameters:\n    merge_method: SQUASH\n    grouping_strategy: HEADGREEN\n    max_entries_to_build: 5\n    max_entries_to_merge: 5\n    min_entries_to_merge: 1\n    check_response_timeout_minutes: 60\n",
		},
		{
			name: "negative wait minutes rejected",
			yaml: "owner: a\nrepo: b\nrelease_merge_queues:\n  enabled: true\n  ruleset_prefix: mq-\n  branch_pattern: '^release-[0-9]+\\.[0-9]+$'\n  parameters:\n    merge_method: SQUASH\n    grouping_strategy: ALLGREEN\n    max_entries_to_build: 5\n    max_entries_to_merge: 5\n    min_entries_to_merge: 1\n    min_entries_to_merge_wait_minutes: -1\n    check_response_timeout_minutes: 60\n",
		},
		{
			name: "min_entries_to_merge above max_entries_to_merge rejected",
			yaml: "owner: a\nrepo: b\nrelease_merge_queues:\n  enabled: true\n  ruleset_prefix: mq-\n  branch_pattern: '^release-[0-9]+\\.[0-9]+$'\n  parameters:\n    merge_method: SQUASH\n    grouping_strategy: ALLGREEN\n    max_entries_to_build: 5\n    max_entries_to_merge: 2\n    min_entries_to_merge: 3\n    check_response_timeout_minutes: 60\n",
		},
		{
			name: "max_entries_to_merge above max_entries_to_build rejected",
			yaml: "owner: a\nrepo: b\nrelease_merge_queues:\n  enabled: true\n  ruleset_prefix: mq-\n  branch_pattern: '^release-[0-9]+\\.[0-9]+$'\n  parameters:\n    merge_method: SQUASH\n    grouping_strategy: ALLGREEN\n    max_entries_to_build: 3\n    max_entries_to_merge: 4\n    min_entries_to_merge: 1\n    check_response_timeout_minutes: 60\n",
		},
		{
			name: "unbalanced group in branch_pattern rejected",
			yaml: "owner: a\nrepo: b\nrelease_merge_queues:\n  enabled: true\n  ruleset_prefix: mq-\n  branch_pattern: 'foo)(bar'\n  parameters:\n    merge_method: SQUASH\n    grouping_strategy: ALLGREEN\n    max_entries_to_build: 1\n    max_entries_to_merge: 1\n    min_entries_to_merge: 1\n    check_response_timeout_minutes: 60\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.yaml)); err == nil {
				t.Fatal("expected validation error, got nil")
			}
		})
	}
}

func TestParseValidBoundaryValues(t *testing.T) {
	raw := "owner: a\nrepo: b\nrelease_merge_queues:\n  enabled: true\n  ruleset_prefix: mq-\n  branch_pattern: '^release-[0-9]+\\.[0-9]+$'\n  parameters:\n    merge_method: SQUASH\n    grouping_strategy: ALLGREEN\n    max_entries_to_build: 1\n    max_entries_to_merge: 1\n    min_entries_to_merge: 1\n    min_entries_to_merge_wait_minutes: 0\n    check_response_timeout_minutes: 1\n"
	if _, err := Parse([]byte(raw)); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
}

func TestCompileBranchPatternAnchored(t *testing.T) {
	tests := []struct {
		pattern string
		branch  string
		want    bool
	}{
		{pattern: `release-1\.1`, branch: "release-1.1", want: true},
		{pattern: `release-1\.1`, branch: "pre-release-1.1", want: false},
		{pattern: `release-1\.1`, branch: "release-1.1-rc1", want: false},
		{pattern: `^release-1\.0|release-2\.0$`, branch: "release-1.0", want: true},
		{pattern: `^release-1\.0|release-2\.0$`, branch: "release-1.0-extra", want: false},
		{pattern: `^release-1\.0|release-2\.0$`, branch: "pre-release-2.0", want: false},
		{pattern: `(?m)^release-1\.1$`, branch: "x\nrelease-1.1", want: false},
	}
	for _, tc := range tests {
		re, err := CompileBranchPattern(tc.pattern)
		if err != nil {
			t.Fatalf("CompileBranchPattern(%q) failed: %v", tc.pattern, err)
		}
		if got := re.MatchString(tc.branch); got != tc.want {
			t.Errorf("pattern %q matching %q: got %v, want %v", tc.pattern, tc.branch, got, tc.want)
		}
	}
}
