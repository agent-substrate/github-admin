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
	"strings"
	"testing"
)

func TestLoadCheckedInOrgConfigs(t *testing.T) {
	files := []struct {
		name      string
		wantOwner string
		wantAppID int64
		wantSub   bool
	}{
		{"agent-substrate.yaml", "agent-substrate", 6176653, true},
		{"agent-substrate-plugins.yaml", "agent-substrate-plugins", 6176671, false},
	}
	for _, tc := range files {
		p := filepath.Join("..", "..", "config", "orgs", tc.name)
		cfg, err := LoadOrgFile(p)
		if err != nil {
			t.Fatalf("LoadOrgFile(%q) failed: %v", p, err)
		}
		if cfg.Owner != tc.wantOwner {
			t.Errorf("%s: got owner %q, want %q", tc.name, cfg.Owner, tc.wantOwner)
		}
		if cfg.OwnersAppID != tc.wantAppID {
			t.Errorf("%s: got owners_app_id %d, want %d", tc.name, cfg.OwnersAppID, tc.wantAppID)
		}
		if !cfg.IsReservedRepo("AUTOMATION-RUNNER") || !cfg.IsReservedRepo("github-admin") || !cfg.IsReservedRepo("github-automation") {
			t.Errorf("%s: expected infra repos to be reserved", tc.name)
		}
		if cfg.IsReservedRepo("repo-template") {
			t.Errorf("%s: repo-template should not be reserved", tc.name)
		}
		if cfg.HasCustomRulesets("Substrate") != tc.wantSub {
			t.Errorf("%s: HasCustomRulesets(Substrate) = %v, want %v", tc.name, cfg.HasCustomRulesets("Substrate"), tc.wantSub)
		}
	}
}

func TestParseOrgValidation(t *testing.T) {
	validBase := `
owner: example-org
runner_repo: automation-runner
template_repo: repo-template
admin_bypass: true
owners_app_id: 100
owners_bot_login: example-owners-bot[bot]
merge_bot_login: example-merge-bot[bot]
dco_app_id: 974774
reserved_repos:
  - automation-runner
  - github-admin
  - github-automation
custom_rulesets_repos:
  - core
`
	if _, err := ParseOrg([]byte(validBase)); err != nil {
		t.Fatalf("expected valid org config, got: %v", err)
	}

	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "unknown field",
			yaml:    validBase + "extra_field: true\n",
			wantErr: "extra_field",
		},
		{
			name:    "multi document",
			yaml:    validBase + "---\nowner: other\n",
			wantErr: "single yaml document",
		},
		{
			name:    "bad owner",
			yaml:    strings.Replace(validBase, "owner: example-org", "owner: a/b", 1),
			wantErr: "invalid owner",
		},
		{
			name:    "dot git suffix",
			yaml:    strings.Replace(validBase, "template_repo: repo-template", "template_repo: repo.git", 1),
			wantErr: ".git",
		},
		{
			name:    "zero owners app id",
			yaml:    strings.Replace(validBase, "owners_app_id: 100", "owners_app_id: 0", 1),
			wantErr: "owners_app_id",
		},
		{
			name:    "zero dco app id",
			yaml:    strings.Replace(validBase, "dco_app_id: 974774", "dco_app_id: 0", 1),
			wantErr: "dco_app_id",
		},
		{
			name:    "bot login missing suffix",
			yaml:    strings.Replace(validBase, "example-owners-bot[bot]", "example-owners-bot", 1),
			wantErr: "owners_bot_login",
		},
		{
			name:    "duplicate bot logins",
			yaml:    strings.Replace(validBase, "example-merge-bot[bot]", "EXAMPLE-OWNERS-BOT[bot]", 1),
			wantErr: "must be distinct",
		},
		{
			name:    "missing runner in reserved",
			yaml:    strings.Replace(validBase, "  - automation-runner\n", "", 1),
			wantErr: "must include runner_repo",
		},
		{
			name:    "missing github-admin in reserved",
			yaml:    strings.Replace(validBase, "  - github-admin\n", "", 1),
			wantErr: "must include \"github-admin\"",
		},
		{
			name:    "duplicate reserved case insensitive",
			yaml:    strings.Replace(validBase, "  - github-automation\n", "  - github-automation\n  - GITHUB-ADMIN\n", 1),
			wantErr: "duplicate reserved_repos",
		},
		{
			name:    "template in reserved",
			yaml:    strings.Replace(validBase, "  - github-automation\n", "  - github-automation\n  - repo-template\n", 1),
			wantErr: "template_repo",
		},
		{
			name:    "custom repo overlaps reserved",
			yaml:    strings.Replace(validBase, "  - core\n", "  - GitHub-Admin\n", 1),
			wantErr: "custom_rulesets_repos",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseOrg([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got error %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}
