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
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	validBareNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	validBotLoginRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\[bot\]$`)
)

var requiredReservedRepos = []string{
	"github-admin",
	"github-automation",
}

// OrgConfig holds org-wide automation settings used by onboard and audit
type OrgConfig struct {
	Owner               string   `yaml:"owner"`
	RunnerRepo          string   `yaml:"runner_repo"`
	TemplateRepo        string   `yaml:"template_repo"`
	AdminBypass         bool     `yaml:"admin_bypass"`
	OwnersAppID         int64    `yaml:"owners_app_id"`
	OwnersBotLogin      string   `yaml:"owners_bot_login"`
	MergeBotLogin       string   `yaml:"merge_bot_login"`
	DCOAppID            int64    `yaml:"dco_app_id"`
	ReservedRepos       []string `yaml:"reserved_repos"`
	CustomRulesetsRepos []string `yaml:"custom_rulesets_repos"`
}

// ValidateBareName accepts a single ASCII GitHub owner or repository name
func ValidateBareName(name string) error {
	if name == "" || name == "." || name == ".." {
		return errors.New("must be a bare GitHub name")
	}
	if strings.HasSuffix(strings.ToLower(name), ".git") {
		return errors.New("must not end with .git")
	}
	if !validBareNameRE.MatchString(name) {
		return errors.New("contains disallowed characters")
	}
	return nil
}

// LoadOrgFile reads and validates an OrgConfig YAML file
func LoadOrgFile(filePath string) (*OrgConfig, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read org config %q: %w", filePath, err)
	}
	return ParseOrg(data)
}

// ParseOrg parses and validates an OrgConfig YAML document
func ParseOrg(data []byte) (*OrgConfig, error) {
	var cfg OrgConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("failed to parse org config yaml: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("org config must contain a single yaml document")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks required fields and invariants on OrgConfig
func (c *OrgConfig) Validate() error {
	if err := ValidateBareName(c.Owner); err != nil {
		return fmt.Errorf("invalid owner %q: %w", c.Owner, err)
	}
	if err := ValidateBareName(c.RunnerRepo); err != nil {
		return fmt.Errorf("invalid runner_repo %q: %w", c.RunnerRepo, err)
	}
	if err := ValidateBareName(c.TemplateRepo); err != nil {
		return fmt.Errorf("invalid template_repo %q: %w", c.TemplateRepo, err)
	}
	if c.OwnersAppID <= 0 {
		return errors.New("owners_app_id must be > 0")
	}
	if c.DCOAppID <= 0 {
		return errors.New("dco_app_id must be > 0")
	}
	if !validBotLoginRE.MatchString(c.OwnersBotLogin) {
		return fmt.Errorf("invalid owners_bot_login %q: must be a GitHub App [bot] login", c.OwnersBotLogin)
	}
	if !validBotLoginRE.MatchString(c.MergeBotLogin) {
		return fmt.Errorf("invalid merge_bot_login %q: must be a GitHub App [bot] login", c.MergeBotLogin)
	}
	if strings.EqualFold(c.OwnersBotLogin, c.MergeBotLogin) {
		return errors.New("owners_bot_login and merge_bot_login must be distinct")
	}

	reservedLower := make(map[string]string, len(c.ReservedRepos))
	for _, r := range c.ReservedRepos {
		if err := ValidateBareName(r); err != nil {
			return fmt.Errorf("invalid reserved_repos entry %q: %w", r, err)
		}
		lower := strings.ToLower(r)
		if prev, dup := reservedLower[lower]; dup {
			return fmt.Errorf("duplicate reserved_repos entry %q (conflicts with %q)", r, prev)
		}
		reservedLower[lower] = r
	}
	if _, ok := reservedLower[strings.ToLower(c.RunnerRepo)]; !ok {
		return fmt.Errorf("reserved_repos must include runner_repo %q", c.RunnerRepo)
	}
	for _, req := range requiredReservedRepos {
		if _, ok := reservedLower[req]; !ok {
			return fmt.Errorf("reserved_repos must include %q", req)
		}
	}
	if _, ok := reservedLower[strings.ToLower(c.TemplateRepo)]; ok {
		return fmt.Errorf("template_repo %q must not be in reserved_repos", c.TemplateRepo)
	}

	customLower := make(map[string]string, len(c.CustomRulesetsRepos))
	for _, r := range c.CustomRulesetsRepos {
		if err := ValidateBareName(r); err != nil {
			return fmt.Errorf("invalid custom_rulesets_repos entry %q: %w", r, err)
		}
		lower := strings.ToLower(r)
		if prev, dup := customLower[lower]; dup {
			return fmt.Errorf("duplicate custom_rulesets_repos entry %q (conflicts with %q)", r, prev)
		}
		if _, isRes := reservedLower[lower]; isRes {
			return fmt.Errorf("custom_rulesets_repos entry %q must not be in reserved_repos", r)
		}
		customLower[lower] = r
	}
	return nil
}

// IsReservedRepo reports whether name matches runner_repo or any reserved repo (case-insensitive)
func (c *OrgConfig) IsReservedRepo(name string) bool {
	if strings.EqualFold(name, c.RunnerRepo) {
		return true
	}
	for _, r := range c.ReservedRepos {
		if strings.EqualFold(name, r) {
			return true
		}
	}
	return false
}

// HasCustomRulesets reports whether name uses custom repo rulesets instead of the baseline
func (c *OrgConfig) HasCustomRulesets(name string) bool {
	for _, r := range c.CustomRulesetsRepos {
		if strings.EqualFold(name, r) {
			return true
		}
	}
	return false
}
