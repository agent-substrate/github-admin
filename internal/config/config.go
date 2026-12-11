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

// Package config loads and validates declarative github-admin repository configs
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"

	"gopkg.in/yaml.v3"
)

// RepoConfig describes managed rulesets for one GitHub repository
type RepoConfig struct {
	Owner              string                  `yaml:"owner"`
	Repo               string                  `yaml:"repo"`
	AdminBypass        bool                    `yaml:"admin_bypass"`
	ReleaseMergeQueues ReleaseMergeQueueConfig `yaml:"release_merge_queues"`
	RequireOwners      RequireOwnersConfig     `yaml:"require_owners"`
}

// ReleaseMergeQueueConfig configures per-branch merge queue rulesets for release branches
type ReleaseMergeQueueConfig struct {
	Enabled         bool                 `yaml:"enabled"`
	RulesetPrefix   string               `yaml:"ruleset_prefix"`
	BranchPattern   string               `yaml:"branch_pattern"`
	ExcludeBranches []string             `yaml:"exclude_branches"`
	PruneDeleted    bool                 `yaml:"prune_deleted"`
	Parameters      MergeQueueParameters `yaml:"parameters"`
}

// MergeQueueParameters mirrors GitHub's merge_queue ruleset parameters
type MergeQueueParameters struct {
	CheckResponseTimeoutMinutes int    `yaml:"check_response_timeout_minutes" json:"check_response_timeout_minutes"`
	GroupingStrategy            string `yaml:"grouping_strategy" json:"grouping_strategy"`
	MaxEntriesToBuild           int    `yaml:"max_entries_to_build" json:"max_entries_to_build"`
	MaxEntriesToMerge           int    `yaml:"max_entries_to_merge" json:"max_entries_to_merge"`
	MergeMethod                 string `yaml:"merge_method" json:"merge_method"`
	MinEntriesToMerge           int    `yaml:"min_entries_to_merge" json:"min_entries_to_merge"`
	MinEntriesToMergeWaitMins   int    `yaml:"min_entries_to_merge_wait_minutes" json:"min_entries_to_merge_wait_minutes"`
}

// RequireOwnersConfig configures the dedicated require-owners status check ruleset
type RequireOwnersConfig struct {
	Enabled       bool     `yaml:"enabled"`
	RulesetName   string   `yaml:"ruleset_name"`
	Context       string   `yaml:"context"`
	IntegrationID int64    `yaml:"integration_id"`
	Include       []string `yaml:"include"`
	Exclude       []string `yaml:"exclude"`
}

// LoadFile reads and validates a RepoConfig YAML file
func LoadFile(filePath string) (*RepoConfig, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read config %q: %w", filePath, err)
	}
	return Parse(data)
}

// Parse parses and validates a RepoConfig YAML document
func Parse(data []byte) (*RepoConfig, error) {
	var cfg RepoConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config yaml: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("config must contain a single yaml document")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// CompileBranchPattern compiles pattern anchored to the full branch name.
func CompileBranchPattern(pattern string) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, errors.New("branch_pattern is required")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return nil, err
	}
	return regexp.Compile(`\A(?:` + pattern + `)\z`)
}

// Validate checks required fields and parameter bounds
func (c *RepoConfig) Validate() error {
	if c.Owner == "" || c.Repo == "" {
		return errors.New("owner and repo are required")
	}
	if c.ReleaseMergeQueues.Enabled {
		if c.ReleaseMergeQueues.RulesetPrefix == "" {
			return errors.New("release_merge_queues.ruleset_prefix is required")
		}
		if c.ReleaseMergeQueues.BranchPattern == "" {
			return errors.New("release_merge_queues.branch_pattern is required")
		}
		if _, err := CompileBranchPattern(c.ReleaseMergeQueues.BranchPattern); err != nil {
			return fmt.Errorf("invalid release_merge_queues.branch_pattern: %w", err)
		}
		for _, pat := range c.ReleaseMergeQueues.ExcludeBranches {
			if _, err := path.Match(pat, "release-1.0"); err != nil {
				return fmt.Errorf("invalid exclude_branches glob %q: %w", pat, err)
			}
		}
		p := c.ReleaseMergeQueues.Parameters
		if p.MergeMethod != "SQUASH" {
			return fmt.Errorf("invalid merge_method %q: must be SQUASH (owners-check requires single-parent squash commits in merge_group)", p.MergeMethod)
		}
		if p.GroupingStrategy != "ALLGREEN" {
			return fmt.Errorf("invalid grouping_strategy %q: must be ALLGREEN", p.GroupingStrategy)
		}
		if p.MaxEntriesToBuild < 1 || p.MaxEntriesToMerge < 1 || p.MinEntriesToMerge < 1 || p.CheckResponseTimeoutMinutes < 1 {
			return errors.New("merge queue numeric parameters must be >= 1")
		}
		if p.MinEntriesToMergeWaitMins < 0 {
			return errors.New("min_entries_to_merge_wait_minutes must be >= 0")
		}
		if p.MinEntriesToMerge > p.MaxEntriesToMerge {
			return errors.New("min_entries_to_merge must be <= max_entries_to_merge")
		}
		if p.MaxEntriesToMerge > p.MaxEntriesToBuild {
			return errors.New("max_entries_to_merge must be <= max_entries_to_build")
		}
	}
	if c.RequireOwners.Enabled {
		if c.RequireOwners.RulesetName == "" || c.RequireOwners.Context == "" {
			return errors.New("require_owners.ruleset_name and context are required")
		}
		if c.RequireOwners.IntegrationID <= 0 {
			return errors.New("require_owners.integration_id must be > 0 when enabled")
		}
		if len(c.RequireOwners.Include) == 0 {
			return errors.New("require_owners.include must list at least one ref")
		}
	}
	return nil
}
