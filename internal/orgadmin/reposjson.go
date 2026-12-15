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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"unicode"

	"github.com/agent-substrate/github-admin/internal/config"
)

const (
	defaultBranchName  = "main"
	defaultMergeMethod = "SQUASH"
)

// ReposConfig holds the validated opt-in automation-runner repos.json configuration
type ReposConfig struct {
	Default  EnrolledRepoConfig
	Enrolled map[string]EnrolledRepoConfig
}

// EnrolledRepoConfig holds effective automation settings for one enrolled repository
type EnrolledRepoConfig struct {
	Branches      string
	DefaultBranch string
	AutoMerge     bool
	MergeMethod   string
	Enqueue       bool
}

type rawEnrolledRepoConfig struct {
	Branches      *string
	DefaultBranch *string
	AutoMerge     *bool
	MergeMethod   *string
	Enqueue       *bool
}

// EnrolledNames returns enrolled repository names sorted alphabetically
func (c *ReposConfig) EnrolledNames() []string {
	out := make([]string, 0, len(c.Enrolled))
	for name := range c.Enrolled {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// ParseReposJSON strictly validates a v0.1.3+ opt-in automation-runner repos.json document
func ParseReposJSON(data []byte, org *config.OrgConfig) (*ReposConfig, error) {
	if org == nil {
		return nil, errors.New("org config is required")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("parse repos.json: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("repos.json must be a JSON object")
	}

	var (
		rawDefault  *rawEnrolledRepoConfig
		rawEnrolled map[string]*rawEnrolledRepoConfig
		hasDefault  bool
		hasEnrolled bool
	)
	seenTop := make(map[string]struct{}, 2)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("parse top-level key: %w", err)
		}
		field, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("top-level key must be a string")
		}
		lower := strings.ToLower(field)
		if _, dup := seenTop[lower]; dup {
			return nil, fmt.Errorf("duplicate top-level key %q", field)
		}
		seenTop[lower] = struct{}{}

		switch field {
		case "default":
			raw, err := decodeRawEnrolledRepoConfig(dec)
			if err != nil {
				return nil, fmt.Errorf("default: %w", err)
			}
			rawDefault = raw
			hasDefault = true
		case "enrolled":
			enrolled, err := decodeEnrolledMap(dec, org)
			if err != nil {
				return nil, fmt.Errorf("enrolled: %w", err)
			}
			rawEnrolled = enrolled
			hasEnrolled = true
		default:
			return nil, fmt.Errorf("unknown top-level key %q", field)
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("parse repos.json end: %w", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, errors.New("expected closing brace for repos.json")
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("trailing content in repos.json: %w", err)
		}
		return nil, fmt.Errorf("unexpected trailing JSON token %v", tok)
	}
	if !hasDefault {
		return nil, errors.New("default is required")
	}
	if !hasEnrolled {
		return nil, errors.New("enrolled is required")
	}
	if rawDefault.Branches == nil {
		return nil, errors.New("default: branches is required")
	}
	def, err := validateEnrolledOverride(rawDefault, EnrolledRepoConfig{
		DefaultBranch: defaultBranchName,
		MergeMethod:   defaultMergeMethod,
		Enqueue:       true,
	})
	if err != nil {
		return nil, fmt.Errorf("default: %w", err)
	}

	names := make([]string, 0, len(rawEnrolled))
	for name := range rawEnrolled {
		names = append(names, name)
	}
	slices.Sort(names)

	resolved := make(map[string]EnrolledRepoConfig, len(rawEnrolled))
	for _, repo := range names {
		rc, err := validateEnrolledOverride(rawEnrolled[repo], def)
		if err != nil {
			return nil, fmt.Errorf("enrolled: repository %q: %w", repo, err)
		}
		resolved[repo] = rc
	}
	return &ReposConfig{
		Default:  def,
		Enrolled: resolved,
	}, nil
}

func decodeEnrolledMap(dec *json.Decoder, org *config.OrgConfig) (map[string]*rawEnrolledRepoConfig, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, errors.New("must not be null")
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("must be a JSON object")
	}
	out := make(map[string]*rawEnrolledRepoConfig)
	seenLower := make(map[string]string)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("parse repository key: %w", err)
		}
		repo, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("repository key must be a string")
		}
		if err := config.ValidateBareName(repo); err != nil {
			return nil, fmt.Errorf("repository %q: %w", repo, err)
		}
		if org.IsReservedRepo(repo) {
			return nil, fmt.Errorf("repository %q: reserved repository cannot be enrolled", repo)
		}
		lower := strings.ToLower(repo)
		if prev, dup := seenLower[lower]; dup {
			return nil, fmt.Errorf("duplicate repository key %q (conflicts with %q)", repo, prev)
		}
		seenLower[lower] = repo

		raw, err := decodeRawEnrolledRepoConfig(dec)
		if err != nil {
			return nil, fmt.Errorf("repository %q: %w", repo, err)
		}
		out[repo] = raw
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, errors.New("expected closing brace")
	}
	return out, nil
}

func decodeRawEnrolledRepoConfig(dec *json.Decoder) (*rawEnrolledRepoConfig, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("entry must be an object")
	}
	var raw rawEnrolledRepoConfig
	seenLower := make(map[string]struct{}, 4)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		field, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("field name must be a string")
		}
		lower := strings.ToLower(field)
		if _, dup := seenLower[lower]; dup {
			return nil, fmt.Errorf("duplicate field %q", field)
		}
		seenLower[lower] = struct{}{}

		valTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if valTok == nil {
			return nil, fmt.Errorf("field %q must not be null", field)
		}
		switch field {
		case "branches":
			s, ok := valTok.(string)
			if !ok {
				return nil, errors.New(`field "branches" must be a string`)
			}
			raw.Branches = &s
		case "default_branch":
			s, ok := valTok.(string)
			if !ok {
				return nil, errors.New(`field "default_branch" must be a string`)
			}
			raw.DefaultBranch = &s
		case "auto_merge":
			b, ok := valTok.(bool)
			if !ok {
				return nil, errors.New(`field "auto_merge" must be a boolean`)
			}
			raw.AutoMerge = &b
		case "merge_method":
			s, ok := valTok.(string)
			if !ok {
				return nil, errors.New(`field "merge_method" must be a string`)
			}
			raw.MergeMethod = &s
		case "enqueue":
			b, ok := valTok.(bool)
			if !ok {
				return nil, errors.New(`field "enqueue" must be a boolean`)
			}
			raw.Enqueue = &b
		default:
			return nil, fmt.Errorf("unknown field %q", field)
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, errors.New("expected closing brace for repository entry")
	}
	return &raw, nil
}

func validateEnrolledOverride(raw *rawEnrolledRepoConfig, base EnrolledRepoConfig) (EnrolledRepoConfig, error) {
	branches := base.Branches
	if raw.Branches != nil {
		branches = *raw.Branches
		if err := validateBranchesString(branches); err != nil {
			return EnrolledRepoConfig{}, fmt.Errorf("invalid branches: %w", err)
		}
	}
	defaultBranch := base.DefaultBranch
	if raw.DefaultBranch != nil {
		defaultBranch = *raw.DefaultBranch
		if err := validateBranchName(defaultBranch); err != nil {
			return EnrolledRepoConfig{}, fmt.Errorf("invalid default_branch: %w", err)
		}
	}
	autoMerge := base.AutoMerge
	if raw.AutoMerge != nil {
		autoMerge = *raw.AutoMerge
	}
	mergeMethod := base.MergeMethod
	if raw.MergeMethod != nil {
		mergeMethod = *raw.MergeMethod
		switch mergeMethod {
		case "SQUASH", "MERGE", "REBASE":
		default:
			return EnrolledRepoConfig{}, fmt.Errorf("invalid merge_method %q", mergeMethod)
		}
	}
	enqueue := base.Enqueue
	if raw.Enqueue != nil {
		enqueue = *raw.Enqueue
	}
	return EnrolledRepoConfig{
		Branches:      branches,
		DefaultBranch: defaultBranch,
		AutoMerge:     autoMerge,
		MergeMethod:   mergeMethod,
		Enqueue:       enqueue,
	}, nil
}

func validateSingleLine(s string) error {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return errors.New("must be a single line without control characters")
		}
	}
	return nil
}

func validateBranchesString(branches string) error {
	if err := validateSingleLine(branches); err != nil {
		return err
	}
	if strings.TrimSpace(branches) == "" {
		return errors.New("must not be empty")
	}
	parts := strings.Split(branches, ",")
	includes := 0
	for _, raw := range parts {
		p := strings.TrimSpace(raw)
		if p == "" {
			return errors.New("contains empty branch pattern")
		}
		if strings.IndexFunc(p, unicode.IsSpace) >= 0 {
			return fmt.Errorf("branch pattern %q must not contain whitespace", p)
		}
		pat, excluded := strings.CutPrefix(p, "!")
		if excluded {
			if pat == "" {
				return fmt.Errorf("branch exclude pattern %q must not be empty", p)
			}
			if strings.HasPrefix(pat, "!") {
				return fmt.Errorf("branch pattern %q must not start with double '!'", p)
			}
		}
		if _, err := path.Match(pat, ""); err != nil {
			return fmt.Errorf("invalid branch pattern %q: %w", p, err)
		}
		if !excluded {
			includes++
		}
	}
	if includes == 0 {
		return errors.New("branch patterns must contain at least one include pattern")
	}
	return nil
}

func splitBranchPatterns(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	return parts
}

func matchBranchPatterns(branch string, patterns []string) bool {
	included := false
	for _, raw := range patterns {
		if raw == "" || raw == "!" || strings.HasPrefix(raw, "!!") || strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
			return false
		}
		pat, excluded := strings.CutPrefix(raw, "!")
		matched, err := path.Match(pat, branch)
		if err != nil {
			return false
		}
		if excluded {
			if matched {
				return false
			}
			continue
		}
		if matched {
			included = true
		}
	}
	return included
}

func validateBranchName(ref string) error {
	if err := validateSingleLine(ref); err != nil {
		return err
	}
	if strings.HasPrefix(ref, "refs/") {
		return errors.New("invalid branch reference")
	}
	if ref == "" || strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".lock") {
		return errors.New("invalid branch reference")
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "//") {
		return errors.New("invalid branch reference")
	}
	for _, seg := range strings.Split(ref, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("invalid branch reference")
		}
	}
	for _, r := range ref {
		if unicode.IsSpace(r) || r > unicode.MaxASCII {
			return errors.New("invalid branch reference")
		}
		c := byte(r)
		valid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '/'
		if !valid {
			return errors.New("invalid branch reference")
		}
	}
	return nil
}
