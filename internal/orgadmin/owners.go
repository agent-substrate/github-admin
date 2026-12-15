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
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// OwnersConfig mirrors github-automation's strict OWNERS file schema
type OwnersConfig struct {
	Approvers         []string
	Reviewers         []string
	EmeritusApprovers []string
	EmeritusReviewers []string
	NoParentOwners    bool
}

const maxOwnersFileBytes = 1 << 20

var validOwnersUsernameRE = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9_-]{0,37}[a-zA-Z0-9])?$`)

type ownersSection int

const (
	ownersSectionNone ownersSection = iota
	ownersSectionApprovers
	ownersSectionReviewers
	ownersSectionEmeritusApprovers
	ownersSectionEmeritusReviewers
	ownersSectionOptions
)

// ParseOwners parses and validates an OWNERS document using github-automation's strict YAML subset
func ParseOwners(data []byte) (OwnersConfig, error) {
	if len(data) > maxOwnersFileBytes {
		return OwnersConfig{}, fmt.Errorf("OWNERS file exceeds %d bytes", maxOwnersFileBytes)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return OwnersConfig{}, errors.New("OWNERS file contains NUL byte")
	}
	if !utf8.Valid(data) {
		return OwnersConfig{}, errors.New("OWNERS file must be valid UTF-8")
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.ContainsRune(text, '\r') {
		return OwnersConfig{}, errors.New("OWNERS file contains bare carriage return")
	}
	for _, r := range text {
		if (unicode.IsControl(r) && r != '\n' && r != '\t') || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return OwnersConfig{}, errors.New("OWNERS file contains disallowed control or format character")
		}
	}

	var (
		cfg                   OwnersConfig
		section               = ownersSectionNone
		sectionAllowsBlock    bool
		seqIndent             = -1
		optIndent             = -1
		seenDocStart          bool
		seenDocEnd            bool
		seenAnyContent        bool
		seenApprovers         bool
		seenReviewers         bool
		seenEmeritusApprovers bool
		seenEmeritusReviewers bool
		seenOptions           bool
		seenNoParent          bool
	)

	lines := strings.Split(text, "\n")
	for i, rawLine := range lines {
		lineNum := i + 1
		if strings.Trim(rawLine, " \t") == "" {
			continue
		}
		indent := 0
		for indent < len(rawLine) && rawLine[indent] == ' ' {
			indent++
		}
		if indent < len(rawLine) && rawLine[indent] == '\t' {
			return OwnersConfig{}, fmt.Errorf("OWNERS line %d: tabs are not allowed for indentation", lineNum)
		}
		trimmed := rawLine[indent:]
		if trimmed[0] == '#' {
			continue
		}
		if seenDocEnd {
			return OwnersConfig{}, fmt.Errorf("OWNERS file must contain a single yaml document (line %d)", lineNum)
		}
		if indent == 0 && isOwnersDocMarker(trimmed, "---") {
			if seenDocStart || seenAnyContent {
				return OwnersConfig{}, errors.New("OWNERS file must contain a single yaml document")
			}
			if !isOwnersBlankOrComment(trimmed[3:]) {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: unexpected content after ---", lineNum)
			}
			seenDocStart = true
			continue
		}
		if indent == 0 && isOwnersDocMarker(trimmed, "...") {
			if !isOwnersBlankOrComment(trimmed[3:]) {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: unexpected content after document end marker", lineNum)
			}
			seenDocEnd = true
			continue
		}
		seenAnyContent = true

		if trimmed[0] == '-' && (len(trimmed) == 1 || trimmed[1] == ' ' || trimmed[1] == '\t') {
			isHandleSection := section == ownersSectionApprovers || section == ownersSectionReviewers ||
				section == ownersSectionEmeritusApprovers || section == ownersSectionEmeritusReviewers
			if !sectionAllowsBlock || !isHandleSection {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: unexpected list item", lineNum)
			}
			if seqIndent == -1 {
				seqIndent = indent
			} else if indent != seqIndent {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: inconsistent list indentation", lineNum)
			}
			if len(trimmed) == 1 {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: empty list item", lineNum)
			}
			if trimmed[1] == '\t' {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: tab after '-' is not allowed", lineNum)
			}
			handle, err := parseOwnersScalarHandle(trimmed[1:])
			if err != nil {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: %w", lineNum, err)
			}
			switch section {
			case ownersSectionApprovers:
				cfg.Approvers = append(cfg.Approvers, handle)
			case ownersSectionReviewers:
				cfg.Reviewers = append(cfg.Reviewers, handle)
			case ownersSectionEmeritusApprovers:
				cfg.EmeritusApprovers = append(cfg.EmeritusApprovers, handle)
			case ownersSectionEmeritusReviewers:
				cfg.EmeritusReviewers = append(cfg.EmeritusReviewers, handle)
			}
			continue
		}

		if indent > 0 {
			if !sectionAllowsBlock || section != ownersSectionOptions {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: unexpected indentation", lineNum)
			}
			if optIndent == -1 {
				optIndent = indent
			} else if indent != optIndent {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: inconsistent options indentation", lineNum)
			}
			key, val, ok := strings.Cut(trimmed, ":")
			if !ok {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: expected key: value under options", lineNum)
			}
			if val != "" && val[0] != ' ' && val[0] != '\t' {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: expected space after ':'", lineNum)
			}
			if key != "no_parent_owners" {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: unknown option %q", lineNum, key)
			}
			if seenNoParent {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: duplicate option %q", lineNum, key)
			}
			seenNoParent = true
			rawBool := strings.Trim(stripOwnersInlineComment(val), " \t")
			switch rawBool {
			case "true":
				cfg.NoParentOwners = true
			case "false":
				cfg.NoParentOwners = false
			default:
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: invalid boolean %q for no_parent_owners", lineNum, rawBool)
			}
			continue
		}

		sectionAllowsBlock = false
		seqIndent = -1
		optIndent = -1

		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			return OwnersConfig{}, fmt.Errorf("OWNERS line %d: expected top-level key", lineNum)
		}
		if val != "" && val[0] != ' ' && val[0] != '\t' {
			return OwnersConfig{}, fmt.Errorf("OWNERS line %d: expected space after ':'", lineNum)
		}
		val = strings.TrimLeft(val, " \t")

		switch key {
		case "approvers":
			if seenApprovers {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: duplicate field %q", lineNum, key)
			}
			seenApprovers = true
			section = ownersSectionApprovers
			if isOwnersBlankOrComment(val) {
				sectionAllowsBlock = true
			} else if strings.HasPrefix(val, "[") {
				handles, err := parseOwnersFlowHandles(val)
				if err != nil {
					return OwnersConfig{}, fmt.Errorf("OWNERS line %d: %w", lineNum, err)
				}
				cfg.Approvers = handles
			} else {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: invalid value for approvers", lineNum)
			}
		case "reviewers":
			if seenReviewers {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: duplicate field %q", lineNum, key)
			}
			seenReviewers = true
			section = ownersSectionReviewers
			if isOwnersBlankOrComment(val) {
				sectionAllowsBlock = true
			} else if strings.HasPrefix(val, "[") {
				handles, err := parseOwnersFlowHandles(val)
				if err != nil {
					return OwnersConfig{}, fmt.Errorf("OWNERS line %d: %w", lineNum, err)
				}
				cfg.Reviewers = handles
			} else {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: invalid value for reviewers", lineNum)
			}
		case "emeritus_approvers":
			if seenEmeritusApprovers {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: duplicate field %q", lineNum, key)
			}
			seenEmeritusApprovers = true
			section = ownersSectionEmeritusApprovers
			if isOwnersBlankOrComment(val) {
				sectionAllowsBlock = true
			} else if strings.HasPrefix(val, "[") {
				handles, err := parseOwnersFlowHandles(val)
				if err != nil {
					return OwnersConfig{}, fmt.Errorf("OWNERS line %d: %w", lineNum, err)
				}
				cfg.EmeritusApprovers = handles
			} else {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: invalid value for emeritus_approvers", lineNum)
			}
		case "emeritus_reviewers":
			if seenEmeritusReviewers {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: duplicate field %q", lineNum, key)
			}
			seenEmeritusReviewers = true
			section = ownersSectionEmeritusReviewers
			if isOwnersBlankOrComment(val) {
				sectionAllowsBlock = true
			} else if strings.HasPrefix(val, "[") {
				handles, err := parseOwnersFlowHandles(val)
				if err != nil {
					return OwnersConfig{}, fmt.Errorf("OWNERS line %d: %w", lineNum, err)
				}
				cfg.EmeritusReviewers = handles
			} else {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: invalid value for emeritus_reviewers", lineNum)
			}
		case "options":
			if seenOptions {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: duplicate field %q", lineNum, key)
			}
			seenOptions = true
			section = ownersSectionOptions
			if isOwnersBlankOrComment(val) {
				sectionAllowsBlock = true
			} else if strings.HasPrefix(val, "{") {
				if err := parseOwnersEmptyFlowMap(val); err != nil {
					return OwnersConfig{}, fmt.Errorf("OWNERS line %d: %w", lineNum, err)
				}
			} else {
				return OwnersConfig{}, fmt.Errorf("OWNERS line %d: invalid value for options", lineNum)
			}
		default:
			return OwnersConfig{}, fmt.Errorf("OWNERS line %d: unknown field %q", lineNum, key)
		}
	}

	var err error
	cfg.Approvers, err = normalizeOwnersHandles("approvers", cfg.Approvers)
	if err != nil {
		return OwnersConfig{}, err
	}
	cfg.Reviewers, err = normalizeOwnersHandles("reviewers", cfg.Reviewers)
	if err != nil {
		return OwnersConfig{}, err
	}
	cfg.EmeritusApprovers, err = normalizeOwnersHandles("emeritus_approvers", cfg.EmeritusApprovers)
	if err != nil {
		return OwnersConfig{}, err
	}
	cfg.EmeritusReviewers, err = normalizeOwnersHandles("emeritus_reviewers", cfg.EmeritusReviewers)
	if err != nil {
		return OwnersConfig{}, err
	}
	if cfg.NoParentOwners && len(cfg.Approvers) == 0 {
		return OwnersConfig{}, errors.New("OWNERS file with no_parent_owners must list at least one approver")
	}
	return cfg, nil
}

func isOwnersBlankOrComment(s string) bool {
	s = strings.TrimLeft(s, " \t")
	return s == "" || s[0] == '#'
}

func isOwnersDocMarker(s, marker string) bool {
	return strings.HasPrefix(s, marker) && (len(s) == len(marker) || s[len(marker)] == ' ' || s[len(marker)] == '\t')
}

func stripOwnersInlineComment(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i]
		}
	}
	return s
}

func validOwnersTrailing(after string) bool {
	if after == "" {
		return true
	}
	return (after[0] == ' ' || after[0] == '\t') && isOwnersBlankOrComment(after)
}

func isOwnersYAMLNull(s string) bool {
	return s == "null" || s == "Null" || s == "NULL" || s == "~"
}

func parseOwnersScalarHandle(raw string) (string, error) {
	s := strings.TrimLeft(raw, " \t")
	if s == "" || s[0] == '#' {
		return "", errors.New("empty list item")
	}
	if s[0] == '"' || s[0] == '\'' {
		quote := s[0]
		end := strings.IndexByte(s[1:], quote)
		if end < 0 {
			return "", errors.New("unterminated quoted string")
		}
		val := s[1 : 1+end]
		if !validOwnersTrailing(s[2+end:]) {
			return "", errors.New("unexpected trailing content after quoted handle")
		}
		return val, nil
	}
	val := strings.TrimRight(stripOwnersInlineComment(s), " \t")
	if val == "" {
		return "", errors.New("empty list item")
	}
	if isOwnersYAMLNull(val) {
		return "", fmt.Errorf("unquoted null value %q is not allowed", val)
	}
	return val, nil
}

func parseOwnersFlowHandles(raw string) ([]string, error) {
	i := 1
	for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
		i++
	}
	if i < len(raw) && raw[i] == ']' {
		if !validOwnersTrailing(raw[i+1:]) {
			return nil, errors.New("unexpected trailing content after flow sequence")
		}
		return nil, nil
	}
	var out []string
	for {
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= len(raw) {
			return nil, errors.New("unterminated flow sequence")
		}
		var val string
		if raw[i] == '"' || raw[i] == '\'' {
			quote := raw[i]
			end := strings.IndexByte(raw[i+1:], quote)
			if end < 0 {
				return nil, errors.New("unterminated quoted handle in flow sequence")
			}
			val = raw[i+1 : i+1+end]
			i += 2 + end
		} else {
			start := i
			for i < len(raw) && raw[i] != ',' && raw[i] != ']' {
				if raw[i] == '[' || raw[i] == '{' || raw[i] == '}' || raw[i] == '"' || raw[i] == '\'' || raw[i] == '#' {
					return nil, errors.New("unexpected syntax in flow sequence")
				}
				i++
			}
			val = strings.TrimRight(raw[start:i], " \t")
			if val == "" {
				return nil, errors.New("empty entry in flow sequence")
			}
			if isOwnersYAMLNull(val) {
				return nil, fmt.Errorf("unquoted null value %q in flow sequence is not allowed", val)
			}
		}
		out = append(out, val)
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= len(raw) {
			return nil, errors.New("unterminated flow sequence")
		}
		switch raw[i] {
		case ',':
			i++
		case ']':
			if !validOwnersTrailing(raw[i+1:]) {
				return nil, errors.New("unexpected trailing content after flow sequence")
			}
			return out, nil
		default:
			return nil, errors.New("unexpected character in flow sequence")
		}
	}
}

func parseOwnersEmptyFlowMap(raw string) error {
	i := 1
	for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
		i++
	}
	if i >= len(raw) || raw[i] != '}' {
		return errors.New("only empty flow mapping {} is supported for options")
	}
	if !validOwnersTrailing(raw[i+1:]) {
		return errors.New("unexpected trailing content after options mapping")
	}
	return nil
}

func normalizeOwnersHandles(field string, raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, h := range raw {
		if h == "" || strings.TrimSpace(h) != h {
			return nil, fmt.Errorf("invalid handle %q in %s", h, field)
		}
		if strings.Contains(h, "--") || !validOwnersUsernameRE.MatchString(h) {
			return nil, fmt.Errorf("invalid github username %q in %s", h, field)
		}
		lower := strings.ToLower(h)
		if _, ok := seen[lower]; ok {
			continue
		}
		seen[lower] = struct{}{}
		out = append(out, lower)
	}
	slices.Sort(out)
	return out, nil
}

// isIgnoredOwnersDir skips vendor/<subdir>/... and node_modules/... matching github-automation
func isIgnoredOwnersDir(dir string) bool {
	if dir == "." || dir == "" {
		return false
	}
	segs := strings.Split(dir, "/")
	for i, seg := range segs {
		if seg == "node_modules" {
			return true
		}
		if seg == "vendor" && i+1 < len(segs) {
			return true
		}
	}
	return false
}

func cleanRepoPath(p string) (string, error) {
	if p == "" || strings.ContainsAny(p, "\\\x00") || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return "", fmt.Errorf("invalid repository path %q", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid repository path %q", p)
		}
	}
	return p, nil
}

func isRootOwnersAliasesPath(p string) bool {
	return strings.TrimLeft(path.Clean(p), "/") == "OWNERS_ALIASES"
}

func isOwnersEntryPath(p string) bool {
	clean := strings.TrimLeft(path.Clean(p), "/")
	return clean == "OWNERS" || strings.HasSuffix(clean, "/OWNERS")
}
