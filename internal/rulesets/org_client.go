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
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// RepositoryOwner identifies the owning organization or user of a GitHub repository
type RepositoryOwner struct {
	Login string `json:"login"`
}

// Repository holds GitHub repository metadata and merge settings
type Repository struct {
	ID                  int64           `json:"id"`
	Name                string          `json:"name"`
	Owner               RepositoryOwner `json:"owner"`
	Private             bool            `json:"private"`
	Archived            bool            `json:"archived"`
	Disabled            bool            `json:"disabled"`
	DefaultBranch       string          `json:"default_branch"`
	AllowSquashMerge    *bool           `json:"allow_squash_merge"`
	AllowMergeCommit    *bool           `json:"allow_merge_commit"`
	AllowRebaseMerge    *bool           `json:"allow_rebase_merge"`
	DeleteBranchOnMerge *bool           `json:"delete_branch_on_merge"`
}

// RepositorySettingsPatch updates repository merge and branch auto-delete settings
type RepositorySettingsPatch struct {
	AllowSquashMerge    *bool `json:"allow_squash_merge,omitempty"`
	AllowMergeCommit    *bool `json:"allow_merge_commit,omitempty"`
	AllowRebaseMerge    *bool `json:"allow_rebase_merge,omitempty"`
	DeleteBranchOnMerge *bool `json:"delete_branch_on_merge,omitempty"`
}

// ContentFile holds one GitHub contents API entry
type ContentFile struct {
	Type     string `json:"type"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
	Path     string `json:"path"`
	SHA      string `json:"sha"`
}

// DecodeBytes decodes base64 content from a regular file entry
func (f *ContentFile) DecodeBytes() ([]byte, error) {
	if f == nil {
		return nil, errors.New("nil content entry")
	}
	if f.Type != "file" {
		return nil, fmt.Errorf("expected regular file, got %q", f.Type)
	}
	if f.Encoding != "base64" {
		return nil, fmt.Errorf("unsupported content encoding %q", f.Encoding)
	}
	cleaned := strings.ReplaceAll(f.Content, "\n", "")
	cleaned = strings.ReplaceAll(cleaned, "\r", "")
	data, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64 content: %w", err)
	}
	return data, nil
}

// TreeEntry represents one entry returned by the GitHub git trees API
type TreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
}

// WorkflowPathCondition scopes a repository Actions policy to workflow paths
type WorkflowPathCondition struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}

// ActionsPolicyConditions wraps Actions policy target conditions
type ActionsPolicyConditions struct {
	WorkflowPath WorkflowPathCondition `json:"workflow_path"`
}

// RestrictActionEventsParameters configures allowed workflow trigger events
type RestrictActionEventsParameters struct {
	AllowedEvents []string `json:"allowed_events"`
}

// ActionsPolicy represents a GitHub repository Actions policy
type ActionsPolicy struct {
	ID          int64                   `json:"id,omitempty"`
	Name        string                  `json:"name"`
	Target      string                  `json:"target"`
	SourceType  string                  `json:"source_type,omitempty"`
	Enforcement string                  `json:"enforcement"`
	Conditions  ActionsPolicyConditions `json:"conditions"`
	Rules       []Rule                  `json:"rules"`
}

// Workflow holds metadata for one GitHub Actions workflow
type Workflow struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Path  string `json:"path"`
	State string `json:"state"`
}

// OrgSecret holds metadata for an organization-level GitHub Actions secret
type OrgSecret struct {
	Name       string `json:"name"`
	Visibility string `json:"visibility"`
}

// RepositoryPropertyTarget selects repositories by a system or custom property
type RepositoryPropertyTarget struct {
	Name           string   `json:"name"`
	Source         string   `json:"source"`
	PropertyValues []string `json:"property_values"`
}

// RepositoryPropertyCondition wraps included and excluded repository property filters
type RepositoryPropertyCondition struct {
	Include []RepositoryPropertyTarget `json:"include"`
	Exclude []RepositoryPropertyTarget `json:"exclude"`
}

// OrgRulesetConditions wraps organization ruleset target conditions
type OrgRulesetConditions struct {
	RefName            RefNameCondition             `json:"ref_name"`
	RepositoryName     *RefNameCondition            `json:"repository_name,omitempty"`
	RepositoryProperty *RepositoryPropertyCondition `json:"repository_property,omitempty"`
}

// OrgRuleset represents an organization-level GitHub ruleset
type OrgRuleset struct {
	ID           int64                `json:"id,omitempty"`
	Name         string               `json:"name"`
	Target       string               `json:"target"`
	Enforcement  string               `json:"enforcement"`
	BypassActors []BypassActor        `json:"bypass_actors"`
	Conditions   OrgRulesetConditions `json:"conditions"`
	Rules        []Rule               `json:"rules"`
}

func escapeRepoPath(filePath string) (string, error) {
	if filePath == "" || strings.HasPrefix(filePath, "/") || strings.HasSuffix(filePath, "/") {
		return "", fmt.Errorf("invalid repository path %q", filePath)
	}
	if strings.ContainsAny(filePath, "\\\x00") {
		return "", fmt.Errorf("invalid repository path %q", filePath)
	}
	segs := strings.Split(filePath, "/")
	escaped := make([]string, len(segs))
	for i, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid repository path %q", filePath)
		}
		escaped[i] = url.PathEscape(seg)
	}
	return strings.Join(escaped, "/"), nil
}

// GetRepository fetches full metadata and merge settings for owner/repo
func (c *Client) GetRepository(ctx context.Context, owner, repo string) (*Repository, error) {
	u := fmt.Sprintf("%s/repos/%s/%s", c.baseURL, url.PathEscape(owner), url.PathEscape(repo))
	var out Repository
	if _, err := c.doJSON(ctx, http.MethodGet, u, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateRepositorySettings updates merge and branch auto-delete settings for owner/repo
func (c *Client) UpdateRepositorySettings(ctx context.Context, owner, repo string, patch RepositorySettingsPatch) (*Repository, error) {
	u := fmt.Sprintf("%s/repos/%s/%s", c.baseURL, url.PathEscape(owner), url.PathEscape(repo))
	var out Repository
	if _, err := c.doJSON(ctx, http.MethodPatch, u, patch, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateRepoFromTemplate creates a public repository from templateOwner/templateRepo
func (c *Client) CreateRepoFromTemplate(ctx context.Context, templateOwner, templateRepo, targetOwner, targetRepo, description string) (*Repository, error) {
	u := fmt.Sprintf("%s/repos/%s/%s/generate", c.baseURL, url.PathEscape(templateOwner), url.PathEscape(templateRepo))
	req := struct {
		Owner              string `json:"owner"`
		Name               string `json:"name"`
		Description        string `json:"description,omitempty"`
		Private            bool   `json:"private"`
		IncludeAllBranches bool   `json:"include_all_branches"`
	}{
		Owner:              targetOwner,
		Name:               targetRepo,
		Description:        description,
		Private:            false,
		IncludeAllBranches: false,
	}
	var out Repository
	if _, err := c.doJSON(ctx, http.MethodPost, u, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListPublicOrgRepos returns all public repositories in org.
// NOTE: GitHub omits merge settings (returns null) on org list responses; call GetRepository per repo for those.
func (c *Client) ListPublicOrgRepos(ctx context.Context, org string) ([]Repository, error) {
	next := fmt.Sprintf("%s/orgs/%s/repos?type=public&per_page=100", c.baseURL, url.PathEscape(org))
	var out []Repository
	for page := 0; next != ""; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("org repo pagination exceeded %d pages", maxPages)
		}
		var batch []Repository
		hdr, err := c.doJSON(ctx, http.MethodGet, next, nil, &batch)
		if err != nil {
			return nil, err
		}
		out = append(out, batch...)
		next, err = parseNextLink(hdr.Get("Link"), c.base)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// GetBranchHeadSHA returns the commit SHA at the tip of branch
func (c *Client) GetBranchHeadSHA(ctx context.Context, owner, repo, branch string) (string, error) {
	escapedBranch, err := escapeRepoPath(branch)
	if err != nil {
		return "", fmt.Errorf("invalid branch %q: %w", branch, err)
	}
	u := fmt.Sprintf("%s/repos/%s/%s/git/ref/heads/%s", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), escapedBranch)
	var resp struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if _, err := c.doJSON(ctx, http.MethodGet, u, nil, &resp); err != nil {
		return "", err
	}
	if resp.Object.SHA == "" {
		return "", fmt.Errorf("branch %q resolved to empty sha", branch)
	}
	return resp.Object.SHA, nil
}

// ListTree returns the recursive git tree at sha and whether GitHub truncated the response
func (c *Client) ListTree(ctx context.Context, owner, repo, sha string) ([]TreeEntry, bool, error) {
	u := fmt.Sprintf("%s/repos/%s/%s/git/trees/%s?recursive=1", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(sha))
	var resp struct {
		Tree      []TreeEntry `json:"tree"`
		Truncated bool        `json:"truncated"`
	}
	if _, err := c.doJSON(ctx, http.MethodGet, u, nil, &resp); err != nil {
		return nil, false, err
	}
	return resp.Tree, resp.Truncated, nil
}

// ListTreeNonRecursive returns direct entries for one git tree SHA
func (c *Client) ListTreeNonRecursive(ctx context.Context, owner, repo, treeSHA string) ([]TreeEntry, bool, error) {
	u := fmt.Sprintf("%s/repos/%s/%s/git/trees/%s", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(treeSHA))
	var resp struct {
		Tree      []TreeEntry `json:"tree"`
		Truncated bool        `json:"truncated"`
	}
	if _, err := c.doJSON(ctx, http.MethodGet, u, nil, &resp); err != nil {
		return nil, false, err
	}
	return resp.Tree, resp.Truncated, nil
}

// GetContent fetches a contents API entry at ref. Directories return Type == "dir".
func (c *Client) GetContent(ctx context.Context, owner, repo, ref, filePath string) (*ContentFile, error) {
	escapedPath, err := escapeRepoPath(filePath)
	if err != nil {
		return nil, err
	}
	u := fmt.Sprintf("%s/repos/%s/%s/contents/%s", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), escapedPath)
	if ref != "" {
		u += "?ref=" + url.QueryEscape(ref)
	}
	var raw json.RawMessage
	if _, err := c.doJSON(ctx, http.MethodGet, u, nil, &raw); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		return &ContentFile{Type: "dir", Path: filePath}, nil
	}
	var entry ContentFile
	if err := json.Unmarshal(trimmed, &entry); err != nil {
		return nil, fmt.Errorf("failed to decode content entry %q: %w", filePath, err)
	}
	return &entry, nil
}

// GetPrivateVulnerabilityReporting reports whether GitHub private vulnerability reporting is enabled
func (c *Client) GetPrivateVulnerabilityReporting(ctx context.Context, owner, repo string) (bool, error) {
	u := fmt.Sprintf("%s/repos/%s/%s/private-vulnerability-reporting", c.baseURL, url.PathEscape(owner), url.PathEscape(repo))
	var resp struct {
		Enabled bool `json:"enabled"`
	}
	if _, err := c.doJSON(ctx, http.MethodGet, u, nil, &resp); err != nil {
		return false, err
	}
	return resp.Enabled, nil
}

// EnablePrivateVulnerabilityReporting enables GitHub private vulnerability reporting on owner/repo
func (c *Client) EnablePrivateVulnerabilityReporting(ctx context.Context, owner, repo string) error {
	u := fmt.Sprintf("%s/repos/%s/%s/private-vulnerability-reporting", c.baseURL, url.PathEscape(owner), url.PathEscape(repo))
	_, err := c.doJSON(ctx, http.MethodPut, u, nil, nil)
	return err
}

// ListActionsPolicies returns all full repository Actions policy definitions
func (c *Client) ListActionsPolicies(ctx context.Context, owner, repo string) ([]ActionsPolicy, error) {
	next := fmt.Sprintf("%s/repos/%s/%s/actions/policies?per_page=100", c.baseURL, url.PathEscape(owner), url.PathEscape(repo))
	var ids []int64
	for page := 0; next != ""; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("actions policy pagination exceeded %d pages", maxPages)
		}
		var resp struct {
			Policies []struct {
				ID int64 `json:"id"`
			} `json:"policies"`
		}
		hdr, err := c.doJSON(ctx, http.MethodGet, next, nil, &resp)
		if err != nil {
			return nil, err
		}
		for _, p := range resp.Policies {
			ids = append(ids, p.ID)
		}
		next, err = parseNextLink(hdr.Get("Link"), c.base)
		if err != nil {
			return nil, err
		}
	}
	out := make([]ActionsPolicy, 0, len(ids))
	for _, id := range ids {
		p, err := c.GetActionsPolicy(ctx, owner, repo, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, nil
}

// GetActionsPolicy fetches a single repository Actions policy by ID
func (c *Client) GetActionsPolicy(ctx context.Context, owner, repo string, id int64) (*ActionsPolicy, error) {
	u := fmt.Sprintf("%s/repos/%s/%s/actions/policies/%d", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), id)
	var out ActionsPolicy
	if _, err := c.doJSON(ctx, http.MethodGet, u, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateActionsPolicy creates a repository Actions policy
func (c *Client) CreateActionsPolicy(ctx context.Context, owner, repo string, policy ActionsPolicy) (*ActionsPolicy, error) {
	u := fmt.Sprintf("%s/repos/%s/%s/actions/policies", c.baseURL, url.PathEscape(owner), url.PathEscape(repo))
	var out ActionsPolicy
	if _, err := c.doJSON(ctx, http.MethodPost, u, policy, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateActionsPolicy updates a repository Actions policy by ID
func (c *Client) UpdateActionsPolicy(ctx context.Context, owner, repo string, id int64, policy ActionsPolicy) (*ActionsPolicy, error) {
	u := fmt.Sprintf("%s/repos/%s/%s/actions/policies/%d", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), id)
	var out ActionsPolicy
	if _, err := c.doJSON(ctx, http.MethodPut, u, policy, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetWorkflow fetches metadata and state for a workflow file name (e.g. sweep.yaml)
func (c *Client) GetWorkflow(ctx context.Context, owner, repo, workflowFile string) (*Workflow, error) {
	u := fmt.Sprintf("%s/repos/%s/%s/actions/workflows/%s", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(workflowFile))
	var out Workflow
	if _, err := c.doJSON(ctx, http.MethodGet, u, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// EnableWorkflow re-enables a GitHub Actions workflow by ID
func (c *Client) EnableWorkflow(ctx context.Context, owner, repo string, workflowID int64) error {
	u := fmt.Sprintf("%s/repos/%s/%s/actions/workflows/%d/enable", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), workflowID)
	_, err := c.doJSON(ctx, http.MethodPut, u, nil, nil)
	return err
}

// GetOrgSecret fetches metadata for an org-level Actions secret
func (c *Client) GetOrgSecret(ctx context.Context, org, secretName string) (*OrgSecret, error) {
	u := fmt.Sprintf("%s/orgs/%s/actions/secrets/%s", c.baseURL, url.PathEscape(org), url.PathEscape(secretName))
	var out OrgSecret
	if _, err := c.doJSON(ctx, http.MethodGet, u, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListOrgSecretRepos returns all repositories granted access to a selected org Actions secret
func (c *Client) ListOrgSecretRepos(ctx context.Context, org, secretName string) ([]Repository, error) {
	next := fmt.Sprintf("%s/orgs/%s/actions/secrets/%s/repositories?per_page=100", c.baseURL, url.PathEscape(org), url.PathEscape(secretName))
	var out []Repository
	for page := 0; next != ""; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("org secret repos pagination exceeded %d pages", maxPages)
		}
		var resp struct {
			Repositories []Repository `json:"repositories"`
		}
		hdr, err := c.doJSON(ctx, http.MethodGet, next, nil, &resp)
		if err != nil {
			return nil, err
		}
		out = append(out, resp.Repositories...)
		next, err = parseNextLink(hdr.Get("Link"), c.base)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SetOrgSecretRepos replaces the selected repository IDs for an org Actions secret
func (c *Client) SetOrgSecretRepos(ctx context.Context, org, secretName string, repoIDs []int64) error {
	if repoIDs == nil {
		repoIDs = []int64{}
	}
	u := fmt.Sprintf("%s/orgs/%s/actions/secrets/%s/repositories", c.baseURL, url.PathEscape(org), url.PathEscape(secretName))
	body := struct {
		SelectedRepositoryIDs []int64 `json:"selected_repository_ids"`
	}{
		SelectedRepositoryIDs: repoIDs,
	}
	_, err := c.doJSON(ctx, http.MethodPut, u, body, nil)
	return err
}

// HasClassicBranchProtection reports whether classic branch protection is enabled on branch.
// Only treats a 404 with GitHub's "Branch not protected" message as unprotected; missing branches or
// permission errors return an error.
func (c *Client) HasClassicBranchProtection(ctx context.Context, owner, repo, branch string) (bool, error) {
	u := fmt.Sprintf("%s/repos/%s/%s/branches/%s/protection", c.baseURL, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(branch))
	_, err := c.doJSON(ctx, http.MethodGet, u, nil, nil)
	if err == nil {
		return true, nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		var body struct {
			Message string `json:"message"`
		}
		if json.Unmarshal([]byte(apiErr.Body), &body) == nil && strings.EqualFold(strings.TrimSpace(body.Message), "Branch not protected") {
			return false, nil
		}
	}
	return false, err
}

// ListOrgRulesets returns all full organization ruleset definitions
func (c *Client) ListOrgRulesets(ctx context.Context, org string) ([]OrgRuleset, error) {
	next := fmt.Sprintf("%s/orgs/%s/rulesets?per_page=100", c.baseURL, url.PathEscape(org))
	var ids []int64
	for page := 0; next != ""; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("org ruleset pagination exceeded %d pages", maxPages)
		}
		var batch []struct {
			ID int64 `json:"id"`
		}
		hdr, err := c.doJSON(ctx, http.MethodGet, next, nil, &batch)
		if err != nil {
			return nil, err
		}
		for _, s := range batch {
			ids = append(ids, s.ID)
		}
		next, err = parseNextLink(hdr.Get("Link"), c.base)
		if err != nil {
			return nil, err
		}
	}
	out := make([]OrgRuleset, 0, len(ids))
	for _, id := range ids {
		u := fmt.Sprintf("%s/orgs/%s/rulesets/%d", c.baseURL, url.PathEscape(org), id)
		var rs OrgRuleset
		if _, err := c.doJSON(ctx, http.MethodGet, u, nil, &rs); err != nil {
			return nil, err
		}
		out = append(out, rs)
	}
	return out, nil
}
