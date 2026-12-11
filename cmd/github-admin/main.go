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

// Command github-admin reconciles GitHub repository rulesets from declarative YAML configs
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/agent-substrate/github-admin/internal/config"
	"github.com/agent-substrate/github-admin/internal/rulesets"
)

var (
	errDriftDetected  = errors.New("ruleset drift detected")
	validConfigPathRE = regexp.MustCompile(`^config/[A-Za-z0-9_.-]+\.yaml$`)
	validGitHubNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, errDriftDetected) {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "Failed: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("missing subcommand")
	}
	switch args[0] {
	case "plan":
		return runReconcile(ctx, args[1:], true, stdout, stderr)
	case "apply":
		return runReconcile(ctx, args[1:], false, stdout, stderr)
	case "resolve":
		return runResolve(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: github-admin <plan|apply|resolve> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  plan     print planned ruleset changes without mutating GitHub")
	fmt.Fprintln(w, "  apply    reconcile rulesets against GitHub (defaults to --dry-run=true)")
	fmt.Fprintln(w, "  resolve  validate top-level config/*.yaml path and print target repo or schedule list")
}

func runResolve(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("resolve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to top-level config/*.yaml file")
	listSchedule := fs.Bool("list-schedule", false, "print JSON array of non-sandbox top-level config/*.yaml files")
	expectedOwner := fs.String("expected-owner", "", "required repository owner matching the config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *expectedOwner == "" {
		return errors.New("--expected-owner is required")
	}
	if (*configPath == "") == !*listSchedule {
		return errors.New("exactly one of --config or --list-schedule is required")
	}
	if *listSchedule {
		configs, err := listScheduleConfigs(*expectedOwner)
		if err != nil {
			return err
		}
		b, err := json.Marshal(configs)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(b))
		return nil
	}
	cfg, err := resolveConfigFile(*configPath, *expectedOwner)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, cfg.Repo)
	return nil
}

func checkConfigDir() error {
	fi, err := os.Lstat("config")
	if err != nil {
		return fmt.Errorf("failed to stat config directory: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("config directory must be a non-symlink directory")
	}
	return nil
}

func resolveConfigFile(rawPath, expectedOwner string) (*config.RepoConfig, error) {
	if !validConfigPathRE.MatchString(rawPath) {
		return nil, fmt.Errorf("config path %q must be a top-level config/*.yaml file", rawPath)
	}
	if err := checkConfigDir(); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(rawPath)
	if err != nil {
		return nil, fmt.Errorf("failed to stat config %q: %w", rawPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("config path %q must be a non-symlink regular file", rawPath)
	}
	cfg, err := config.LoadFile(rawPath)
	if err != nil {
		return nil, err
	}
	if !validGitHubName(cfg.Owner) || !validGitHubName(cfg.Repo) {
		return nil, fmt.Errorf("config %q has invalid owner/repo %q/%q", rawPath, cfg.Owner, cfg.Repo)
	}
	if cfg.Owner != expectedOwner {
		return nil, fmt.Errorf("config %q targets owner %q, expected %q", rawPath, cfg.Owner, expectedOwner)
	}
	return cfg, nil
}

func validGitHubName(s string) bool {
	return validGitHubNameRE.MatchString(s) && s != "." && s != ".."
}

func listScheduleConfigs(expectedOwner string) ([]string, error) {
	if err := checkConfigDir(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir("config")
	if err != nil {
		return nil, fmt.Errorf("failed to read config directory: %w", err)
	}
	var configs []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".yaml") || strings.HasPrefix(name, "sandbox-") {
			continue
		}
		rel := "config/" + name
		fi, err := os.Lstat(rel)
		if err != nil {
			return nil, fmt.Errorf("failed to stat config %q: %w", rel, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}
		if _, err := resolveConfigFile(rel, expectedOwner); err != nil {
			return nil, err
		}
		configs = append(configs, rel)
	}
	slices.Sort(configs)
	if len(configs) == 0 {
		return nil, errors.New("no non-sandbox config files found under config/")
	}
	return configs, nil
}

func runReconcile(ctx context.Context, args []string, isPlan bool, stdout, stderr io.Writer) error {
	subcmd := "apply"
	if isPlan {
		subcmd = "plan"
	}
	fs := flag.NewFlagSet(subcmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to repository ruleset YAML config")
	expectedRepo := fs.String("expected-repo", "", "if set, require config repo to match this value")
	var dryRun *bool
	if !isPlan {
		dryRun = fs.Bool("dry-run", true, "print plan without applying changes")
	}
	showJSON := fs.Bool("show-json", false, "print desired ruleset JSON for creates and updates")
	failOnDrift := fs.Bool("fail-on-drift", false, "exit with status 2 when dry-run plan contains changes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("--config is required")
	}
	isDryRun := isPlan || *dryRun

	cfg, err := config.LoadFile(*configPath)
	if err != nil {
		return err
	}
	if *expectedRepo != "" && cfg.Repo != *expectedRepo {
		return fmt.Errorf("config repo %q does not match --expected-repo %q", cfg.Repo, *expectedRepo)
	}

	client, err := rulesets.NewClient(os.Getenv("GITHUB_TOKEN"), os.Getenv("GITHUB_API_URL"))
	if err != nil {
		return err
	}
	actions, err := rulesets.Plan(ctx, client, cfg)
	if err != nil {
		return err
	}

	if len(actions) == 0 {
		fmt.Fprintf(stdout, "%s/%s: no managed rulesets configured.\n", cfg.Owner, cfg.Repo)
		return nil
	}

	for _, a := range actions {
		fmt.Fprintf(stdout, "%s/%s: %-6s %s (%s)\n", cfg.Owner, cfg.Repo, a.Kind, a.Name, a.Reason)
		if *showJSON && a.Desired != nil && (a.Kind == rulesets.ActionCreate || a.Kind == rulesets.ActionUpdate) {
			b, _ := json.MarshalIndent(a.Desired, "  ", "  ")
			fmt.Fprintf(stdout, "  %s\n", string(b))
		}
	}

	if isDryRun {
		fmt.Fprintln(stdout, "Dry-run mode: no changes applied.")
		if *failOnDrift && hasDrift(actions) {
			return errDriftDetected
		}
		return nil
	}

	if err := rulesets.Apply(ctx, client, cfg.Owner, cfg.Repo, actions, false); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Applied planned ruleset changes.")
	return nil
}

func hasDrift(actions []rulesets.PlannedAction) bool {
	for _, a := range actions {
		if a.Kind != rulesets.ActionNoop {
			return true
		}
	}
	return false
}
