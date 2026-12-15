# github-admin

Admin-only GitHub ruleset, repository onboarding, and drift-audit tooling for Agent Substrate organizations. Kept separate from [`agent-substrate/github-automation`](https://github.com/agent-substrate/github-automation) so PR tooling never holds `administration: write` or org-admin credentials. See the [architecture and threat model](https://github.com/agent-substrate/github-automation/blob/main/docs/architecture.md) and [SECURITY.md](SECURITY.md).

## What It Manages

- **Per-branch `release-X.Y` merge queue rulesets (`plan` / `apply`)**: discovers active `release-X.Y` branches, filters out frozen/excluded branches (such as `release-0.*` and `release-1.0`), and reconciles one `merge_queue` ruleset per active release branch (`merge-queue-release-X.Y`) because GitHub does not allow wildcard `release-*` patterns on `merge_queue` rulesets.
- **`require-owners` status check ruleset (`plan` / `apply`)**: manages a dedicated `require-owners` ruleset pinning `context: "owners"` + `integration_id` for `substrate-owners-bot`, matching `require-run-tests` / `require-verify` and excluding frozen release branches that lack `OWNERS` files. Sets `do_not_enforce_on_create: true` so creating a new release branch works without an existing `owners` check (pair with branch-creation restrictions).
- **Repository onboarding (`onboard`)**: PAT-free org-admin CLI (uses `GITHUB_TOKEN="$(gh auth token)"`) that optionally creates a public repository from `<org>/repo-template`, configures required squash merge support (and clean squash-only + branch auto-delete defaults for `--create-from-template`), private vulnerability reporting, the scoped `allow-automation-pull-request-target` Actions policy, and baseline `protect-main` / `require-owners` / `protect-tags` rulesets, then validates `OWNERS` and caller workflows across all managed branches for the org.
- **Org-wide drift audit and repair (`audit`)**: loads `<org>/automation-runner`'s `repos.json` and verifies `automation-runner` workflow state (`sweep.yaml`, `reconcile.yaml`, `verify.yaml`), org `enforce-DCO` check pinning and bypass actors, `AUTOMATION_NUDGE_*` org secret visibility and selected repositories, and every active enrolled repository's required merge method, PVR, Actions policies, rulesets (including baseline `protect-tags` tag immutability on `refs/tags/v*` for non-custom repositories), classic branch protection absence, `OWNERS` files, and caller workflows across all managed branches. Defaults to `--dry-run=true`; `--fix --dry-run=false` repairs auto-fixable drift. Repositories listed in `custom_rulesets_repos` (such as `substrate`) skip baseline rulesets (including `protect-tags`) while still checking branch ruleset security invariants, required merge method, PVR, and Actions policies; baseline rulesets with extra rules, stricter parameters, or different bypass actors also refuse automatic overwrite.

## Workflow Setup

`.github/workflows/sync.yaml` (`workflow_dispatch`) and `.github/workflows/sync-schedule.yaml` (weekday scheduled drift check) use two separate GitHub Apps so write credentials stay isolated from scheduled and dry-run plans, and so GitHub's 60-day schedule auto-disable on quiet public repositories cannot disable manual applies:

- **`plan` job**: reads `ADMIN_PLAN_BOT_CLIENT_ID` and `ADMIN_PLAN_BOT_PRIVATE_KEY` for a dedicated read-only App granted `administration: read` and `contents: read`.
- **`apply` job**: runs only on `workflow_dispatch` from `refs/heads/main` with `dry_run: false`, bound to the `production-rulesets` GitHub Environment. Configure `production-rulesets` with a deployment branch policy limited to `main` and required reviewers, and store `ADMIN_BOT_CLIENT_ID` and `ADMIN_BOT_PRIVATE_KEY` (`administration: write`, `contents: read`) exclusively in that environment (not as repository or organization secrets).

## Local Usage

```bash
export GITHUB_TOKEN="$(gh auth token)"

# Read-only ruleset plan against live GitHub rulesets
go run ./cmd/github-admin plan --config config/substrate.yaml

# Apply ruleset changes (requires administration: write)
go run ./cmd/github-admin apply --config config/substrate.yaml --dry-run=false

# Dry-run org-wide drift audit (exits 2 if drift is found)
go run ./cmd/github-admin audit --org-config config/orgs/agent-substrate.yaml --fail-on-drift
go run ./cmd/github-admin audit --org-config config/orgs/agent-substrate-plugins.yaml --fail-on-drift

# Repair auto-fixable drift (syncs AUTOMATION_NUDGE_* org secrets, settings, PVR, Actions policy, baseline rulesets)
go run ./cmd/github-admin audit --org-config config/orgs/agent-substrate-plugins.yaml --fix --dry-run=false

# Create and onboard a new public plugin repo from repo-template (defaults to --dry-run=true)
go run ./cmd/github-admin onboard \
  --org-config config/orgs/agent-substrate-plugins.yaml \
  --repo my-plugin \
  --create-from-template \
  --description "My Agent Substrate plugin" \
  --dry-run=false
```

After `onboard`, add the repository under `enrolled` in `<org>/automation-runner`'s `repos.json`, merge that PR, and run `audit --org-config ... --fix --dry-run=false` to grant `AUTOMATION_NUDGE_*` secret access and confirm zero drift.

## Testing

```bash
./hack/verify.sh
```
