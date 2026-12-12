# github-admin

Admin-only declarative GitHub ruleset automation for Agent Substrate repositories. Kept separate from [`agent-substrate/github-automation`](https://github.com/agent-substrate/github-automation) so PR tooling never holds `administration: write` or org-admin credentials. See the [architecture and threat model](https://github.com/agent-substrate/github-automation/blob/main/docs/architecture.md) and [SECURITY.md](SECURITY.md).

## What It Manages

- **Per-branch `release-X.Y` merge queue rulesets**: discovers active `release-X.Y` branches, filters out frozen/excluded branches (such as `release-0.*` and `release-1.0`), and reconciles one `merge_queue` ruleset per active release branch (`merge-queue-release-X.Y`) because GitHub does not allow wildcard `release-*` patterns on `merge_queue` rulesets.
- **`require-owners` status check ruleset**: manages a dedicated `require-owners` ruleset pinning `context: "owners"` + `integration_id` for `substrate-owners-bot`, matching `require-run-tests` / `require-verify` and excluding frozen release branches that lack `OWNERS` files. Sets `do_not_enforce_on_create: true` so creating a new release branch works without an existing `owners` check (pair with branch-creation restrictions).

## Workflow Setup

`.github/workflows/sync.yaml` uses two separate GitHub Apps so write credentials stay isolated from scheduled and dry-run plans:

- **`plan` job**: reads `ADMIN_PLAN_BOT_CLIENT_ID` and `ADMIN_PLAN_BOT_PRIVATE_KEY` for a dedicated read-only App granted `administration: read` and `contents: read`.
- **`apply` job**: runs only on `workflow_dispatch` from `refs/heads/main` with `dry_run: false`, bound to the `production-rulesets` GitHub Environment. Configure `production-rulesets` with a deployment branch policy limited to `main` and required reviewers, and store `ADMIN_BOT_CLIENT_ID` and `ADMIN_BOT_PRIVATE_KEY` (`administration: write`, `contents: read`) exclusively in that environment (not as repository or organization secrets).

## Local Usage

```bash
export GITHUB_TOKEN="$(gh auth token)"

# Read-only plan against live GitHub rulesets
go run ./cmd/github-admin plan --config config/substrate.yaml

# Apply changes (requires administration: write)
go run ./cmd/github-admin apply --config config/substrate.yaml --dry-run=false
```

## Testing

```bash
./hack/verify.sh
```

## Future Work

Potential later additions include managing `protect-main`, branch-creation rulesets, and repository `actions/policies`.
