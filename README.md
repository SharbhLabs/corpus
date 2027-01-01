# SharbhLabs Room A Reference Corpus

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9
* **License:** Apache-2.0 (index, runbook, and `labs-sync` only; each fork retains its upstream license)

## Disclaimer

`SharbhLabs` hosts zero-commit public forks of open-source developer tools for external Room A study.
SharbhLabs is not affiliated with any upstream project and submits zero custom commits or patches to these forks.
Each fork retains its original upstream license.
`Tantrh/sharbh` never imports, links, or copies code, prompts, templates, or verbatim schemas from `SharbhLabs` or `SRX_ROOM_A_DIR`.

## Local Directory Layout

Set `SRX_ROOM_A_DIR` to an absolute non-symlink path outside every `Tantrh` checkout and worktree.

* `$SRX_ROOM_A_DIR/corpus` — checkout of `SharbhLabs/corpus` (`manifest.yaml` and `crates/labs-sync`).
* `$SRX_ROOM_A_DIR/repos/<license_tier>/<slug>` — ephemeral single-target read-only rival checkout.
* `$SRX_ROOM_A_DIR/adhoc/<owner>--<repo>@<sha>` — disposable detached read-only checkout for `/recast` study.
* `$SRX_ROOM_A_DIR/bundles` — default output directory for offline unshallowed Git bundles and `.bundle.sha256` sidecars.

## `labs-sync` Commands

Build with Cargo using stable Rust (`1.92.0+`, Edition `2024`).
`labs-sync` uses only `std`, `#![forbid(unsafe_code)]`, `git`, and `gh` (`>= 2.65.0`).

* `labs-sync open <slug | owner/repo> [--ref <sha|branch>] [--approve-spdx <spdx>] [--bundle-dir <path>] [--json]` — fetch exact `pinned_sha` (`--depth 1 --no-tags --no-recurse-submodules`), detach `HEAD`, set `remote.origin.pushurl no_push`, and set read-only permissions. Ad-hoc `<owner/repo>` intake runs the bounded license gate (`<= 16` blobs, `<= 256 KiB` each, rejects `truncated: true`, excluded licenses, and unapproved `NOASSERTION`) and initializes a `0700` bundle outside `$SRX_ROOM_A_DIR`.
* `labs-sync close (<slug> | --bundle <path>) [--json]` — restore write permissions without following symlinks and remove the checkout. With `--bundle <path>`, it hashes `spec.md` and `oracle.yaml`, writes `0600` `receipt.json` (`sharbh.recast-receipt/v1`), removes `.intake.json`, and prints the OS unmount command.
* `labs-sync sync <slug>|--all [--approve-license <sha256>] [--verify] [--json]` — run pre-flight rate-limit, Compare API (`behind_by == 0`), and multi-file license SHA-256 checks before `merge-upstream`.
* `labs-sync bundle <slug>|--all [--out-dir <dir>] [--swh] [--force] [--json]` — create an unshallowed bare clone, build and verify a Git bundle, restore into a clean directory to assert `HEAD == pinned_sha`, write a FIPS 180-4 `.bundle.sha256` sidecar with `swh:1:rev:<pinned_sha>`, and optionally call Software Heritage Save Code Now. `--all` skips already-verified bundles unless `--force` is passed.
* `labs-sync intake <tsv-file> [--min-pushed YYYY-MM-DD] [--pacing-ms N] [--json]` — fork, harden (two rulesets, Actions/Issues off, topics set), pin, and atomically record eligible candidates from a 4-column TSV (`slug`, `owner/repo`, `tier`, `notes`) while skipping stale, archived, duplicate, or fork-network-colliding repositories.

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success. |
| `1` | Runtime or I/O error. |
| `2` | Policy, force-push, truncation, or license drift (fail-closed quarantine). |
| `3` | GitHub API rate-limit reserve not met (`remaining < estimated + 50`). |

## Organization Lockdown Runbook

1. Disable GitHub Actions across `SharbhLabs`:
   `gh api -X PUT /orgs/SharbhLabs/actions/permissions -f enabled_repositories=none`
2. Disable Dependabot defaults across `SharbhLabs`:
   `gh api -X PATCH /orgs/SharbhLabs -F dependabot_alerts_enabled_for_new_repositories=false -F dependabot_security_updates_enabled_for_new_repositories=false -F dependency_graph_enabled_for_new_repositories=false`
3. Fork each active upstream with default branch only:
   `gh repo fork <owner/repo> --org SharbhLabs --fork-name <slug> --default-branch-only --clone=false`
4. Harden each fork (keep `allow_squash_merge=true` to avoid GitHub `HTTP 422`):
   `gh api -X PATCH /repos/SharbhLabs/<slug> -F has_issues=false -F has_wiki=false -F has_projects=false -F has_discussions=false -F allow_merge_commit=false -F allow_rebase_merge=false -F allow_auto_merge=false -F allow_squash_merge=true`
5. Set topics:
   `gh api -X PUT /repos/SharbhLabs/<slug>/topics -f 'names[]=read-only-upstream-snapshot' -f 'names[]=zero-patches' -f 'names[]=not-used-by-tantrh'`
6. Apply two active branch rulesets on `refs/heads/*`:
   * `zero-commit-read-only-snapshot`: enforce `deletion` and `non_fast_forward` with empty `bypass_actors`.
   * `pr-only-admin-sync`: enforce `pull_request` (1 approving review) with `RepositoryRole` `5` (Admin) bypass so `labs-sync` can execute fast-forward `merge-upstream`.
7. Protect `SharbhLabs/corpus` `main` with `deletion`, `non_fast_forward`, `required_linear_history`, and `required_signatures`.
8. Run `labs-sync sync --all --verify --json` after every intake or sync pass.

Note: Run `gh auth refresh -s workflow` when `labs-sync sync` fast-forwards upstream commits that modify `.github/workflows/*`.

## `Tantrh` Cleanup Rule

Exclude all `12` first-party `Tantrh` repositories (`sharbh`, `shulni`, `prangri`, `.github`, `gateway`, `hub`, `homebrew-tap`, `scoop-bucket`, `catalog`, `cagebench`, `mandrh`, `tantrh`).
Save a local JSON inventory before any fork removal, verify `ahead_by == 0` in `SharbhLabs`, and delete only obsolete third-party forks from `Tantrh`.
