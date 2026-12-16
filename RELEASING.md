# Releasing sshpod-agent

Prepare a signed candidate on `sandbox`, promote the same commit to
`develop`, and publish with `just release`. GitHub creates the version tag
when the verified draft is published.

## Prepare and publish

Install Bash, Git, Just, jq, Cargo Edit (`cargo set-version`), and the GitHub
CLI. Authenticate `gh` for `sshpod/agent` and configure a Git signing key
recognized by GitHub. Set both `origin` URLs to that GitHub.com repository.

1. Commit your changes on `sandbox`, including notes under `## Unreleased`
   in `CHANGELOG.md`. From the clean branch, bump the version and push the
   resulting commit.

   ```sh
   git switch sandbox
   # For other version changes, use just bump-minor or just bump-major.
   just bump && candidate=$(git rev-parse HEAD) && git push origin "$candidate:refs/heads/sandbox"
   ```

   The bump runs `just test` before preparing the new version in a temporary
   worktree. It checks the version against the latest stable tag, runs
   `cargo update`, and dates the changelog section in UTC. If the section is
   empty, it adds a dependency update entry. After a second `just test` passes,
   it creates a signed local commit with `Cargo.toml`, `Cargo.lock`, and
   `CHANGELOG.md`, and fast-forwards `sandbox`. A failed candidate leaves the
   starting checkout intact.

2. Wait for **CI OK** on the `sandbox` push. Fast-forward `develop` to the
   same full SHA.

   ```sh
   git push origin "$candidate:refs/heads/develop"
   ```

3. Wait for **CI OK** on the `develop` push, then run `just release` when
   ready. The recipe captures `develop`'s remote SHA, checks its CI gate, and
   finds or dispatches the corresponding Release run. It follows an active
   run, reuses a successful one, or retries the failed jobs of an existing
   run once. After Release succeeds it rechecks the gate and fast-forwards
   `main` to the released SHA.

The [Release workflow](.github/workflows/release.yml) builds static Linux musl
archives for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, plus the
crate package, with one resolved Rust version. Archives use the name
`sshpod-agent-<version>-<target>.tar.gz`. The workflow checks the expected
file set, writes `SHA256SUMS`, and attests the artifacts. It takes the release
notes from the version's changelog entry, verifies the uploaded draft before
publication, then verifies the public tag and downloaded files. It publishes
the crate to crates.io using Trusted Publishing and verifies its checksum.

After the first stable tag, each new release must be the next patch, minor,
or major above the highest stable tag. After `0.1.0`, the choices are
`0.1.1`, `0.2.0`, or `1.0.0`.

## Recover a release

- If CI or the release guard refuses the SHA, inspect the linked run. Rerun
  failed CI jobs on the same push for a transient failure. A source fix goes
  through `sandbox` and fresh CI.
- If a transient publishing failure or settings change can be resolved on
  the same SHA, run `just release` again. The original run can replace its own
  incomplete draft or finish verification and registry publishing after tagging.
- If the CLI stopped while following Release or while pushing `main`, run
  `just release` again with the same remote `develop` SHA. It finds the run and
  rechecks the gate before promoting `main`.
- If a source fix is required, keep the version while it is untagged and
  eligible. Bump again on `sandbox` after the fix if the old version was tagged
  or is no longer eligible. Keep published tags in place.
- If an incomplete draft prevents a fresh run, verify that the earlier run has
  stopped and the draft is unpublished before removing it.

## Verify a download

Download the archive and `SHA256SUMS` from the GitHub release. Set `asset` to
the archive you downloaded.

```sh
asset=sshpod-agent-0.1.0-x86_64-unknown-linux-musl.tar.gz
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify "$asset" --repo sshpod/agent \
  --signer-workflow sshpod/agent/.github/workflows/release.yml
```

The release notes record the source SHA and Rust version.

## Repository settings

- Make `main` the default branch and require **CI OK**. Require signed commits
  and linear history on `main` and `develop`. Allow the operator to fast-forward
  both branches while blocking force pushes and deletion.
- Protect stable tags from updates and deletion while allowing the workflow to
  create tags. Enable GitHub immutable releases where available.
- Use read-only default Actions permissions. Allow `develop` in any release
  environments. The workflow grants write permissions to individual jobs.
- Configure [crates.io Trusted Publishing](https://crates.io/docs/trusted-publishing)
  for `sshpod/agent` and `release.yml`. New crates need an initial publication
  before configuring a trusted publisher.
- Put `release.yml` on the default branch before the first dispatch. To
  bootstrap the workflow, fast-forward `main` to the first green `develop`
  SHA with the workflow, then use the normal release process for a fresh version.
