# Agent instructions

These rules apply to Claude, Codex and every other agent working in this
repository.

## Identity

Every commit, as both author and committer, is
`Ammar Al-Dbabi <aldbabi.ammar@gmail.com>`. The repository's git config sets
this. Do not change it, and do not commit with any other identity.

## Changes

1. Every change starts with a GitHub issue.
2. Branch from `main` as `issue-<n>-<slug>`.
3. Run `make all`. Run `make integration` (root) for any change under
   `internal/probe`, `internal/collect` or `cmd/`.
4. Push the branch and open a pull request with `Closes #<n>` in the body.
   CI runs the `test` and `lint` jobs on it.
5. When both are green, land the change as a fast-forward push of the
   branch to `main` from a local checkout:
   `git push origin issue-<n>-<slug>:main`.
   Do not use GitHub's merge, squash or rebase button. Those make new
   commits under the account's GitHub identity, not the one above.
   GitHub marks the pull request as merged when `main` contains its
   commits.
6. Never force-push, and never rewrite pushed history yourself. If history
   must change, ask the owner.
7. Do not merge Dependabot pull requests on GitHub: their commits carry
   Dependabot's identity. Make the same bump locally (`go get`,
   `go mod tidy`, `make all`, `make integration`), and land it as above.
   Dependabot closes its pull request once `main` has the update.

## Measurements

- Every claim that something works or is fast needs the command and its
  output under `results/`.
- Compare interleaved runs and report medians. The test Mac is shared and
  noisy. Use `run -notrace` as the untraced baseline.
- Run the main measurements with the Lima VM's `nestedVirtualization: false`.
  With nested virtualization on, every kernel clock read traps (see
  `results/vm/`).

## Machine rules

- Name VMs, containers and temp files with the prefix `sandbox-trace`.
- Run at most one VM of your own (4 vCPUs, 6 GB). Stop it when you are not
  using it.
- Listeners bind 127.0.0.1 or a Unix socket, on ports 18140-18149.
- Probes and tests touch only this machine and its own sandboxes: fake keys and
  stand-in servers only, no traffic to third parties, and a cap on every
  resource-abuse test.
