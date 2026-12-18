[![sshpod](https://img.shields.io/badge/sshpod-www.sshpod.com-0B6FD1)](https://www.sshpod.com)
[![CI](https://github.com/sshpod/agent/actions/workflows/ci.yml/badge.svg)](https://github.com/sshpod/agent/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sshpod/agent)](https://github.com/sshpod/agent/releases)
[![Crates.io](https://img.shields.io/crates/v/sshpod-agent.svg)](https://crates.io/crates/sshpod-agent)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-0B6FD1)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.89-informational)](Cargo.toml)

# sshpod-agent

`sshpod-agent` is an optional, unprivileged in-workspace companion for
[sshpod](https://github.com/sshpod/sshpod). It provides two independently
selectable capabilities inside a Linux container:

1. **Workspace health & Herdr integration** (`status`, `monitor`, `doctor`) —
   reads Linux cgroup v2 memory/CPU limits and workspace disk/inode usage,
   emits versioned JSON (`schema_version: 1`), and optionally publishes
   `sshpod:health` tokens and debounced pressure alerts to
   [Herdr](https://herdr.dev).
2. **Embedded SSH over stdio** (`ssh-stdio`, powered by `russh` + `russh-sftp`) —
   a zero-daemon, zero-port OpenSSH-compatible fallback for minimal images
   without `openssh-server`, sharing the exact same Ed25519 host-key path and
   `authorized_keys` contract as sshpod's native OpenSSH `sshd -i`.

Native OpenSSH (`sshd -i`) remains sshpod's default, agent-free path.

| Workspace mode | SSH transport | `sshpod-agent` role |
| --- | --- | --- |
| **Default** | Native OpenSSH (`sshd -i`) | Not installed |
| **OpenSSH + monitoring** | Native OpenSSH (`sshd -i`) | `monitor` / `status` / `doctor` only |
| **Embedded SSH fallback** | `sshpod-agent ssh-stdio` (`russh`) | Per-connection `ssh-stdio` (+ optional `monitor`) |

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.svg">
    <img alt="sshpod-agent architecture: per-connection russh ssh-stdio over stdin/stdout sharing ~/.local/state/sshpod-sshd and ~/.ssh/authorized_keys, alongside independent cgroup v2 and disk telemetry with optional Herdr metadata and pressure alerts" src="docs/architecture-light.svg" width="820">
  </picture>
</p>

[D2 source](docs/architecture.d2) · [Dark palette override](docs/architecture-dark.d2)

## Quick start

```sh
cargo install --locked --path .

sshpod-agent doctor
sshpod-agent status --json
sshpod-agent monitor --once --json
sshpod-agent monitor --interval 10 --memory-threshold 85 --disk-threshold 95
sshpod-agent ssh-stdio --check
```

## Commands

| Command | Purpose |
| --- | --- |
| `sshpod-agent ssh-stdio [--check]` | Serve one encrypted SSH connection over stdin/stdout (`russh`), or run non-mutating identity/key preflight with `--check`. |
| `sshpod-agent status [--json]` | Collect one workspace health snapshot (Linux cgroup v2 memory/CPU, workspace disk/inodes, `SSHPOD*` identity). |
| `sshpod-agent monitor [OPTIONS]` | Sample continuously (or once with `--once`), evaluate pressure thresholds with debounce/hysteresis/rate-limiting, and optionally report to Herdr. |
| `sshpod-agent doctor [--json]` | Inspect workspace folder, cgroup v2, disk telemetry, SSH identity prerequisites, and optional Herdr availability on `PATH`. |

## Workspace health

`status` collects the current process's Linux cgroup v2 memory and CPU
counters and the filesystem capacity and inodes for the workspace folder.
It uses `SSHPOD_WORKSPACE_FOLDER` when set and the current directory otherwise.
Workspace identity includes the known `SSHPOD`, `SSHPOD_WORKSPACE_ID`,
`SSHPOD_WORKSPACE_UID`, and `REMOTE_CONTAINERS` environment fields.

JSON snapshots carry `schema_version: 1`, a UTC `captured_at` timestamp,
workspace identity, `memory`, `cpu`, `disk`, and `issues`. Unavailable
metrics are `null` with details in `issues`. A `max` limit is also represented
as `null` within an available metric. Cgroup limits are the values exposed
for the current cgroup, so caps inherited from ancestors can be lower.
The collector looks for the unified hierarchy at `/sys/fs/cgroup`
([Linux cgroup v2 reference](https://docs.kernel.org/admin-guide/cgroup-v2.html)).

`monitor --json` emits one snapshot per line and adds `source`,
`pressure_percent`, and `alerts`:

- **CPU pressure** requires two samples with a stable finite quota.
- **Memory pressure** uses the working set (`memory.current - inactive_file`,
  floored at zero) and requires a finite nonzero `memory.max`. Text displays
  the working set. JSON retains `current_bytes`, `max_bytes`, and the raw
  `inactive_file_bytes` counter. When the latter is unavailable, memory
  pressure is unavailable.
- **Disk and inode pressure** use occupied space as a percentage of occupied
  plus available capacity.
- **Alert policy:** thresholds default to `90%` (`--memory-threshold`,
  `--cpu-threshold`, `--disk-threshold`, `--inode-threshold`), sampling every
  5 seconds by default. Continuous monitoring alerts after two consecutive
  high samples, clears after a 5-percentage-point drop below threshold
  (hysteresis), and rate-limits each metric to at most one alert every 5
  minutes. `--once` evaluates available metrics from a single sample.

`doctor` reports readiness for workspace identity, telemetry, SSH preflight,
and optional Herdr availability on `PATH`. `doctor --json` emits a v1 report;
the command's exit status indicates whether it produced the report.

## Herdr integration

Herdr delivery is strictly opt-in:

- `--herdr-machine '<ID or label>'` routes pressure notifications to a saved
  Herdr machine.
- `--herdr-workspace <ID>` publishes short-lived resource tokens to an explicit
  Herdr workspace on that machine (or the local Herdr workspace when no machine
  is given) and also enables alerts in that session.
- Metadata uses source `sshpod:health`, and notifications carry the same source
  in the body using Herdr's silent notification mode so they do not conflict
  with Herdr's own coding-agent completion alerts.
- Herdr delivery errors go to stderr while monitoring continues
  ([Herdr CLI reference](https://herdr.dev/tui/docs/cli-reference/)).

Telemetry describes workspace infrastructure only. It collects no terminal
transcripts, prompts, credentials, or coding-agent lifecycle events and never
contacts the host Podman socket.

## SSH over stdio

Run `sshpod-agent ssh-stdio` in the workspace to serve one SSH connection
over stdin and stdout (`stdout` carries strictly SSH protocol bytes;
diagnostics go to `stderr`). The SSH client username must match the
workspace process's effective Unix account in `/etc/passwd`, and the client's
public key must be present in `$HOME/.ssh/authorized_keys`.

When the agent runs locally, connect through OpenSSH `ProxyCommand`:

```sh
ssh -o 'ProxyCommand=sshpod-agent ssh-stdio' "$(id -un)@workspace"
ssh -o 'ProxyCommand=sshpod-agent ssh-stdio' "$(id -un)@workspace" 'pwd'
sftp -o 'ProxyCommand=sshpod-agent ssh-stdio' "$(id -un)@workspace"
```

For a remote container, point `ProxyCommand` at the provider invocation that
passes container stdin and stdout through unchanged (e.g. `podman exec -i ...`),
keeping a stable host alias so OpenSSH verifies the saved host key across
reconnects.

- **Shared host key:** the first launch with valid authorization atomically
  creates an Ed25519 host key at
  `${XDG_STATE_HOME:-$HOME/.local/state}/sshpod-sshd/ssh_host_ed25519_key`
  using the exact same path and OpenSSH private-key format as sshpod's native
  `sshd -i` transport. `ssh-stdio --check` validates existing files without
  creating or mutating anything.
- **Strict authorization:** accepts bare Ed25519, RSA, and uncompressed NIST
  ECDSA public keys with optional comments; entries with `authorized_keys`
  options, certificates, or unsupported key types fail closed.
- **Symlink safety:** resolves OS-level symlinks above `$HOME` /
  `$XDG_STATE_HOME` (e.g. `/home -> /var/home`), then enforces `O_NOFOLLOW`
  via `openat` on every owned SSH identity directory and file.
- **Sessions & forwarding:** interactive shells and `exec` requests start in
  `SSHPOD_WORKSPACE_FOLDER` (falling back to `$HOME`), inherit validated
  workspace identity (`SSHPOD*`, `REMOTE_CONTAINERS`), and support real PTYs
  with live resize, SFTP (`russh-sftp`, relative to `$HOME`), SSH agent
  forwarding (`ssh -A`, with private `0700` temp socket cleanup), and local TCP
  forwarding (`ssh -L`).

## Development

```sh
just fmt        # format sources
just ci         # fmt-check, check, unit + integration tests, release tests, clippy, rustdoc, deny
just diagrams   # re-render light and dark SVGs from docs/*.d2
```

Set `CARGO_NET_OFFLINE=true` to run `just deny` / `just ci` against cached
crates and advisory databases.

## Releases

See [RELEASING.md](RELEASING.md) for the signed `sandbox` → `develop` → `main`
release process, static Linux musl archives (`x86_64` and `aarch64`),
`SHA256SUMS` and provenance verification, and crates.io publishing.
