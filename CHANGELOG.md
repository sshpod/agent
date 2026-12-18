## [0.1.3] - 2026-12-18

- Use the cgroup v2 memory working set for display and pressure alerts. Include
  the inactive file cache counter in JSON.

## [0.1.2] - 2026-12-16

- Test Herdr metadata and notification delivery, including complete JSON output when delivery fails.
- Test OpenSSH PTY resize and `SIGWINCH`, `SendEnv` filtering, and login-shell selection from `/etc/passwd`.

## [0.1.1] - 2026-12-16

- Finish the SFTP channel with an exit status so OpenSSH `scp` transfers exit successfully.
- Negotiate hybrid ML-KEM key exchange with modern OpenSSH clients.
- Use the account's login shell from `/etc/passwd` when `$SHELL` is unset or invalid.
- Stop `monitor` cleanly on SIGINT and SIGTERM and reap any active Herdr subprocess.

## [0.1.0] - 2026-12-16

- Add `status` for workspace identity, cgroup v2 CPU and memory counters, and filesystem space and inode usage.
- Add `monitor` for periodic health samples, with optional Herdr workspace metadata and resource pressure alerts.
- Add `doctor` for workspace, telemetry, SSH identity, and Herdr readiness checks.
- Serve SSH over stdio with russh, public-key authentication, shell and exec sessions, SFTP, PTYs, agent forwarding, and local TCP forwarding. Persist the shared Ed25519 host key across connections.
