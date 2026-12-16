## [0.1.0] - 2026-12-16

- Add `status` for workspace identity, cgroup v2 CPU and memory counters, and filesystem space and inode usage.
- Add `monitor` for periodic health samples, with optional Herdr workspace metadata and resource pressure alerts.
- Add `doctor` for workspace, telemetry, SSH identity, and Herdr readiness checks.
- Serve SSH over stdio with russh, public-key authentication, shell and exec sessions, SFTP, PTYs, agent forwarding, and local TCP forwarding. Persist the shared Ed25519 host key across connections.
