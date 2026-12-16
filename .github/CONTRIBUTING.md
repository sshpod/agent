# Contributing

Start with a focused issue or pull request describing the problem and expected
behavior. For vulnerabilities, follow [SECURITY.md](SECURITY.md).

sshpod-agent provides workspace telemetry, Herdr delivery, and an optional
embedded SSH stdio transport for sshpod.

Use stable Rust, edition 2024, and preserve compatibility with `rust-version` in
Cargo.toml. Run `just test` and `just deny` before submitting. Tests run without Podman, a live Herdr server, or a standalone SSH server.
Add dependencies only when they solve an immediate need that std cannot reasonably
handle. See [AGENTS.md](../AGENTS.md) for module boundaries and test placement.

Use plain, descriptive commit messages without `feat:`, `chore:`, or similar
prefixes. Do not add co-author trailers.

In pull requests, explain the behavior change, relevant validation, and remaining
limitations. Do not include secrets or generated build artifacts.
