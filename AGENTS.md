# Repository guidelines

## Architecture

`sshpod-agent` is an optional workspace companion. Native OpenSSH `sshd -i`
remains sshpod's default. Keep the binary entrypoint thin and expose only the
CLI surface from `src/lib.rs`. Build the clap command tree in `cli/commands`,
dispatch to typed actions in `cli/dispatch`, and perform CLI I/O in
`cli/actions`.

Keep environment identity, telemetry collection, Herdr delivery, and SSH
policy and transport in their respective modules. Pure parsers and policy
evaluators should be testable without processes, external services, or a
specific filesystem layout. Use concrete types and small modules with focused
responsibilities.

## Rust and dependencies

Use stable Rust, edition 2024, and preserve the declared MSRV. Follow rustfmt
and the manifest's strict lints. Production code must use safe Rust and return
errors instead of using `unwrap`, `expect`, `panic!`, `todo!`, or
`unimplemented!`. Production lint allowances are prohibited.

Keep dependencies small, audited, and BSD-3-Clause compatible. Verify
dependency changes with `just deny` and include the lockfile. Phase 1 uses
synchronous I/O and keeps embedded SSH serving behind its transport seam.

## Trust boundaries and output

Validate environment variables, paths, metadata targets, and SSH key entries
at their subsystem boundaries. Walk SSH identity paths using directory
descriptors and no-follow opens. Pass every subprocess argument directly
through `Command` and manage child I/O, exit status, and lifetime explicitly.

Reserve stdout for command results and SSH stdio protocol bytes. Send
diagnostics to stderr and preserve source errors internally. Keep secrets,
private keys, terminal content, credentials, and host Podman sockets out of
telemetry. Report resource pressure as infrastructure health and keep it
independent of coding-agent lifecycle events.

## Testing and completion

Keep parser, policy, and argument-builder unit tests beside their modules.
Use `tests/` for binary contracts and use disposable filesystem fixtures for
SSH preflight. The default suite must run without a live Herdr server,
an SSH server, or Podman. Run `just ci` before reporting completion and
report any checks that could not run.

Use short imperative commit subjects without type prefixes, for example
`Add workspace memory telemetry`.
