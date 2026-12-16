default:
    @just --list

import '.justfiles/release.just'

export RELEASE_BUMP_BRANCH := "sandbox"
export RELEASE_BUMP_FILES := `git ls-tree --name-only HEAD -- CHANGELOG.md 2>/dev/null || true`

_release-bump-metadata version:
    @bash .github/scripts/changelog.sh release {{quote(version)}}

# Publish the tested develop commit and fast-forward main
release:
    @bash .github/scripts/release-develop.sh

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

check:
    cargo check --locked

unit-test:
    cargo test --locked --lib --bins

clippy:
    cargo clippy --locked --all-targets --all-features

doc-check:
    RUSTDOCFLAGS="-D missing-docs -D rustdoc::broken_intra_doc_links" cargo doc --locked --no-deps

deny:
    #!/bin/sh
    # Keep the shared allowlist even when this smaller graph uses fewer licenses.
    if [ "${CARGO_NET_OFFLINE:-false}" = true ]; then
        exec cargo deny --locked --all-features --offline check --allow license-not-encountered
    fi
    exec cargo deny --locked --all-features check --allow license-not-encountered

coverage:
    cargo llvm-cov --locked --all-features --summary-only

release-tests:
    bash .github/tests/test-release-bump.sh
    bash .github/tests/test-release-develop.sh

test: fmt-check check unit-test clippy doc-check release-tests
    cargo test --locked --tests

ci: test deny

diagrams:
    d2 --layout dagre --pad 24 docs/architecture.d2 docs/architecture-light.svg
    d2 --layout dagre --pad 24 --theme 200 docs/architecture-dark.d2 docs/architecture-dark.svg
