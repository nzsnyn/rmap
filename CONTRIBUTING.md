# Contributing to rmap

Thanks for your interest! rmap is an open-source network mapper written in Rust
and every contribution helps.

## Ground rules

- Be kind. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Only test systems you own or have permission to test. Never add features
  whose only purpose is unauthorized access.
- One logical change per pull request.

## Development setup

```bash
git clone https://github.com/nzsnyn/rmap.git
cd rmap
cargo build
cargo test
```

Before sending a PR, make sure these pass:

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```

## Where to help

- **Good first issues**: labeled `good first issue`.
- **Scan engine**: new scan types (SYN, UDP, FIN/NULL/Xmas).
- **Fingerprinting**: service probes, OS detection.
- **Docs**: README, examples, doc comments.
- **Tests**: more cases for parsers and output formats.

## Commit style

We use [Conventional Commits](https://www.conventionalcommits.org/):

```
feat(scan): add UDP scan
fix(core): reject /33 prefixes for IPv4
docs(readme): document --reason
```

## Adding a new scan type

1. Read the design in [docs/plan.md](docs/plan.md).
2. Put the engine in `crates/rmap-scan`, return `rmap_core::ScanResult`.
3. Wire it into the CLI behind a flag (default stays the connect scan).
4. Add unit tests with a local listener, and an integration test in
   `crates/rmap-cli/tests/cli.rs`.

## Pull request checklist

- [ ] Tests added or updated
- [ ] `cargo fmt`, `clippy -D warnings`, `cargo test` pass
- [ ] Docs updated if behavior changed
- [ ] PR description explains the *why*
