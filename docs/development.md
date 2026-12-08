# Development

Enter the Nix development shell (`nix develop`), then run tests and lints:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Run NixOS VM integration tests on `x86_64-linux`:

```bash
nix flake check -L
```

Build the documentation site locally:

```bash
nix build -L .#docs
```
