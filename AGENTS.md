# AGENTS.md

Pure-Rust multi-protocol smart-card agent (SSH `ssh-agent` and GPG `gpg-agent` Assuan) backed by PIV and OpenPGP applets via `keyroost-*`.

## Layout

Cargo workspace with multiple crates under `crates/`, each with its own package description in its `Cargo.toml`, plus:

- `Cargo.toml`: Virtual Cargo workspace root with shared `[workspace.package]`, `[workspace.dependencies]`, and `[workspace.lints.clippy]`.
- `nix/modules/smith-agent.nix`: Home Manager systemd/launchd user service/socket module.
- `nix/checks/`: NixOS VM end-to-end integration tests.

## Verification

Run before finishing changes:

```bash
cargo fmt
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Note: `[workspace.lints.clippy] pedantic = "warn"` is enabled in `Cargo.toml`.

For Nix/module or end-to-end changes:

```bash
nix fmt
nix flake check -L
nix build -L .#docs
```

## Conventions & Guardrails

- **Commits:** Use [Conventional Commits](https://www.conventionalcommits.org/) (e.g. `feat(gpg): ...`, `fix(pin-cache): ...`, `refactor(ssh): ...`).
- **Issue tracking:** Track tasks with beads (`bd list`, `bd show <id>`, `bd close <id>`).
- **Config parity:** When adding or changing CLI options in `crates/smith-agent/src/main.rs`, update `nix/modules/smith-agent.nix` and the CLI Reference table in `docs/cli.md` as appropriate.
- **Testing:** Unit tests must mock smart-card and pinentry I/O — never rely on live PC/SC hardware in `cargo test`.
- **Secrets & zeroization:**
  - Keep PINs, decrypted session keys, ECDH shared secrets, sealing keys, and `age` file keys in `SecretBox` / `SecretSlice` / `Zeroizing<...>` end-to-end—never return plain `Vec<u8>` or `String` from card decrypt/key-agreement ops or copy secret material through unzeroized intermediate structs (e.g., `Sexp::Atom`) or stack buffers.
  - Use `smith_core::ZeroizingBufReader` instead of `std::io::BufReader` on streams that carry PINs or key material (such as `pinentry` stdout or `age` plugin wire streams).
  - Call `.zeroize()` instead of `.clear()` between loop iterations on reusable buffers holding secrets, and scrub stack read/copy buffers (`buf[..n].zeroize()`) after each write.
  - Validate UTF-8 in-place (`std::str::from_utf8(&data)`) rather than `String::from_utf8(data.to_vec())`, so error paths cannot drop an unzeroized `Vec<u8>` inside `FromUtf8Error`.
  - Never log PINs, decrypted outputs, or secret-carrying wire frames (even at `trace` level).
- **Smart cards:** Avoid cross-applet `SELECT` inside an authenticated PIV/OpenPGP session (which resets on-card PIN verification state).
