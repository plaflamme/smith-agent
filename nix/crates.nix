{
  self,
  pkgs,
  lib,
  crane,
}:
let
  toolchain = (pkgs.rust-bin.fromRustupToolchainFile (self + /rust-toolchain.toml)).override {
    extensions = [
      "rust-src"
      "rust-analyzer"
      "clippy"
    ];
  };

  craneLib = (crane.mkLib pkgs).overrideToolchain toolchain;

  src = lib.cleanSourceWith {
    src = self;
    filter = path: type: (lib.hasSuffix ".cddl" path) || (craneLib.filterCargoSources path type);
  };

  version = (fromTOML (builtins.readFile (self + /Cargo.toml))).workspace.package.version;

  crateDescription =
    path: (fromTOML (builtins.readFile (self + "/${path}/Cargo.toml"))).package.description;

  commonArgs = {
    inherit src version;
    strictDeps = true;
    nativeBuildInputs = [ pkgs.pkg-config ];
    buildInputs = [ pkgs.pcsclite ];
  };

  # Build workspace dependencies once and share across pcsclite-using targets.
  cargoArtifacts = craneLib.buildDepsOnly (
    commonArgs
    // {
      pname = "smith-agent";
    }
  );

  mkCrate =
    {
      pname,
      path,
      nativeBuildInputs ? commonArgs.nativeBuildInputs,
      buildInputs ? commonArgs.buildInputs,
      cargoArtifacts ? null,
      extraArgs ? { },
    }:
    let
      args = {
        inherit
          src
          version
          pname
          nativeBuildInputs
          buildInputs
          ;
        strictDeps = true;
        cargoExtraArgs = "-p ${pname}";
      };
      deps = if cargoArtifacts != null then cargoArtifacts else craneLib.buildDepsOnly args;
    in
    craneLib.buildPackage (
      args
      // {
        cargoArtifacts = deps;
        meta = {
          description = crateDescription path;
        }
        // (extraArgs.meta or { });
      }
      // (removeAttrs extraArgs [ "meta" ])
    );
in
{
  inherit cargoArtifacts;

  packages = {
    smith-agent = mkCrate {
      pname = "smith-agent";
      path = "crates/smith-agent";
      inherit cargoArtifacts;
      extraArgs.meta.mainProgram = "smithd";
    };
    age-plugin-smith-agent = mkCrate {
      pname = "age-plugin-smith-agent";
      path = "crates/age-plugin-smith-agent";
      nativeBuildInputs = [ ];
      buildInputs = [ ];
    };
    smithctl = mkCrate {
      pname = "smithctl";
      path = "crates/smithctl";
      inherit cargoArtifacts;
      extraArgs.meta.mainProgram = "smithctl";
    };
  };

  rustdoc = craneLib.cargoDoc (
    commonArgs
    // {
      inherit cargoArtifacts;
      pname = "smith-agent-rustdoc";
      cargoDocExtraArgs = "--workspace --no-deps";
      RUSTDOCFLAGS = "-Z unstable-options --enable-index-page";
    }
  );

  checks = {
    clippy = craneLib.cargoClippy (
      commonArgs
      // {
        inherit cargoArtifacts;
        pname = "smith-agent-clippy";
        cargoClippyExtraArgs = "--workspace --all-targets --all-features -- --deny warnings";
      }
    );
    doc = craneLib.cargoDoc (
      commonArgs
      // {
        inherit cargoArtifacts;
        pname = "smith-agent-doc";
        cargoDocExtraArgs = "--workspace --no-deps";
        RUSTDOCFLAGS = "-D warnings";
      }
    );
  };

  devShell = pkgs.mkShell {
    name = "smith-agent-devshell";
    shellHook = ''
      # For rust-analyzer 'hover' tooltips to work.
      export RUST_SRC_PATH="${toolchain}/lib/rustlib/src/rust/library"
    '';
    buildInputs = [
      pkgs.libiconv
    ]
    ++ commonArgs.buildInputs;
    packages = [
      toolchain
    ]
    ++ commonArgs.nativeBuildInputs;
  };
}
