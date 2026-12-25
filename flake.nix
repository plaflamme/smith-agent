{
  nixConfig = {
    extra-substituters = [ "https://smith-agent.cachix.org" ];
    extra-trusted-public-keys = [
      "smith-agent.cachix.org-1:XMa6YOehOnVfkHHREPTwAHonwp3TeiB80vXi7LxoV2c="
    ];
  };
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
    keyroost.url = "github:framefilter/keyroost/v0.18.0";
    sftcrd.url = "github:plaflamme/sftcrd/v0.2.4";
    home-manager = {
      url = "github:nix-community/home-manager";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nix-darwin = {
      url = "github:nix-darwin/nix-darwin";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nix-wrapper-modules = {
      url = "github:nix-community/nix-wrapper-modules";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{
      self,
      nixpkgs,
      flake-parts,
      rust-overlay,
      crane,
      keyroost,
      sftcrd,
      home-manager,
      nix-darwin,
      nix-wrapper-modules,
      ...
    }:
    let
      smithAgentModule =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/modules/smith-agent.nix ];
          services.smith-agent.package =
            lib.mkDefault
              inputs.self.packages.${pkgs.stdenv.hostPlatform.system}.smith-agent;
          services.smith-agent.age.package =
            lib.mkDefault
              inputs.self.packages.${pkgs.stdenv.hostPlatform.system}.age-plugin-smith-agent;
        };

      overlay = final: prev: {
        smith-agent = self.packages.${final.stdenv.hostPlatform.system}.smith-agent;
        smithctl = self.packages.${final.stdenv.hostPlatform.system}.smithctl;
        age-plugin-smith-agent = self.packages.${final.stdenv.hostPlatform.system}.age-plugin-smith-agent;
        age = prev.age.overrideAttrs (old: {
          passthru = (old.passthru or { }) // {
            plugins = (old.passthru.plugins or { }) // {
              inherit (final) age-plugin-smith-agent;
            };
          };
        });
      };
    in
    flake-parts.lib.mkFlake { inherit inputs; } {

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      flake = {
        homeModules = {
          smith-agent = smithAgentModule;
          default = smithAgentModule;
        };

        overlays = {
          smith-agent = overlay;
          default = overlay;
        };

        darwinConfigurations = import ./nix/checks/darwin.nix {
          inherit
            self
            sftcrd
            home-manager
            nix-darwin
            smithAgentModule
            ;
          pkgs = nixpkgs.legacyPackages.aarch64-darwin;
        };
      };

      perSystem =
        {
          config,
          system,
          pkgs,
          ...
        }@inputs:
        let
          keyroostctl = keyroost.packages.${system}.keyroostctl;
          crates = import ./nix/crates.nix {
            inherit self pkgs crane;
            inherit (pkgs) lib;
          };
          smith-agent = config.packages.smith-agent;
        in
        {
          _module.args.pkgs = import nixpkgs {
            inherit system;
            overlays = [ (import rust-overlay) ];
          };

          formatter = pkgs.nixfmt-tree;

          packages = crates.packages // {
            default = smith-agent;
            docs = pkgs.callPackage ./nix/docs.nix {
              inherit
                self
                nix-wrapper-modules
                smithAgentModule
                ;
              inherit (crates) rustdoc;
            };
            cache-roots = pkgs.linkFarm "smith-agent-cache-roots" [
              {
                name = "smith-agent";
                path = smith-agent;
              }
              {
                name = "smithctl";
                path = config.packages.smithctl;
              }
              {
                name = "age-plugin-smith-agent";
                path = config.packages.age-plugin-smith-agent;
              }
              {
                name = "docs";
                path = config.packages.docs;
              }
              {
                name = "cargo-artifacts";
                path = crates.cargoArtifacts;
              }
              {
                name = "clippy";
                path = crates.checks.clippy;
              }
              {
                name = "doc";
                path = crates.checks.doc;
              }
              {
                name = "keyroostctl";
                path = keyroostctl;
              }
            ];
          };

          checks =
            let
              ctx = inputs // {
                inherit
                  self
                  sftcrd
                  home-manager
                  keyroostctl
                  smith-agent
                  smithAgentModule
                  ;
              };
            in
            crates.checks
            // (import ./nix/checks/e2e.nix ctx)
            // (removeAttrs config.packages [
              "default"
              "cache-roots"
            ]);

          apps = import ./nix/apps (
            inputs
            // {
              inherit
                self
                nix-darwin
                keyroostctl
                smith-agent
                ;
            }
          );

          devShells.default = crates.devShell;
        };
    };
}
