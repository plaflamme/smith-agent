{
  lib,
  pkgs,
  self,
  nix-wrapper-modules,
  smithAgentModule,
  rustdoc,
  ...
}:
let
  eval = lib.evalModules {
    specialArgs = { inherit pkgs; };
    modules = [
      smithAgentModule
      { _module.check = false; }
    ];
  };

  linuxPkgs = pkgs // {
    stdenv = pkgs.stdenv // {
      hostPlatform = pkgs.stdenv.hostPlatform // {
        isLinux = true;
        isDarwin = false;
      };
    };
  };

  systemdEval = lib.evalModules {
    specialArgs = {
      pkgs = linuxPkgs;
    };
    modules = [
      smithAgentModule
      {
        options.systemd.user = {
          services = lib.mkOption {
            type = lib.types.attrsOf lib.types.anything;
            default = { };
          };
          sockets = lib.mkOption {
            type = lib.types.attrsOf lib.types.anything;
            default = { };
          };
        };
        config = {
          _module.check = false;
          services.smith-agent = {
            enable = true;
            package = lib.mkForce pkgs.emptyDirectory;
            ssh.enable = true;
            gpg.enable = true;
            age.enable = true;
            age.package = lib.mkForce pkgs.emptyDirectory;
          };
        };
      }
    ];
  };

  renderSystemdUnit =
    unit:
    let
      toIni = lib.generators.toINI { listsAsDuplicateKeys = true; };
      sectionOrder = [
        "Unit"
        "Service"
        "Socket"
        "Install"
      ];
      orderedSections =
        lib.filter (s: unit ? ${s}) sectionOrder
        ++ lib.filter (s: !builtins.elem s sectionOrder) (builtins.attrNames unit);
      rendered = lib.concatStringsSep "\n" (map (s: toIni { ${s} = unit.${s}; }) orderedSections);
    in
    builtins.replaceStrings [ "${pkgs.emptyDirectory}/bin/smithd" ] [ "%h/.cargo/bin/smithd" ] (
      builtins.unsafeDiscardStringContext rendered
    );

  systemdUnitBlock = name: unit: ''
    **`~/.config/systemd/user/${name}`**

    ```ini
    ${lib.removeSuffix "\n" (renderSystemdUnit unit)}
    ```
  '';

  systemdUnitsMd = pkgs.writeText "smith-agent-systemd-units.md" (
    lib.concatStringsSep "\n" (
      [ (systemdUnitBlock "smithd.service" systemdEval.config.systemd.user.services.smithd) ]
      ++ map (name: systemdUnitBlock "${name}.socket" systemdEval.config.systemd.user.sockets.${name}) [
        "smithd-ssh"
        "smithd-gpg"
        "smithd-age"
      ]
    )
  );

  darwinPkgs = pkgs // {
    stdenv = pkgs.stdenv // {
      hostPlatform = pkgs.stdenv.hostPlatform // {
        isLinux = false;
        isDarwin = true;
      };
    };
  };

  launchdEval = lib.evalModules {
    specialArgs = {
      pkgs = darwinPkgs;
    };
    modules = [
      smithAgentModule
      {
        options = {
          home.homeDirectory = lib.mkOption {
            type = lib.types.str;
            default = "/Users/you";
          };
          launchd.agents = lib.mkOption {
            type = lib.types.attrsOf lib.types.anything;
            default = { };
          };
        };
        config = {
          _module.check = false;
          services.smith-agent = {
            enable = true;
            package = lib.mkForce pkgs.emptyDirectory;
            ssh.enable = true;
            gpg.enable = true;
            age.enable = true;
            age.package = lib.mkForce pkgs.emptyDirectory;
          };
        };
      }
    ];
  };

  launchdPlist =
    let
      raw = lib.generators.toPlist { escape = true; } (
        { Label = "io.github.plaflamme.smithd"; } // launchdEval.config.launchd.agents.smithd.config
      );
    in
    builtins.replaceStrings [ "${pkgs.emptyDirectory}/bin/smithd" ] [ "/Users/you/.cargo/bin/smithd" ] (
      builtins.unsafeDiscardStringContext raw
    );

  launchdAgentMd = pkgs.writeText "smith-agent-launchd-agent.md" ''
    **`~/Library/LaunchAgents/io.github.plaflamme.smithd.plist`**

    ```xml
    ${lib.removeSuffix "\n" launchdPlist}
    ```
  '';

  optionsDoc = pkgs.nixosOptionsDoc {
    options = eval.options;
    transformOptions =
      opt:
      if lib.hasPrefix "services.smith-agent" opt.name then
        opt
        // {
          declarations = map (
            decl:
            let
              declStr = toString decl;
              prefix = "${toString self}/";
            in
            if lib.hasPrefix prefix declStr then
              let
                rel = lib.removePrefix prefix declStr;
              in
              {
                url = "https://github.com/plaflamme/smith-agent/blob/main/${rel}";
                name = rel;
              }
            else
              decl
          ) opt.declarations;
        }
      else
        opt // { visible = false; };
  };

  optionsMd = pkgs.runCommand "smith-agent-options.md" { } ''
    {
      echo "# Home Manager Options"
      echo ""
      cat ${optionsDoc.optionsCommonMark}
    } > "$out"
  '';

  mdbook = nix-wrapper-modules.wrappers.mdbook.wrap {
    inherit pkgs;
    mainBook = "smith-agent";
    books.smith-agent = {
      book = {
        book = {
          title = "smith-agent Documentation";
          language = "en";
        };
        output.html.git-repository-url = "https://github.com/plaflamme/smith-agent";
      };
      summary = [
        {
          data = "prefix";
          name = "Overview";
          path = "index.md";
          src = ../README.md;
        }
        {
          data = "title";
          name = "Guides";
        }
        {
          data = "numbered";
          name = "Installation & Setup";
          path = "installation/index.md";
          src = ../docs/installation/index.md;
          subchapters = [
            {
              data = "numbered";
              name = "Home Manager";
              path = "installation/home-manager.md";
              src = ../docs/installation/home-manager.md;
            }
            {
              data = "numbered";
              name = "systemd (Linux)";
              path = "installation/systemd.md";
              src = ../docs/installation/systemd.md;
              build = ''
                mkdir -p "$book_src/generated"
                ln -s ${systemdUnitsMd} "$book_src/generated/systemd-units.md"
              '';
            }
            {
              data = "numbered";
              name = "launchd (macOS)";
              path = "installation/launchd.md";
              src = ../docs/installation/launchd.md;
              build = ''
                mkdir -p "$book_src/generated"
                ln -s ${launchdAgentMd} "$book_src/generated/launchd-agent.md"
              '';
            }
          ];
        }
        {
          data = "numbered";
          name = "Protocols";
          path = "protocols/index.md";
          src = ../docs/protocols/index.md;
          subchapters = [
            {
              data = "numbered";
              name = "SSH";
              path = "protocols/ssh.md";
              src = ../docs/protocols/ssh.md;
            }
            {
              data = "numbered";
              name = "GnuPG";
              path = "protocols/gpg.md";
              src = ../docs/protocols/gpg.md;
            }
            {
              data = "numbered";
              name = "age";
              path = "protocols/age.md";
              src = ../docs/protocols/age.md;
            }
          ];
        }
        {
          data = "numbered";
          name = "Connections & PIN Caching";
          path = "security.md";
          src = ../docs/security.md;
        }
        {
          data = "title";
          name = "Reference";
        }
        {
          data = "numbered";
          name = "CLI Reference";
          path = "cli.md";
          src = ../docs/cli.md;
        }
        {
          data = "numbered";
          name = "smithctl Reference";
          path = "smithctl.md";
          src = ../docs/smithctl.md;
        }
        {
          data = "numbered";
          name = "Home Manager Options";
          path = "options.md";
          src = optionsMd;
        }
        {
          data = "numbered";
          name = "age IPC Protocol";
          path = "age-ipc.md";
          src = ../docs/age-ipc.md;
          build = ''
            mkdir -p "$book_src/generated"
            ln -s ${../crates/smith-age-ipc/protocol/ipc-v1.cddl} "$book_src/generated/age-ipc-v1.cddl"
          '';
        }
        {
          data = "numbered";
          name = "Development";
          path = "development.md";
          src = ../docs/development.md;
        }
      ];
    };
  };
in
pkgs.runCommand "smith-agent-docs" { } ''
  ${lib.getExe mdbook} "$out"
  mkdir -p "$out/docs"
  cp ${../docs/logo.svg} "$out/docs/logo.svg"
  cp -r ${rustdoc}/share/doc "$out/rustdoc"
''
