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
          path = "installation.md";
          src = ../docs/installation.md;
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
          name = "Home Manager Options";
          path = "options.md";
          src = optionsMd;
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
