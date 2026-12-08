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
          data = "title";
          name = "smith-agent";
        }
        {
          data = "prefix";
          name = "Overview";
          path = "index.md";
          src = ../README.md;
        }
        {
          data = "numbered";
          name = "Home Manager Options";
          path = "options.md";
          src = optionsMd;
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
