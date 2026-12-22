{
  description = "A deterministic, purely functional simulation of a POSIX process.";

  inputs = {
    flake-utils.url = "github:numtide/flake-utils";
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = {
    nixpkgs,
    flake-utils,
    ...
  }:
    # flake-utils' default systems less x86_64-darwin, whose support nixpkgs dropped
    # in 26.11: from then on, evaluating anything for it fails.
    flake-utils.lib.eachSystem ["aarch64-darwin" "aarch64-linux" "x86_64-linux"] (system: let
      pkgs = import nixpkgs {
        inherit system;
        config.allowUnfree = true;
      };
      pname = "WoofWare.PosixKernel";
      dotnet-sdk = pkgs.dotnetCorePackages.sdk_11_0;
      dotnet-runtime = pkgs.dotnetCorePackages.runtime_11_0;
      version = "0.1";
      dotnetTool = dllOverride: toolName: toolVersion: hash:
        pkgs.stdenvNoCC.mkDerivation rec {
          name = toolName;
          version = toolVersion;
          nativeBuildInputs = [pkgs.makeWrapper];
          src = pkgs.fetchNuGet {
            pname = name;
            version = version;
            hash = hash;
            installPhase = ''mkdir -p $out/bin && cp -r tools/net*/any/* $out/bin'';
          };
          installPhase = let
            dll =
              if isNull dllOverride
              then name
              else dllOverride;
          in ''
            runHook preInstall
            mkdir -p "$out/lib"
            cp -r ./bin/* "$out/lib"
            makeWrapper "${dotnet-sdk}/bin/dotnet" "$out/bin/${name}" --set DOTNET_HOST_PATH "${dotnet-sdk}/bin/dotnet" --add-flags "$out/lib/${dll}.dll"
            runHook postInstall
          '';
        };
      # The library's .fs files, without build output, as the prose checks read them.
      librarySources = pkgs.lib.fileset.toSource {
        root = ./WoofWare.PosixKernel;
        fileset = pkgs.lib.fileset.fileFilter (f: f.hasExt "fs") ./WoofWare.PosixKernel;
      };
      # The test project's .fs files, without build output, as the test-boundaries check reads them.
      testSources = pkgs.lib.fileset.toSource {
        root = ./WoofWare.PosixKernel.Test;
        fileset = pkgs.lib.fileset.fileFilter (f: f.hasExt "fs") ./WoofWare.PosixKernel.Test;
      };
      # The repository, as the doc-references check reads it: the prose it checks, and every
      # file the prose can name or link to.
      repositorySource = pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = ./.;
      };
      # The C probes under docs/, and the headers beside them that they include, as the
      # probe-sequencing check reads them.
      probeSources = pkgs.lib.fileset.toSource {
        root = ./docs;
        fileset = pkgs.lib.fileset.fileFilter (f: f.hasExt "c" || f.hasExt "h") ./docs;
      };
      # The probe-sequencing check, for the platform that `clang`, a path, compiles for.
      probeSequencing = name: clang:
        pkgs.runCommand name {
          buildInputs = [pkgs.python3 pkgs.bash];
        }
        ''
          # The checker's annotations are held to its code.
          ${pkgs.python3Packages.mypy}/bin/mypy --strict --cache-dir "$TMPDIR/mypy" \
            ${./scripts/check-probe-sequencing.py}
          ${pkgs.bash}/bin/bash ${./scripts/test-probe-sequencing.sh} \
            ${./scripts/check-probe-sequencing.py} ${clang}
          ${pkgs.python3}/bin/python3 ${./scripts/check-probe-sequencing.py} \
            --clang ${clang} \
            --builds ${./scripts/probe-builds.json} ${probeSources}
          touch $out
        '';
      # A Clang that parses C as nixpkgs' own Clang does on an Apple silicon Mac: the same
      # version, target, oldest macOS and SDK. It cannot link, having only the SDK's headers and
      # stubs. The SDK is the fixed-output download nixpkgs' apple-sdk is built from, which any
      # platform can fetch, though the package itself builds only on Darwin.
      darwinClang = let
        darwin = pkgs.lib.systems.elaborate "aarch64-darwin";
        sdk =
          (pkgs.apple-sdk.override {
            darwinSdkMajorVersion = pkgs.lib.versions.major darwin.darwinSdkVersion;
          }).src;
      in
        pkgs.writeShellScript "clang-for-darwin" ''
          exec ${pkgs.clang.cc}/bin/clang -target ${darwin.config} \
            -mmacos-version-min=${darwin.darwinMinVersion} -Werror=unguarded-availability \
            -isysroot ${sdk} -resource-dir=${pkgs.clang}/resource-root "$@"
        '';
      # The skill-frontmatter check parses each SKILL.md's frontmatter as YAML, with PyYAML.
      python3WithYaml = pkgs.python3.withPackages (ps: [ps.pyyaml]);
    in {
      packages = let
        deps = builtins.fromJSON (builtins.readFile ./nix/deps.json);
      in {
        fantomas = dotnetTool null "fantomas" (builtins.fromJSON (builtins.readFile ./.config/dotnet-tools.json)).tools.fantomas.version (builtins.head (builtins.filter (elem: elem.pname == "fantomas") deps)).hash;
        default = pkgs.buildDotnetModule {
          inherit pname version dotnet-sdk dotnet-runtime;
          name = "WoofWare.PosixKernel";
          src = ./.;
          projectFile = "./WoofWare.PosixKernel/WoofWare.PosixKernel.fsproj";
          nugetDeps = ./nix/deps.json; # `nix build .#default.fetch-deps && ./result nix/deps.json`
          # The tests run in CI's `build` job, under `nix develop`. Several of them compare the
          # library with the real kernel running them (`*AgainstHost`), and the build sandbox
          # is a different kernel environment: on Linux its seccomp filter refuses set-ID modes
          # to chmod, and it has no python3, which one of those tests starts. So this package
          # builds the library and leaves the tests to the devshell.
          doCheck = false;
        };
      };
      checks = {
        # Fails `nix flake check` when a WoofWare.PosixKernel source line uses CoreCLR
        # terminology or calls the process a guest. Runs the checker's own contract first.
        client-references =
          pkgs.runCommand "client-references" {
            buildInputs = [pkgs.python3 pkgs.bash];
          }
          ''
            ${pkgs.bash}/bin/bash ${./scripts/test-client-references.sh} \
              ${./scripts/check-client-references.py}
            ${pkgs.python3}/bin/python3 ${./scripts/check-client-references.py} ${librarySources}
            touch $out
          '';
        # Fails `nix flake check` when an AGENTS.md or a skill names a source file, script, test
        # fixture or test, or links to a path, that does not exist. Runs the checker's own contract
        # first.
        doc-references =
          pkgs.runCommand "doc-references" {
            buildInputs = [pkgs.python3 pkgs.bash];
          }
          ''
            ${pkgs.bash}/bin/bash ${./scripts/test-doc-references.sh} \
              ${./scripts/check-doc-references.py}
            ${pkgs.python3}/bin/python3 ${./scripts/check-doc-references.py} ${repositorySource}
            touch $out
          '';
        # Fails `nix flake check` when a test file outside a rule's allowlist names a kernel
        # internal that the test helpers hide: the thread table, which tests read through `Proc`
        # and `Lone` and forge through `ForgedThread`; the process table, views and
        # `UnixSystemState`, behind `Proc` and `Lone`; and the `UnixSystem` record's machine and
        # scheduling, behind `Kernel` and the public queries. A test holding the representation must
        # change whenever it does, though nothing the test asserts has. Runs the checker's own
        # contract first, so that a change to the checker cannot quietly retire it.
        test-boundaries =
          pkgs.runCommand "test-boundaries" {
            buildInputs = [pkgs.python3 pkgs.bash];
          }
          ''
            ${pkgs.bash}/bin/bash ${./scripts/test-test-boundaries.sh} \
              ${./scripts/check-test-boundaries.py}
            ${pkgs.python3}/bin/python3 ${./scripts/check-test-boundaries.py} ${testSources}
            touch $out
          '';
        # Fails `nix flake check` when a `.claude/skills/*/SKILL.md` does not open with YAML
        # frontmatter that parses, naming its directory and holding a non-empty description: a
        # skill whose frontmatter does not parse is silently never discovered. Runs the checker's
        # own contract first.
        skill-frontmatter =
          pkgs.runCommand "skill-frontmatter" {
            buildInputs = [python3WithYaml pkgs.bash];
          }
          ''
            ${pkgs.bash}/bin/bash ${./scripts/test-skill-frontmatter.sh} \
              ${./scripts/check-skill-frontmatter.py}
            ${python3WithYaml}/bin/python3 ${./scripts/check-skill-frontmatter.py} ${./.claude/skills}
            touch $out
          '';
        # Fails `nix flake check` when a C probe under docs/ leaves the order of its effects to
        # the compiler, which C leaves it to, so that the answers a probe records could depend on
        # which compiler built it. Clang parses a probe only with its own platform's headers, so
        # scripts/probe-builds.json names the probes that only one platform builds, and the builds
        # of a probe that define a macro. Runs the checker's own contract first.
        probe-sequencing = probeSequencing "probe-sequencing" "${pkgs.clang}/bin/clang";
        # The same for Darwin, from Linux, so that `nix flake check` there, as in CI, checks every
        # probe. Absent on a Mac, whose probe-sequencing is already for Darwin.
        ${
          if pkgs.stdenv.hostPlatform.isLinux
          then "probe-sequencing-darwin"
          else null
        } =
          probeSequencing "probe-sequencing-darwin" "${darwinClang}";
        # CI's `build` job fails when its test steps skipped a test that
        # `.github/expected-skips.json` does not expect skipped. The check reads the TRX files
        # those steps write, so only its contract runs here: so that a change to the checker
        # cannot quietly retire it.
        skipped-tests =
          pkgs.runCommand "skipped-tests" {
            buildInputs = [pkgs.python3 pkgs.bash];
          }
          ''
            ${pkgs.bash}/bin/bash ${./scripts/test-skipped-tests.sh} \
              ${./scripts/check-skipped-tests.py}
            touch $out
          '';
        # The docstring-attachment check is the oracle a definition-moving commit is held
        # to, and it is only as good as its own contract: thirty-six shapes in a throwaway
        # repository, eighteen of which must be reported and eighteen of which must not. The
        # wrapper CI runs has a contract of its own, that it never passes without having
        # compared anything. Runs here so that a change to either cannot quietly retire it.
        docstring-attachment =
          pkgs.runCommand "docstring-attachment" {
            buildInputs = [pkgs.python3 pkgs.git pkgs.bash];
          }
          ''
            export HOME=$TMPDIR
            ${pkgs.bash}/bin/bash ${./scripts/test-docstring-attachment.sh} \
              ${./scripts/check-docstring-attachment.py}
            ${pkgs.bash}/bin/bash ${./scripts/test-docstring-attachment-branch.sh} \
              ${./scripts/check-docstring-attachment-branch.sh} \
              ${./scripts/check-docstring-attachment.py}
            touch $out
          '';
      };
      devShells.default = pkgs.mkShell {
        buildInputs = [dotnet-sdk];
        DOTNET_CLI_TELEMETRY_OPTOUT = "1";
        # mkShell's stdenv puts `cc` on the path. TestSignalFuzz builds its harness with it,
        # and fails rather than skips when this says a compiler was promised.
        POSIXKERNEL_REQUIRE_C_COMPILER = "1";
        # Likewise for the python3 in `packages` below, which
        # TestVirtualFileSystemAgainstHost starts.
        POSIXKERNEL_REQUIRE_PYTHON3 = "1";
        packages = [
          pkgs.alejandra
          pkgs.shellcheck
          pkgs.xmlstarlet
          # `docs/probes/**/*.py` are run by hand from this shell, and
          # `TestVirtualFileSystemAgainstHost` spawns it: a working directory is
          # process-global, so the host half of the `chdir` comparison cannot run
          # in the test host, and Python is the only thing to hand that reports
          # errno numerically. Declared here rather than relied on from the
          # ambient system, so that CI -- which runs `nix develop --command
          # dotnet test` -- runs that comparison instead of skipping it, and
          # POSIXKERNEL_REQUIRE_PYTHON3 above fails it if python3 is missing.
          # It carries PyYAML so that scripts/test-skill-frontmatter.sh, which
          # the skill-frontmatter flake check runs, runs from this shell too.
          python3WithYaml
        ];
      };
    });
}
