{
  description = "malbox: command-line client for the malbox sandbox API";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      version = "0.1.0-dev+${self.shortRev or self.dirtyShortRev or "dirty"}";
    in
    {
      packages = forAll (pkgs: rec {
        malbox = pkgs.buildGoModule {
          pname = "malbox";
          inherit version;
          src = self;
          vendorHash = "sha256-+EHhFFHJU2Ya8t8JuxuCRTe2HiaPuWQTJ61B+QMciBM=";
          env.CGO_ENABLED = "0";
          ldflags = [ "-s" "-w" "-X git.neels.dev/neelsani/malbox-cli/internal/cli.Version=${version}" ];
          # the tests run an httptest server on loopback
          __darwinAllowLocalNetworking = true;
          checkFlags = [ "-count=1" ];
          postInstall = ''
            mkdir -p $out/share/bash-completion/completions $out/share/zsh/site-functions $out/share/fish/vendor_completions.d
            $out/bin/malbox completion bash > $out/share/bash-completion/completions/malbox
            $out/bin/malbox completion zsh > $out/share/zsh/site-functions/_malbox
            $out/bin/malbox completion fish > $out/share/fish/vendor_completions.d/malbox.fish
          '';
          meta = {
            description = "Command-line client for the malbox malware sandbox";
            homepage = "https://git.neels.dev/neelsani/malbox-cli";
            license = pkgs.lib.licenses.asl20;
            mainProgram = "malbox";
          };
        };
        default = malbox;
      });

      devShells = forAll (pkgs: {
        default = pkgs.mkShell { packages = [ pkgs.go pkgs.gopls pkgs.goreleaser pkgs.unzip ]; };
      });

      checks = forAll (pkgs: {
        # building the package runs `go test ./...`
        malbox = self.packages.${pkgs.stdenv.hostPlatform.system}.malbox;
        lint = pkgs.runCommand "malbox-lint" {
          nativeBuildInputs = [ pkgs.go ];
          inherit (self.packages.${pkgs.stdenv.hostPlatform.system}.malbox) goModules;
        } ''
          export HOME=$TMPDIR GOFLAGS=-mod=vendor GOCACHE=$TMPDIR/cache CGO_ENABLED=0
          cp -r ${self} src && chmod -R u+w src && cd src
          cp -r $goModules vendor
          test -z "$(gofmt -l cmd internal)" || { gofmt -l cmd internal; exit 1; }
          go vet ./...
          touch $out
        '';
      });
    };
}
