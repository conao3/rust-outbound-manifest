{
  description = "Approval-sealed manifests for external communications";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-darwin"
      ];

      imports = [ inputs.treefmt-nix.flakeModule ];

      perSystem =
        { pkgs, ... }:
        {
          packages.default = pkgs.rustPlatform.buildRustPackage {
            pname = "outbound-manifest";
            version = "0.2.1";
            src = pkgs.lib.cleanSource ./.;
            cargoLock.lockFile = ./Cargo.lock;
            meta = {
              description = "Review, seal, and verify external communications";
              homepage = "https://github.com/conao3/rust-outbound-manifest";
              license = pkgs.lib.licenses.asl20;
              mainProgram = "outbound-manifest";
              platforms = pkgs.lib.platforms.unix;
            };
          };

          checks.lean = pkgs.runCommand "outbound-manifest-lean" { nativeBuildInputs = [ pkgs.lean4 ]; } ''
            lean -DwarningAsError=true ${./lean/OutboundManifest.lean}
            touch $out
          '';

          devShells.default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              clippy
              gnumake
              rust-analyzer
              rustc
              rustfmt
            ];
          };

          treefmt.programs = {
            nixfmt.enable = true;
            rustfmt = {
              enable = true;
              edition = "2021";
            };
          };
        };
    };
}
