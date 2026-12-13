# SPDX-License-Identifier: GPL-2.0-or-later
{
  description = "Rust port of the Debian whois client and mkpasswd";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      perSystem = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      # `source = self` builds the checkout instead of the release tarball, so the
      # stable data lists and the submodules of a working tree are what gets
      # compiled. nixpkgs uses package.nix's fetchFromGitHub default.
      packages = perSystem (pkgs: rec {
        whois-rmoriz = pkgs.callPackage ./package.nix { source = self; };
        default = whois-rmoriz;
      });

      devShells = perSystem (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ (pkgs.callPackage ./package.nix { source = self; }) ];
          packages = with pkgs; [
            cargo
            clippy
            rustc
            rustfmt
          ];
        };
      });

      formatter = perSystem (pkgs: pkgs.nixfmt);
    };
}
