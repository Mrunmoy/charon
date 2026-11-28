# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
{
  description = "charon: Native modern C++20 embedded networking stack";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.05";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in
      {
        devShells.default = pkgs.mkShell {
          name = "charon";

          packages = with pkgs; [
            gcc-arm-embedded
            cmake
            ninja
            clang-tools
            python3
            git
          ];

          shellHook = ''
            export PS1="[charon] \w $ "
          '';
        };
      }
    );
}
