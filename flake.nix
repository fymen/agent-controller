{
  description = "Local Symphony runtime and isolated workflow checks";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      package = pkgs.callPackage ./packages/symphony.nix { };
      sources = pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = pkgs.lib.fileset.unions [ ./runtime ./migration/baseline.json ];
      };
      observer = pkgs.writeShellApplication {
        name = "symphony-observe";
        runtimeInputs = [ pkgs.python3 pkgs.gitMinimal ];
        text = ''
          exec python3 -IB ${sources}/runtime/observe.py --pinned "$@"
        '';
      };
      probe = pkgs.writeShellApplication {
        name = "symphony-probe";
        runtimeInputs = [ pkgs.python3 pkgs.coreutils pkgs.openssl pkgs.bash pkgs.gitMinimal package ];
        text = ''
          export SHELL=${pkgs.bash}/bin/bash
          exec python3 -IB ${./integration}/probe.py "$@"
        '';
      };
    in {
      packages.${system} = {
        inherit probe observer;
        inherit (pkgs) gitleaks;
        probe-tools = pkgs.buildEnv {
          name = "symphony-probe-tools";
          paths = [ pkgs.python3 pkgs.openssl.bin pkgs.gitMinimal pkgs.bash pkgs.coreutils ];
          pathsToLink = [ "/bin" ];
        };
        default = package;
        symphony = package;
      };
      nixosModules.default = import ./modules/symphony.nix { inherit probe; };
      checks.${system}.module =
        let node = nixpkgs.lib.nixosSystem {
          inherit system;
          modules = [
            self.nixosModules.default
            { services.symphonyLocal.enable = true; system.stateVersion = "26.11"; }
          ];
        };
        in node.config.systemd.units."symphony-local@sandbox.service".unit;
    };
}
