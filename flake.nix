{
  # Best-effort Nix packaging (not in nixpkgs):
  #   nix run github:katzenpost/noiseshell_go -- --help        # noisesh
  #   nix profile install github:katzenpost/noiseshell_go
  # NixOS: add the flake as an input, import nixosModules.default and set
  #   services.noiseshd.enable = true;
  description = "noiseshell: remote shell over Noise and post-quantum Noise";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAll (pkgs: {
        default = pkgs.callPackage ./packaging/nix/package.nix {
          version = self.shortRev or self.dirtyShortRev or "dev";
        };
      });

      nixosModules.default = import ./packaging/nix/module.nix self;
    };
}
