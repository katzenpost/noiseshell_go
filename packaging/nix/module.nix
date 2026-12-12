# NixOS module for noiseshd. The first start generates /etc/noisesh/host_key,
# pq.toml and noiseshd.toml (one tcp listener on `port`, or a random high
# port), as the Debian, Arch and FreeBSD packages do; edit noiseshd.toml
# afterwards as you like.
self:
{ config, lib, pkgs, ... }:

let
  cfg = config.services.noiseshd;
in
{
  options.services.noiseshd = {
    enable = lib.mkEnableOption "noiseshd, the noiseshell server";
    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      description = "The noiseshell package.";
    };
    kem = lib.mkOption {
      type = lib.types.str;
      default = "X448-CTIDH1024-sntrup761-HQC256";
      description = "Host key KEM generated on the first start.";
    };
    port = lib.mkOption {
      type = lib.types.nullOr lib.types.port;
      default = null;
      description = "TCP listener port written on the first start; null picks a random one in 20000-60000.";
    };
    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Open `port` in the firewall (needs `port` set).";
    };
    extraFlags = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Extra noiseshd flags.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [{
      assertion = !cfg.openFirewall || cfg.port != null;
      message = "services.noiseshd.openFirewall needs services.noiseshd.port";
    }];
    environment.systemPackages = [ cfg.package ];
    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall [ cfg.port ];

    systemd.services.noiseshd = {
      description = "noiseshell server (noiseshd)";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];
      path = [ pkgs.coreutils pkgs.gnugrep ];
      environment = {
        NOISESHD_KEM = cfg.kem;
        NOISESH_KEYGEN = "${cfg.package}/bin/noisesh-keygen";
        NOISESHD_SAMPLE = "${cfg.package}/share/noiseshell/noiseshd.toml.sample";
      } // lib.optionalAttrs (cfg.port != null) { NOISESHD_PORT = toString cfg.port; };
      serviceConfig = {
        ExecStartPre = "${cfg.package}/libexec/noiseshell/noiseshd-firstrun";
        ExecStart = "${cfg.package}/bin/noiseshd --config /etc/noisesh/noiseshd.toml ${lib.escapeShellArgs cfg.extraFlags}";
        Restart = "on-failure";
        RestartSec = 5;
        KillMode = "process";
      };
    };
  };
}
