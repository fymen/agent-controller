{ probe }:
{ config, lib, ... }:
let cfg = config.services.symphonyLocal;
in {
  options.services.symphonyLocal.enable = lib.mkEnableOption "isolated Symphony workflow probes";
  config = lib.mkIf cfg.enable {
    # Only fixture traffic in a private network namespace, no credentials or sockets.
    systemd.services."symphony-local@sandbox" = {
      description = "Verify both Symphony workflows locally";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${lib.getExe probe} both";
        DynamicUser = true;
        UMask = "0077";
        PrivateTmp = true;
        PrivateNetwork = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        NoNewPrivileges = true;
        InaccessiblePaths = [ "-/run/secrets" "-/run/credentials" ];
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        CapabilityBoundingSet = "";
        LimitCORE = 0;
        TimeoutStartSec = 120;
      };
    };
  };
}
