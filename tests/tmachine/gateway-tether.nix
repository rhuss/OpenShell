# SPDX-License-Identifier: Apache-2.0

# An mTLS gateway with outbound tethering enabled, for the gateway-tether
# suite. The openshell_client role registers it over HTTPS when it finds the
# gateway-tether override.
{ tmachineLib, ... }:
let
  # The gateway accepts only an existing directory of its own with mode 0700.
  ownerDir = path: {
    inherit path;
    mode = "0700";
    uid = 1000;
    gid = 1000;
  };
in
{
  name = "gateway-tether";
  docker = {
    dirs = map ownerDir [
      "var/lib/openshell"
      "var/lib/openshell/tether-test"
    ];
    files = [
      (tmachineLib.gatewayOverrideFile "gateway-tether" ''
        [openshell.gateway]
        disable_tls = false
        guest_tls_ca = "/var/lib/openshell/pki/ca.crt"

        [openshell.gateway.auth]
        allow_unauthenticated_users = false

        [openshell.gateway.mtls_auth]
        enabled = true

        [openshell.gateway.tls]
        cert_path = "/var/lib/openshell/pki/server/tls.crt"
        key_path = "/var/lib/openshell/pki/server/tls.key"
        client_ca_path = "/var/lib/openshell/pki/ca.crt"

        [openshell.gateway.tether]
        state_dir = "/var/lib/openshell/tether-test"

        [openshell.drivers.docker]
        grpc_endpoint = "https://127.0.0.1:17670"
      '')
      (tmachineLib.testEnvFile "gateway-tether" {
        OPENSHELL_TEST_TETHER_GATEWAY_STATE = "/var/lib/openshell/tether-test";
      })
    ];
  };
}
