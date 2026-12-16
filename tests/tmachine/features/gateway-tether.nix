# SPDX-License-Identifier: Apache-2.0

{ dockerBases, ... }:
{
  bases = dockerBases;
  setup.playbooks = [ "ansible/playbooks/gateway-tether.yaml" ];
}
