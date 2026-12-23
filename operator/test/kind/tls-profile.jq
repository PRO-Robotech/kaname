# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# The first CA authenticates the fixture gateway and mail server. Every
# additional entry is a public root, never the signing key.
def application_roles:
  ["public-rest","public-grpc","internal-grpc","internal-rest","login-lane",
   "registry-token","jwks","metrics","rest-upstream-client"];

def via($kind; $issuer; $delivery):
  {certManager:{issuerRef:{kind:$kind, name:$issuer}, delivery:$delivery}};

def source_for($profile; $role):
  if $profile == "cnpg-ha" then {internalCA:{name:"workload"}}
  elif $profile == "cnpg" then via("Issuer"; "workload"; "Secret")
  elif $profile == "external-csi" then via("ClusterIssuer"; "kaname-kind-ca"; "CSI")
  elif $profile == "external" then
    if (["login-lane","public-grpc","metrics"] | index($role)) != null
    then via("Issuer"; "kaname-ci-issuer"; "Secret")
    else via("ClusterIssuer"; "kaname-kind-ca"; "Secret") end
  else error("Unknown TLS profile") end;

def installation_tls($profile):
  ($profile | startswith("cnpg")) as $cnpg |
  (application_roles + (if $cnpg then ["postgres-server","postgres-replication"] else [] end)) as $roles |
  {trustBundles:{enabled:true,secretRefs:[{name:"kaname-kind-ca",key:"ca.crt"}],target:{kind:"Secret",key:"ca.crt"}},
   certificates:($roles | map({key:.,value:{duration:"24h",renewBefore:"8h",source:source_for($profile; .)}})
                 | from_entries | .["login-lane"].dnsNames=["localhost"] | .metrics.renewBefore="6h")} |
  if $cnpg then
    .issuers.workload = {mode:(if $profile=="cnpg" then "CertManagerCA" else "InternalCA" end),duration:"72h"} |
    .trustBundles.secretRefs += [{nameSuffix:"workload-ca",key:"tls.crt"}]
  elif $profile == "external" then
    .trustBundles.secretRefs += [{name:"kaname-ci-issuer-ca",key:"tls.crt"}]
  else . end;
