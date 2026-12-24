# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Профиль Kind own использует нативные источники ключей и управляемую базу."""

import json
import os
from pathlib import Path
import re
import shlex
import subprocess

ROOT = Path(__file__).resolve().parents[3]


def secret_file_keys(script, name):
    commands = (ROOT / "operator/test/kind" / script).read_text().replace("\\\n", " ").splitlines()
    create = f"kn create secret generic {name}"
    matches = [shlex.split(line, comments=True) for line in commands if line.lstrip().startswith(create)]
    assert len(matches) == 1 and matches[0][4] == name, f"{script}: нет однозначного создания Secret {name}"
    return {field.split("=", 2)[1] for field in matches[0][5:] if field.startswith("--from-file=")}


def authn_volume_keys():
    reconciler = (ROOT / "operator/internal/controller/reconciler.go").read_text()
    authn = re.search(r"(?ms)^func [^\n]*authVolume\([^\n]*\{(.*?)^\}", reconciler)
    assert authn is not None
    constants = dict(re.findall(r'^\s*(\w+)\s*=\s*"([^"]+)"$', reconciler, re.MULTILINE))
    refs = re.findall(r'\bKey:\s*(\w+|"[^"]+")', authn[1])
    keys = {ref.strip('"') if ref.startswith('"') else constants[ref] for ref in refs}
    assert {"jwks-encryption-key-hex", "second-factor-encryption-key-hex"} <= keys
    return keys


def test_own_manifest_references_the_provisioned_secrets(tmp_path):
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=10).strip()
    fingerprint = "d" * 64
    (tmp_path / "bootstrap-public.sha256").write_text(fingerprint + "\n")
    process = subprocess.run(
        ["bash", "operator/test/kind/product.sh", "manifest"], cwd=ROOT, timeout=30, text=True, capture_output=True,
        env=dict(os.environ, GITHUB_SHA=revision, KANAME_PRODUCT_IMAGE=f"kaname:{revision}",
                 KANAME_OPERATOR_IMAGE=f"kaname-installation-operator:{revision}",
                 KANAME_KIND_PROFILE="own", KANAME_KIND_CLUSTER="kaname-own-probe",
                 KANAME_KIND_WORKDIR=str(tmp_path), KANAME_STAND_WORKDIR=str(tmp_path),
                 KUBECONFIG=str(tmp_path / "kubeconfig")),
    )
    assert process.returncode == 0, process.stdout + process.stderr
    manifest = json.loads(process.stdout)
    assert manifest["apiVersion"] == "install.kaname.cloud/v1alpha1"
    assert manifest["kind"] == "KanameInstallation"
    assert manifest["metadata"] == {"name": "kaname", "namespace": "kaname"}
    spec = manifest["spec"]
    assert spec["replicas"] == 1
    assert spec["postgres"]["provider"] == "CloudNativePG"
    assert spec["postgres"]["cloudNativePG"]["cluster"]["instances"] == 1
    key_source = spec["access"]["encryptionKeys"]["source"]
    assert key_source == {"secret": {"name": "kaname-ci-authn"}}
    authn_keys = secret_file_keys("own-identities.sh", key_source["secret"]["name"])
    assert authn_volume_keys() <= authn_keys
    bootstrap = spec["access"]["bootstrapMint"]
    assert bootstrap == {
        "signingKeySecretRef": {"name": "kaname-ci-bootstrap", "key": "private-key-pem"},
        "publicKeySHA256": fingerprint,
        "allowedClientSANs": ["spiffe://kaname.example.test/ns/kaname/sa/kaname-ci-bootstrap"],
    }
    key_ref = bootstrap["signingKeySecretRef"]
    assert key_ref["key"] in secret_file_keys("stand-pki.sh", key_ref["name"])
    assert spec["access"]["clientTokenBodyCeiling"] == 16384
    assert not (tmp_path / "kubeconfig").exists()
