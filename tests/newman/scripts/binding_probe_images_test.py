# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise the P12 image artifact checks using offline Docker-save fixtures."""

from importlib import import_module
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[3]
with patch.object(sys, "path", [str(ROOT / "operator/test/kind"), *sys.path]):
    images = import_module("binding_p12_images")
    topology = import_module("binding_p12_topology")

REVISION = "1234567890abcdef1234567890abcdef12345678"
OTHER_REVISION = "1" * 40
LAYOUT_INDEX = "application/vnd.oci.image.index.v1+json"
IMAGE_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
IMAGE_CONFIG = "application/vnd.oci.image.config.v1+json"
IMAGE_LAYER = "application/vnd.oci.image.layer.v1.tar"
BLOB = "blobs/sha256/"
PLATFORM = {"os": "linux", "architecture": "amd64"}


def _tar(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for name, payload in files:
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    return stream.getvalue()


def _json(document):
    return json.dumps(document, separators=(",", ":")).encode()


def _hex(payload):
    return hashlib.sha256(payload).hexdigest()


class Artifact:
    def __init__(self, *, nested=False, product_labels=None, product_arch="amd64", product_diff_id=None):
        self.blobs, self.ids, self.compat, self.expected = {}, [], [], {}
        self.index = {"schemaVersion": 2, "mediaType": LAYOUT_INDEX, "manifests": []}
        self.repositories = {}
        for role, image in (("product", "kaname"), ("operator", "kaname-installation-operator")):
            product = role == "product"
            tag = f"{image}:{REVISION}"
            layer = self.blob(IMAGE_LAYER, _tar([(role, b"synthetic image content")]))
            labels = {"org.opencontainers.image.revision": REVISION}
            if product:
                labels["org.opencontainers.image.version"] = f"ci-{REVISION}"
                labels.update(product_labels or {})
            platform = dict(PLATFORM, architecture=product_arch) if product else PLATFORM
            diff_id = product_diff_id if product and product_diff_id else layer["digest"]
            config = self.blob(IMAGE_CONFIG, _json({
                **platform, "config": {"Labels": labels}, "rootfs": {"type": "layers", "diff_ids": [diff_id]},
            }))
            manifest = self.blob(IMAGE_MANIFEST, _json({
                "schemaVersion": 2, "mediaType": IMAGE_MANIFEST, "config": config, "layers": [layer],
            }))
            runtime = [config["digest"], manifest["digest"]]
            if nested and product:
                manifest = self.blob(LAYOUT_INDEX, _json({
                    "schemaVersion": 2, "mediaType": LAYOUT_INDEX,
                    "manifests": [dict(manifest, platform=PLATFORM)],
                }))
                runtime.append(manifest["digest"])
            self.index["manifests"].append(dict(manifest, annotations={
                "io.containerd.image.name": "docker.io/library/" + tag,
                "org.opencontainers.image.ref.name": REVISION,
            }))
            self.compat.append({
                "Config": BLOB + config["digest"][7:], "RepoTags": [tag], "Layers": [BLOB + layer["digest"][7:]],
                "LayerSources": {layer["digest"]: layer},
            })
            self.repositories[image] = {REVISION: layer["digest"][7:]}
            self.ids.append(config["digest"])
            head = (
                b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":['
                + _json(self.index["manifests"][-1]) + b']}'
            )
            runtime.append("sha256:" + _hex(head))
            self.expected[role] = {"config": config["digest"][7:], "runtime": sorted(value[7:] for value in runtime)}

    def blob(self, media_type, data):
        digest = _hex(data)
        self.blobs[BLOB + digest] = data
        return {"mediaType": media_type, "digest": "sha256:" + digest, "size": len(data)}

    def payloads(self, *, index_payload=None):
        if index_payload is None:
            index_payload = _json(self.index)
        members = list(self.blobs.items()) + [
            ("index.json", index_payload), ("manifest.json", _json(self.compat)),
            ("oci-layout", _json({"imageLayoutVersion": "1.0.0"})), ("repositories", _json(self.repositories)),
        ]
        return {"image-ids.txt": ("\n".join(self.ids) + "\n").encode(), "images.tar.gz": gzip.compress(_tar(members))}


class VerifyImagesTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name, f"kaname-operator-images-{REVISION}.zip")

    def _publish(self, payloads):
        with zipfile.ZipFile(self.path, "w") as output:
            for name, data in payloads.items():
                output.writestr(name, data)
        raw = self.path.read_bytes()
        return {"sha256": _hex(raw), "size": len(raw), "revision": REVISION}

    def _reject(self, artifact):
        metadata = self._publish(artifact.payloads())
        with self.assertRaisesRegex(ValueError, "^invalid P12 image artifact$"):
            images.verify_images(self.path, **metadata)

    def test_sources_bind_each_runtime_digest_to_one_image(self):
        for nested in (False, True):
            with self.subTest(nested=nested):
                artifact = Artifact(nested=nested)
                artifact.index["manifests"].reverse()
                artifact.compat.reverse()
                metadata = self._publish(artifact.payloads())
                received = images.verify_images(self.path, **metadata)
                self.assertEqual(received, artifact.expected)
                for values in received.values():
                    self.assertNotIn(_hex(_json(artifact.index)), values["runtime"])
                    self.assertTrue(set(values["runtime"]).isdisjoint(
                        artifact.repositories[name][REVISION] for name in artifact.repositories
                    ))

    def test_separate_docker_imports_prove_only_their_own_runtime_index(self):
        artifact = Artifact()
        metadata = self._publish(artifact.payloads())
        received = images.verify_images(self.path, **metadata)
        # Synthetic descriptors with Docker's field order and compact JSON encoding.
        product = "sha256:1cffc3f80011a28fd55c4347748265d26dbb66201573879272a99901fbcd8ec7"
        operator = "sha256:6e1f76a4bff2f2895260f6e0025d08845be68261944eb5462f09ac1be3e880c1"
        aggregate = "sha256:" + _hex(_json(artifact.index))
        report = {"product_digest": product, "operator_digest": operator,
                  "imported_images": dict(zip(("product", "operator"), artifact.ids))}
        topology._images(report, received)
        for key, digest in (("product_digest", aggregate), ("operator_digest", aggregate),
                            ("product_digest", operator), ("operator_digest", product)):
            with self.subTest(role=key, digest=digest), self.assertRaisesRegex(ValueError, "pod image$"):
                topology._images(report | {key: digest}, received)

        # Other archive encodings can still prove the original manifest and config IDs.
        metadata = self._publish(artifact.payloads(index_payload=json.dumps(artifact.index).encode()))
        unconfirmed = images.verify_images(self.path, **metadata)
        for role, digest in (("product", product), ("operator", operator)):
            expected = received[role]["runtime"].copy()
            expected.remove(digest.removeprefix("sha256:"))
            self.assertEqual(unconfirmed[role], {"config": received[role]["config"], "runtime": expected})
        with self.assertRaisesRegex(ValueError, "pod image$"):
            topology._images(report, unconfirmed)

    def test_expected_file_identity(self):
        metadata = self._publish(Artifact().payloads())
        for changes in ({"sha256": "0" * 64}, {"sha256": metadata["sha256"].upper()},
                        {"size": metadata["size"] + 1}, {"size": True}, {"revision": OTHER_REVISION},
                        {"revision": REVISION[:7]}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "^invalid P12 image artifact$"):
                images.verify_images(self.path, **(metadata | changes))
        renamed = self.path.with_name("private-local-path.zip")
        self.path.rename(renamed)
        with self.assertRaisesRegex(ValueError, "^invalid P12 image artifact$"):
            images.verify_images(renamed, **metadata)

    def test_content_and_inspect_ids_must_agree(self):
        artifact = Artifact()
        artifact.ids.reverse()
        self._reject(artifact)
        artifact = Artifact()
        artifact.compat[0]["Config"] = artifact.compat[1]["Config"]
        self._reject(artifact)
        artifact = Artifact()
        artifact.compat[0]["Layers"] = artifact.compat[1]["Layers"]
        self._reject(artifact)
        artifact = Artifact()
        artifact.index["manifests"][0]["size"] += 1
        self._reject(artifact)
        artifact = Artifact()
        config = artifact.compat[0]["Config"]
        artifact.blobs[config] = b"{" + b" " * (len(artifact.blobs[config]) - 2) + b"}"
        self._reject(artifact)
        artifact = Artifact()
        del artifact.blobs[artifact.compat[0]["Layers"][0]]
        self._reject(artifact)
        self._reject(Artifact(product_diff_id="sha256:" + "0" * 64))

    def test_image_role_revision_and_platform(self):
        self._reject(Artifact(product_labels={"org.opencontainers.image.revision": OTHER_REVISION}))
        self._reject(Artifact(product_labels={"org.opencontainers.image.version": f"ci-{OTHER_REVISION}"}))
        self._reject(Artifact(product_arch="arm64"))
        artifact = Artifact()
        artifact.index["manifests"][0]["platform"] = {"os": "linux", "architecture": "arm64"}
        self._reject(artifact)
        artifact = Artifact()
        artifact.index["manifests"][0]["annotations"] = artifact.index["manifests"][1]["annotations"]
        self._reject(artifact)
        artifact = Artifact()
        artifact.index["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"] = OTHER_REVISION
        self._reject(artifact)

    def test_index_with_multiple_images_is_not_a_runtime_id(self):
        artifact = Artifact()
        per_image = artifact.index["manifests"][0]
        aggregate = artifact.blob(LAYOUT_INDEX, _json(artifact.index))
        artifact.index["manifests"][0] = dict(aggregate, annotations=per_image["annotations"])
        self._reject(artifact)

    def test_rejects_malformed_or_ambiguous_archive(self):
        payloads = Artifact().payloads()
        for bad_payloads in (
            payloads | {"private-member-name": b"unrelated"},
            payloads | {"image-ids.txt": b"x" * 144},
            payloads | {"images.tar.gz": payloads["images.tar.gz"][:-4]},
        ):
            with self.subTest(entries=len(bad_payloads)):
                metadata = self._publish(bad_payloads)
                with self.assertRaisesRegex(ValueError, "^invalid P12 image artifact$"):
                    images.verify_images(self.path, **metadata)
        artifact = Artifact()
        artifact.blobs["index.json"] = b'{"private-key":"synthetic"}'
        self._reject(artifact)


if __name__ == "__main__":
    unittest.main()
