# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Verify the Kaname P12 Docker image artifact without loading its images."""

import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import zipfile
import zlib

IMAGE_NAMES = {"product": "kaname", "operator": "kaname-installation-operator"}
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar"
BLOB = "blobs/sha256/"
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:([0-9a-f]{64})")
METADATA_FILES = {"index.json", "manifest.json", "oci-layout", "repositories"}
METADATA_LIMIT = 1 << 20
CHUNK_SIZE = 1 << 20
ERROR = "invalid P12 image artifact"


def _require(condition):
    if not condition:
        raise ValueError(ERROR)


def _object(value):
    _require(isinstance(value, dict))
    return value


def _array(value):
    _require(isinstance(value, list))
    return value


def _unique_object(pairs):
    value = dict(pairs)
    _require(len(value) == len(pairs))
    return value


def _bad_constant(_):
    raise ValueError(ERROR)


def _json(payload):
    _require(payload is not None)
    return json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_bad_constant)


def _digest(value):
    match = DIGEST.fullmatch(value) if isinstance(value, str) else None
    _require(match is not None)
    return match[1]


class _ArchiveMember(tarfile.TarInfo):
    @classmethod
    def fromtarfile(cls, archive):
        try:
            return super().fromtarfile(archive)
        except tarfile.EOFHeaderError:
            raise
        except tarfile.HeaderError:
            # TarFile can otherwise treat an invalid header as the end of the archive.
            raise ValueError(ERROR) from None


def _read_tar(compressed):
    metadata, blobs, seen = {}, {}, set()
    with gzip.GzipFile(fileobj=compressed) as uncompressed, tarfile.open(
        fileobj=uncompressed, mode="r|", tarinfo=_ArchiveMember,
    ) as archive:
        for member in archive:
            name = member.name
            _require(name not in seen)
            seen.add(name)
            if member.isdir():
                _require(name in {"blobs", "blobs/sha256"} and member.size == 0)
                continue
            _require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.sparse)
            with archive.extractfile(member) as payload:
                if name in METADATA_FILES:
                    _require(0 < member.size <= METADATA_LIMIT)
                    metadata[name] = payload.read()
                    continue
                _require(name.startswith(BLOB) and HEX64.fullmatch(name[len(BLOB):]))
                digest = hashlib.sha256()
                first = payload.read(min(member.size, CHUNK_SIZE))
                digest.update(first)
                for chunk in iter(lambda: payload.read(CHUNK_SIZE), b""):
                    digest.update(chunk)
                _require(digest.hexdigest() == name[len(BLOB):])
                # Docker writes the index after its blobs. Keep small candidate JSON
                # objects for resolving descriptors while streaming the large layers.
                data = first if member.size <= METADATA_LIMIT and first.lstrip().startswith(b"{") else None
                blobs[name] = member.size, data
        # Finish the gzip and ZIP members so their checksums are verified as well.
        padding = archive.fileobj.read(tarfile.BLOCKSIZE)
        _require(padding == bytes(tarfile.BLOCKSIZE))
        for chunk in iter(lambda: archive.fileobj.read(CHUNK_SIZE), b""):
            _require(not any(chunk))
    return metadata, blobs


def _descriptor(descriptor, blobs, media_type):
    descriptor = _object(descriptor)
    _require(descriptor["mediaType"] == media_type)
    hex_digest = _digest(descriptor["digest"])
    size, payload = blobs[BLOB + hex_digest]
    _require(type(descriptor["size"]) is int and descriptor["size"] == size)
    return hex_digest, payload


def _document(payload, media_type):
    document = _object(_json(payload))
    version = document["schemaVersion"]
    _require(type(version) is int and version == 2 and document.get("mediaType", media_type) == media_type)
    return document


def _linux_amd64(platform):
    platform = _object(platform)
    _require(platform["os"] == "linux" and platform["architecture"] == "amd64")


def _image(descriptor, blobs, revision, role):
    runtime = set()
    while True:
        descriptor = _object(descriptor)
        if "platform" in descriptor:
            _linux_amd64(descriptor["platform"])
        media_type = descriptor["mediaType"]
        _require(media_type in (INDEX, MANIFEST))
        hex_digest, payload = _descriptor(descriptor, blobs, media_type)
        _require(hex_digest not in runtime)
        runtime.add(hex_digest)
        document = _document(payload, media_type)
        if media_type == MANIFEST:
            break
        # Only an index bound to this one image is a candidate runtime ID.
        descriptor, = _array(document["manifests"])

    config_id, payload = _descriptor(document["config"], blobs, CONFIG)
    config = _object(_json(payload))
    _linux_amd64(config)
    labels = _object(_object(config["config"])["Labels"])
    _require(labels["org.opencontainers.image.revision"] == revision)
    if role == "product":
        _require(labels["org.opencontainers.image.version"] == "ci-" + revision)

    layers = _array(document["layers"])
    _require(bool(layers))
    layer_ids = [_descriptor(layer, blobs, LAYER)[0] for layer in layers]
    rootfs = _object(config["rootfs"])
    _require(rootfs["type"] == "layers" and rootfs["diff_ids"] == ["sha256:" + layer for layer in layer_ids])
    runtime.add(config_id)
    return {"config": config_id, "runtime": sorted(runtime)}, layer_ids


def _docker_manifest(payload, tags):
    entries = _array(_json(payload))
    _require(len(entries) == len(tags))
    by_tag = {}
    for entry in entries:
        entry = _object(entry)
        tag, = _array(entry["RepoTags"])
        _require(isinstance(tag, str) and tag in tags and tag not in by_tag)
        by_tag[tag] = entry
    return by_tag


def _docker_index(descriptors):
    index = {"schemaVersion": 2, "mediaType": INDEX, "manifests": descriptors}
    return json.dumps(index, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _images(metadata, blobs, ids, revision):
    _require(_object(_json(metadata["oci-layout"]))["imageLayoutVersion"] == "1.0.0")
    index = _document(metadata["index.json"], INDEX)
    descriptors = _array(index["manifests"])
    tags = {f"{name}:{revision}": role for role, name in IMAGE_NAMES.items()}
    _require(len(descriptors) == len(tags))
    docker = _docker_manifest(metadata["manifest.json"], tags)
    result, repositories, named_descriptors = {}, {}, {}
    for descriptor in descriptors:
        descriptor = _object(descriptor)
        annotations = _object(descriptor["annotations"])
        tag = annotations["io.containerd.image.name"]
        _require(isinstance(tag, str) and tag.startswith("docker.io/library/"))
        tag = tag.removeprefix("docker.io/library/")
        role = tags[tag]
        _require(role not in result and annotations["org.opencontainers.image.ref.name"] == revision)
        result[role], layer_ids = _image(descriptor, blobs, revision, role)
        entry = docker[tag]
        _require(entry["Config"] == BLOB + result[role]["config"])
        _require(entry["Layers"] == [BLOB + layer for layer in layer_ids])
        if "LayerSources" in entry:
            sources = _object(entry["LayerSources"])
            _require(sources.keys() == {"sha256:" + layer for layer in layer_ids})
            for layer_id in layer_ids:
                source_id, _ = _descriptor(sources["sha256:" + layer_id], blobs, LAYER)
                _require(source_id == layer_id)
        repositories[IMAGE_NAMES[role]] = {revision: layer_ids[-1]}
        named_descriptors[role] = descriptor
    if "repositories" in metadata:
        _require(_object(_json(metadata["repositories"])) == repositories)
    _require([_digest(value) for value in ids] == [result[role]["config"] for role in IMAGE_NAMES])

    aggregate = metadata["index.json"]
    # Docker uses the same compact index envelope for a save of just one tag.
    # Derive that digest only when this artifact confirms the encoding.
    if aggregate == _docker_index(descriptors):
        for role, descriptor in named_descriptors.items():
            digest = hashlib.sha256(_docker_index([descriptor])).hexdigest()
            result[role]["runtime"] = sorted({*result[role]["runtime"], digest})

    aggregate_digest = hashlib.sha256(aggregate).hexdigest()
    _require(all(aggregate_digest not in image["runtime"] for image in result.values()))
    _require(not (set(result["product"]["runtime"]) & set(result["operator"]["runtime"])))
    return result


def verify_images(path, *, sha256, size, revision) -> dict:
    """Return config and runtime digests bound to an externally pinned CI artifact.

    The archive checksum and byte count must come from a trusted source. The
    per-tag Docker index can identify a separate Kind import. The aggregate
    layout index names both images and is never a per-image runtime ID.
    """
    try:
        _require(isinstance(sha256, str) and HEX64.fullmatch(sha256))
        _require(isinstance(revision, str) and HEX40.fullmatch(revision))
        _require(type(size) is int and size > 0)
        path = Path(path)
        _require(path.name == f"kaname-operator-images-{revision}.zip")
        _require(stat.S_ISREG(path.stat().st_mode))
        with path.open("rb") as stream:
            before = os.fstat(stream.fileno())
            _require(before.st_size == size and hashlib.file_digest(stream, "sha256").hexdigest() == sha256)
            with zipfile.ZipFile(stream) as archive:
                entries = archive.infolist()
                _require(len(entries) == 2 and {item.filename for item in entries} == {"image-ids.txt", "images.tar.gz"})
                _require(all(item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) for item in entries))
                _require(143 <= archive.getinfo("image-ids.txt").file_size <= 144)
                ids = archive.read("image-ids.txt").decode("ascii").removesuffix("\n").split("\n")
                with archive.open("images.tar.gz") as compressed:
                    metadata, blobs = _read_tar(compressed)
            after = os.fstat(stream.fileno())
            _require((after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                     == (before.st_size, before.st_mtime_ns, before.st_ctime_ns))
        return _images(metadata, blobs, ids, revision)
    except (OSError, ValueError, KeyError, TypeError, EOFError, RecursionError, RuntimeError,
            tarfile.TarError, zipfile.BadZipFile, zlib.error):
        raise ValueError(ERROR) from None
