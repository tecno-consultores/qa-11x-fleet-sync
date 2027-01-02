# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for fleet_sync.manifest (trimodal: Virgin / Nominal / Degraded)."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

import pytest

from fleet_sync.manifest import (
    DEFAULT_SKIP_PATHS,
    ManifestError,
    TrivyGate,
    compute_manifest_sha256,
    load_manifest,
    load_strict_json,
    parse_manifest_data,
    save_manifest_atomic,
    validate_contained_path,
    validate_digest,
    write_text_atomic,
)

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


def _sample_manifest_dict() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "images": [
            {
                "id": "python-uv-3.15",
                "repo": "sinfallas/base-python-uv",
                "tag": "3.15",
                "digest": DIGEST_A,
                "required_platforms": ["linux/amd64", "linux/arm64"],
                "require_non_root": True,
                "trivy_gate": {"max_high": 0, "max_critical": 0},
                "short_prefix_patterns": ["@sha256:aaaaaaaa..."],
                "runtime_probes": ["python3 --version >/dev/null"],
            }
        ],
        "skip_paths": ["CHANGELOG.md", "graphify-out/**"],
    }


def test_real_fleet_manifest_matches_docker_qa_and_third_party() -> None:
    manifest_path = Path("fleet-manifest.json")
    manifest = load_manifest(manifest_path)
    assert manifest.schema_version == "1.0"
    assert len(manifest.images) == 53
    qa_11x = manifest.filter_group("qa-11x")
    third_party = manifest.filter_group("third-party")
    assert len(qa_11x.images) == 29
    assert len(third_party.images) == 16
    assert len(qa_11x.images) + len(third_party.images) == 45
    assert {img.source_dir for img in qa_11x.images} == {
        "base-bash-qa",
        "base-c-cpp",
        "base-dotnet",
        "base-go",
        "base-java",
        "base-linux-kernel",
        "base-mobile-appium",
        "base-node-ionic",
        "basephpcomposer",
        "base-pyhton-uv",
        "base-python-poetry",
        "base-rust",
        "base-sast-opengrep",
        "flutter-builder",
        "karate-labs-docker",
        "opentofu-all-in-one",
        "qa-11x-hub",
        "remote-graphify",
        "terraform-all-in-one",
    }
    by_id = manifest.by_id()
    assert "sast-opengrep" in by_id
    assert "opentofu-1.13" in by_id
    assert "terraform-1.17" in by_id
    for img_id in (
        "c-cpp-15",
        "c-cpp-14",
        "c-cpp-13",
        "linux-kernel-15",
        "linux-kernel-14",
        "linux-kernel-13",
    ):
        assert img_id in by_id
    assert by_id["c-cpp-15"].digest == (
        "sha256:d00a0a1dc38977ea5b472d58b1b7bab1e198d897d8d2c40c6d94f02991c7aac8"
    )
    assert by_id["linux-kernel-15"].digest == (
        "sha256:a3336a0c3fba02fcf780897012749852a601b816830eed8ed59b5991b205a536"
    )
    assert "flutter-debug-3.50" in by_id
    assert "flutter-builder" in by_id
    assert "@sha256:9aa9aff3..." in by_id["bash-qa"].short_prefix_patterns
    assert any("BLOQUEO" in p for p in by_id["node-ionic-26"].runtime_probes)
    assert any("opentelemetry-sdk" in p for p in by_id["python-uv-3.15"].runtime_probes)


def test_real_fleet_manifest_hub_v120_and_python_poetry() -> None:
    """H-03/H-04: fleet-manifest.json pins qa-11x-hub 1.2.2 and base-python-poetry:3.15."""
    by_id = load_manifest(Path("fleet-manifest.json")).by_id()
    assert "qa-11x-hub-api-1.0.0" not in by_id
    assert "qa-11x-hub-web-1.0.0" not in by_id

    api = by_id["qa-11x-hub-api-1.2.2"]
    assert api.group == "qa-11x"
    assert api.repo == "sinfallas/qa-11x-hub-api"
    assert api.tag == "1.2.2"
    assert api.digest == "sha256:9d521aa1f6069744e14d8a0acee731ec9367ab17103da143e3471b881be0dab0"
    assert api.runtime_probes == (
        "python3 -c \"import qa_hub; assert qa_hub.__version__ == '1.2.2'\"",
    )

    web = by_id["qa-11x-hub-web-1.2.2"]
    assert web.group == "qa-11x"
    assert web.repo == "sinfallas/qa-11x-hub-web"
    assert web.tag == "1.2.2"
    assert web.digest == "sha256:6cd349fa9161d327cbb1b6d7b8f69047489839e9f4be5d08dcee254f43616fd8"

    py = by_id["python-poetry-3.15"]
    assert py.group == "qa-11x"
    assert py.source_dir == "base-python-poetry"
    assert py.repo == "sinfallas/base-python-poetry"
    assert py.tag == "3.15"
    assert py.digest == "sha256:b09bbe82b62367d7ac29f74ba99ec1d70e922698040c444121ccacb6613c3215"
    assert py.require_non_root is True


def test_real_fleet_manifest_ops_11x_group() -> None:
    """C-01/H-04: fleet-manifest.json registers 8 ops-11x images with real OCI digests."""
    manifest = load_manifest(Path("fleet-manifest.json"))
    ops_11x = manifest.filter_group("ops-11x")
    assert len(ops_11x.images) == 8
    by_id = ops_11x.by_id()
    spec = by_id["base-ops-11x"]
    assert spec.group == "ops-11x"
    assert spec.source_dir == "ops-11x"
    assert spec.repo == "sinfallas/base-ops-11x"
    assert spec.tag == "2.1.1"
    assert spec.digest == "sha256:8b5751ca67ca731d7453166fa0b7cbff49d5494f235ea322b2f652d86962d849"
    assert spec.required_platforms == ("linux/amd64", "linux/arm64")
    assert spec.require_non_root is True
    assert len(spec.runtime_probes) == 15
    assert "ops-11x version --json >/dev/null" in spec.runtime_probes
    assert all("ansible" not in probe for probe in spec.runtime_probes)

    expected_runtime = {
        "victoria-metrics-1.114.0": (
            "victoriametrics/victoria-metrics",
            "v1.114.0",
            "sha256:227ad53fd57a4b4430624898a1be0cac39431e1235fa0dc92f567cce38969344",
        ),
        "victoria-logs-1.19.0": (
            "victoriametrics/victoria-logs",
            "v1.19.0-victorialogs",
            "sha256:f8953691b4607c69fc54a1e3b3da2416fc1abba9b0bd18ac3a08da4d7a908dd4",
        ),
        "glitchtip-4.2.5": (
            "glitchtip/glitchtip",
            "v4.2.5",
            "sha256:088939298aa5ccbe5de8b2a31fe92449884308912672ceacfc340c212f347bc1",
        ),
        "crowdsec-1.6.8": (
            "crowdsecurity/crowdsec",
            "v1.6.8",
            "sha256:a018d49f36bffe6fa3b9c404303714004ff2722b160ba9889ae6470be0e2a1f1",
        ),
        "beszel-0.10.2": (
            "henrygd/beszel",
            "0.10.2",
            "sha256:ea909d20f1526ae2ae27f616a9dcfbb3378f68e65873213dc74f5bbe38f4e863",
        ),
        "ollama-0.6.5": (
            "ollama/ollama",
            "0.6.5",
            "sha256:96b7667cb536ab69bfd5cc0c2bd1e29602218e076fe6d34f402b786f17b4fde0",
        ),
        "bifrost": (
            "maximhq/bifrost",
            "latest",
            "sha256:1d0a243bf1d1c3e52c4673e0b8a0fca937774c3172e46023d1b5865cde76352e",
        ),
    }
    actual_runtime = {
        img.id: (img.repo, img.tag, img.digest)
        for img in ops_11x.images
        if img.id != "base-ops-11x"
    }
    assert actual_runtime == expected_runtime


def test_reject_duplicate_json_keys_and_invalid_json() -> None:
    with pytest.raises(ManifestError, match="Duplicate JSON key"):
        load_strict_json('{"a": 1, "a": 2}')
    with pytest.raises(ManifestError, match="Invalid JSON"):
        load_strict_json("{bad json")


def test_manifest_roundtrip_and_sha256(tmp_path: Path) -> None:
    path = tmp_path / "fleet-manifest.json"
    manifest = parse_manifest_data(_sample_manifest_dict())
    save_manifest_atomic(manifest, path)
    reloaded = load_manifest(path)
    assert reloaded == manifest
    assert reloaded.images[0].tag_ref == "sinfallas/base-python-uv:3.15"
    assert reloaded.images[0].digest_ref() == f"sinfallas/base-python-uv@{DIGEST_A}"
    assert reloaded.images[0].digest_ref(DIGEST_B) == f"sinfallas/base-python-uv@{DIGEST_B}"
    sha = compute_manifest_sha256(path)
    assert validate_digest(sha) == sha


def test_default_skip_paths_and_optional_fields() -> None:
    data = {
        "schema_version": "1.0",
        "images": [
            {
                "id": "alpine-3.21",
                "repo": "alpine",
                "tag": "3.21",
                "digest": DIGEST_A,
                "required_platforms": ["linux/amd64"],
            }
        ],
    }
    manifest = parse_manifest_data(data)
    assert manifest.skip_paths == DEFAULT_SKIP_PATHS
    assert manifest.images[0].require_non_root is True
    assert manifest.images[0].group == "third-party"
    assert manifest.images[0].source_dir is None
    assert manifest.images[0].runtime_probes == ()
    assert manifest.images[0].short_prefix_patterns == ()
    assert manifest.filter_group(None) == manifest
    with pytest.raises(ManifestError, match="Unknown image group"):
        manifest.filter_group("invalid")
    with pytest.raises(ManifestError, match="No images found for group"):
        manifest.filter_group("qa-11x")


@pytest.mark.parametrize(
    ("mutator", "match"),
    [
        (lambda d: d.update({"schema_version": "2.0"}), "Unsupported schema_version"),
        (lambda d: d.update({"images": []}), "non-empty list"),
        (lambda d: d["images"][0].update({"id": "bad id!"}), "Invalid images"),
        (lambda d: d["images"][0].update({"group": "unknown"}), "group"),
        (lambda d: d["images"][0].update({"source_dir": "../escape"}), "source_dir"),
        (lambda d: d["images"][0].update({"repo": ""}), "repo"),
        (lambda d: d["images"][0].update({"tag": ""}), "tag"),
        (lambda d: d["images"][0].update({"digest": "sha256:1234"}), "Invalid images"),
        (lambda d: d["images"][0].update({"required_platforms": []}), "non-empty list"),
        (lambda d: d["images"][0].update({"require_non_root": "yes"}), "boolean"),
        (lambda d: d["images"][0].update({"trivy_gate": {"max_high": -1}}), "non-negative"),
        (lambda d: d["images"][0].update({"trivy_gate": {"max_high": True}}), "non-negative"),
        (lambda d: d["images"][0].update({"short_prefix_patterns": "bad"}), "must be a list"),
        (lambda d: d["images"][0].update({"short_prefix_patterns": ["bad"]}), "short_prefix"),
        (lambda d: d["images"][0].update({"runtime_probes": "bad"}), "must be a list"),
        (lambda d: d["images"][0].update({"runtime_probes": ["   "]}), "non-empty str"),
        (lambda d: d.update({"skip_paths": "bad"}), "must be a list"),
        (lambda d: d.update({"skip_paths": ["/etc/passwd"]}), "SEC-PATH-01"),
        (lambda d: d.update({"skip_paths": ["../escape.txt"]}), "SEC-PATH-01"),
        (lambda d: d.update({"skip_paths": ["bad\\path"]}), "SEC-PATH-01"),
        (lambda d: d.update({"skip_paths": [""]}), "Invalid skip_paths"),
    ],
)
def test_manifest_validation_rejects_malformed_inputs(mutator: Any, match: str) -> None:
    data = _sample_manifest_dict()
    mutator(data)
    with pytest.raises(ManifestError, match=match):
        parse_manifest_data(data)


def test_duplicate_image_ids_and_non_dict_root() -> None:
    with pytest.raises(ManifestError, match="JSON object"):
        parse_manifest_data(["not", "a", "dict"])
    data = _sample_manifest_dict()
    data["images"].append(dict(data["images"][0]))
    with pytest.raises(ManifestError, match="Duplicate image id"):
        parse_manifest_data(data)


def test_missing_manifest_and_path_containment(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(ManifestError, match="not found"):
        load_manifest(missing)
    with pytest.raises(ManifestError, match="not found"):
        compute_manifest_sha256(missing)

    safe_dir = tmp_path / "repo"
    safe_dir.mkdir()
    inside = safe_dir / "file.txt"
    inside.write_text("ok", encoding="utf-8")
    assert validate_contained_path(safe_dir, inside) == inside.resolve()

    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    with pytest.raises(ManifestError, match="SEC-PATH-01"):
        validate_contained_path(safe_dir, outside)


def test_write_text_atomic_sets_mode_and_cleans_on_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "sub" / "out.json"
    write_text_atomic(target, json.dumps({"ok": True}), mode=0o600)
    assert (target.stat().st_mode & 0o777) == 0o600
    pub_target = tmp_path / "public.json"
    write_text_atomic(pub_target, json.dumps({"public": True}))
    assert (pub_target.stat().st_mode & 0o777) == 0o644

    def _fail_replace(_src: Path, _dst: Path) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr("fleet_sync.manifest.os.replace", _fail_replace)
    with pytest.raises(OSError, match="simulated replace failure"):
        write_text_atomic(target, "new")
    assert list(target.parent.glob("*.tmp")) == []


def test_req_007_enterprise_governance_config_and_calm_architecture() -> None:
    """REQ-007: .qa-11x.json enterprise v3 contract and valid FINOS CALM architecture."""
    cfg_raw = Path(".qa-11x.json").read_text(encoding="utf-8")
    cfg = load_strict_json(cfg_raw, source=".qa-11x.json")
    assert cfg["schemaVersion"] == 3
    assert cfg["tier"] == "enterprise"
    assert cfg["tierConfirmedByUser"] is True
    assert cfg["ruleZeroEphemeralDocker"] is True
    assert cfg["roadmapPolicy"] == "living"
    assert cfg["governanceDocs"]["ROADMAP.md"] == "enabled"
    valid_states = {"enabled", "declined", "legacy_preserved"}
    assert all(val in valid_states for val in cfg["governanceDocs"].values())

    calm_path = Path("architecture/qa-11x-fleet-sync.calm.json")
    calm = load_strict_json(calm_path.read_text(encoding="utf-8"), source=str(calm_path))
    assert calm["$schema"] == "https://calm.finos.org/release/1.2/meta/calm.json"
    node_ids = {node["unique-id"] for node in calm["nodes"]}
    assert len(node_ids) >= 5
    assert len(calm["relationships"]) >= 5
    assert len(calm["controls"]) >= 4
    for rel in calm["relationships"]:
        conn = rel["relationship-type"]["connects"]
        assert conn["source"]["node"] in node_ids
        assert conn["destination"]["node"] in node_ids


def test_manifest_serialization_and_digest_edge_guards() -> None:
    """Kill surviving edge mutants in manifest.py."""
    with pytest.raises(ManifestError, match="expected sha256"):
        validate_digest("sha256:" + "A" * 64)
    with pytest.raises(ManifestError, match="expected sha256"):
        validate_digest(12345)

    sinfallas_default = parse_manifest_data(
        {
            "schema_version": "1.0",
            "images": [
                {
                    "id": "go-1",
                    "repo": "sinfallas/base-go",
                    "tag": "1.27",
                    "digest": DIGEST_A,
                    "required_platforms": ["linux/amd64"],
                    "source_dir": "base-go",
                    "trivy_gate": {"max_high": 1, "max_critical": 0},
                }
            ],
        }
    )
    assert sinfallas_default.images[0].group == "qa-11x"
    assert sinfallas_default.images[0].source_dir == "base-go"
    assert sinfallas_default.images[0].trivy_gate == TrivyGate(max_high=1, max_critical=0)

    with pytest.raises(ManifestError, match="must be a JSON object"):
        parse_manifest_data(
            {
                "schema_version": "1.0",
                "images": [
                    {
                        "id": "bad-gate",
                        "repo": "alpine",
                        "tag": "3.21",
                        "digest": DIGEST_A,
                        "required_platforms": ["linux/amd64"],
                        "trivy_gate": "bad",
                    }
                ],
            }
        )


def _validate_deb_payload_entry(repo_root: Path, entry: dict[str, Any]) -> str:
    src_rel = str(entry["source"])
    dest = str(entry["destination"])
    mode = str(entry["mode"])
    assert not src_rel.startswith("/")
    assert ".." not in Path(src_rel).parts
    assert dest.startswith("/")
    assert mode in {"0755", "0644"}
    raw_path = repo_root / src_rel
    assert not raw_path.is_symlink()
    src_path = raw_path.resolve()
    assert src_path.is_relative_to(repo_root.resolve())
    assert src_path.is_file()
    assert bool(src_path.stat().st_mode & stat.S_IXUSR) == (mode == "0755")
    return src_rel


def test_launchpad_deb_payload_manifest_is_valid_and_complete() -> None:
    """H-05: validate manual Launchpad.net PPA payload MANIFEST.json and zero legacy deb dir."""
    repo_root = Path(__file__).resolve().parent.parent
    assert not (repo_root / "packaging/deb").exists()
    manifest_path = repo_root / "packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json"
    doc = load_strict_json(manifest_path.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    assert doc["policy"] == "manual-launchpad-ppa-only"
    assert doc["package"] == "qa-11x-fleet-sync"
    assert doc["architecture"] == "all"
    assert "docker.io | docker-ce-cli" in doc["recommends"]
    assert isinstance(doc["depends"], list)
    assert isinstance(doc["conflicts"], list)
    declared = {_validate_deb_payload_entry(repo_root, entry) for entry in doc["files"]}
    assert "scripts/fleet-sync.sh" in declared
    assert "fleet-manifest.json" in declared
    assert "LICENSE" in declared
    assert doc["symlinks"] == [
        {
            "link": "/usr/bin/qa-11x-fleet-sync",
            "target": "/usr/share/qa-11x-fleet-sync/scripts/fleet-sync.sh",
        }
    ]
    assert doc["files"][0]["destination"] == "/usr/share/qa-11x-fleet-sync/scripts/fleet-sync.sh"
    py_sources = {
        p.relative_to(repo_root).as_posix() for p in (repo_root / "src/fleet_sync").glob("*.py")
    }
    assert py_sources.issubset(declared)
