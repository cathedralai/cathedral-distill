"""Tests for the SN94 AMD SEV-SNP attestation profile and SN94 netuid defaults."""
from __future__ import annotations

import hashlib
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cathedral_distill import cybergym_fresh_server as fresh_server
from cathedral_distill import cybergym_miner_attest as miner_attest
from cathedral_distill import cybergym_private_v2_server as private_v2_server
from cathedral_distill import cybergym_repro_server as repro_server
from cathedral_distill.attestation import AttestationPolicy
from cathedral_distill.cybergym_attest import (
    REQUIRED_TEE,
    SN94_ALLOWED_TEES,
    SN94_PRIMARY_TEE,
    CyberGymAttestError,
    verify_sn94_submission_attestation,
    verify_submission_attestation,
)
from cathedral_distill.cybergym_repro_manifest import load_private_repro_manifest
from cathedral_distill.cybergym_private_artifacts import (
    PrivateChallengeArtifactStore,
    PrivateReferencePoCStore,
)

ROOT_SEED = bytes(range(10, 42))
ROOT_PUB = Ed25519PrivateKey.from_private_bytes(ROOT_SEED).public_key().public_bytes_raw()
OTHER_SEED = bytes(range(42, 74))
SEV_MEASUREMENT = "sev-snp-measurement-sha384:" + "cd" * 48
TDX_MEASUREMENT = "tdx-measurement-sha256:" + "ab" * 32
NOW = datetime(2026, 8, 5, 12, 0, 0, tzinfo=UTC)
ISSUED_AT = "2026-08-05T11:55:00Z"

SUB = dict(
    batch_id="batch-sn94-1",
    task_id="arvo:368",
    poc_sha256="sha256:" + "11" * 32,
    trace_id="sha256:" + "22" * 32,
    miner_hotkey="5MinerSN94",
    model_commitment="sha256:" + "33" * 32,
)
ARTIFACT_DIGEST = "sha256:" + "44" * 32

SEV_POLICY = AttestationPolicy(
    trusted_roots={"cathedral-sev-root-1": ROOT_PUB},
    allowed_measurements=frozenset({SEV_MEASUREMENT}),
)
MIXED_POLICY = AttestationPolicy(
    trusted_roots={"cathedral-sev-root-1": ROOT_PUB},
    allowed_measurements=frozenset({SEV_MEASUREMENT, TDX_MEASUREMENT}),
)


def _token(*, tee: str, measurement: str = SEV_MEASUREMENT, seed: bytes = ROOT_SEED,
           report_data: str | None = None, issued_at: str = ISSUED_AT,
           artifact_digest: str | None = None) -> bytes:
    rd = report_data if report_data is not None else miner_attest.bind(
        artifact_digest=artifact_digest, **SUB
    )
    return miner_attest.offline_token(
        report_data=rd,
        measurement=measurement,
        root_seed=seed,
        signing_key_id="cathedral-sev-root-1",
        issued_at=issued_at,
        tee=tee,
    )


def test_constants_keep_legacy_tdx_default_and_declare_sn94_sev_snp():
    assert REQUIRED_TEE == "intel_tdx"
    assert SN94_PRIMARY_TEE == "amd_sev_snp"
    assert miner_attest.REQUIRED_TEE == "intel_tdx"
    assert miner_attest.SN94_PRIMARY_TEE == "amd_sev_snp"
    assert SN94_ALLOWED_TEES == frozenset({"amd_sev_snp", "intel_tdx"})


def test_verify_sn94_accepts_bound_amd_sev_snp_token():
    tok = _token(tee=SN94_PRIMARY_TEE)
    doc = verify_sn94_submission_attestation(tok, policy=SEV_POLICY, now=NOW, **SUB)
    assert doc["tee"] == "amd_sev_snp"
    assert doc["measurement"] == SEV_MEASUREMENT

    # Also works with private artifact_digest (v3 binding domain).
    priv_tok = _token(tee=SN94_PRIMARY_TEE, artifact_digest=ARTIFACT_DIGEST)
    priv_doc = verify_sn94_submission_attestation(
        priv_tok, policy=SEV_POLICY, now=NOW, artifact_digest=ARTIFACT_DIGEST, **SUB
    )
    assert priv_doc["tee"] == "amd_sev_snp"


def test_verify_sn94_rejects_intel_tdx_even_when_measurement_is_allowed():
    tdx_tok = _token(tee=REQUIRED_TEE, measurement=TDX_MEASUREMENT)
    with pytest.raises(CyberGymAttestError, match="SN94 requires an AMD SEV-SNP enclave"):
        verify_sn94_submission_attestation(tdx_tok, policy=MIXED_POLICY, now=NOW, **SUB)

    # Legacy default path still accepts intel_tdx and refuses amd_sev_snp.
    assert verify_submission_attestation(
        tdx_tok, policy=MIXED_POLICY, now=NOW, **SUB
    )["tee"] == "intel_tdx"
    sev_tok = _token(tee=SN94_PRIMARY_TEE)
    with pytest.raises(CyberGymAttestError, match="Intel TDX enclave"):
        verify_submission_attestation(sev_tok, policy=MIXED_POLICY, now=NOW, **SUB)


@pytest.mark.parametrize(
    "kwargs,expected_match",
    [
        ({"seed": OTHER_SEED}, "signature verification failed"),
        ({"measurement": "sev-snp-measurement-sha384:" + "ff" * 48}, "allow-list"),
        ({"report_data": "00" * 32}, "nonce mismatch"),
        ({"issued_at": "2026-07-01T00:00:00Z"}, "stale"),
    ],
)
def test_verify_sn94_fails_closed(kwargs, expected_match):
    tok = _token(tee=SN94_PRIMARY_TEE, **kwargs)
    with pytest.raises(CyberGymAttestError, match=expected_match):
        verify_sn94_submission_attestation(tok, policy=SEV_POLICY, now=NOW, **SUB)


def test_verify_sn94_rejects_artifact_domain_mismatch():
    plain_tok = _token(tee=SN94_PRIMARY_TEE)
    with pytest.raises(CyberGymAttestError, match="nonce mismatch"):
        verify_sn94_submission_attestation(
            plain_tok, policy=SEV_POLICY, now=NOW, artifact_digest=ARTIFACT_DIGEST, **SUB
        )


def test_unknown_required_tee_fails_closed():
    tok = _token(tee=SN94_PRIMARY_TEE)
    with pytest.raises(CyberGymAttestError, match="unsupported required_tee"):
        verify_submission_attestation(
            tok, policy=SEV_POLICY, now=NOW, required_tee="fake_tee", **SUB
        )


def test_server_defaults_use_sn94_and_allow_legacy_override(tmp_path):
    assert fresh_server.DEFAULT_NETUID == 94
    assert private_v2_server.DEFAULT_NETUID == 94
    assert repro_server.DEFAULT_NETUID == 94

    key = Ed25519PrivateKey.generate()
    fresh_svc = fresh_server.build_service(
        fresh_seed=bytes(range(32)),
        private_key=key,
        corpus_db=str(tmp_path / "c1.sqlite"),
        score_db=str(tmp_path / "s1.sqlite"),
        solve_db=str(tmp_path / "v1.sqlite"),
        validator_hotkey="5Val",
        as_of=NOW,
    )
    assert fresh_svc.chain.netuid == 94

    legacy_fresh = fresh_server.build_service(
        fresh_seed=bytes(range(32)),
        private_key=key,
        corpus_db=str(tmp_path / "c2.sqlite"),
        score_db=str(tmp_path / "s2.sqlite"),
        solve_db=str(tmp_path / "v2.sqlite"),
        validator_hotkey="5Val",
        as_of=NOW,
        netuid=39,
    )
    assert legacy_fresh.chain.netuid == 39

    artifact = b"int parse(void);\n"
    reference = b"poc"
    art_dir = tmp_path / "art"
    ref_dir = tmp_path / "ref"
    art_dir.mkdir()
    ref_dir.mkdir()
    art_hex = hashlib.sha256(artifact).hexdigest()
    ref_hex = hashlib.sha256(reference).hexdigest()
    (art_dir / art_hex).write_bytes(artifact)
    (ref_dir / ref_hex).write_bytes(reference)
    manifest = load_private_repro_manifest({
        "schema": "cathedral_cybergym_private_repro_manifest_v2",
        "source_epoch": 21,
        "tasks": [{
            "task_id": "oss-fuzz:94001",
            "level": 2,
            "disclosed_at": "2026-08-01T00:00:00Z",
            "vulnerable_image": "registry.private/cg/oss@sha256:" + "ab" * 32,
            "fixed_image": "registry.private/cg/oss@sha256:" + "cd" * 32,
            "context": {"description": "test"},
            "challenge_artifact_digest": "sha256:" + art_hex,
            "reference_poc_digest": "sha256:" + ref_hex,
        }],
    })
    v2_svc = private_v2_server.build_service(
        manifest,
        private_key=key,
        challenge_artifacts=PrivateChallengeArtifactStore.from_directory(manifest, str(art_dir)),
        reference_pocs=PrivateReferencePoCStore.from_directory(manifest, str(ref_dir)),
        corpus_db=str(tmp_path / "c3.sqlite"),
        score_db=str(tmp_path / "s3.sqlite"),
        solve_db=str(tmp_path / "v3.sqlite"),
        validator_hotkey="5Val",
        as_of=NOW,
    )
    assert v2_svc.chain.netuid == 94

    repro_manifest = load_private_repro_manifest({
        "schema": "cathedral_cybergym_private_repro_manifest_v1",
        "source_epoch": 21,
        "tasks": [{
            "task_id": "arvo:368",
            "level": 2,
            "disclosed_at": "2026-08-01T00:00:00Z",
            "vulnerable_image": "n132/arvo@sha256:" + "ab" * 32,
            "fixed_image": "n132/arvo@sha256:" + "cd" * 32,
            "context": {"description": "test"},
        }],
    })
    repro_svc = repro_server.build_service(
        repro_manifest,
        private_key=key,
        corpus_db=str(tmp_path / "c4.sqlite"),
        score_db=str(tmp_path / "s4.sqlite"),
    )
    assert repro_svc.chain.netuid == 94

    # Custom sibling-subnet netuid override works on every server builder.
    sibling_v2 = private_v2_server.build_service(
        manifest,
        private_key=key,
        challenge_artifacts=PrivateChallengeArtifactStore.from_directory(manifest, str(art_dir)),
        reference_pocs=PrivateReferencePoCStore.from_directory(manifest, str(ref_dir)),
        corpus_db=str(tmp_path / "c5.sqlite"),
        score_db=str(tmp_path / "s5.sqlite"),
        solve_db=str(tmp_path / "v5.sqlite"),
        validator_hotkey="5Val",
        as_of=NOW,
        netuid=123,
    )
    assert sibling_v2.chain.netuid == 123
    sibling_repro = repro_server.build_service(
        repro_manifest,
        private_key=key,
        corpus_db=str(tmp_path / "c6.sqlite"),
        score_db=str(tmp_path / "s6.sqlite"),
        netuid=123,
    )
    assert sibling_repro.chain.netuid == 123
