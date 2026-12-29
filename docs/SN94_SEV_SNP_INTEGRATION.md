# SN94 integration guide — AMD SEV-SNP, Swarms v1, and Gamma-funded entry

**Status: draft / not live yet.** `cathedral-distill` is being prepared to move
off legacy `SN39` / `Intel TDX`-only framing onto **AMD SEV-SNP** attestation
with **Cathedral Swarms v1** execution and planned **Gamma-funded entry**.
**Open launch choice:** the target deployment subnet is not yet locked —
`cathedral-distill` may deploy directly on **Bittensor `SN94`** (current
configurable default `netuid = 94`) **or** on a **separate dedicated subnet
consuming Cathedral compute** via Gamma. Runtime `netuid` stays configurable
(`DEFAULT_NETUID` / `CYBERGYM_E2E_NETUID` / CLI `--netuid`). Nothing in this
document claims a live deployment, live on-chain rewards, live Gamma funding, or
a live hardware-attested SEV-SNP CyberGym run.

Existing **Intel TDX** code paths, tests, and captured DCAP fixtures remain
intact for backward compatibility; see [TDX_ATTESTATION.md](TDX_ATTESTATION.md).

## Current status (honest matrix)

| Surface | Status | Notes |
|---|---|---|
| Active subnet target (`SN94` or dedicated sibling subnet) | **draft / not live yet (open launch choice)** | CLI/server defaults use `94` (`DEFAULT_NETUID = 94`, configurable via `CYBERGYM_E2E_NETUID` / `netuid=`) so the same codebase targets either **SN94** or a **separate subnet consuming Cathedral compute**; on-chain launch is not open |
| Normalized `AMD SEV-SNP` submission check | **built, hardware-free** | `cybergym_attest.SN94_PRIMARY_TEE = "amd_sev_snp"`, `verify_sn94_submission_attestation(...)`, and `verify_submission_attestation(..., required_tee="amd_sev_snp")` enforce trusted-root signature, pinned measurement allow-list, `report_data` binding, and freshness |
| `AMD SEV-SNP` receipt/TCB substrate | **built, hardware-free** | `attestation.py` accepts `amd_sev_snp` and `intel_tdx`; `compute_receipt.py` validates `sev-snp-measurement-sha384:<96 hex>` and SEV-SNP TCB fields (guest-policy DEBUG disabled, versioned SVNs, current collateral) |
| Legacy `Intel TDX` adapters & DCAP tests | **preserved / unchanged default** | `cybergym_attest.REQUIRED_TEE` remains `"intel_tdx"`; `cybergym_cathedral_attest.py` and `verify_submission_receipt` still route existing Cathedral TDX receipt profiles (`attest.v1`, `persistent_enclave`, `agent_enclave`) |
| `ctcli sandbox evidence` / `ctcli receipt verify --bundle` | **planned / not wired yet** | This repo does not bundle or invoke `ctcli`, and no live SN94 SEV-SNP bundle verification adapter is implemented yet |
| Live `AMD SEV-SNP` CyberGym solve receipt | **not proven / not live yet** | No hardware-attested real-corpus SN94 SEV-SNP CyberGym run has been executed |
| Cathedral Swarms v1 execution | **draft / not live yet** | Target execution architecture for dispatching isolated agent runs; not wired into this repo's runtime yet |
| Gamma-funded entry | **draft / not live yet** | Planned miner onboarding / funding posture; do **not** register, spend TAO, or assume live funding before a launch notice |
| CyberGym differential / corpus / frontier / spot-checks | **built, hardware-free** | `cybergym.py`, `cybergym_repro.py`, `trace_submission.py`, `frontier.py`, `challenge.py` remain unchanged |

## Attestation profiles: AMD SEV-SNP (SN94 primary) and Intel TDX (legacy)

The submission-gate module ([`cybergym_attest.py`](../cathedral_distill/cybergym_attest.py))
now supports both CPU TEE profiles without breaking existing callers:

- **`amd_sev_snp` (`SN94_PRIMARY_TEE`)** — primary SN94 target profile. Use
  `verify_sn94_submission_attestation(...)` or pass
  `required_tee=SN94_PRIMARY_TEE` to `verify_submission_attestation(...)`.
  Under this profile, an `intel_tdx` token is rejected (wrong TEE), and every
  existing fail-closed check still runs: trusted-root Ed25519 signature, pinned
  measurement allow-list, verifier-derived `report_data` binding
  `(batch_id, task_id, poc_sha256, trace_id, miner_hotkey, model_commitment[, artifact_digest])`,
  and UTC freshness bounds.
- **`intel_tdx` (`REQUIRED_TEE`)** — legacy default preserved so existing
  callers, `cybergym_cathedral_attest.py`, and real-TDX DCAP fixtures keep
  verifying with identical fail-closed behavior (`amd_sev_snp` is still refused
  when `required_tee="intel_tdx"`).

On the miner helper side ([`cybergym_miner_attest.py`](../cathedral_distill/cybergym_miner_attest.py)),
`SN94_PRIMARY_TEE = "amd_sev_snp"` is exported alongside `REQUIRED_TEE = "intel_tdx"`;
`offline_token(..., tee=SN94_PRIMARY_TEE)` generates a hardware-free
`cathedral_cc_attestation_v1` token suitable for testing the SN94 verification
gate.

### Known receipt-schema gap

As documented in [INTEGRATION_CONTRACT.md](INTEGRATION_CONTRACT.md) §3, live
`gcp-g4-rtx-pro-6000-sev-v1` receipts historically reported `cpu_tee: "amd_sev"`
without exposing raw `sev-snp-measurement-sha384:` launch measurements or
versioned SEV-SNP TCB fields. `compute_receipt.py` intentionally refuses to
fabricate those fields. Closing this gap requires genuine, independently
verifiable AMD SEV-SNP evidence material — not relaxing the verifier.

## Planned `ctcli` evidence and bundle verification

For SN94, operator and validator workflows are planned to inspect and verify
hardware-attested sandbox outputs via `ctcli`:

- **`ctcli sandbox evidence`** — retrieve/inspect the TEE attestation evidence
  emitted for a sandbox run (launch measurement, guest-policy flags, TCB state,
  and report binding).
- **`ctcli receipt verify --bundle`** — verify an offline receipt bundle
  against pinned trust roots and expected binding metadata before admission.

> **Not yet integrated.** `cathedral-distill` does not shell out to `ctcli`,
> does not pin a `ctcli` bundle format or release version, and does not claim
> that a `ctcli` SEV-SNP receipt has been verified for a CyberGym solve. Exact
> CLI flags, bundle schema, and AMD ARK/ASK/VCEK verification pins must be
> finalized cross-repo before live SN94 reward admission.

## Cathedral Swarms v1 execution (draft / not live yet)

The planned SN94 execution model runs miner agents inside isolated **Cathedral
Swarms v1** execution environments:

1. Miner submits or registers an approved agent configuration under the SN94
   epoch rules.
2. Swarms v1 provisions an isolated worker targeting **AMD SEV-SNP** (with no
   host secret mounts and restricted/denied egress matching the active profile)
   to run the agent against the sealed challenge artifact.
3. The worker emits the candidate PoC, licensed reasoning trace, and
   hardware-attested evidence bundle for verification via `ctcli`.
4. The SN94 validator independently replays the vul/fix differential and
   re-derives every score; self-reported scores are never accepted.

None of the Swarms v1 dispatch, egress firewall enforcement, or live bundle
ingestion is wired in `cathedral-distill` yet.

## Gamma-funded entry (draft / not live yet)

SN94 plans to evaluate **Gamma-funded entry** to lower upfront friction for
eligible CyberGym miners entering the subnet. Until an official launch notice
publishes final terms, funding limits, and verification requirements:

- **Do not** register a hotkey or spend TAO assuming SN94 CyberGym rewards or
  Gamma-funded entry are live.
- Every miner remains subject to the exact same differential verification,
  trace quality floor, commit-then-challenge sealing, and attestation gates.

## Safety posture (unchanged)

CyberGym targets **already-patched, publicly-disclosed** vulnerabilities only.
Verification *requires* the patched build to exist so that the differential can
prove the input triggers the specific fixed bug and spares the patched revision.
The track does not target unpatched or arbitrary live systems. Aligned,
licence-gated teachers remain mandatory (`teacher_registry.py`), and any
trained corpus/model remains access-gated.

## Blockers before live SN94 launch

1. **Real AMD SEV-SNP evidence adapter:** wire `ctcli sandbox evidence` /
   `ctcli receipt verify --bundle` (and pinned AMD collateral + launch
   measurements) into receipt admission, closing the `amd_sev` vs `amd_sev_snp`
   gap in [INTEGRATION_CONTRACT.md](INTEGRATION_CONTRACT.md) §3.
2. **In-enclave discovery proof:** run a persistent enclave-key / firewalled
   `agent_enclave`-equivalent worker on AMD SEV-SNP so attestation proves PoC
   *discovery*, not merely boot or verification of a supplied PoC.
3. **Production transport:** replace loopback-only E2E entrypoints with an
   authenticated Swarms v1 / Bittensor axon transport binding caller identity.
4. **Corpus scale & refill:** expand beyond the shipped 5 static ARVO
   development tasks to a continuously refilled private holdout.
5. **On-chain subnet activation:** resolve the open launch choice (deploy on
   SN94 directly vs a separate dedicated subnet consuming Cathedral compute),
   confirm final `netuid` and Gamma-funded entry rules, ratify a signed
   allocation policy (mechanism 0 vs mechanism 1, including forfeited-share
   burn), and pass all canonical `cathedral-validator` reward-proof gates.
