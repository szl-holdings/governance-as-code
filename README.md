**Governance as code: the estate's policy rules enforced as executable, testable code — not prose commitments.**

Demo: https://a-11-oy.com · Verify from a fresh clone: `git clone https://github.com/szl-holdings/governance-as-code && cd governance-as-code && python -m pip install -e '.[test]' && python -m pytest -q`

# governance-as-code

**Control before action. Evidence after.** The SZL Holdings governance estate as
executable code: receipt schema, gates, ledgers, and the 12-step demo that is the
acceptance test for the whole doctrine.

Give away the format. Sell the control plane. This repo is the format.

<!-- szl:header v1 -->
<!-- Native identity: szl-brand@4309f6fce89179331b0b3ed8c99494e76c5be256; Orbit v2 icon. -->
<p>
  <a href="https://github.com/szl-holdings">
    <img src="https://raw.githubusercontent.com/szl-holdings/szl-brand/4309f6fce89179331b0b3ed8c99494e76c5be256/kit/logos/orbit-v2/suite/szl-icon-32.svg" alt="SZL Holdings — Orbit v2" width="32" height="32" />
  </a>
</p>

[Product](https://a-11-oy.com) · [Proof](https://a11oy.net) · [GitHub organization](https://github.com/szl-holdings)
<!-- /szl:header -->

## Scope and data boundary

The repository implements governance receipts, gates, ledgers, audits, and demos. The excerpt does not state whether it is non-clinical or whether PHI or patient data are accepted; that scope is UNKNOWN. The estate audit is READ_ONLY over the 45-Space snapshot collected 2026-08-30 and does not re-read the Hub. Offline verification replays DSSE signatures and the receipt hash chain without network access.

## What enforces what

| Layer | File | Law |
|---|---|---|
| Receipt schema | `schemas/governed_action_v1.schema.json` | `is_service_account=false` is structural for human principals (Art.12(3)(d)); `ntp_synced` is `const: true` |
| Crypto | `tools/receipt_lib.py` | Ed25519 over DSSE PAE; hash chain; missing evidence => INCOMPLETE, never PASS |
| Credo map | `tools/credo_governor.py` | C1 advise never authorizes; C2 hard DENY is unliftable; C3 escalate needs a human; C4 missing evidence never ALLOW; C5 Λ floor miss is advisory |
| Vocabulary | `tools/lexicon_gate.py` | Banned phrases fail CI with the correction attached |
| Release | `tools/release_gate.py` | Claims without evidence block release; commercial UNKNOWNs block a raise |
| Estate | `tools/spaces_audit.py` | READ_ONLY audit of the 45-Space snapshot in `data/hf_space_inventory.json` (collected 2026-08-30; it does not re-read the Hub); signs a receipt for its own run |
| Demo | `demo/demo_harness.py` | 12 steps: sign, deny, tamper, evidence-cut, outage, replay, spoof, Article 12 report |
| Credo loop | `demo/credo_loop.py` | allow → advise → block → later allow stays DENY; receipts signed |
| Offline verification | `examples/verify_demo_bundle.py` | Replays DSSE signatures and the receipt hash chain without network access |
| Browser verifier | `demo_site/verify.js` | The same verdict laws as `verify_receipt`, in WebCrypto; parity with the Python verdicts is tested |

## Start here

The [five-minute quickstart](QUICKSTART.md) goes from a fresh clone to a verified
offline receipt chain, including Windows, macOS, and Linux commands and the exact
shape of a passing result.

Offline receipt verification applies the checked-in GovernedAction/v1 schema
before returning `PASS`. Results report `signature_valid`, `schema_valid`, and
computed `evidence_completeness` separately. Evidence `present` must be a boolean;
only `true` counts as present. A valid signed receipt with missing evidence remains
`INCOMPLETE` and can retain a valid chain link. Schema-invalid receipts return
`FAIL`, including malformed nested objects and timestamps that violate
`ntp_synced: true`. Hash links and signatures do not prove evidence accuracy or
scientific truth.

The local flight recorder initializes an empty file while holding its append
lock. Reopening or interleaved creation preserves already committed bytes;
`LOCAL_ACK` still requires local `fsync` and does not establish remote durability.

Credo admission treats evidence as complete only when `evidence_complete` is
the boolean `True`. Strings, numbers, containers, and `None` cannot
authorize execution; a prior hard denial remains denied.

Credo coexistence (not a clone): [docs/CREDO_CONTROL_PLANE.md](docs/CREDO_CONTROL_PLANE.md).
Lean discrete witness (Conjecture 1 untouched): [lutar-lean CredoVerdictWitness](https://github.com/szl-holdings/lutar-lean/blob/main/Showcase/Frontier/CredoVerdictWitness.lean).

## Run it

## What this is NOT

- Hash links and signatures do not prove evidence accuracy or scientific truth.
- A valid signed receipt with missing evidence remains INCOMPLETE rather than PASS; only boolean true counts as evidence present.
- Schema-invalid receipts return FAIL, including malformed nested objects and timestamps that violate ntp_synced: true.
- LOCAL_ACK requires local fsync and does not establish remote durability.
- Credo admission requires evidence_complete to be boolean True; other value types cannot authorize execution, and a prior hard denial remains denied.

```bash
python3 -m pip install -r requirements.txt   # pinned runtime dependencies
python3 demo/demo_harness.py      # the 12-step demo, as a test
python3 tests/test_credo_governor.py
python3 demo/credo_loop.py        # Credo outcomes → SZL receipts; deny survives later allow
python3 examples/verify_demo_bundle.py receipts/demo_bundle.json
python3 tools/lexicon_gate.py     # vocabulary gate
python3 tools/spaces_audit.py     # snapshot audit + self-receipt
python3 tools/release_gate.py     # release gate; also lists claims that are not current
python3 tools/release_gate.py --raise   # raise gate (will report UNKNOWNs)
python3 -m pip install pytest && python3 -m pytest -q   # every test in tests/
```

Gates failing on first run is correct. The exit codes are the checklist.

The demo's flight recorder locks with POSIX `fcntl.flock`, so step 8 needs
Linux or macOS (on Windows, use WSL); the offline verifier does not use it.
Each demo and audit run signs with a fresh ephemeral key and rewrites tracked
snapshots (`receipts/chain.jsonl`, `receipts/demo_bundle.json`,
`receipts/flight_recorder.bin`, `receipts/spaces_audit_receipt.json`);
`git restore receipts/` puts the committed versions back. `demo/credo_loop.py`
writes the git-ignored `receipts/credo_loop.json`.

### Browser verifier

`demo_site/` is a static page that re-verifies the demo bundle in the browser
with WebCrypto Ed25519; no server decides anything. Serve it with
`python3 -m http.server --directory demo_site 8000` and open
<http://localhost:8000/>. `demo_site/verify.js` applies the same verdict laws as
`receipt_lib.verify_receipt` (schema structure, `predicateType`, subject-digest
binding, actor law, attested time, boolean evidence presence), and
`tests/test_browser_verifier_parity.py` runs it under Node and requires the
Python verdict for every generated receipt. Where the two knowingly differ
(non-integer numbers in extra fields, stray base64 characters, a trailing
newline before a schema `$`), the page is the stricter side.

## The positioning sentence

IAM says what an identity may access. a11oy proves what an AI agent was
authorized to do, what it actually did, and whether the required evidence exists.

Keep Credo as the program-of-record if you already have it. Use a11oy as the
admission + receipt plane: a third party can verify the envelope after Credo,
SZL, or the model vendor is gone.

Codex auto-review decides. a11oy proves. The decision does not survive the
vendor, the outage, or the auditor; the receipt does.

## Scope exclusions (v1)

No MCP servers. No agent framework. No UI beyond the demo. No multi-tenant SaaS.
No billing. No AQL. No live Claude Code / Credo harness install in this repo.
The Zero-Bandaid Law applies to generated code too: no
`pass`, no `NotImplementedError`, no mock-for-now.

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

This is the deliberate expression of "give away the format": the GovernedAction/v1
schema, gates, and demo in this repository are Apache-2.0 so anyone can implement
and verify the format. The SZL control plane and any repository carrying
`LicenseRef-SZL-Proprietary` are **not** covered by this grant.

**Verification boundary.** A receipt in this format proves integrity, origin, and
that a declared policy executed. It does not prove model accuracy, safety,
fairness, effectiveness, or uptime. Λ = Conjecture 1 (advisory) — never
"proven trust."

Estate on Hugging Face: models, datasets and Spaces are published under the [SZLHOLDINGS](https://huggingface.co/SZLHOLDINGS) org.
