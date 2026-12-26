#!/usr/bin/env python3
"""Generate the vectors for the negotiate-fixed-price and negotiate-rfq outputs.

DACS-3 §8.6 CA-4 says what these two phases return for the signed agreement:

    agreementHash  always on success; sha256 of the agreement's canonical form
                   without ``signatures`` (§8.6 step 2), lowercase hex
    agreementRef   optional; names one separate anchor that the orchestrator has
                   verified as Anchored; its contentHash equals agreementHash

CA-1 requires both commitment success and a verified finalized receipt for payment.
Every expected result below is written down from these rules, not computed. The
reference reader that evaluates the set is in
``tests/test_negotiation_output_vectors.py``. The agreements are signed with the
public test keys of ``run_lifecycle_walkthrough.py``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from run_lifecycle_walkthrough import (  # noqa: E402
    CLAIMS,
    artifact_hash,
    canonical_json,
    signed_multi,
)

SET = "negotiation-output-v0.6"
SPEC = "DACS-3 §8.4.1 / §8.4.2 outputs; §8.6 CA-1 / CA-4"
OUTPUT = ROOT / "conformance" / "vectors" / "security" / f"{SET}.json"

KIND = "PayeeBoundAgreementDocument"
FIXED = "negotiate-fixed-price"
RFQ = "negotiate-rfq"
RAIL_ID = "evm-erc20:8453:USDC"
GENERATED_AT = 1781280003000
# CORE §11.1.2 condition 5. No release exists yet, so the pin is the test value
# that the other sets of this candidate use.
PROFILE = {
    "releasePin": "0000000000000000000000000000000000000001",
    "moduleVersions": {
        "core": "0.3",
        "dacs1": "0.8",
        "dacs2": "0.6",
        "dacs3": "0.6",
        "dacs4": "0.8",
        "dacs5": "0.7",
    },
}


def label_hash(label: str) -> str:
    return hashlib.sha256(f"negotiation-output fixture: {label}".encode()).hexdigest()


def agreement(pattern: str, job_id: str) -> dict:
    """A complete two-party agreement; hashes of artifacts outside the set are labels."""
    return signed_multi(KIND, {
        "payeeBoundAgreementVersion": "1",
        "jobId": job_id,
        "listingRef": {
            "listingId": f"negotiation-output-{pattern}",
            "version": 1,
            "contentHash": label_hash(f"{pattern} listing"),
        },
        "parties": [
            {
                "role": role,
                "bundleHash": label_hash(f"{role} bundle"),
                "primaryClaim": CLAIMS[role],
                "vetRecordRef": {
                    "anchor": {"kind": "storage-program", "locator": f"stor-vet-{role}"},
                    "contentHash": label_hash(f"{role} vet record"),
                },
            }
            for role in ("buyer", "seller")
        ],
        "terms": {
            "deliverable": {
                "deliverableType": "storage-program",
                "hash": label_hash("deliverable"),
            },
            "price": {"amount": "5", "currency": "USDC"},
            "rail": {"railId": RAIL_ID, "railVersion": 1},
            "deadline": GENERATED_AT + 3_600_000,
            "payoutBindings": [
                {
                    "railId": RAIL_ID,
                    "phaseIndex": 3,
                    "payeeAddress": "0x0000000000000000000000000000000000000261",
                }
            ],
        },
        "derivedFromPattern": pattern,
        "generatedAt": GENERATED_AT,
    }, ["buyer", "seller"])


AGREEMENTS = {
    FIXED: agreement("fixed-price", "01KTY8ZJ00CW7KSECW3FS6PQPK"),
    RFQ: agreement("rfq", "01KTY8ZJ00CW7KSECW3FS6PQPM"),
}
HASHES = {phase: artifact_hash(KIND, value) for phase, value in AGREEMENTS.items()}


def held_anchor(phase: str, state: str = "included", content_hash: str | None = None) -> dict:
    """A separate anchor the orchestrator holds; by default it stores the agreement."""
    return {
        "anchor": {"kind": "storage-program", "locator": f"stor-{phase}-agreement"},
        "receipt": receipt(state, content_hash or HASHES[phase]),
    }


def receipt(state: str, content_hash: str) -> dict:
    return {
        "state": state,
        "observationDisposition": "established",
        "authenticatedEvidence": True,
        "blockRef": state in {"included", "finalized"},
        "bindingsMatch": True,
        "contentHash": content_hash,
    }


def agreement_ref(phase: str) -> dict:
    return {"anchor": held_anchor(phase)["anchor"], "contentHash": HASHES[phase]}


def output(phase: str, *, with_ref: bool) -> dict:
    delta: dict = {"agreementHash": HASHES[phase]}
    if with_ref:
        delta["agreementRef"] = agreement_ref(phase)
    if phase == RFQ:
        delta["turnCount"] = 3
    return {"ok": True, "contextDelta": {phase: delta}}


def vector(name, expected, phase, note, *, anchors, out, rejection=None, **extra) -> dict:
    item = {
        "name": name,
        "expected": expected,
        "phase": phase,
        "separateAnchors": anchors,
        "output": out,
        **extra,
        "note": note,
    }
    if rejection:
        item["want"] = {"rejection": rejection}
    return item


def changed(phase: str, *, with_ref: bool, **fields) -> dict:
    """A valid output with single members of the phase's delta replaced or removed."""
    out = output(phase, with_ref=with_ref)
    delta = out["contextDelta"][phase]
    for key, value in fields.items():
        if value is None:
            del delta[key]
        else:
            delta[key] = value
    return out


def document() -> dict:
    digest = HASHES[FIXED]
    without_anchor = {"contentHash": digest}
    other_content = {**agreement_ref(FIXED), "contentHash": HASHES[RFQ]}
    failed = {"ok": False, "reason": "signature timeout", "errorClass": "counterparty"}
    commitment = label_hash("commitment record")
    vectors = [
        vector(
            "fixed-price-hash-only", "accept", FIXED,
            "No separate anchor: agreementHash alone refers to the agreement.",
            anchors=[], out=output(FIXED, with_ref=False),
        ),
        vector(
            "fixed-price-with-separate-anchor", "accept", FIXED,
            "The orchestrator holds an included anchor of the artifact and returns it.",
            anchors=[held_anchor(FIXED)], out=output(FIXED, with_ref=True),
        ),
        vector(
            "rfq-hash-only", "accept", RFQ,
            "The same rule for negotiate-rfq, without a separate anchor.",
            anchors=[], out=output(RFQ, with_ref=False),
        ),
        vector(
            "rfq-with-separate-anchor", "accept", RFQ,
            "The same rule for negotiate-rfq, with a separate anchor.",
            anchors=[held_anchor(RFQ)], out=output(RFQ, with_ref=True),
        ),
        vector(
            "agreement-hash-missing", "reject", FIXED,
            "A valid agreementRef does not replace agreementHash.",
            anchors=[held_anchor(FIXED)], out=changed(FIXED, with_ref=True, agreementHash=None),
            rejection="agreement-hash-missing",
        ),
        vector(
            "agreement-hash-of-other-bytes", "reject", FIXED,
            "This invalid hash covers the artifact with its signatures; §8.6 step 2 omits them.",
            anchors=[],
            out=changed(FIXED, with_ref=False, agreementHash=hashlib.sha256(
                canonical_json(AGREEMENTS[FIXED])).hexdigest()),
            rejection="agreement-hash-mismatch",
        ),
        vector(
            "rfq-agreement-hash-of-another-agreement", "reject", RFQ,
            "The same rule for negotiate-rfq: a well-formed hash of a different agreement.",
            anchors=[], out=changed(RFQ, with_ref=False, agreementHash=digest),
            rejection="agreement-hash-mismatch",
        ),
        vector(
            "agreement-hash-prefixed", "reject", FIXED,
            "The right digest with a sha256: prefix is not the lowercase-hex form.",
            anchors=[], out=changed(FIXED, with_ref=False, agreementHash=f"sha256:{digest}"),
            rejection="agreement-hash-form",
        ),
        vector(
            "agreement-hash-uppercase", "reject", FIXED,
            "The right digest in upper case is not the lowercase-hex form.",
            anchors=[], out=changed(FIXED, with_ref=False, agreementHash=digest.upper()),
            rejection="agreement-hash-form",
        ),
        vector(
            "agreement-ref-without-anchor", "reject", FIXED,
            "DACS-2 §7.5: anchor is a required member, so a bare hash is no AttestationRef.",
            anchors=[held_anchor(FIXED)], out=changed(FIXED, with_ref=True, agreementRef=without_anchor),
            rejection="agreement-ref-malformed",
        ),
        vector(
            "agreement-ref-other-content-hash", "reject", FIXED,
            "The locator is the held anchor, but contentHash is that of another agreement.",
            anchors=[held_anchor(FIXED)], out=changed(FIXED, with_ref=True, agreementRef=other_content),
            rejection="agreement-ref-content-hash-mismatch",
        ),
        vector(
            "agreement-ref-without-held-anchor", "reject", FIXED,
            "A well-formed reference with the right hash, but no such anchor exists.",
            anchors=[], out=output(FIXED, with_ref=True),
            rejection="agreement-ref-not-anchored",
        ),
        vector(
            "agreement-ref-anchor-only-accepted", "reject", FIXED,
            "The anchor stores the agreement, but accepted is weaker than Anchored (CORE §B.2).",
            anchors=[held_anchor(FIXED, state="accepted")], out=output(FIXED, with_ref=True),
            rejection="agreement-ref-not-anchored",
        ),
        vector(
            "agreement-ref-anchor-holds-ciphertext", "reject", FIXED,
            "The reference carries agreementHash, but the named anchor stores an encrypted copy.",
            anchors=[held_anchor(FIXED, content_hash=label_hash("encrypted agreement"))],
            out=output(FIXED, with_ref=True), rejection="agreement-ref-anchor-content-mismatch",
        ),
        vector(
            "separate-anchor-not-returned", "accept", RFQ,
            "The orchestrator holds a separate anchor and may leave agreementRef out.",
            anchors=[held_anchor(RFQ)], out=output(RFQ, with_ref=False),
        ),
        vector(
            "failed-phase-with-agreement-ref", "reject", RFQ,
            "§8.4.2: a failed phase returns a bare PhaseHandlerResult.",
            anchors=[held_anchor(RFQ)], out={**output(RFQ, with_ref=True), **failed},
            rejection="failed-phase-with-context-delta",
        ),
        vector(
            "failed-fixed-price-phase-with-agreement-hash", "reject", FIXED,
            "§8.4.1: a failed phase returns a bare PhaseHandlerResult.",
            anchors=[], out={**output(FIXED, with_ref=False), **failed},
            rejection="failed-phase-with-context-delta",
        ),
        vector(
            "agreement-ref-without-commitment-opens-no-payment", "reject", FIXED,
            "The output is valid and carries agreementRef; no commitment receipt exists (CA-1).",
            anchors=[held_anchor(FIXED)], out=output(FIXED, with_ref=True),
            payment={"commitmentOk": True, "commitmentReceipt": None},
            rejection="commitment-not-finalized",
        ),
        vector(
            "agreement-ref-with-nonfinal-commitment-opens-no-payment", "reject", RFQ,
            "The output is valid and carries agreementRef; the commitment is only included (CA-1).",
            anchors=[held_anchor(RFQ)], out=output(RFQ, with_ref=True),
            payment={"commitmentOk": True, "commitmentReceipt": receipt("included", commitment)},
            rejection="commitment-not-finalized",
        ),
        vector(
            "hash-only-with-finalized-commitment-opens-payment", "accept", FIXED,
            "Commitment succeeds with a finalized receipt. CA-1 passes without agreementRef.",
            anchors=[], out=output(FIXED, with_ref=False),
            payment={"commitmentOk": True, "commitmentReceipt": receipt("finalized", commitment)},
        ),
        vector(
            "failed-commitment-with-finalized-receipt-opens-no-payment", "reject", FIXED,
            "Negotiation succeeds and the receipt is final, but the commitment handler returns "
            "ok: false (CA-1).",
            anchors=[], out=output(FIXED, with_ref=False),
            payment={"commitmentOk": False, "commitmentReceipt": receipt("finalized", commitment)},
            rejection="commitment-failed",
        ),
    ]
    return {
        "set": SET,
        "spec": SPEC,
        "tier": "candidate",
        "profile": PROFILE,
        "description": (
            "What negotiate-fixed-price and negotiate-rfq return for the signed agreement: "
            "agreementHash on success, agreementRef optionally for one separate anchor of it."
        ),
        "decisionModel": (
            "agreements holds the signed agreement of each phase and agreementHashes its §8.6 "
            "step 2 hash. separateAnchors is the orchestrator's own anchor state, not part of the "
            "output; receipt.contentHash is the hash of the content stored there. accept means the "
            "output passes CA-4 and, where payment is present, CA-1 permits payment. "
            "payment.commitmentOk is the commitment handler's ok result. CA-1 requires true "
            "and a verified finalized payment.commitmentReceipt. "
            "want.rejection is a descriptive label, not a wire code. "
            "Listing conformance of the agreements (§8.5.2) is outside this set."
        ),
        "count": len(vectors),
        "hash": hashlib.sha256(canonical_json(vectors)).hexdigest(),
        "agreements": AGREEMENTS,
        "agreementHashes": HASHES,
        "vectors": vectors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="write the committed file")
    mode.add_argument("--check", action="store_true", help="verify the committed file")
    args = parser.parse_args()
    rendered = json.dumps(document(), indent=2, ensure_ascii=False) + "\n"
    if args.write:
        OUTPUT.write_text(rendered, encoding="utf-8")
        print("wrote:", OUTPUT.relative_to(ROOT))
        return 0
    if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != rendered:
        print("stale generated corpus:", OUTPUT.relative_to(ROOT), file=sys.stderr)
        return 1
    print("ok:", OUTPUT.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
