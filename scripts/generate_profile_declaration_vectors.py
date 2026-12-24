#!/usr/bin/env python3
"""Generate the CORE §11.1.2 profile-declaration vectors (CPA-1..CPA-10).

Every expected verdict, refusing rule and refusing check below is written by
hand from the rule text. This script does not run the reference evaluator;
``tests/test_profile_declaration_admission_vectors.py`` compares the two.
Signatures are real Ed25519 signatures from fixed test seeds.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
import jcs  # noqa: E402


ROOT = Path(__file__).resolve().parents[1]
SET = "profile-declaration-admission-v0.3"
OUTPUT = ROOT / "conformance" / "vectors" / "security" / f"{SET}.json"

DOMAIN = "dacs-profile-declaration:v1:"
JOB = "01J00000000000000000000001"
OTHER_JOB = "01J00000000000000000000002"
NOW = 1800000000000
EXPIRES = NOW + 60000


def seeded(label: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(f"dacs-cpa-fixture-key:{label}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


KEYS = {name: seeded(name) for name in ("buyer", "seller", "third", "wallet", "stray")}


def public_hex(name: str) -> str:
    return KEYS[name].public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def object_name(label: str) -> str:
    """A fixed 40-hex value that stands for a Git object name."""
    return hashlib.sha256(f"dacs-cpa-fixture-object:{label}".encode()).hexdigest()[:40]


def nonce(label: str) -> str:
    return hashlib.sha256(f"dacs-cpa-fixture-nonce:{label}".encode()).hexdigest()[:32]


TAG = "v0.0-fixture"
RELEASE = {"tag": TAG, "tagObject": object_name("tag"), "commit": object_name("commit")}
MODULES = {"core": "0.3", "dacs1": "0.8", "dacs2": "0.6",
           "dacs3": "0.6", "dacs4": "0.8", "dacs5": "0.7"}
OLD_PIN = {
    "release": object_name("older-commit"),
    "moduleVersions": {"core": "0.1", "dacs1": "0.3", "dacs2": "0.2",
                       "dacs3": "0.3", "dacs4": "0.3", "dacs5": "0.3"},
}

CLAIMS = {name: f"key:{public_hex(name)}" for name in ("buyer", "seller", "third")}
CLAIMS["wallet"] = "cci-xm:evm:8453:0x00000000000000000000000000000000000000a1"
SELLER_WALLET = "cci-xm:evm:8453:0x00000000000000000000000000000000000000b2"
UNLINKED = "cci-xm:evm:8453:0x00000000000000000000000000000000000000c3"
MISLINKED = "cci-xm:evm:8453:0x00000000000000000000000000000000000000d4"
LEI = "lei:5493001KJTIIGC8Y1R12"
DID = "did:example:profile-declaration-fixture"

FIXTURE = {
    "scope": (
        "Synthetic parties, keys, pins and clock readings. No value names a published "
        "release or a live deployment."
    ),
    "parties": {
        name: {"claim": CLAIMS[name], "release": RELEASE, "moduleVersions": MODULES,
               "alsoImplements": [OLD_PIN]}
        for name in ("buyer", "seller", "third", "wallet")
    },
    "linkages": {
        CLAIMS["wallet"]: public_hex("wallet"),
        SELLER_WALLET: public_hex("seller"),
        MISLINKED: public_hex("stray"),
        LEI: public_hex("wallet"),
        DID: public_hex("wallet"),
    },
    "linkagesNote": (
        "Current SR-1 address-key linkages for the cci-xm entries. The lei and did "
        "entries are keys that an implementation could find somewhere; CPA-6 gives "
        "them no meaning, so a verifier that uses them accepts what it must refuse."
    ),
}


def declaration(participant: str, verifier: str, nonce_label: str, *, signer_key: str,
                domain: str = DOMAIN, signer: str | None = None, tamper: dict | None = None,
                signature_extra: dict | None = None, **changes) -> dict:
    document = {
        "profileDeclarationVersion": "1",
        "jobId": JOB,
        "participant": participant,
        "verifier": verifier,
        "release": RELEASE["commit"],
        "moduleVersions": dict(MODULES),
        "sessionNonce": nonce(nonce_label),
    }
    document.update(changes)
    digest = hashlib.sha256(jcs.canonicalize(document).encode("utf-8")).hexdigest()
    value = base64.urlsafe_b64encode(KEYS[signer_key].sign((domain + digest).encode("utf-8")))
    document["signature"] = {
        "algorithm": "ed25519",
        "signer": participant if signer is None else signer,
        "value": value.decode("ascii").rstrip("="),
        **(signature_extra or {}),
    }
    document.update(tamper or {})
    return document


def by_seller(nonce_label: str = "seller", *, participant: str = CLAIMS["seller"],
              verifier: str = CLAIMS["buyer"], signer_key: str = "seller", **changes) -> dict:
    """The seller's declaration for the buyer; the base of most cases."""
    return declaration(participant, verifier, nonce_label, signer_key=signer_key, **changes)


def text(document: dict) -> str:
    return json.dumps(document, ensure_ascii=False, separators=(",", ":"))


ACCEPT = {"verdict": "accept"}


def refuse(rule: str, check: str) -> dict:
    return {"verdict": "reject", "rule": rule, "check": check}


def issue(at: str, participant: str, nonce_label: str, want: dict = ACCEPT, *,
          job: str = JOB, **extra) -> dict:
    return {"at": at, "op": "issue", "jobId": job, "participant": participant,
            "nonce": nonce(nonce_label), "expiresAt": EXPIRES, **extra, "want": want}


def receive(at: str, participant: str, document: dict | str, want: dict = ACCEPT, *,
            job: str = JOB, now: int = NOW) -> dict:
    return {"at": at, "op": "receive", "jobId": job, "participant": participant,
            "now": now, "received": document if isinstance(document, str) else text(document),
            "want": want}


def act(at: str, others: list[str], want: dict = ACCEPT, *, job: str = JOB) -> dict:
    return {"at": at, "op": "act", "jobId": job, "others": others, "want": want}


def answer(at: str, challenge: dict, want: dict) -> dict:
    return {"at": at, "op": "answer", "jobId": JOB, "verifier": CLAIMS["buyer"],
            "challenge": challenge, "want": want}


def challenge_to_seller(**changes) -> dict:
    return {"jobId": JOB, "participant": CLAIMS["seller"], "verifier": CLAIMS["buyer"],
            "sessionNonce": nonce("seller"), **changes}


def vector(name: str, note: str, steps: list[dict]) -> dict:
    return {"name": name, "expected": steps[-1]["want"]["verdict"], "note": note,
            "steps": steps}


BUYER, SELLER = CLAIMS["buyer"], CLAIMS["seller"]
THIRD, WALLET = CLAIMS["third"], CLAIMS["wallet"]
TO_SELLER = issue("buyer", SELLER, "seller")


def seller_case(name: str, note: str, document: dict | str, want: dict, **extra) -> dict:
    """The buyer challenges the seller once and receives one message."""
    return vector(name, note, [TO_SELLER, receive("buyer", SELLER, document, want, **extra)])


def claim_case(name: str, note: str, claim: str, key: str, want: dict) -> dict:
    """The buyer challenges a party that presents ``claim`` and signs with ``key``."""
    return vector(name, note, [
        issue("buyer", claim, "claim"),
        receive("buyer", claim, declaration(claim, BUYER, "claim", signer_key=key), want),
    ])


def accepting() -> list[dict]:
    return [
        vector("both-directions-admitted",
               "Buyer and seller each issue a challenge, check the other's declaration "
               "against their own pin, and write their own record.", [
                   TO_SELLER, issue("seller", BUYER, "buyer"),
                   receive("buyer", SELLER, by_seller()),
                   receive("seller", BUYER,
                           declaration(BUYER, SELLER, "buyer", signer_key="buyer")),
                   act("buyer", [SELLER]), act("seller", [BUYER]),
               ]),
        vector("cci-xm-claim-admitted-through-its-linkage",
               "The SR-1 linkage binds the key to the exact cci-xm claim. A later "
               "presentation with a parameter has the same CF-3 identity.", [
                   issue("buyer", WALLET, "claim"),
                   receive("buyer", WALLET,
                           declaration(WALLET, BUYER, "claim", signer_key="wallet")),
                   act("buyer", [WALLET + "?jurisdiction=US"]),
               ]),
        seller_case("received-at-the-expiry-instant",
                    "Late means later than the recorded expiry; the exact instant is not late.",
                    by_seller(), ACCEPT, now=EXPIRES),
        vector("another-nonce-consumes-nothing",
               "A declaration with a nonce that was never issued is refused and leaves the "
               "open challenge usable.", [
                   TO_SELLER,
                   receive("buyer", SELLER, by_seller("never-issued"),
                           refuse("CPA-4", "nonce-issued")),
                   receive("buyer", SELLER, by_seller()),
               ]),
        vector("nonce-of-another-session-is-not-consumed",
               "Session B refuses the declaration made for session A, and session A still "
               "accepts it.", [
                   TO_SELLER, issue("buyer", SELLER, "session-b", job=OTHER_JOB),
                   receive("buyer", SELLER, by_seller(), refuse("CPA-4", "nonce-session"),
                           job=OTHER_JOB),
                   receive("buyer", SELLER, by_seller()),
               ]),
        vector("new-attempt-with-a-new-challenge",
               "A late declaration ends its challenge. A new challenge allows a new attempt.", [
                   TO_SELLER,
                   receive("buyer", SELLER, by_seller(), refuse("CPA-4", "not-late"),
                           now=EXPIRES + 1),
                   issue("buyer", SELLER, "second", expiresAt=EXPIRES + 60000),
                   receive("buyer", SELLER, by_seller("second"), now=EXPIRES + 2),
               ]),
        vector("unauthenticated-other-pin-does-not-refuse-the-session",
               "A forged declaration with another pin fails its signature. It is no "
               "observation of the participant's pin, so a new challenge may follow.", [
                   TO_SELLER,
                   receive("buyer", SELLER,
                           by_seller(signer_key="stray", release=OLD_PIN["release"]),
                           refuse("CPA-6", "signature")),
                   issue("buyer", SELLER, "second"),
                   receive("buyer", SELLER, by_seller("second")),
               ]),
        vector("orchestrator-record-stays-valid",
               "Rule 3 already allowed an orchestrator's own record. No declaration is needed.", [
                   {"at": "buyer", "op": "orchestrator-record", "jobId": JOB,
                    "participant": SELLER, "want": ACCEPT},
                   act("buyer", [SELLER]),
               ]),
        vector("every-other-participant-has-a-record",
               "With three participants the buyer admits each of the other two.", [
                   TO_SELLER, issue("buyer", THIRD, "third"),
                   receive("buyer", SELLER, by_seller()),
                   receive("buyer", THIRD,
                           declaration(THIRD, BUYER, "third", signer_key="third")),
                   act("buyer", [SELLER, THIRD]),
               ]),
        vector("answer-states-the-own-pin",
               "The challenge offers an older pin. The participant ignores the offer and "
               "states its own pin, with its release tag resolved to the commit.", [
                   answer("seller", challenge_to_seller(offeredPin=OLD_PIN), {
                       "verdict": "accept",
                       "declaration": {name: value for name, value in by_seller().items()
                                       if name != "signature"},
                   }),
               ]),
    ]


def before_the_check() -> list[dict]:
    """CPA-2 and CPA-3: a challenge that is not issued or not answered."""
    return [
        vector("challenge-to-itself", "Participant and verifier are the same party.",
               [issue("buyer", BUYER, "seller", refuse("CPA-2", "different-parties"))]),
        vector("nonce-issued-twice", "SN-2 requires a distinct nonce for every challenge.", [
            TO_SELLER, issue("buyer", THIRD, "seller", refuse("SN-2", "nonce-new"))]),
        vector("nonce-below-128-bits", "SN-2 requires at least 32 lowercase hexadecimal "
               "characters.",
               [{**TO_SELLER, "nonce": nonce("seller")[:30],
                 "want": refuse("SN-2", "nonce-form")}]),
        vector("challenge-with-a-lowercase-jobid", "JID-3 stops a malformed jobId before use.",
               [issue("buyer", SELLER, "seller", refuse("JID-3", "jobid-grammar"),
                      job=JOB.lower())]),
        vector("answer-to-a-challenge-for-another-participant",
               "The challenge names the third party; the seller does not answer it.",
               [answer("seller", challenge_to_seller(participant=THIRD),
                       refuse("CPA-3", "own-claim"))]),
        vector("answer-to-a-challenge-for-another-session",
               "The seller expects a different jobId.",
               [answer("seller", challenge_to_seller(jobId=OTHER_JOB),
                       refuse("CPA-3", "expected-session"))]),
        vector("answer-to-a-challenge-of-another-verifier",
               "The seller expects the buyer, but the challenge names the third party.",
               [answer("seller", challenge_to_seller(verifier=THIRD),
                       refuse("CPA-3", "expected-verifier"))]),
    ]


def one_attempt() -> list[dict]:
    """CPA-2 and CPA-4: the nonce serves one attempt, session, party and purpose."""
    unsigned = by_seller()
    unsigned.pop("sessionNonce")
    return [
        seller_case("nonce-never-issued", "A nonce that the participant chose itself.",
                    by_seller("never-issued"), refuse("CPA-4", "nonce-issued")),
        seller_case("nonce-missing", "The record has no sessionNonce.",
                    unsigned, refuse("CPA-4", "nonce-issued")),
        vector("declaration-used-twice", "The same bytes again, after they were accepted.", [
            TO_SELLER, receive("buyer", SELLER, by_seller()),
            receive("buyer", SELLER, by_seller(), refuse("CPA-4", "nonce-unconsumed"))]),
        vector("second-attempt-after-a-failed-one",
               "The first attempt fails its signature and consumes the nonce. A correct "
               "declaration under the same challenge is refused.", [
                   TO_SELLER,
                   receive("buyer", SELLER, by_seller(signer_key="stray"),
                           refuse("CPA-6", "signature")),
                   receive("buyer", SELLER, by_seller(), refuse("CPA-4", "nonce-unconsumed"))]),
        vector("nonce-issued-for-a-bundle-presentation",
               "The buyer issued this nonce to the seller for an identity bundle.", [
                   issue("buyer", SELLER, "bundle", purpose="bundle-presentation"),
                   receive("buyer", SELLER, by_seller("bundle"),
                           refuse("CPA-2", "nonce-purpose"))]),
        vector("declaration-nonce-used-for-a-bundle-presentation",
               "The opposite direction: the CPA-2 nonce opens no other admission point.", [
                   TO_SELLER,
                   {"at": "buyer", "op": "present", "jobId": JOB, "participant": SELLER,
                    "nonce": nonce("seller"), "want": refuse("CPA-2", "nonce-purpose")}]),
        vector("declaration-of-another-session",
               "The declaration for session A arrives in session B, where the buyer has a "
               "separate open challenge.", [
                   TO_SELLER, issue("buyer", SELLER, "session-b", job=OTHER_JOB),
                   receive("buyer", SELLER, by_seller(), refuse("CPA-4", "nonce-session"),
                           job=OTHER_JOB)]),
        vector("declaration-of-another-participant",
               "The third party's own valid declaration arrives where the buyer expects the "
               "seller.", [
                   TO_SELLER, issue("buyer", THIRD, "third"),
                   receive("buyer", SELLER,
                           declaration(THIRD, BUYER, "third", signer_key="third"),
                           refuse("CPA-4", "nonce-participant"))]),
        seller_case("one-millisecond-late",
                    "Every other check would pass; only the verifier's clock decides.",
                    by_seller(), refuse("CPA-4", "not-late"), now=EXPIRES + 1),
    ]


def closed_record() -> list[dict]:
    """CPA-5: one spelling, no open member. Every record is correctly signed."""
    closed, spelling = refuse("CPA-5", "closed-members"), refuse("CPA-5", "spelling")
    missing = {name: value for name, value in MODULES.items() if name != "dacs5"}
    return [
        seller_case("unknown-member", "A signed extra member.",
                    by_seller(note="also supports an older profile"), closed),
        seller_case("unknown-signature-member", "An extra member in the signature envelope.",
                    by_seller(signature_extra={"keyId": "1"}), closed),
        seller_case("module-missing", "The tuple lacks DACS-5.",
                    by_seller(moduleVersions=missing), closed),
        seller_case("module-added", "The tuple names a document outside rule 2.",
                    by_seller(moduleVersions={**MODULES, "dacsx": "0.1"}), closed),
        seller_case("module-stated-twice",
                    "The raw text repeats a member. A parser that keeps the last one sees the "
                    "correctly signed record.",
                    text(by_seller()).replace('"core":"0.3"', '"core":"0.1","core":"0.3"'),
                    refuse("CPA-5", "raw-json")),
        seller_case("data-after-the-record", "CF-5 admits one JSON value only.",
                    text(by_seller()) + "{}", refuse("CPA-5", "raw-json")),
        seller_case("other-version-literal", "An unsupported discriminator is not read as 1.",
                    by_seller(profileDeclarationVersion="2"), spelling),
        seller_case("release-is-a-tag-name", "The tag of the same commit is another spelling.",
                    by_seller(release=TAG), spelling),
        seller_case("release-is-abbreviated", "The first 12 characters of the right commit.",
                    by_seller(release=RELEASE["commit"][:12]), spelling),
        seller_case("release-is-uppercase", "The right commit in uppercase.",
                    by_seller(release=RELEASE["commit"].upper()), spelling),
        seller_case("module-version-with-a-prefix", "The right version, written v0.3.",
                    by_seller(moduleVersions={**MODULES, "core": "v0.3"}), spelling),
        seller_case("module-version-as-a-number", "The right version as a JSON number.",
                    by_seller(moduleVersions={**MODULES, "core": 0.3}), spelling),
    ]


def binding_and_signer() -> list[dict]:
    """CPA-6: every record carries the open nonce and is correctly shaped."""
    signature = refuse("CPA-6", "signature")
    padded = by_seller()
    padded["signature"]["value"] += "=="
    return [
        seller_case("jobid-of-another-session", "The right nonce, but another jobId is signed.",
                    by_seller(jobId=OTHER_JOB), refuse("CPA-6", "bound-jobId")),
        seller_case("declared-to-another-verifier",
                    "The seller declared to the third party, which had passed on the buyer's "
                    "nonce as its own challenge.",
                    by_seller(verifier=THIRD), refuse("CPA-6", "bound-verifier")),
        seller_case("nonce-passed-to-another-participant",
                    "The third party signs for itself under the nonce issued to the seller.",
                    declaration(THIRD, BUYER, "seller", signer_key="third"),
                    refuse("CPA-6", "bound-participant")),
        seller_case("own-declaration-sent-back",
                    "The buyer's own declaration, made under the same nonce, returns to it.",
                    declaration(BUYER, SELLER, "seller", signer_key="buyer"),
                    refuse("CPA-6", "bound-participant")),
        seller_case("participant-in-another-spelling",
                    "The same CF-3 identity with an uppercase scheme is not the CF-2 form.",
                    by_seller(participant="KEY:" + SELLER.removeprefix("key:")),
                    refuse("CPA-6", "bound-participant")),
        seller_case("signer-names-another-claim",
                    "The seller's key made the signature, but the envelope names the third party.",
                    by_seller(signer=THIRD), refuse("CPA-6", "signer-is-participant")),
        seller_case("signed-with-another-key", "The envelope names the seller; its key did not sign.",
                    by_seller(signer_key="stray"), signature),
        seller_case("changed-after-signing",
                    "The seller signed an older pin. The release and tuple were replaced on the "
                    "way with the values that the buyer expects.",
                    by_seller(**OLD_PIN, tamper={"release": RELEASE["commit"],
                                                 "moduleVersions": MODULES}), signature),
        seller_case("signed-under-another-domain",
                    "The same digest, signed as a DACS-5 participation admission.",
                    by_seller(domain="dacs-participation-admission:v1:"), signature),
        seller_case("padded-signature-value", "SIG-6 admits only unpadded Base64URL.",
                    padded, refuse("CPA-6", "signature-encoding")),
        claim_case("lei-claim-has-no-control-key",
                   "A registry lookup would show that the identifier exists, not who controls it.",
                   LEI, "wallet", refuse("CPA-6", "control-key")),
        claim_case("did-claim-has-no-control-key",
                   "No step 6 control proof for this claim is available before admission.",
                   DID, "wallet", refuse("CPA-6", "control-key")),
        claim_case("cci-xm-claim-without-a-linkage", "SR-1 binds no key to this claim.",
                   UNLINKED, "wallet", refuse("CPA-6", "control-key")),
        claim_case("cci-xm-claim-linked-to-another-key",
                   "SR-1 binds a different key than the one that signed.",
                   MISLINKED, "wallet", signature),
    ]


def comparison_and_refusal() -> list[dict]:
    """CPA-7 and CPA-9: every declaration is authentic; only the pin differs."""
    release, modules = refuse("CPA-7", "release-equal"), refuse("CPA-7", "modules-equal")
    wrong_pin = receive("buyer", SELLER, by_seller(**OLD_PIN), release)
    return [
        seller_case("other-release-commit", "The same tuple at another specification commit.",
                    by_seller(release=OLD_PIN["release"]), release),
        seller_case("other-module-version", "The same commit, but one document version differs.",
                    by_seller(moduleVersions={**MODULES, "dacs4": "0.7"}), modules),
        seller_case("annotated-tag-object",
                    "The object name of the annotated tag instead of the commit it points to.",
                    by_seller(release=RELEASE["tagObject"]), release),
        vector("older-pin-that-the-verifier-also-implements",
               "The buyer implements the declared pin too, but is not configured for it in this "
               "session. It does not switch.", [TO_SELLER, wrong_pin]),
        vector("right-pin-under-the-same-challenge",
               "After a wrong pin, the right one arrives under the consumed nonce.", [
                   TO_SELLER, wrong_pin,
                   receive("buyer", SELLER, by_seller(), refuse("CPA-4", "nonce-unconsumed"))]),
        vector("right-pin-under-a-second-open-challenge",
               "Two challenges were open. The wrong pin under one refuses the session, so the "
               "other admits nothing.", [
                   TO_SELLER, issue("buyer", SELLER, "second"), wrong_pin,
                   receive("buyer", SELLER, by_seller("second"),
                           refuse("CPA-9", "session-not-refused"))]),
        vector("new-challenge-after-another-pin",
               "The session is refused, so the buyer issues no further challenge for it.", [
                   TO_SELLER, wrong_pin,
                   issue("buyer", SELLER, "second", refuse("CPA-9", "session-not-refused"))]),
        vector("refusal-selects-no-other-path",
               "The refusal selects neither the live nor the archival path.", [
                   TO_SELLER, wrong_pin,
                   {"at": "buyer", "op": "next-path", "jobId": JOB, "participant": SELLER,
                    "want": {"verdict": "none"}},
                   act("buyer", [SELLER], refuse("CPA-10", "record-exists"))]),
    ]


def record_scope() -> list[dict]:
    """CPA-8 and CPA-10: what an admission record does not cover."""
    admitted = [TO_SELLER, receive("buyer", SELLER, by_seller())]
    absent = refuse("CPA-10", "record-exists")
    return [
        vector("declaration-is-not-context",
               "The declaration exists, but the buyer has not checked it and has no record.",
               [TO_SELLER, answer("seller", challenge_to_seller(), {
                   "verdict": "accept",
                   "declaration": {name: value for name, value in by_seller().items()
                                   if name != "signature"}}),
                act("buyer", [SELLER], absent)]),
        vector("other-claim-of-the-same-key",
               "The seller was admitted under its key claim and later presents a cci-xm claim "
               "linked to that key.", [*admitted, act("buyer", [SELLER_WALLET], absent)]),
        vector("party-that-passed-the-declaration-on",
               "The third party delivered the seller's declaration. The record names the seller "
               "only.", [*admitted, act("buyer", [THIRD], absent)]),
        vector("reverse-direction-without-a-record",
               "The buyer admitted the seller. The seller did not check the buyer.", [
                   *admitted, act("seller", [BUYER], absent)]),
        vector("one-of-two-others-without-a-record",
               "The buyer admitted the seller, but not the third participant.", [
                   *admitted, act("buyer", [SELLER, THIRD], absent)]),
        vector("record-of-another-session", "The record is for one jobId only.", [
            *admitted, act("buyer", [SELLER], absent, job=OTHER_JOB)]),
        vector("two-records-for-one-participant",
               "A record of the orchestrator and one from the declaration are duplicates under "
               "rule 3.", [
                   *admitted,
                   {"at": "buyer", "op": "orchestrator-record", "jobId": JOB,
                    "participant": SELLER, "want": ACCEPT},
                   act("buyer", [SELLER], refuse("CPA-8", "record-unique"))]),
    ]


def canonical_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def document() -> dict:
    vectors = [
        *accepting(), *before_the_check(), *one_attempt(), *closed_record(),
        *binding_and_signer(), *comparison_and_refusal(), *record_scope(),
    ]
    return {
        "set": SET,
        "tier": "candidate",
        "spec": "CORE §11.1.2 CPA-1..CPA-10; §B.8 SN-1..SN-4; §B.7",
        "decisionModel": (
            "Each vector is a sequence of steps. A step runs at the party named in `at`, "
            "which keeps its own ledger, pin and records. `expected` is the verdict of the "
            "last step. `accept`: the step succeeds; `reject`: it is refused. The rule text "
            "has one refusal outcome, so `want.rule` and `want.check` only name the first "
            "check that refuses."
        ),
        "fixture": FIXTURE,
        "count": len(vectors),
        "hash": hashlib.sha256(canonical_bytes(vectors)).hexdigest(),
        "vectors": vectors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify the committed file (default)")
    mode.add_argument("--write", action="store_true", help="write the file")
    args = parser.parse_args()
    rendered = json.dumps(document(), indent=2, ensure_ascii=False) + "\n"
    if args.write:
        OUTPUT.write_text(rendered, encoding="utf-8")
        print(f"wrote {OUTPUT.relative_to(ROOT)}")
        return 0
    if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != rendered:
        print("profile-declaration vectors are stale; regenerate with --write")
        return 1
    print("profile-declaration vectors are deterministic")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
