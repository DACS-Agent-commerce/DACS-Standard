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


KEYS = {name: seeded(name)
        for name in ("buyer", "seller", "third", "orchestrator", "wallet", "stray")}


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

CLAIMS = {name: f"key:{public_hex(name)}"
          for name in ("buyer", "seller", "third", "orchestrator")}
CLAIMS["wallet"] = "cci-xm:evm:8453:0x00000000000000000000000000000000000000a1"
SELLER_WALLET = "cci-xm:evm:8453:0x00000000000000000000000000000000000000b2"
UNLINKED = "cci-xm:evm:8453:0x00000000000000000000000000000000000000c3"
MISLINKED = "cci-xm:evm:8453:0x00000000000000000000000000000000000000d4"
PENDING = "cci-xm:evm:8453:0x00000000000000000000000000000000000000e5"
REVOKED = "cci-xm:evm:8453:0x00000000000000000000000000000000000000f6"
INDEXED = "cci-xm:evm:8453:0x0000000000000000000000000000000000000107"
UNREADABLE = "cci-xm:evm:8453:0x0000000000000000000000000000000000000118"
LEI = "lei:5493001KJTIIGC8Y1R12"
DID = "did:example:profile-declaration-fixture"
AGENT_DID = f"did:demos:agent:{public_hex('seller')}"
QUALIFIED_SELLER = CLAIMS["seller"] + "?a=2&a-b=1"
HOST = "domain:profile-declaration.example"


def linkage(key: str, *, read: str = "substrate", state: str = "finalized",
            revoked: bool = False) -> dict:
    return {"key": public_hex(key), "read": read, "state": state, "revoked": revoked}


FIXTURE = {
    "scope": "Synthetic parties, keys, pins and clock readings. No value names a live deployment.",
    "pinNote": (
        "The tag, the tag object and the commit are test values. They name no release, and "
        "PROFILE.md does not make them admissible for live operation. An accepted vector shows "
        "only that both sides state the same pin."
    ),
    "parties": {
        name: {"claim": claim, "release": RELEASE, "moduleVersions": MODULES,
               "alsoImplements": [OLD_PIN]}
        for name, claim in (*CLAIMS.items(), ("qualified-seller", QUALIFIED_SELLER))
    },
    "linkages": {
        CLAIMS["wallet"]: linkage("wallet"),
        SELLER_WALLET: linkage("seller"),
        MISLINKED: linkage("stray"),
        PENDING: linkage("wallet", state="included"),
        REVOKED: linkage("wallet", revoked=True),
        INDEXED: linkage("wallet", read="index"),
        UNREADABLE: linkage("wallet", read="unavailable"),
        LEI: linkage("wallet"),
        DID: linkage("wallet"),
        AGENT_DID: linkage("seller"),
        HOST: linkage("wallet"),
    },
    "linkagesNote": (
        "What the verifier reads for each claim. `read` is where the answer comes from: the "
        "substrate, an index alone, or nowhere (`unavailable`). The lei, did and domain "
        "entries are keys that an implementation could find somewhere; CPA-6 gives them no "
        "meaning, so a verifier that uses them accepts what it must refuse."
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
          job: str = JOB, now: int = NOW, expected: list[str] | None = None, **extra) -> dict:
    return {"at": at, "op": "issue", "jobId": job, "participant": participant,
            "expected": [participant] if expected is None else expected,
            "nonce": nonce(nonce_label), "now": now, "expiresAt": now + 60000, **extra,
            "want": want}


def receive(at: str, participant: str, document: dict | str, want: dict = ACCEPT, *,
            job: str = JOB, now: int = NOW) -> dict:
    return {"at": at, "op": "receive", "jobId": job, "participant": participant,
            "now": now, "received": document if isinstance(document, str) else text(document),
            "want": want}


def act(at: str, others: list[str], want: dict = ACCEPT, *, job: str = JOB) -> dict:
    return {"at": at, "op": "act", "jobId": job, "others": others, "want": want}


def answer(at: str, challenge: dict, want: dict, *, job: str | None = JOB,
           verifier: str = CLAIMS["buyer"]) -> dict:
    return {"at": at, "op": "answer", "jobId": job, "verifier": verifier,
            "challenge": challenge, "want": want}


def orchestrator_record(participant: str = CLAIMS["seller"], **extra) -> dict:
    return {"at": "buyer", "op": "orchestrator-record", "jobId": JOB,
            "participant": participant, **extra, "want": ACCEPT}


def declared(document: dict) -> dict:
    """An answer that succeeds, with the unsigned declaration that it states."""
    return {"verdict": "accept", "declaration": {
        name: value for name, value in document.items() if name != "signature"}}


def challenge_to_seller(**changes) -> dict:
    return {"jobId": JOB, "participant": CLAIMS["seller"], "verifier": CLAIMS["buyer"],
            "sessionNonce": nonce("seller"), **changes}


def vector(name: str, note: str, steps: list[dict]) -> dict:
    return {"name": name, "expected": steps[-1]["want"]["verdict"], "note": note,
            "steps": steps}


BUYER, SELLER = CLAIMS["buyer"], CLAIMS["seller"]
THIRD, WALLET = CLAIMS["third"], CLAIMS["wallet"]
ORCHESTRATOR = CLAIMS["orchestrator"]
TO_SELLER = issue("buyer", SELLER, "seller")
WRONG_PIN = receive("buyer", SELLER, by_seller(**OLD_PIN), refuse("CPA-7", "release-equal"))
BY_THIRD = declaration(THIRD, BUYER, "third", signer_key="third")
# No rule defines `onBehalfOf`: it stands for whatever the challenge says about the
# party that the orchestrator represents.
FROM_ORCHESTRATOR = challenge_to_seller(verifier=ORCHESTRATOR, onBehalfOf=BUYER)
# The seller runs an auction and has admitted the buyer as its first bidder.
FIRST_BIDDER = [
    issue("seller", BUYER, "buyer"),
    receive("seller", BUYER, declaration(BUYER, SELLER, "buyer", signer_key="buyer")),
]
TO_LATER_BIDDER = issue("seller", THIRD, "third", expected=[BUYER, THIRD])


def seller_case(name: str, note: str, document: dict | str, want: dict, **extra) -> dict:
    """The buyer challenges the seller once and receives one message."""
    return vector(name, note, [TO_SELLER, receive("buyer", SELLER, document, want, **extra)])


def claim_case(name: str, note: str, claim: str, key: str, want: dict) -> dict:
    """The buyer challenges a party that presents ``claim`` and signs with ``key``."""
    return vector(name, note, [
        issue("buyer", claim, "claim"),
        receive("buyer", claim, declaration(claim, BUYER, "claim", signer_key=key), want),
    ])


def misspelled_version(name: str, core: str) -> dict:
    """A signed version in a spelling that CPA-5 excludes, then the right one."""
    return vector(name, f"The signed CORE version is {core}. CPA-5 refuses the spelling before "
                  "the comparison, so it is not another pin. The session is not refused, and a "
                  "new challenge may follow.", [
                      TO_SELLER,
                      receive("buyer", SELLER,
                              by_seller(moduleVersions={**MODULES, "core": core}),
                              refuse("CPA-5", "spelling")),
                      issue("buyer", SELLER, "second"),
                      receive("buyer", SELLER, by_seller("second")),
                  ])


def accepting() -> list[dict]:
    return [
        vector("both-directions-admitted",
               "Buyer and seller each issue a challenge for the same jobId, check the other's "
               "declaration against their own pin, and write their own record.", [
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
        vector("key-claim-with-parameters",
               "Parameters do not change which key a key claim names. The challenge and the "
               "declaration carry the CF-2 form of the claim that the seller presents, with the "
               "parameters sorted by key.", [
                   issue("buyer", SELLER + "?a-b=1&a=2", "seller"),
                   answer("qualified-seller", challenge_to_seller(participant=QUALIFIED_SELLER),
                          declared(by_seller(participant=QUALIFIED_SELLER))),
                   receive("buyer", SELLER, by_seller(participant=QUALIFIED_SELLER)),
                   act("buyer", [SELLER]),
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
                   issue("buyer", SELLER, "second", now=EXPIRES + 1),
                   receive("buyer", SELLER, by_seller("second"), now=EXPIRES + 2),
               ]),
        vector("new-challenge-after-an-unanswered-one",
               "Nobody answered the first challenge. After its expiry it is no longer open.", [
                   TO_SELLER, issue("buyer", SELLER, "second", now=EXPIRES + 1),
                   receive("buyer", SELLER, by_seller("second"), now=EXPIRES + 2),
               ]),
        vector("unparsed-bytes-leave-the-challenge-open",
               "Bytes that fail CF-5 are no attempt. The right declaration still finds its "
               "challenge.", [
                   TO_SELLER,
                   receive("buyer", SELLER, text(by_seller()) + "{}", refuse("CPA-4", "raw-json")),
                   receive("buyer", SELLER, by_seller()),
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
        misspelled_version("module-version-with-a-leading-zero", "0.03"),
        misspelled_version("module-version-with-three-parts", "0.3.0"),
        vector("late-other-pin-does-not-refuse-the-session",
               "The clock is checked before the pin. A late declaration fails CPA-4, so its "
               "other pin has no effect and a new challenge may follow.", [
                   TO_SELLER,
                   receive("buyer", SELLER, by_seller(**OLD_PIN), refuse("CPA-4", "not-late"),
                           now=EXPIRES + 1),
                   issue("buyer", SELLER, "second", now=EXPIRES + 1),
                   receive("buyer", SELLER, by_seller("second"), now=EXPIRES + 2),
               ]),
        vector("new-session-after-a-refused-one",
               "Another pin refuses one jobId. A new session with a new jobId is not affected.", [
                   TO_SELLER, WRONG_PIN,
                   issue("buyer", SELLER, "session-b", job=OTHER_JOB),
                   receive("buyer", SELLER, by_seller("session-b", jobId=OTHER_JOB),
                           job=OTHER_JOB),
                   act("buyer", [SELLER], job=OTHER_JOB),
               ]),
        vector("unreadable-linkage-allows-a-new-challenge",
               "The verifier cannot read the SR-1 linkage. It writes no record, and the session "
               "is not refused.", [
                   issue("buyer", UNREADABLE, "claim"),
                   receive("buyer", UNREADABLE,
                           declaration(UNREADABLE, BUYER, "claim", signer_key="wallet"),
                           refuse("CPA-6", "linkage-readable")),
                   act("buyer", [UNREADABLE], refuse("CPA-10", "record-exists")),
                   issue("buyer", UNREADABLE, "second"),
               ]),
        vector("orchestrator-record-stays-valid",
               "Rule 3 already allowed an orchestrator's own record. No declaration is needed.",
               [orchestrator_record(), act("buyer", [SELLER])]),
        vector("declaration-adds-no-second-record",
               "The orchestrator wrote its record while the challenge was open. The declaration "
               "adds none, so the first record stays the only one and stays usable.", [
                   TO_SELLER, orchestrator_record(),
                   receive("buyer", SELLER, by_seller(), refuse("CPA-8", "record-new")),
                   act("buyer", [SELLER]),
               ]),
        vector("every-other-participant-has-a-record",
               "With three participants the buyer admits each of the other two.", [
                   TO_SELLER, issue("buyer", THIRD, "third"),
                   receive("buyer", SELLER, by_seller()),
                   receive("buyer", THIRD, BY_THIRD),
                   act("buyer", [SELLER, THIRD]),
               ]),
        vector("answer-states-the-own-pin",
               "The challenge offers an older pin. The participant ignores the offer and "
               "states its own pin, with its release tag resolved to the commit.", [
                   answer("seller", challenge_to_seller(offeredPin=OLD_PIN),
                          declared(by_seller())),
               ]),
        vector("answer-on-first-contact",
               "The seller intends a session with this buyer and learns the jobId from the "
               "challenge.",
               [answer("seller", challenge_to_seller(), declared(by_seller()), job=None)]),
        vector("second-answer-in-the-same-session",
               "After first contact the seller knows the jobId. It still answers a second "
               "challenge of the same buyer in that session.", [
                   answer("seller", challenge_to_seller(), declared(by_seller()), job=None),
                   answer("seller", challenge_to_seller(sessionNonce=nonce("second")),
                          declared(by_seller("second")))]),
        vector("orchestrator-challenge-under-its-own-claim",
               "The orchestrator runs the session for the buyer and issues the challenge under "
               "its own claim. The seller's own context names this orchestrator for the "
               "session, so the seller answers it and is admitted.", [
                   issue("orchestrator", SELLER, "seller"),
                   answer("seller", FROM_ORCHESTRATOR,
                          declared(by_seller(verifier=ORCHESTRATOR)), verifier=ORCHESTRATOR),
                   receive("orchestrator", SELLER, by_seller(verifier=ORCHESTRATOR)),
                   act("orchestrator", [SELLER]),
               ]),
        vector("later-participant-added-by-the-own-context",
               "The seller has admitted one bidder. A later bidder's own request adds nobody. "
               "Then the seller's own context adds that bidder, which gets its own challenge "
               "and is admitted. The first bidder's record stays usable.", [
                   *FIRST_BIDDER,
                   issue("seller", THIRD, "third", refuse("CPA-2", "expected-participant"),
                         expected=[BUYER]),
                   TO_LATER_BIDDER,
                   receive("seller", THIRD,
                           declaration(THIRD, SELLER, "third", signer_key="third")),
                   act("seller", [BUYER, THIRD]),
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
        vector("challenge-that-has-already-expired",
               "The recorded expiry is one millisecond before the clock reading.",
               [{**TO_SELLER, "expiresAt": NOW - 1, "want": refuse("CPA-2", "expiry-not-past")}]),
        vector("challenge-with-a-lowercase-jobid", "JID-3 stops a malformed jobId before use.",
               [issue("buyer", SELLER, "seller", refuse("JID-3", "jobid-grammar"),
                      job=JOB.lower())]),
        vector("challenge-asked-for-by-a-stranger",
               "The third party asks for a challenge in the session of buyer and seller. The "
               "buyer's own context does not expect it there.",
               [issue("buyer", THIRD, "third", refuse("CPA-2", "expected-participant"),
                      expected=[SELLER])]),
        vector("second-open-challenge", "The first challenge is neither consumed nor expired.", [
            TO_SELLER,
            issue("buyer", SELLER, "second", refuse("CPA-2", "no-open-challenge"), now=EXPIRES)]),
        vector("second-open-challenge-under-another-parameter",
               "A parameter does not make the seller a second CF-3 participant.", [
                   TO_SELLER, issue("buyer", SELLER + "?jurisdiction=US", "second",
                                    refuse("CPA-2", "no-open-challenge"))]),
        vector("challenge-when-a-record-exists",
               "The seller is admitted. Another declaration could only add a duplicate.", [
                   TO_SELLER, receive("buyer", SELLER, by_seller()),
                   issue("buyer", SELLER, "second", refuse("CPA-2", "no-record"))]),
        vector("answer-to-a-malformed-jobid",
               "On first contact only JID-1 stops the lowercase jobId.",
               [answer("seller", challenge_to_seller(jobId=JOB.lower()),
                       refuse("CPA-3", "jobid-grammar"), job=None)]),
        vector("answer-to-a-short-nonce", "The nonce has 30 of at least 32 characters.",
               [answer("seller", challenge_to_seller(sessionNonce=nonce("seller")[:30]),
                       refuse("CPA-3", "nonce-form"))]),
        vector("answer-to-a-verifier-in-another-spelling",
               "The uppercase scheme names the right verifier, but not in CF-2 form.",
               [answer("seller", challenge_to_seller(verifier="KEY:" + BUYER.removeprefix("key:")),
                       refuse("CPA-3", "claim-form"))]),
        vector("answer-to-a-challenge-for-another-participant",
               "The challenge names the third party; the seller does not answer it.",
               [answer("seller", challenge_to_seller(participant=THIRD),
                       refuse("CPA-3", "own-claim"))]),
        vector("answer-to-a-challenge-with-another-parameter",
               "The challenge adds a parameter to the seller's claim. The CF-3 identity is the "
               "same, but the seller does not present that claim and does not sign it.",
               [answer("seller", challenge_to_seller(participant=SELLER + "?jurisdiction=US"),
                       refuse("CPA-3", "own-claim"))]),
        vector("answer-to-itself", "The challenge names the seller as participant and verifier.",
               [answer("seller", challenge_to_seller(verifier=SELLER),
                       refuse("CPA-2", "different-parties"), verifier=SELLER)]),
        vector("answer-on-first-contact-with-a-known-jobid",
               "The seller already has a session with the third party under this jobId. The "
               "buyer's first challenge brings the same jobId.", [
                   issue("seller", THIRD, "third"),
                   answer("seller", challenge_to_seller(), refuse("CPA-3", "jobid-new"),
                          job=None)]),
        vector("answer-in-a-refused-session",
               "The buyer stated another pin, so the seller refused this jobId. The seller "
               "answers no challenge for it.", [
                   issue("seller", BUYER, "buyer"),
                   receive("seller", BUYER,
                           declaration(BUYER, SELLER, "buyer", signer_key="buyer", **OLD_PIN),
                           refuse("CPA-7", "release-equal")),
                   answer("seller", challenge_to_seller(),
                          refuse("CPA-3", "jobid-not-refused"))]),
        vector("answer-to-a-challenge-for-another-session",
               "The seller intends a session under a different jobId.",
               [answer("seller", challenge_to_seller(jobId=OTHER_JOB),
                       refuse("CPA-3", "intended-session"))]),
        vector("answer-to-a-challenge-of-another-verifier",
               "The seller intends a session with the buyer, but the challenge names the third "
               "party.",
               [answer("seller", challenge_to_seller(verifier=THIRD),
                       refuse("CPA-3", "intended-verifier"))]),
        vector("orchestrator-challenge-when-the-context-names-only-the-buyer",
               "The seller intends a session with the buyer, and its own context names no "
               "orchestrator. The challenge says that the orchestrator represents the buyer, "
               "which is no evidence of it.", [
                   issue("orchestrator", SELLER, "seller"),
                   answer("seller", FROM_ORCHESTRATOR, refuse("CPA-3", "intended-verifier"))]),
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
        seller_case("nonce-in-uppercase", "The issued nonce in uppercase is another string.",
                    by_seller(sessionNonce=nonce("seller").upper()),
                    refuse("CPA-4", "nonce-issued")),
        seller_case("not-an-object", "One JSON value, but not an object.", "[]",
                    refuse("CPA-4", "json-object")),
        seller_case("module-stated-twice",
                    "The raw text repeats a member. A parser that keeps the last one sees the "
                    "correctly signed record.",
                    text(by_seller()).replace('"core":"0.3"', '"core":"0.1","core":"0.3"'),
                    refuse("CPA-4", "raw-json")),
        seller_case("data-after-the-record", "CF-5 admits one JSON value only.",
                    text(by_seller()) + "{}", refuse("CPA-4", "raw-json")),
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
                   receive("buyer", SELLER, BY_THIRD, refuse("CPA-4", "nonce-participant"))]),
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
        seller_case("jobid-in-lowercase", "The right jobId in a spelling that JID-1 excludes.",
                    by_seller(jobId=JOB.lower()), spelling),
        seller_case("unknown-signature-algorithm",
                    "ComponentSignature does not register this algorithm.",
                    by_seller(signature_extra={"algorithm": "rsa"}), spelling),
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
    padded_unreadable = declaration(UNREADABLE, BUYER, "claim", signer_key="wallet")
    padded_unreadable["signature"]["value"] += "=="

    def before_the_read(name: str, note: str, check: str, **envelope) -> dict:
        """The linkage is unreadable, so a verifier that reads it refuses for that instead."""
        return vector(name, note, [
            issue("buyer", UNREADABLE, "claim"),
            receive("buyer", UNREADABLE,
                    declaration(UNREADABLE, BUYER, "claim", signer_key="wallet",
                                signature_extra=envelope), refuse("CPA-6", check))])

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
        vector("padded-signature-value-for-an-unreadable-linkage",
               "The form of the signature value is checked before the SR-1 linkage is read.", [
                   issue("buyer", UNREADABLE, "claim"),
                   receive("buyer", UNREADABLE, padded_unreadable,
                           refuse("CPA-6", "signature-encoding"))]),
        before_the_read("one-byte-signature-value-for-an-unreadable-linkage",
                        "The value has the SIG-6 spelling but decodes to one byte. No Ed25519 "
                        "signature has that length, so the SR-1 linkage is not read.",
                        "signature-length", value="AA"),
        before_the_read("unsupported-signature-algorithm-for-an-unreadable-linkage",
                        "ComponentSignature registers this algorithm, but the buyer verifies "
                        "Ed25519 only, so it does not read the SR-1 linkage. A verifier that "
                        "supports the algorithm reads it and refuses too: the linkage is "
                        "unreadable.",
                        "signature-algorithm", algorithm="ecdsa-secp256k1"),
        claim_case("lei-claim-has-no-control-key",
                   "A registry lookup would show that the identifier exists, not who controls it.",
                   LEI, "wallet", refuse("CPA-6", "control-key")),
        claim_case("did-claim-has-no-control-key",
                   "No step 6 control proof for this claim is available before admission.",
                   DID, "wallet", refuse("CPA-6", "control-key")),
        claim_case("did-demos-agent-claim-has-no-control-key",
                   "The identifier carries the key that signed, but DACS-1 step 6 lists no "
                   "control proof for this claim.",
                   AGENT_DID, "seller", refuse("CPA-6", "control-key")),
        claim_case("domain-claim-has-no-control-key",
                   "The step 6 proof needs a verification result that rule 3 still withholds.",
                   HOST, "wallet", refuse("CPA-6", "control-key")),
        claim_case("key-claim-with-a-longer-key",
                   "The claim names a 33-byte key. The Ed25519 signature of its last 32 bytes "
                   "does not verify under it.",
                   "key:02" + public_hex("seller"), "seller", signature),
        claim_case("cci-xm-linkage-not-finalized", "The linkage is included, but not finalized.",
                   PENDING, "wallet", refuse("CPA-6", "linkage-finalized")),
        claim_case("cci-xm-linkage-revoked", "The key signed after its linkage was revoked.",
                   REVOKED, "wallet", refuse("CPA-6", "linkage-not-revoked")),
        claim_case("cci-xm-linkage-from-an-index-alone", "Only an index shows this linkage.",
                   INDEXED, "wallet", refuse("CPA-6", "linkage-authoritative")),
        claim_case("cci-xm-linkage-not-readable", "SR-1 gives no answer for this claim.",
                   UNREADABLE, "wallet", refuse("CPA-6", "linkage-readable")),
        claim_case("cci-xm-claim-without-a-linkage", "SR-1 binds no key to this claim.",
                   UNLINKED, "wallet", refuse("CPA-6", "control-key")),
        claim_case("cci-xm-claim-linked-to-another-key",
                   "SR-1 binds a different key than the one that signed.",
                   MISLINKED, "wallet", signature),
    ]


def comparison_and_refusal() -> list[dict]:
    """CPA-7 and CPA-9: every declaration is authentic; only the pin differs."""
    release, modules = refuse("CPA-7", "release-equal"), refuse("CPA-7", "modules-equal")
    refused = refuse("CPA-9", "session-not-refused")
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
               "session. It does not switch.", [TO_SELLER, WRONG_PIN]),
        vector("right-pin-under-the-same-challenge",
               "After a wrong pin, the right one arrives under the consumed nonce.", [
                   TO_SELLER, WRONG_PIN,
                   receive("buyer", SELLER, by_seller(), refuse("CPA-4", "nonce-unconsumed"))]),
        vector("new-challenge-after-another-pin",
               "The session is refused, so the buyer issues no further challenge for it.", [
                   TO_SELLER, WRONG_PIN, issue("buyer", SELLER, "second", refused)]),
        vector("other-claim-after-another-pin",
               "The seller asks again under its cci-xm claim. The refusal is for the jobId, not "
               "for the claim that stated the other pin.", [
                   TO_SELLER, WRONG_PIN,
                   issue("buyer", SELLER_WALLET, "second", refused,
                         expected=[SELLER, SELLER_WALLET])]),
        vector("open-challenge-of-another-participant-after-another-pin",
               "The third party's challenge was open when the seller stated another pin. Its own "
               "declaration is right, but the session is refused.", [
                   TO_SELLER, issue("buyer", THIRD, "third"), WRONG_PIN,
                   receive("buyer", THIRD, BY_THIRD, refused)]),
        vector("record-of-another-participant-after-another-pin",
               "The third party was admitted before the seller stated another pin. Its record "
               "admits nothing any more.", [
                   TO_SELLER, issue("buyer", THIRD, "third"),
                   receive("buyer", THIRD, BY_THIRD), WRONG_PIN, act("buyer", [THIRD], refused)]),
        vector("later-participant-with-another-pin",
               "The seller's own context adds a later bidder, which states another pin. The "
               "first bidder was admitted before, but the session is refused for it too.", [
                   *FIRST_BIDDER, TO_LATER_BIDDER,
                   receive("seller", THIRD,
                           declaration(THIRD, SELLER, "third", signer_key="third", **OLD_PIN),
                           release),
                   act("seller", [BUYER], refused)]),
        vector("refused-session-with-no-other-participant-named",
               "The buyer wants to act and names nobody else. The session is refused all the "
               "same.", [TO_SELLER, WRONG_PIN, act("buyer", [], refused)]),
        vector("earlier-orchestrator-record-after-another-pin",
               "The orchestrator had recorded the seller. The seller's own statement of another "
               "pin still refuses the session.", [
                   TO_SELLER, orchestrator_record(), WRONG_PIN, act("buyer", [SELLER], refused)]),
        vector("later-orchestrator-record-after-another-pin",
               "A record of another mechanism does not lift the refusal.", [
                   TO_SELLER, WRONG_PIN, orchestrator_record(), act("buyer", [SELLER], refused)]),
        vector("record-of-an-orchestrator-that-refused-the-session",
               "The buyer relies on its orchestrator. The orchestrator recorded the seller and "
               "then refused the session, because the third party stated another pin.", [
                   orchestrator_record(),
                   {"at": "buyer", "op": "orchestrator-refusal", "jobId": JOB,
                    "participant": THIRD, "want": ACCEPT},
                   act("buyer", [SELLER], refused)]),
        vector("refusal-outlives-the-challenge",
               "The recorded expiry has passed, but the refusal is kept.", [
                   TO_SELLER, WRONG_PIN,
                   issue("buyer", SELLER, "second", refused, now=EXPIRES + 1)]),
        vector("refusal-selects-no-other-path",
               "The refusal selects neither the live nor the archival path.", [
                   TO_SELLER, WRONG_PIN,
                   {"at": "buyer", "op": "next-path", "jobId": JOB, "participant": SELLER,
                    "want": {"verdict": "none"}},
                   act("buyer", [SELLER], refused)]),
    ]


def record_scope() -> list[dict]:
    """CPA-8 and CPA-10: what an admission record covers, and what it does not."""
    admitted = [TO_SELLER, receive("buyer", SELLER, by_seller())]
    absent = refuse("CPA-10", "record-exists")
    older = {"tag": "v0.0-fixture-older", "tagObject": object_name("older-tag"),
             "commit": OLD_PIN["release"]}

    def configure(release: dict, modules: dict) -> dict:
        return {"at": "buyer", "op": "configure", "release": release,
                "moduleVersions": modules, "want": ACCEPT}

    return [
        vector("declaration-is-not-context",
               "The declaration exists, but the buyer has not checked it and has no record.",
               [TO_SELLER, answer("seller", challenge_to_seller(), declared(by_seller())),
                act("buyer", [SELLER], absent)]),
        vector("other-claim-of-the-same-key",
               "The seller was admitted under its key claim and later presents a cci-xm claim "
               "linked to that key.", [*admitted, act("buyer", [SELLER_WALLET], absent)]),
        vector("did-demos-agent-claim-of-the-same-key",
               "The seller was admitted under its key claim and later presents the "
               "did:demos:agent claim that carries the same key.", [
                   *admitted, act("buyer", [AGENT_DID], absent)]),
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
                   *admitted, orchestrator_record(),
                   act("buyer", [SELLER], refuse("CPA-8", "record-unique"))]),
        vector("own-pin-changed-after-admission",
               "The buyer changes its own configured pin. The seller's record names the pin "
               "before the change.", [
                   *admitted, configure(older, OLD_PIN["moduleVersions"]),
                   act("buyer", [SELLER], refuse("CPA-8", "record-pin-current"))]),
        vector("own-pin-changed-and-changed-back",
               "The buyer changes its own configured pin and later changes it back. CPA-8 "
               "compares the record with the pin at the time of the action, so the record "
               "admits nobody in between and admits the seller again afterwards.", [
                   *admitted, configure(older, OLD_PIN["moduleVersions"]),
                   act("buyer", [SELLER], refuse("CPA-8", "record-pin-current")),
                   configure(RELEASE, MODULES), act("buyer", [SELLER])]),
        vector("orchestrator-record-for-another-pin",
               "The orchestrator admitted the seller for a pin that the buyer is not configured "
               "for.", [
                   orchestrator_record(pin=OLD_PIN),
                   act("buyer", [SELLER], refuse("CPA-8", "record-pin-current"))]),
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
