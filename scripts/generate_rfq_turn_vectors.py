#!/usr/bin/env python3
"""Generate deterministic DACS-3 §8.4.2 RFQ-5..RFQ-15 vectors.

Every expected result below is written by hand from the rule text; this file
does not import the reference that evaluates it (``rfq_turn_reference.py``).
Keys and message signing come from the canonical channel-message corpus.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from generate_channel_message_vectors import (  # noqa: E402
    ALICE,
    ALICE_REF,
    BOB,
    BOB_REF,
    CURRENT_DOMAIN,
    NOW,
    OUTSIDER,
    b64url,
    canonical_bytes,
    digest,
    public_hex,
    sign_current,
)


OUTPUT = (
    ROOT / "conformance" / "vectors" / "security" / "rfq-turn-bodies-v0.6.json"
)
AGREEMENT_DOMAIN = b"dacs-agreement:v1:"
PAYEE_DOMAIN = b"dacs-payee-bound-agreement:v1:"
# Synthetic pin of the test profile, as in the legacy-agreement admission set.
PROFILE = {
    "releasePin": "0000000000000000000000000000000000000001",
    "moduleVersions": {
        "core": "0.3", "dacs1": "0.8", "dacs2": "0.6",
        "dacs3": "0.6", "dacs4": "0.8", "dacs5": "0.7",
    },
}
CHANNEL_ID = "channel-349"
KEYS = {"buyer": (ALICE, ALICE_REF), "seller": (BOB, BOB_REF)}
V = {"rfqBodyVersion": "1"}


def member(role: str) -> dict:
    key, claim = KEYS[role]
    return {
        "role": role,
        "primaryClaim": claim,
        "algorithm": "ed25519",
        "publicKey": public_hex(key),
        "bundleHash": hashlib.sha256(f"rfq-{role}-bundle".encode()).hexdigest(),
        "vetRecordRef": {
            "anchor": {"kind": "storage-program", "locator": f"stor-rfq-{role}-vet"},
            "contentHash": hashlib.sha256(f"rfq-{role}-vet".encode()).hexdigest(),
        },
    }


def session(kind: str, job_id: str, pricing: dict) -> dict:
    return {
        "jobId": job_id,
        "channelId": CHANNEL_ID,
        "listingRef": {
            "listingId": f"rfq-{kind}",
            "version": 1,
            "contentHash": hashlib.sha256(f"rfq-{kind}-listing".encode()).hexdigest(),
        },
        "commitmentPhase": "commit-agreement",
        "pricing": pricing,
        "maxTurns": 6,
        "rfqInitiator": "buyer",
        "members": [member("buyer"), member("seller")],
    }


# Band of 9.99 with 10 % on each side: 8.991 and 10.989, half-up to two
# digits: 8.99 and 10.99. The rounded lower bound is below the exact one.
SESSIONS = {
    "negotiable": session("negotiable", "01KTY8ZJ00CW7KSECW3FS6PQ0A", {
        "kind": "negotiable",
        "bandCenter": {"amount": "9.99", "currency": "USDC"},
        "minPct": 10,
        "maxPct": 10,
    }),
    "metered": session("metered", "01KTY8ZJ00CW7KSECW3FS6PQ0B", {
        "kind": "metered",
        "unitPrice": {"amount": "0.25", "currency": "USDC"},
        "unit": "1k-tokens",
        "minTotal": {"amount": "5", "currency": "USDC"},
    }),
}
SESSIONS["per-call"] = session("per-call", "01KTY8ZJ00CW7KSECW3FS6PQ0C", {
    **SESSIONS["negotiable"]["pricing"],
    "bandCenter": {"amount": "9.99", "currency": "USDC", "unit": "per-call"},
})
SESSIONS["two-turns"] = {**SESSIONS["negotiable"], "maxTurns": 2}
SESSIONS["seller-opens"] = {**SESSIONS["negotiable"], "rfqInitiator": "seller"}
SESSIONS["payee-bound"] = {
    **SESSIONS["negotiable"], "commitmentPhase": "commit-payee-bound-agreement",
}


def price(amount: object, currency: str = "USDC", **extra: object) -> dict:
    return {**V, "price": {"amount": amount, "currency": currency}, **extra}


def metered(amount: str, quantity: str, unit: str = "1k-tokens") -> dict:
    return price(amount, meteredQuantity={"quantity": quantity, "unit": unit})


def accept(sequence: object) -> dict:
    return {**V, "acceptedSequence": sequence}


def reason(value: str) -> dict:
    return {**V, "reason": value}


def turn(sequence: int, role: str, kind: str, body: object, *,
         replies_to: int | None = None, key: object = None) -> dict:
    own_key, claim = KEYS[role]
    unsigned = {
        "canonicalChannelMessageVersion": "1",
        "channelId": CHANNEL_ID,
        "sequence": sequence,
        "sender": claim,
        "sentAt": NOW + sequence,
        "type": kind,
        "body": copy.deepcopy(body),
    }
    if replies_to is not None:
        unsigned["refs"] = {"repliesTo": replies_to}
    return sign_current(unsigned, key=key or own_key, signer=claim)


def message_hash(message: dict) -> str:
    return digest({k: v for k, v in message.items() if k != "signature"}).hex()


TERMS = {"effect": "gives-terms", "rule": "RFQ-5"}
ACCEPTS = {"effect": "accepts", "rule": "RFQ-9"}
ENDS = {"effect": "ends", "rule": "RFQ-11"}
TOO_MANY = {"effect": "ends", "rule": "RFQ-8", "detail": "max-turns"}


def none(rule: str, detail: str) -> dict:
    return {"effect": "none", "rule": rule, "detail": detail}


def negotiation(name: str, note: str, messages: list, turns: list, *,
                counted: int, kind: str = "negotiable", accepted: int | None = None,
                accepted_by: int | None = None, ended: tuple | None = None,
                closed_after: int | None = None) -> dict:
    """``accepted`` / ``accepted_by`` are list positions of the turn and its accept."""

    final: dict = {"state": "open", "turnCount": counted}
    if ended:
        final["state"] = "ended"
        final["endedBy"] = dict(zip(("type", "reason"), ended))
    elif accepted is not None:
        final["state"] = "terms-fixed"
        body = messages[accepted]["body"]
        final["acceptedTerms"] = {k: v for k, v in body.items() if k != "rfqBodyVersion"}
        final["acceptMessageHash"] = message_hash(messages[accepted_by])
    value = {
        "name": name,
        "surface": "negotiation",
        "expected": (
            "reject" if any(t["effect"] == "none" or t == TOO_MANY for t in turns) else "accept"
        ),
        "note": note,
        "session": kind,
        "messages": messages,
        "want": {"turns": copy.deepcopy(turns), "final": copy.deepcopy(final)},
    }
    if closed_after is not None:
        value["agreementClosedAfter"] = closed_after
    return value


def refused(name: str, note: str, body: dict, rule: str, detail: str,
            kind: str = "negotiable") -> dict:
    """One authenticated offer that gives no terms but counts as a turn."""

    return negotiation(
        name, note, [turn(1, "buyer", "offer", body)], [none(rule, detail)],
        counted=1, kind=kind,
    )


def negotiation_vectors() -> list[dict]:
    offer = turn(1, "buyer", "offer", price("8.99"))
    counter = turn(2, "seller", "counter", price("10.99"), replies_to=1)
    agreed = [offer, counter, turn(3, "buyer", "accept", accept(2), replies_to=2)]
    agreed_turns = [TERMS, TERMS, ACCEPTS]
    done = {"accepted": 1, "accepted_by": 2, "counted": 2}
    metered_offer = turn(1, "buyer", "offer", metered("25", "100"))
    qualified = metered("25", "100")
    qualified["price"]["unit"] = "per-call"
    unit = price("9.5")
    unit["price"]["unit"] = 1
    per_call = price("9.99")
    per_call["price"]["unit"] = "per-call"
    per_job = price("9.99")
    per_job["price"]["unit"] = "per-job"
    nested = price("9.5")
    nested["price"]["discount"] = "1"

    values = [
        negotiation(
            "negotiable-both-band-ends-then-accept",
            "8.99 and 10.99 are the inclusive rounded band ends; the accept names the counter",
            agreed, agreed_turns, **done),
        negotiation(
            "negotiable-units-match", "both prices are per call",
            [turn(1, "buyer", "offer", per_call)], [TERMS], counted=1, kind="per-call"),
        negotiation(
            "negotiable-units-absent", "neither price has a unit",
            [turn(1, "buyer", "offer", price("9.99"))], [TERMS], counted=1),
        refused("negotiable-units-differ", "per job is not per call",
                per_job, "RFQ-7", "negotiable-unit-mismatch", "per-call"),
        refused("negotiable-unit-missing", "only the band center has a unit",
                price("9.99"), "RFQ-7", "negotiable-unit-mismatch", "per-call"),
        refused("negotiable-unit-added", "only the offer has a unit",
                per_call, "RFQ-7", "negotiable-unit-mismatch"),
        negotiation(
            "metered-exact-totals-then-accept",
            "100 units give 25; 10 units give 2.5, so minTotal 5 applies",
            [metered_offer, turn(2, "seller", "counter", metered("5", "10"), replies_to=1),
             turn(3, "buyer", "accept", accept(2), replies_to=2)],
            agreed_turns, kind="metered", **done),
        negotiation(
            "metered-reject-keeps-reason", "a metered reject carries a reason without a quantity",
            [metered_offer, turn(2, "seller", "reject", reason("quantity"), replies_to=1)],
            [TERMS, ENDS],
            counted=1, ended=("reject", "quantity"), kind="metered"),
        negotiation(
            "valid-reject-ends", "a reject with a listed reason ends the negotiation",
            [offer, turn(2, "seller", "reject", reason("price"), replies_to=1)], [TERMS, ENDS],
            counted=1, ended=("reject", "price")),
        negotiation(
            "valid-abort-ends", "an abort with a listed reason ends the negotiation",
            [offer, turn(2, "buyer", "abort", reason("withdrawn"))], [TERMS, ENDS],
            counted=1, ended=("abort", "withdrawn")),
        negotiation(
            "unauthenticated-offer-is-no-turn",
            "a signature under another key fails the envelope check: the sequence stays free and no turn is counted",
            [turn(1, "buyer", "offer", price("9.5"), key=OUTSIDER),
             turn(1, "buyer", "offer", price("9.5"))],
            [none("RFQ-5", "envelope"), TERMS], counted=1),

        refused("body-without-version", "rfqBodyVersion is required",
                {"price": {"amount": "9.5", "currency": "USDC"}}, "RFQ-6", "missing-member"),
        refused("body-with-other-version", "only rfqBodyVersion \"1\" is defined",
                {**price("9.5"), "rfqBodyVersion": "2"}, "RFQ-6", "unsupported-version"),
        refused("body-with-unknown-member", "an unknown term makes the body invalid",
                price("9.5", deliveryDays=3), "RFQ-6", "unknown-member"),
        refused("price-with-unknown-member", "the price is closed too", nested,
                "RFQ-6", "unknown-member"),
        refused("price-amount-as-number", "PriceTerm.amount is a string", price(9.5),
                "RFQ-6", "wrong-type"),
        refused("price-unit-as-number", "PriceTerm.unit is a string", unit,
                "RFQ-6", "wrong-type"),
        refused("price-amount-not-canonical", "9.50 is not the CD-1 form of 9.5", price("9.50"),
                "RFQ-6", "amount-not-positive-cd1"),
        refused("negative-difference-as-price", "a price cannot be a negative difference",
                price("-0.5"), "RFQ-6", "amount-not-positive-cd1"),
        refused("percentage-member-instead-of-price", "a percentage has no place in the body",
                {**V, "changePct": "5"}, "RFQ-6", "missing-member"),
        refused("metered-quantity-missing", "a metered Listing needs meteredQuantity",
                price("25"), "RFQ-6", "metered-quantity-presence", "metered"),
        refused("metered-quantity-superfluous", "a negotiable Listing has no meteredQuantity",
                metered("9.5", "38"), "RFQ-6", "metered-quantity-presence"),
        refused("metered-quantity-not-canonical", "MTR-4 forbids a leading zero",
                metered("25", "0100"), "RFQ-6", "quantity-not-canonical", "metered"),

        refused("price-just-below-band", "8.989 is below the rounded lower bound 8.99",
                price("8.989"), "RFQ-7", "outside-band"),
        refused("price-just-above-band", "10.991 is above the rounded upper bound 10.99",
                price("10.991"), "RFQ-7", "outside-band"),
        refused("positive-difference-as-price", "0.5 is read as the complete price",
                price("0.5"), "RFQ-7", "outside-band"),
        refused("percentage-as-currency", "the currency must be the Listing's",
                price("10", "%"), "RFQ-7", "currency-mismatch"),
        refused("metered-total-with-rate", "only meteredQuantity carries the unit",
                qualified, "RFQ-7", "metered-total-with-unit", "metered"),
        refused("metered-wrong-total", "100 units at 0.25 are 25, not 24.99",
                metered("24.99", "100"), "RFQ-7", "metered-total-mismatch", "metered"),
        refused("metered-unit-price-as-price", "0.25 is the unit price, not the total",
                metered("0.25", "100"), "RFQ-7", "metered-total-mismatch", "metered"),
        refused("metered-other-unit", "the unit must be the Listing's",
                metered("25", "100", "tokens"), "RFQ-7", "metered-unit-mismatch", "metered"),

        negotiation(
            "failed-turn-counts-and-can-be-countered",
            "the failed offer uses sequence 1 and one turn; a valid counter still leads to terms",
            [turn(1, "buyer", "offer", price("1")), counter, agreed[2]],
            [none("RFQ-7", "outside-band"), TERMS, ACCEPTS], **done),

        negotiation(
            "stale-accept-after-counter-by-same-side",
            "the buyer replaced its own offer; the seller cannot accept the old one",
            [offer, turn(2, "buyer", "counter", price("9.5")),
             turn(3, "seller", "accept", accept(1), replies_to=1)],
            [TERMS, TERMS, none("RFQ-9", "not-the-most-recent-turn")], counted=3),
        negotiation(
            "stale-accept-after-own-counter",
            "the seller replaced the buyer's offer with its own counter and cannot go back to it",
            [offer, counter, turn(3, "seller", "accept", accept(1), replies_to=1)],
            [TERMS, TERMS, none("RFQ-9", "not-the-most-recent-turn")], counted=3),
        negotiation(
            "accept-of-own-turn", "nobody accepts their own offer",
            [offer, turn(2, "buyer", "accept", accept(1), replies_to=1)],
            [TERMS, none("RFQ-9", "own-turn")], counted=2),
        negotiation(
            "accept-around-invalid-later-turn",
            "the invalid counter gave no terms, and it replaced the valid offer",
            [offer, turn(2, "buyer", "counter", price("1")),
             turn(3, "seller", "accept", accept(2), replies_to=2),
             turn(4, "seller", "accept", accept(1), replies_to=1)],
            [TERMS, none("RFQ-7", "outside-band"), none("RFQ-9", "turn-gave-no-terms"),
             none("RFQ-9", "not-the-most-recent-turn")], counted=4),
        negotiation(
            "counter-without-replies-to",
            "a counter answering the other member's turn must set refs.repliesTo",
            [offer, turn(2, "seller", "counter", price("10.99"))],
            [TERMS, none("RFQ-2", "replies-to-missing")], counted=2),
        negotiation(
            "counter-with-other-replies-to",
            "refs.repliesTo on a counter must equal the answered turn's sequence",
            [offer, counter, turn(3, "buyer", "counter", price("9.5"), replies_to=1)],
            [TERMS, TERMS, none("RFQ-2", "replies-to-mismatch")], counted=3),
        negotiation(
            "crossed-counter-stale-replies-to",
            "the buyer revised to 10 at 2; the seller's counter answers 1 instead, so it gives no terms and cannot be accepted",
            [turn(1, "buyer", "offer", price("9")),
             turn(2, "buyer", "counter", price("10")),
             turn(3, "seller", "counter", price("10.99"), replies_to=1),
             turn(4, "buyer", "accept", accept(3), replies_to=3)],
            [TERMS, TERMS, none("RFQ-2", "replies-to-mismatch"),
             none("RFQ-9", "turn-gave-no-terms")], counted=4),
        negotiation(
            "crossed-counter-latest-replies-to",
            "the buyer revised to 10 at 2; the seller's counter names 2, gives terms, and the buyer's accept fixes them",
            [turn(1, "buyer", "offer", price("9")),
             turn(2, "buyer", "counter", price("10")),
             turn(3, "seller", "counter", price("10.99"), replies_to=2),
             turn(4, "buyer", "accept", accept(3), replies_to=3)],
            [TERMS, TERMS, TERMS, ACCEPTS], accepted=2, accepted_by=3, counted=3),
        negotiation(
            "accept-with-other-replies-to", "refs.repliesTo must equal acceptedSequence",
            [offer, counter, turn(3, "buyer", "accept", accept(2), replies_to=1)],
            [TERMS, TERMS, none("RFQ-9", "replies-to-mismatch")], counted=3),
        negotiation(
            "accept-with-invalid-body",
            "a copied body, and a sequence written as a string or as true, accept nothing",
            [offer,
             turn(2, "seller", "accept", {"acceptedTerms": price("8.99")}, replies_to=1),
             turn(3, "seller", "accept", accept("1"), replies_to=1),
             turn(4, "seller", "accept", accept(True), replies_to=1)],
            [TERMS, none("RFQ-6", "missing-member"), *[none("RFQ-6", "wrong-type")] * 2],
            counted=4),
        negotiation(
            "later-offer-replaces-the-counter",
            "the most recent offer or counter decides, whichever of the two it is",
            [offer, counter, turn(3, "buyer", "offer", price("9.5")),
             turn(4, "buyer", "accept", accept(2), replies_to=2),
             turn(5, "seller", "accept", accept(3), replies_to=3)],
            [TERMS, TERMS, TERMS, none("RFQ-9", "not-the-most-recent-turn"), ACCEPTS],
            accepted=2, accepted_by=4, counted=4),
        negotiation(
            "metered-quantity-zero", "0 is a canonical quantity; minTotal 5 is the total",
            [turn(1, "buyer", "offer", metered("5", "0"))], [TERMS], counted=1, kind="metered"),

        negotiation(
            "other-member-opens",
            "the buyer opens this negotiation; the seller's first offer gives no terms",
            [turn(1, "seller", "offer", price("9.5")),
             turn(2, "buyer", "accept", accept(1), replies_to=1),
             turn(3, "buyer", "offer", price("9.5")),
             turn(4, "seller", "accept", accept(3), replies_to=3)],
            [none("RFQ-5", "before-the-opening-offer"), none("RFQ-9", "turn-gave-no-terms"),
             TERMS, ACCEPTS], accepted=2, accepted_by=3, counted=3),
        negotiation(
            "counter-before-the-opening-offer", "a counter does not open a negotiation",
            [turn(1, "buyer", "counter", price("9.5"))],
            [none("RFQ-5", "before-the-opening-offer")], counted=1),
        negotiation(
            "seller-opens-when-named", "rfqInitiator names the seller",
            [turn(1, "seller", "offer", price("9.5")),
             turn(2, "buyer", "accept", accept(1), replies_to=1)],
            [TERMS, ACCEPTS], kind="seller-opens", accepted=0, accepted_by=1, counted=1),
        negotiation(
            "invalid-opening-offer-still-opens",
            "the seller's opening offer has no valid body, but the buyer's counter now gives terms",
            [turn(1, "seller", "offer", price("9.5", deliveryDays=3)),
             turn(2, "buyer", "counter", price("8.99"), replies_to=1),
             turn(3, "seller", "accept", accept(2), replies_to=2)],
            [none("RFQ-6", "unknown-member"), TERMS, ACCEPTS], kind="seller-opens", **done),

        negotiation(
            "last-allowed-turn-accepted", "maxTurns is 2; the accept that counts is not a turn",
            agreed, agreed_turns, kind="two-turns", **done),
        negotiation(
            "one-turn-too-many", "maxTurns is 2; a valid third turn ends the negotiation",
            [offer, counter, turn(3, "buyer", "counter", price("9.5"), replies_to=2)],
            [TERMS, TERMS, TOO_MANY], kind="two-turns", counted=3, ended=("maxTurns",)),
        negotiation(
            "accept-that-does-not-count-uses-the-last-turn",
            "maxTurns is 2; the buyer's accept of its own offer was the second turn",
            [offer, turn(2, "buyer", "accept", accept(1), replies_to=1),
             turn(3, "seller", "counter", price("10.99"), replies_to=1)],
            [TERMS, none("RFQ-9", "own-turn"), TOO_MANY],
            kind="two-turns", counted=3, ended=("maxTurns",)),
        negotiation(
            "unused-message-type-is-a-turn",
            "maxTurns is 2; the sealed bid is the second turn and does not replace the offer",
            [offer, turn(2, "buyer", "sealed-envelope-commit", {"bidHash": "00" * 32}),
             turn(3, "seller", "accept", accept(1), replies_to=1)],
            [TERMS, none("RFQ-8", "type-not-used-here"), ACCEPTS],
            kind="two-turns", accepted=0, accepted_by=2, counted=2),

        negotiation(
            "nothing-changes-fixed-terms",
            "after the accept that counts, a second accept, a counter, and a reject change nothing",
            [*agreed, turn(4, "buyer", "accept", accept(2), replies_to=2),
             turn(5, "seller", "counter", price("9.5"), replies_to=3),
             turn(6, "seller", "reject", reason("price"), replies_to=3)],
            [*agreed_turns, *[none("RFQ-10", "terms-fixed")] * 3], **done),
        negotiation(
            "abort-after-accept-ends",
            "this member's channel has not recorded the agreement closure when the abort arrives",
            [*agreed, turn(4, "buyer", "abort", reason("withdrawn"))], [*agreed_turns, ENDS],
            counted=2, ended=("abort", "withdrawn")),
        negotiation(
            "abort-after-agreement-closure-is-late",
            "the same messages, but this member's channel recorded the closure after sequence 3",
            [*agreed, turn(4, "buyer", "abort", reason("withdrawn"))],
            [*agreed_turns, none("RFQ-11", "already-closed")], closed_after=3, **done),
        negotiation(
            "abort-after-closure-with-skipped-sequence-is-late",
            "the closure was recorded after sequence 3, which no message here has; 4 is higher",
            [offer, turn(2, "seller", "accept", accept(1), replies_to=1),
             turn(4, "buyer", "abort", reason("withdrawn"), replies_to=2)],
            [TERMS, ACCEPTS, none("RFQ-11", "already-closed")],
            accepted=0, accepted_by=1, counted=1, closed_after=3),
        negotiation(
            "invalid-abort-still-ends", "an unlisted reason is recorded as unspecified",
            [offer, turn(2, "seller", "abort", reason("my limit was 9.20"), replies_to=1)],
            [TERMS, {**ENDS, "detail": "unlisted-reason"}],
            counted=1, ended=("abort", "unspecified")),
        negotiation(
            "abort-that-is-no-object-still-ends", "the body is a string",
            [offer, turn(2, "seller", "abort", "stop", replies_to=1)],
            [TERMS, {**ENDS, "detail": "wrong-type"}],
            counted=1, ended=("abort", "unspecified")),
        negotiation(
            "invalid-reject-still-ends", "an unknown member does not keep the parties talking",
            [offer, turn(2, "seller", "reject", {**reason("price"), "text": "too low"}, replies_to=1)],
            [TERMS, {**ENDS, "detail": "unknown-member"}],
            counted=1, ended=("reject", "unspecified")),
        negotiation(
            "counter-after-reject-has-no-effect", "the reject ended the negotiation",
            [offer, turn(2, "seller", "reject", reason("quantity"), replies_to=1),
             turn(3, "buyer", "counter", price("9.5"), replies_to=2)],
            [TERMS, ENDS, none("RFQ-11", "already-closed")],
            counted=1, ended=("reject", "quantity")),
        negotiation(
            "accept-that-crossed-a-reject-has-no-effect", "the reject has the lower sequence",
            [offer, counter, turn(3, "seller", "reject", reason("price")),
             turn(4, "buyer", "accept", accept(2), replies_to=2)],
            [TERMS, TERMS, ENDS, none("RFQ-11", "already-closed")],
            counted=2, ended=("reject", "price")),
    ]
    return values


DELIVERABLE = {
    "deliverableType": "external",
    "hash": digest({"kind": "external", "description": "rfq fixture report"}).hex(),
}


def agreed_members(*, generated_at: int = NOW + 1_000, channel: bool = True,
                   **terms: object) -> dict:
    """What this side agreed to beyond the accepted turn and the session."""

    return {
        "terms": {"deliverable": DELIVERABLE, "deadline": NOW + 86_400_000, **terms},
        "generatedAt": generated_at,
        **({"derivedFromChannel": {"subnet": CHANNEL_ID}} if channel else {}),
    }


def unsigned_agreement(source: dict, **updates: object) -> dict:
    """An AgreementDocument for a zero-pay pipeline, so ``terms.rail`` is absent."""

    pinned = SESSIONS[source["session"]]
    accept_message = source["messages"][2]
    accepted = source["messages"][1]["body"]
    value = {
        "agreementVersion": "1",
        "jobId": pinned["jobId"],
        "listingRef": pinned["listingRef"],
        "parties": [
            {name: party[name] for name in ("role", "bundleHash", "primaryClaim", "vetRecordRef")}
            for party in pinned["members"]
        ],
        "terms": {
            "deliverable": DELIVERABLE,
            **{name: accepted[name] for name in accepted if name != "rfqBodyVersion"},
            "deadline": NOW + 86_400_000,
        },
        "derivedFromPattern": "rfq",
        "derivedFromChannel": {
            "subnet": CHANNEL_ID, "lastMessageHash": message_hash(accept_message),
        },
        "generatedAt": NOW + 1_000,
    }
    value.update(updates)
    return copy.deepcopy(value)


def signature(agreement: dict, role: str, *, key: object = None,
              domain: bytes = AGREEMENT_DOMAIN) -> dict:
    own_key, claim = KEYS[role]
    payload = domain + digest(agreement).hex().encode("ascii")
    return {
        "party": claim, "algorithm": "ed25519", "value": b64url((key or own_key).sign(payload)),
    }


def agreement(name: str, note: str, source: dict, proposed: dict, *,
              signatures: list | None = None, returned: dict | None = None,
              rule: str = "RFQ-13", detail: str | None = None,
              agreed: dict | None = None, kind: str | None = None,
              received: tuple | None = None, signed_before: dict | None = None) -> dict:
    """``received`` is (constructing role, the signatures it sent)."""

    refused_before = detail is not None and signatures is None
    value = {
        "name": name,
        "surface": "agreement",
        "expected": "reject" if detail else "accept",
        "note": note,
        "session": kind or source["session"],
        "negotiation": source["name"],
        "agreed": agreed or agreed_members(),
        "proposed": {**proposed, "signatures": received[1] if received else []},
        "want": {
            "maySign": not refused_before,
            "complete": signatures is not None and detail is None,
            "rule": rule,
            **({"detail": detail} if detail else {}),
        },
    }
    if signatures is not None:
        value["returned"] = {**(returned or proposed), "signatures": signatures}
    if received:
        value["receivedFrom"] = received[0]
    if signed_before:
        value["signedBefore"] = digest(signed_before).hex()
    return value


def agreement_vectors(negotiations: list[dict]) -> list[dict]:
    by_name = {vector["name"]: vector for vector in negotiations}
    plain = by_name["negotiable-both-band-ends-then-accept"]
    units = by_name["metered-exact-totals-then-accept"]
    good, good_units = unsigned_agreement(plain), unsigned_agreement(units)
    both = [signature(good, "buyer"), signature(good, "seller")]
    buyer = both[0]

    def with_terms(base: dict, **terms: object) -> dict:
        return {**base, "terms": {**base["terms"], **terms}}

    no_channel = {k: v for k, v in good.items() if k != "derivedFromChannel"}
    later = unsigned_agreement(plain, generatedAt=NOW + 2_000)
    outsider_party = copy.deepcopy(good)
    outsider_party["parties"][1]["primaryClaim"] = f"key:{public_hex(OUTSIDER)}"
    wrong_channel = copy.deepcopy(good)
    wrong_channel["derivedFromChannel"]["lastMessageHash"] = message_hash(plain["messages"][1])
    support, penalty = {"supportDays": 30}, {"penalty": "1000000 USDC"}
    payout = {
        "rail": {"railId": "evm-erc20:1:USDC", "railVersion": 1},
        "payoutBindings": [{
            "railId": "evm-erc20:1:USDC", "phaseIndex": 4, "payeeAddress": "0x" + "11" * 20,
        }],
    }
    payee = with_terms(good, **payout)
    payee["payeeBoundAgreementVersion"] = payee.pop("agreementVersion")

    return [
        agreement("agreement-may-be-signed", "every check of RFQ-13 and RFQ-14 passes", plain, good),
        agreement("agreement-complete", "both signatures verify over the checked bytes",
                  plain, good, signatures=both, rule="RFQ-15"),
        agreement("agreement-metered-complete", "price and quantity equal the accepted turn",
                  units, good_units, rule="RFQ-15",
                  signatures=[signature(good_units, "buyer"), signature(good_units, "seller")]),
        agreement("agreement-without-channel-link", "derivedFromChannel is optional",
                  plain, no_channel, rule="RFQ-15", agreed=agreed_members(channel=False),
                  signatures=[signature(no_channel, "buyer"), signature(no_channel, "seller")]),
        agreement("agreement-other-price", "9.5 is inside the band but was not accepted", plain,
                  with_terms(good, price={"amount": "9.5", "currency": "USDC"}), detail="price"),
        agreement("agreement-price-with-added-unit", "the whole PriceTerm is compared", plain,
                  with_terms(good, price={"amount": "10.99", "currency": "USDC", "unit": "per-call"}),
                  detail="price"),
        agreement("agreement-other-quantity",
                  "12 units also cost minTotal 5, but 10 units were accepted", units,
                  with_terms(good_units, meteredQuantity={"quantity": "12", "unit": "1k-tokens"}),
                  detail="meteredQuantity"),
        agreement("agreement-other-party", "the seller is not the other member", plain,
                  outsider_party, detail="parties"),
        agreement("agreement-other-job", "the jobId is not this session's", plain,
                  {**good, "jobId": SESSIONS["metered"]["jobId"]}, detail="jobId"),
        agreement("agreement-other-listing", "the Listing reference is not this session's", plain,
                  {**good, "listingRef": SESSIONS["metered"]["listingRef"]}, detail="listingRef"),
        agreement("agreement-other-last-message-hash", "this is the hash of the accepted counter",
                  plain, wrong_channel, rule="RFQ-14", detail="lastMessageHash"),
        agreement("agreement-other-subnet", "even an agreed link must name this channel", plain,
                  {**good, "derivedFromChannel": {**good["derivedFromChannel"], "subnet": "other"}},
                  agreed={**agreed_members(), "derivedFromChannel": {"subnet": "other"}},
                  rule="RFQ-14", detail="subnet"),
        agreement("agreement-without-accepted-turn", "the accept was stale and settled nothing",
                  by_name["stale-accept-after-own-counter"], good, detail="no-accepted-turn"),
        agreement("agreement-after-abort", "the abort ended the negotiation",
                  by_name["abort-after-accept-ends"], good, rule="RFQ-11", detail="ended"),
        agreement("agreement-returned-with-other-bytes",
                  "both signatures are valid, but over another generatedAt", plain, good,
                  returned=later, signatures=[signature(later, "buyer"), signature(later, "seller")],
                  rule="RFQ-15", detail="other-unsigned-bytes"),
        agreement("agreement-one-signature", "the co-signature is missing", plain, good,
                  signatures=[buyer], rule="RFQ-15", detail="signature-missing"),
        agreement("agreement-signature-under-other-key", "the seller's signature is by another key",
                  plain, good, signatures=[buyer, signature(good, "seller", key=OUTSIDER)],
                  rule="RFQ-15", detail="signature"),
        agreement("agreement-signature-from-channel-domain",
                  "the seller signed the same hash under the channel-message domain", plain, good,
                  signatures=[buyer, signature(good, "seller", domain=CURRENT_DOMAIN)],
                  rule="RFQ-15", detail="signature"),
        agreement("agreement-duplicate-signature", "the buyer's valid signature occurs twice",
                  plain, good, signatures=[*both, buyer],
                  rule="RFQ-15", detail="signature-duplicate"),
        agreement("agreement-signature-without-value", "the seller's signature has no value",
                  plain, good,
                  signatures=[buyer, {k: v for k, v in both[1].items() if k != "value"}],
                  rule="RFQ-15", detail="signature-malformed"),

        agreement("agreement-received-with-first-signature",
                  "the buyer constructed and signed it; now the seller may sign", plain, good,
                  received=("buyer", [buyer]), rule="RFQ-15", signatures=both),
        agreement("agreement-received-without-first-signature",
                  "the constructing side signs first", plain, good,
                  received=("buyer", []), rule="RFQ-12", detail="first-signature-missing"),
        agreement("agreement-with-agreed-term", "this side agreed to the additional term", plain,
                  with_terms(good, additionalTerms=support),
                  agreed=agreed_members(additionalTerms=support)),
        agreement("agreement-with-added-term", "this side never agreed to a penalty", plain,
                  with_terms(good, additionalTerms=penalty), detail="not-agreed"),
        agreement("agreement-with-other-deadline", "this side agreed to a later deadline", plain,
                  with_terms(good, deadline=NOW + 2_000), detail="not-agreed"),
        agreement("agreement-same-one-again", "this side already signed exactly these bytes",
                  plain, good, signed_before=good),
        agreement("agreement-second-one-for-the-job",
                  "it passes RFQ-13, but this side already signed another one", plain, later,
                  agreed=agreed_members(generated_at=NOW + 2_000), signed_before=good,
                  rule="RFQ-15", detail="signed-another"),
        agreement("agreement-channel-null", "null is not the same as absent", plain,
                  {**good, "derivedFromChannel": None}, rule="RFQ-14",
                  detail="derivedFromChannel"),
        agreement("agreement-channel-without-members", "both members are required", plain,
                  {**good, "derivedFromChannel": {}}, rule="RFQ-14",
                  detail="derivedFromChannel"),
        agreement("agreement-channel-hash-as-number", "lastMessageHash is a string", plain,
                  {**good, "derivedFromChannel": {"subnet": CHANNEL_ID, "lastMessageHash": 3}},
                  rule="RFQ-14", detail="derivedFromChannel"),
        agreement("agreement-without-job-id", "jobId is required", plain,
                  {k: v for k, v in good.items() if k != "jobId"}, detail="missing-member"),
        agreement("agreement-payee-bound-complete",
                  "the payee-bound type, with its own signing domain", plain, payee,
                  kind="payee-bound", agreed=agreed_members(**payout), rule="RFQ-15",
                  signatures=[signature(payee, role, domain=PAYEE_DOMAIN) for role in KEYS]),
        agreement("agreement-type-of-another-phase",
                  "the Listing selects the payee-bound type", plain, good,
                  kind="payee-bound", detail="artifact"),
    ]


def delivery_vectors() -> list[dict]:
    offer = turn(1, "buyer", "offer", price("9"))
    revision = turn(2, "buyer", "counter", price("10"))
    accepts = turn(3, "seller", "accept", accept(1), replies_to=1)
    abort = turn(2, "buyer", "abort", reason("withdrawn"))

    def view(*steps):
        return [{"arrival": n, "settledThrough": through} for n, through in steps]

    ordered = view((1, 1), (2, 2), (3, 3))
    delayed = view((1, 1), (3, 1), (2, 3))
    gap = view((1, 1), (3, 3))
    late = view((1, 1), (3, 3), (2, 3))
    open_three = {"afterArrival": ["open"] * 3, "final": {"state": "open", "turnCount": 3}}
    failed = {"state": "channel-failed"}
    fixed = {
        "state": "terms-fixed", "turnCount": 1,
        "acceptedTerms": {"price": offer["body"]["price"]},
        "acceptMessageHash": message_hash(accepts),
    }
    ended = {"state": "ended", "turnCount": 1, "endedBy": {"type": "abort", "reason": "withdrawn"}}

    def delivery(name, note, buyer, seller, buyer_want, seller_want, *, middle=revision,
                 expected="reject"):
        return {
            "name": name, "surface": "delivery", "expected": expected, "note": note,
            "session": "negotiable",
            "messages": [offer, middle, accepts] if middle else [offer, accepts],
            "views": {"buyer": buyer, "seller": seller},
            "want": {"buyer": buyer_want, "seller": seller_want},
        }

    invalidated = {"afterArrival": ["open", "terms-fixed", "channel-failed"], "final": failed}
    return [
        delivery("revision-before-accept", "the seller sees its own accept before the revision",
                 ordered, delayed, open_three, open_three),
        delivery("revision-before-accept-reversed", "the buyer sees its own revision last",
                 delayed, ordered, open_three, open_three),
        delivery("own-accept-unsettled", "only the buyer has a settled accept across a real gap",
                 gap, view((1, 1), (3, 1)),
                 {"afterArrival": ["open", "terms-fixed"], "final": fixed},
                 {"afterArrival": ["open", "open"], "final": {"state": "open", "turnCount": 1}},
                 middle=None, expected="accept"),
        delivery("authenticated-predecessor", "2 contradicts the order already applied through 3",
                 late, late, invalidated, invalidated),
        delivery("contradictory-views", "the settled views disagree on what followed 1",
                 ordered, gap, {**open_three, "final": failed},
                 {"afterArrival": ["open", "terms-fixed"], "final": failed}),
        delivery("abort-crosses-accept", "the buyer's abort precedes the seller's accept",
                 ordered, delayed,
                 {"afterArrival": ["open", "ended", "ended"], "final": ended},
                 {"afterArrival": ["open", "open", "ended"], "final": ended},
                 middle=abort),
    ]


def exchange_vectors() -> list[dict]:
    verify = ["second", "verify"]
    save = ["second", "save"]
    send = ["second", "send"]
    answer = ["first", "verify"]
    record = ["first", "save"]
    timeout = ["first", "timeout"]
    abort_first = ["first", "abort"]
    abort_second = ["second", "abort"]
    sent = [verify, save, send]
    sent_results = ["verified", "closed", "sent"]

    def exchange(name, note, events, results, first, second="closed", *,
                 agreement="agreement-received-with-first-signature", expected="reject"):
        return {
            "name": name, "surface": "exchange", "expected": expected, "note": note,
            "session": "negotiable", "agreement": agreement, "events": events,
            "want": {"afterEvent": results, "first": first, "second": second},
        }

    return [
        exchange("answer-before-save", "the second signer withholds the answer until durable save",
                 [verify, send, save, send], ["verified", "withheld", "closed", "sent"], "waiting"),
        exchange("repeat-before-timeout", "a repeated proposal and answer leave both checks intact",
                 [*sent, verify, send, answer, answer, record],
                 [*sent_results, "closed", "sent", "verified", "verified", "closed"],
                 "closed", expected="accept"),
        exchange("repeat-after-timeout", "a lost answer and a late retry leave only the second closed",
                 [*sent, timeout, verify, send, answer, record],
                 [*sent_results, "timed-out", "closed", "sent", "timed-out", "timed-out"],
                 "timed-out"),
        exchange("timeout-before-save", "verification alone cannot close before timeout",
                 [*sent, answer, timeout, record],
                 [*sent_results, "verified", "timed-out", "timed-out"], "timed-out"),
        exchange("first-abort-before-closure", "the abort reaches the first signer before storage",
                 [*sent, answer, abort_first, record],
                 [*sent_results, "verified", "aborted", "aborted"], "aborted"),
        exchange("second-abort-before-closure", "the second signer cannot close or send after abort",
                 [verify, abort_second, save, send],
                 ["verified", "aborted", "aborted", "withheld"], "waiting", "aborted"),
        exchange("abort-after-both-closures", "a late abort changes neither local closure",
                 [*sent, answer, record, abort_first, abort_second],
                 [*sent_results, "verified", "closed", "closed", "closed"], "closed"),
        exchange("answer-with-other-bytes", "the first signer cannot close on different bytes",
                 [answer, record, timeout], ["waiting", "waiting", "timed-out"], "timed-out",
                 "waiting", agreement="agreement-returned-with-other-bytes"),
    ]


def render() -> str:
    negotiations = negotiation_vectors()
    vectors = negotiations + agreement_vectors(negotiations) + delivery_vectors()
    vectors += exchange_vectors()
    document = {
        "set": "rfq-turn-bodies-v0.6",
        "spec": "DACS-3 §8.4.2 RFQ-5..RFQ-15",
        "profile": PROFILE,
        "decisionModel": (
            "one outcome per turn and the state at the end; then whether an Agreement may be "
            "signed and is complete; delivery and closure per member; "
            "`detail` is a fixture diagnostic, not a protocol value"
        ),
        "sessions": SESSIONS,
        "count": len(vectors),
        "hash": hashlib.sha256(canonical_bytes(vectors)).hexdigest(),
        "vectors": vectors,
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.check == args.write:
        parser.error("choose --check or --write")
    generated = render()
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != generated:
            print(
                "ERROR: RFQ turn vectors are stale; run "
                "python3 scripts/generate_rfq_turn_vectors.py --write",
                file=sys.stderr,
            )
            return 1
        print("RFQ turn vectors OK (byte-identical)")
        return 0
    OUTPUT.write_text(generated, encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
