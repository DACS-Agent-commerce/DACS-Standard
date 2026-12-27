#!/usr/bin/env python3
"""Generate deterministic DACS-3 §8.3.4 acknowledgement vectors.

Every vector asks one question: does the presented reply or ``ChannelReceipt``
acknowledge ``sentMessage``, which ``waitingMember`` sent in a channel with two
members?  Keys, messages and signatures come from the canonical channel-message
generator, so all signatures here are real signatures over CH-8 messages or
§8.3.4 receipts.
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
    ECDSA_REF,
    NOW,
    OUTSIDER,
    OUTSIDER_REF,
    UNRESOLVED_REF,
    canonical_bytes,
    digest,
    public_hex,
    sign_current,
    sign_current_ecdsa,
    sign_legacy,
    unsigned_message,
)


OUTPUT = (
    ROOT / "conformance" / "vectors" / "security"
    / "channel-receipt-v0.6.json"
)
RECEIPT_DOMAIN = b"dacs-channel-receipt:v1:"
CHANNEL = "channel-349-pair"
OTHER_CHANNEL = "channel-349-other"
ROTATING_REF = "did:example:receipt-member"
TERMS = {"currency": "DEM", "price": "10"}
COUNTER_TERMS = {"currency": "DEM", "price": "12"}


def message(**updates: object) -> dict:
    """An unsigned CH-8 message in the two-member channel."""

    return unsigned_message(**{"channelId": CHANNEL, **updates})


def message_hash(signed: dict) -> str:
    """CH-8 ``message_hash``: the signed message without ``signature``."""

    return digest(
        {key: value for key, value in signed.items() if key != "signature"}
    ).hex()


def unsigned_receipt(received: dict, **updates: object) -> dict:
    value = {
        "channelReceiptVersion": "1",
        "channelId": received["channelId"],
        "sequence": received["sequence"],
        "messageHash": message_hash(received),
        "receiver": BOB_REF,
    }
    value.update(copy.deepcopy(updates))
    return value


def sign_receipt(unsigned: dict, **options: object) -> dict:
    """Sign a receipt; the CH-8 recipe is reused under the receipt domain."""

    return sign_current(
        unsigned,
        **{"key": BOB, "signer": BOB_REF, "domain": RECEIPT_DOMAIN, **options},
    )


def case(name: str, expected: str, sent: dict, *, note: str,
         reply: dict | None = None, receipt: dict | None = None,
         failed: tuple[str, ...] = (), other: str = BOB_REF,
         answers: bool | None = None, **extra: object) -> dict:
    if (reply is None) == (receipt is None):  # pragma: no cover - authoring guard
        raise ValueError(f"{name}: give exactly one of reply and receipt")
    value = {
        "name": name,
        "expected": expected,
        "failedChecks": list(failed),
        "note": note,
        "members": [ALICE_REF, other],
        "waitingMember": ALICE_REF,
        "sentMessage": copy.deepcopy(sent),
    }
    if answers is not None:
        value["answersMessage"] = answers
    value.update(copy.deepcopy(extra))
    if reply is not None:
        value["reply"] = copy.deepcopy(reply)
    else:
        value["receipt"] = copy.deepcopy(receipt)
    return value


def deadline_cases(offer, receipt, counter, bid):
    rfq = {"pattern": "negotiate-rfq", "timeoutSec": 10}
    sealed = {"pattern": "negotiate-sealed-envelope-complete", "agreedDurationSec": 10}
    clock = {"constructed": 0, "submissions": [2]}
    for source, terms, sent, item in (
        ("rfq", rfq, offer, receipt),
        ("agreed", sealed, bid, sign_receipt(unsigned_receipt(bid))),
    ):
        for elapsed, verdict in ((9, "pass"), (10, "pass"), (11, "fail")):
            yield case(
                f"receipt-{source}-{elapsed}s", verdict, sent, receipt=item,
                failed=("deadline",) if verdict == "fail" else (),
                timing={**terms, **clock}, verified=2 + elapsed,
                note=f"verification finishes {elapsed} s after submission with a 10 s duration",
            )
    yield case("reply-at-deadline", "pass", offer, reply=counter,
               timing={**rfq, **clock}, verified=12,
               note="the first read finishes exactly at the deadline")
    yield case("reply-after-resend", "fail", offer, reply=counter, failed=("deadline",),
               timing={**rfq, **clock, "submissions": [2, 8]}, verified=13,
               note="resending at 8 s leaves the deadline at 12 s")
    yield case("receipt-after-timeout", "fail", offer, receipt=receipt, failed=("deadline",),
               timing={**rfq, **clock, "timeoutCheck": 13}, verified=14,
               note="the sender has already observed timeout before verifying the receipt")
    for name, downtime, verified, verdict in (
        ("at-deadline", 3, 1, "pass"),
        ("late", 3, 2, "fail"),
        ("unknown", None, 0, "fail"),
    ):
        restart = {"stopped": 8, "downtimeBoundSec": downtime, "resumed": 0}
        yield case(
            f"receipt-restart-{name}", verdict, offer, receipt=receipt,
            failed=("deadline",) if verdict == "fail" else (),
            timing={**rfq, **clock, "restart": restart}, verified=verified,
            note="the new monotonic clock starts at zero after 6 s of use and a gap",
        )


def build_vectors() -> list[dict]:
    offer = sign_current(message(body=TERMS))
    later_offer = sign_current(message(sequence=3, body=COUNTER_TERMS))
    bid = sign_current(message(
        type="sealed-envelope-commit", body={"bidHash": "ab" * 32},
    ))
    abort = sign_current(message(type="abort", body={}))
    twin_offer = sign_current(message(body=COUNTER_TERMS))
    other_channel_offer = sign_current(message(channelId=OTHER_CHANNEL, body=TERMS))

    def bob_message(**updates: object) -> dict:
        return message(**{
            "sequence": 2, "sender": BOB_REF, "sentAt": NOW + 1000,
            "type": "counter", "body": COUNTER_TERMS,
            "refs": {"repliesTo": 1}, **updates,
        })

    def bob_signs(unsigned: dict, **options: object) -> dict:
        return sign_current(unsigned, **{"key": BOB, "signer": BOB_REF, **options})

    counter = bob_signs(bob_message())
    no_refs = bob_message()
    del no_refs["refs"]
    legacy_reply = bob_message(sender=f"cci:{public_hex(BOB)}")
    del legacy_reply["canonicalChannelMessageVersion"]

    receipt = sign_receipt(unsigned_receipt(offer))
    later_receipt = sign_receipt(unsigned_receipt(later_offer))

    missing_member = unsigned_receipt(offer)
    del missing_member["messageHash"]
    reused_signature = copy.deepcopy(receipt)
    reused_signature["signature"] = copy.deepcopy(counter["signature"])
    padded = copy.deepcopy(receipt)
    padded["signature"]["value"] += "=="

    return [
        # §8.3.4 item 1: the reply.
        case("reply-acknowledges", "pass", offer, reply=counter, answers=True,
             note="a later message of the other member that names the sent message"),
        case("reply-without-pattern-effect-acknowledges", "pass", bid,
             reply=bob_signs(bob_message(type="offer", body={})),
             note="an offer has no effect after a sealed-envelope commit, but it still shows receipt"),
        case("reply-without-replies-to", "fail", offer, failed=("repliesTo",),
             reply=bob_signs(no_refs), answers=True,
             note="a counter with a valid envelope answers the offer but names no message and gives no terms (RFQ-2)"),
        case("reply-names-another-message", "fail", offer, failed=("repliesTo",),
             reply=bob_signs(bob_message(sequence=4, refs={"repliesTo": 3})),
             note="a reply to message 3 does not acknowledge message 1"),
        case("reply-not-later", "fail", later_offer, failed=("envelope",),
             reply=bob_signs(bob_message(refs={"repliesTo": 3})),
             note="sequence 2 is not later than message 3, although it names it"),
        case("reply-delayed", "fail", offer, failed=("envelope",), reply=counter,
             alreadyRead=[bob_signs({**no_refs, "sequence": 3})],
             note="the reply of reply-acknowledges, first read after message 3 of the same member"),
        case("reply-null-refs", "error", offer, failed=("envelope",),
             reply=bob_signs(bob_message(refs=None)),
             note="a present refs member must be an object"),
        case("reply-invalid-signature", "fail", offer, failed=("envelope",),
             reply=bob_signs(bob_message(), key=ALICE),
             note="the reply names the other member but is signed by the waiting member"),
        case("reply-signed-under-receipt-domain", "fail", offer, failed=("envelope",),
             reply=bob_signs(bob_message(), domain=RECEIPT_DOMAIN),
             note="a receipt-domain signature does not authenticate a channel message"),
        case("reply-from-non-member", "fail", offer, failed=("envelope",),
             reply=sign_current(
                 bob_message(sender=OUTSIDER_REF), key=OUTSIDER, signer=OUTSIDER_REF),
             note="a correctly signed message of a non-member fails CH-7"),
        case("reply-on-historical-wire", "error", offer, failed=("envelope",),
             reply=sign_legacy(legacy_reply, key=BOB),
             note="the historical wire is refused on current-read, so it acknowledges nothing"),
        case("own-message-as-reply", "fail", offer, failed=("sender",),
             reply=sign_current(message(
                 sequence=2, type="counter", body=COUNTER_TERMS, refs={"repliesTo": 1})),
             note="the waiting member cannot acknowledge its own message"),

        # §8.3.4 items 2 and 3: the receipt.
        case("receipt-acknowledges", "pass", offer, receipt=receipt, answers=False,
             note="acknowledges the offer and is no answer to it"),
        case("receipt-ecdsa-acknowledges", "pass", offer, other=ECDSA_REF,
             receipt=sign_current_ecdsa(
                 unsigned_receipt(offer, receiver=ECDSA_REF), domain=RECEIPT_DOMAIN),
             note="the algorithm comes from the other member's authenticated binding"),
        case("receipt-for-abort", "pass", abort,
             receipt=sign_receipt(unsigned_receipt(abort)),
             note="an abort can be acknowledged; the channel stays closed"),
        case("receipt-for-later-message-acknowledges-it", "pass", later_offer,
             receipt=later_receipt,
             note="control for the next case: the same receipt, waiting for message 3"),
        case("receipt-for-later-message-not-earlier", "fail", offer,
             receipt=later_receipt, failed=("sequence", "messageHash"),
             note="a receipt for message 3 does not cover message 1"),
        case("receipt-other-channel", "fail", offer, failed=("channelId", "messageHash"),
             receipt=sign_receipt(unsigned_receipt(other_channel_offer)),
             note="a genuine receipt for the same offer in another channel"),
        case("receipt-channel-id-only", "fail", offer, failed=("channelId",),
             receipt=sign_receipt(unsigned_receipt(offer, channelId=OTHER_CHANNEL)),
             note="only the channelId differs"),
        case("receipt-other-sequence", "fail", offer, failed=("sequence",),
             receipt=sign_receipt(unsigned_receipt(offer, sequence=3)),
             note="only the sequence differs"),
        case("receipt-other-message-same-sequence", "fail", offer, failed=("messageHash",),
             receipt=sign_receipt(unsigned_receipt(twin_offer)), contradictoryView=True,
             note="the other member received other content under the same sequence"),
        case("receipt-by-waiting-member", "fail", offer, failed=("receiver", "signer"),
             receipt=sign_receipt(
                 unsigned_receipt(offer, receiver=ALICE_REF), key=ALICE, signer=ALICE_REF),
             note="the waiting member cannot issue its own receipt"),
        case("receipt-by-non-member", "fail", offer, failed=("receiver", "signer"),
             receipt=sign_receipt(
                 unsigned_receipt(offer, receiver=OUTSIDER_REF),
                 key=OUTSIDER, signer=OUTSIDER_REF),
             note="a correctly signed receipt of a non-member"),
        case("receipt-signer-not-receiver", "fail", offer, failed=("signer",),
             receipt=sign_receipt(unsigned_receipt(offer), key=ALICE, signer=ALICE_REF),
             note="receiver is the other member, signer is not"),
        case("receipt-receiver-not-signer", "fail", offer, failed=("receiver",),
             receipt=sign_receipt(unsigned_receipt(offer, receiver=OUTSIDER_REF)),
             note="signer is the other member, receiver is not"),
        case("receipt-under-other-members-name", "fail", offer, failed=("signature",),
             receipt=sign_receipt(unsigned_receipt(offer), key=OUTSIDER),
             note="the other member's name with a non-member's key"),
        case("receipt-signed-under-message-domain", "fail", offer, failed=("signature",),
             receipt=sign_receipt(unsigned_receipt(offer), domain=CURRENT_DOMAIN),
             note="the channel-message domain does not authenticate a receipt"),
        case("message-signature-reused-as-receipt", "fail", offer, failed=("signature",),
             receipt=reused_signature,
             note="the signature of the other member's valid reply, copied into a receipt"),
        case("receipt-raw-digest-framing", "fail", offer, failed=("signature",),
             receipt=sign_receipt(unsigned_receipt(offer), framing="raw"),
             note="signed_bytes carry the ASCII hex hash, not the raw digest"),
        case("receipt-algorithm-mismatch", "fail", offer, failed=("algorithm",),
             receipt=sign_receipt(unsigned_receipt(offer), algorithm="sr1-aggregate"),
             note="a known algorithm that differs from the authenticated binding"),
        case("receipt-key-unavailable", "indeterminate", offer, other=UNRESOLVED_REF,
             failed=("key",),
             receipt=sign_receipt(
                 unsigned_receipt(offer, receiver=UNRESOLVED_REF), signer=UNRESOLVED_REF),
             note="the other member's authenticated key cannot be resolved"),
        case("receipt-binding-unavailable", "indeterminate", offer, failed=("binding",),
             receipt=receipt, membershipBinding="unavailable",
             note="the receipt of receipt-acknowledges without an authenticated membership binding"),

        # §8.3.4 item 3, first bullet: the closed shape.
        case("operator-delivery-notice", "error", offer, failed=("shape",),
             receipt=sign_receipt(
                 {
                     "channelId": CHANNEL, "sequence": 1,
                     "messageHash": message_hash(offer), "deliveredAt": NOW,
                 },
                 key=OUTSIDER, signer=OUTSIDER_REF),
             note="a signed delivery notice of the channel operator is no receipt (item 7)"),
        case("receipt-unknown-member", "error", offer, failed=("shape",),
             receipt=sign_receipt(unsigned_receipt(offer, receivedAt=NOW)),
             note="the object is closed; a signed extra member makes it malformed"),
        case("receipt-missing-member", "error", offer, failed=("shape",),
             receipt=sign_receipt(missing_member),
             note="messageHash is absent"),
        case("receipt-unknown-version", "error", offer, failed=("shape",),
             receipt=sign_receipt(unsigned_receipt(offer, channelReceiptVersion="2")),
             note="only channelReceiptVersion 1 is defined"),
        case("receipt-uppercase-hash", "error", offer, failed=("shape",),
             receipt=sign_receipt(
                 unsigned_receipt(offer, messageHash=message_hash(offer).upper())),
             note="messageHash is lowercase hex"),
        case("receipt-non-canonical-receiver", "error", offer, failed=("shape",),
             receipt=sign_receipt(
                 unsigned_receipt(offer, receiver="KEY" + BOB_REF.removeprefix("key"))),
             note="receiver is not in CF-2 canonical byte form"),
        case("receipt-padded-signature-value", "error", offer, failed=("shape",),
             receipt=padded,
             note="SIG-6 requires unpadded Base64URL"),
        *deadline_cases(offer, receipt, counter, bid),
        case("receipt-opening-key", "pass", offer, other=ROTATING_REF,
             keyChange="rotated-without-revocation",
             receipt=sign_receipt(unsigned_receipt(offer, receiver=ROTATING_REF),
                                  signer=ROTATING_REF),
             note="after rotation the opening key still verifies receipts in this channel"),
        case("receipt-replacement-key", "fail", offer, other=ROTATING_REF,
             keyChange="rotated-without-revocation", failed=("signature",),
             receipt=sign_receipt(unsigned_receipt(offer, receiver=ROTATING_REF),
                                  signer=ROTATING_REF, key=OUTSIDER),
             note="the same DID now resolves to the replacement key, which needs a new channel"),
        case("reply-read-again", "fail", offer, reply=counter, failed=("firstRead",),
             timing={"pattern": "negotiate-rfq", "timeoutSec": 10,
                     "constructed": 0, "submissions": [2]},
             firstRead={"membershipBinding": "unavailable", "verified": 5,
                        "expected": "indeterminate"},
             verified=8, expectedEnvelope="pass",
             followUp={"receipt": receipt, "verified": 12, "expected": "pass"},
             note="restored membership permits envelope acceptance but only the separate receipt acknowledges"),
    ]


def render() -> str:
    vectors = build_vectors()
    document = {
        "set": "channel-receipt-v0.6",
        "spec": "DACS-3 §8.3.4 + CORE §B.7 (acknowledgement in a two-member channel)",
        "decisionModel": (
            "§7.5.1 four-value result; only pass acknowledges sentMessage; "
            "failedChecks names every check that decided the result"
        ),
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
                "ERROR: channel-receipt vectors are stale; run "
                "python3 scripts/generate_channel_receipt_vectors.py --write",
                file=sys.stderr,
            )
            return 1
        print("channel-receipt vectors OK (byte-identical)")
        return 0
    OUTPUT.write_text(generated, encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
