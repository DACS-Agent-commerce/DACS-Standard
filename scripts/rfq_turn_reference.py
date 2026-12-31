#!/usr/bin/env python3
"""Reference evaluation of DACS-3 §8.4.2 RFQ-5..RFQ-15.

``evaluate_negotiation`` reads a settled list of signed channel messages
against one session (pinned Listing pricing, ``maxTurns``, ``rfqInitiator``,
the two members) and says what each turn does. ``evaluate_agreement`` then
checks a proposed Agreement against the accepted turn and what this side agreed
to, and a returned Agreement against the checked one.

Scope: Ed25519 members with ``key:`` claims, and the ``current-read``
operation. The complete CH-7..CH-10 verdict model is executed by
``tests/test_channel_message_vectors.py``; the RFQ test compares both on every
message. ``AgreementDocument`` and ``PayeeBoundAgreementDocument`` are
supported; the identity-bound Agreements are not. Of the §8.5.2 checks that
RFQ-13 names, this module evaluates 1, 2, 7, and the artifact match of 9. The
others do not depend on the turns. ``evaluate_delivery`` takes the substrate's
settlement events and ``evaluate_exchange`` takes local timeouts as inputs.

JCS writes the JSON numbers ``2.0`` and ``2`` as the same bytes (RFC 8785
§3.2.2.3), so both are the integer 2 here. ``true`` and ``"2"`` are not.
"""
from __future__ import annotations

import base64
import re
from fractions import Fraction
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dacs_reference import (
    canonical_equal,
    canonical_hash,
    exact_safe_integer,
    parse_claim_reference,
)


MESSAGE_DOMAIN = b"dacs-canonical-channel-message:v1:"
# §8.5.2 check 9 and §8.5.1: phase -> discriminator and signing domain.
ARTIFACTS = {
    "commit-agreement": ("agreementVersion", b"dacs-agreement:v1:"),
    "commit-payee-bound-agreement": (
        "payeeBoundAgreementVersion", b"dacs-payee-bound-agreement:v1:",
    ),
}
DISCRIMINATORS = frozenset({
    "agreementVersion", "payeeBoundAgreementVersion", "identityBoundAgreementVersion",
    "identityBoundPayeeAgreementVersion", "sealedSelectionAgreementVersion",
})
PARTY_MEMBERS = ("role", "bundleHash", "primaryClaim", "vetRecordRef")
MESSAGE_TYPES = frozenset({
    "offer", "counter", "accept", "reject",
    "sealed-envelope-commit", "sealed-envelope-reveal", "abort",
})
MESSAGE_MEMBERS = frozenset({
    "canonicalChannelMessageVersion", "channelId", "sequence", "sender",
    "sentAt", "type", "body", "signature",
})
PROPOSALS = frozenset({"offer", "counter"})
REASONS = {
    "reject": frozenset({"price", "quantity", "listing-terms", "unspecified"}),
    "abort": frozenset({
        "withdrawn", "timeout", "channel-failure", "invalid-message", "unspecified",
    }),
}
AMOUNT = re.compile(r"(?:0|[1-9][0-9]*)(?:\.[0-9]*[1-9])?\Z")
QUANTITY = re.compile(r"(?:0|[1-9][0-9]*)\Z")


def _outcome(effect: str, rule: str, detail: str | None = None) -> dict:
    return {"effect": effect, "rule": rule, **({"detail": detail} if detail else {})}


def verify_signature(public_key: str, value: Any, payload: bytes) -> bool:
    """Verify a SIG-6 Ed25519 value (canonical unpadded Base64URL)."""

    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9_-]{86}", value) is None:
        return False
    raw = base64.urlsafe_b64decode(value + "==")
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key)).verify(raw, payload)
    except InvalidSignature:
        return False
    return True


def without(value: dict, member: str) -> dict:
    return {key: item for key, item in value.items() if key != member}


def message_hash(message: dict) -> str:
    """CH-8 ``message_hash`` over every received member except ``signature``."""

    return canonical_hash(without(message, "signature"))


def member_for(session: dict, claim: Any) -> dict | None:
    """The one session member with this CF-3 identity, or ``None``."""

    try:
        identity = parse_claim_reference(claim).identity
    except (TypeError, ValueError):
        return None
    found = [
        member for member in session["members"]
        if parse_claim_reference(member["primaryClaim"]).identity == identity
    ]
    return found[0] if len(found) == 1 else None


def envelope_passes(session: dict, message: Any, last_sequence: int) -> bool:
    """§8.3.3 ``current-read`` for an Ed25519 member; no fallback."""

    if (
        not isinstance(message, dict)
        or not MESSAGE_MEMBERS <= set(message)
        or message["canonicalChannelMessageVersion"] != "1"
        or not exact_safe_integer(message["sequence"], minimum=1)
        or not exact_safe_integer(message["sentAt"], minimum=0)
        or not isinstance(message["type"], str)
        or message["type"] not in MESSAGE_TYPES
    ):
        return False
    if "refs" in message:
        refs = message["refs"]
        if (
            not isinstance(refs, dict)
            or not set(refs) <= {"repliesTo"}
            or ("repliesTo" in refs and not exact_safe_integer(refs["repliesTo"], minimum=1))
        ):
            return False
    signature = message["signature"]
    if (
        not isinstance(signature, dict)
        or set(signature) != {"signatureVersion", "signer", "algorithm", "value"}
        or signature["signatureVersion"] != "1"
        or signature["algorithm"] != "ed25519"
    ):
        return False
    member = member_for(session, message["sender"])
    if member is None or member_for(session, signature["signer"]) is not member:
        return False
    if message["channelId"] != session["channelId"] or message["sequence"] <= last_sequence:
        return False
    try:
        payload = MESSAGE_DOMAIN + message_hash(message).encode("ascii")
    except (TypeError, ValueError):  # no CORE §B.2 canonical form
        return False
    return verify_signature(member["publicKey"], signature["value"], payload)


def _closed(value: Any, required: set[str], optional: set[str] = frozenset()) -> str | None:
    if not isinstance(value, dict):
        return "wrong-type"
    if required - set(value):
        return "missing-member"
    if set(value) - required - set(optional):
        return "unknown-member"
    return None


def _nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def body_failure(pricing: dict, message_type: str, body: Any) -> str | None:
    """RFQ-6: why ``body`` is invalid for this message type, or ``None``."""

    if message_type in PROPOSALS:
        failure = _closed(body, {"rfqBodyVersion", "price"}, {"meteredQuantity"})
    elif message_type == "accept":
        failure = _closed(body, {"rfqBodyVersion", "acceptedSequence"})
    else:
        failure = _closed(body, {"rfqBodyVersion", "reason"})
    if failure:
        return failure
    if body["rfqBodyVersion"] != "1":
        return "unsupported-version"
    if message_type == "accept":
        valid = exact_safe_integer(body["acceptedSequence"], minimum=1)
        return None if valid else "wrong-type"
    if message_type in REASONS:
        reason = body["reason"]
        valid = isinstance(reason, str) and reason in REASONS[message_type]
        return None if valid else "unlisted-reason"

    price = body["price"]
    failure = _closed(price, {"amount", "currency"}, {"unit"})
    if failure:
        return failure
    if not all(isinstance(price[name], str) for name in price) or not price["currency"]:
        return "wrong-type"
    if AMOUNT.fullmatch(price["amount"]) is None or price["amount"] == "0":
        return "amount-not-positive-cd1"
    if ("meteredQuantity" in body) != (pricing["kind"] == "metered"):
        return "metered-quantity-presence"
    if "meteredQuantity" in body:
        measured = body["meteredQuantity"]
        failure = _closed(measured, {"quantity", "unit"})
        if failure:
            return failure
        if not isinstance(measured["quantity"], str) or not _nonempty(measured["unit"]):
            return "wrong-type"
        if QUANTITY.fullmatch(measured["quantity"]) is None:
            return "quantity-not-canonical"
    return None


def band(pricing: dict) -> tuple[Fraction, Fraction]:
    """§8.5.2 check 2: inclusive bounds, half-up to the digits of ``bandCenter``."""

    center = pricing["bandCenter"]["amount"]
    scale = 10 ** len(center.partition(".")[2])

    def bound(percent: Fraction) -> Fraction:
        scaled = Fraction(center) * percent / 100 * scale
        return Fraction((scaled + Fraction(1, 2)).__floor__(), scale)

    return (
        bound(100 - Fraction(str(pricing["minPct"]))),
        bound(100 + Fraction(str(pricing["maxPct"]))),
    )


def price_failure(pricing: dict, terms: dict) -> str | None:
    """RFQ-7: §8.5.2 checks 1 and 2 over ``price`` and ``meteredQuantity``."""

    kind = pricing["kind"]
    if kind not in {"negotiable", "metered"}:  # PS-3 for negotiate-rfq; MTR-5
        return "unrecognized-pricing-kind"
    reference = pricing["bandCenter"] if kind == "negotiable" else pricing["unitPrice"]
    if terms["price"]["currency"] != reference["currency"]:
        return "currency-mismatch"
    if kind == "negotiable" and terms["price"].get("unit") != reference.get("unit"):
        return "negotiable-unit-mismatch"
    amount = Fraction(terms["price"]["amount"])
    if kind == "negotiable":
        lower, upper = band(pricing)
        return None if 0 < lower <= amount <= upper else "outside-band"
    if "unit" in terms["price"]:
        return "metered-total-with-unit"
    measured = terms["meteredQuantity"]
    if measured["unit"] != pricing["unit"]:
        return "metered-unit-mismatch"
    total = Fraction(reference["amount"]) * int(measured["quantity"])
    if "minTotal" in pricing:
        total = max(total, Fraction(pricing["minTotal"]["amount"]))
    return None if amount == total else "metered-total-mismatch"


def counter_reply_failure(message: dict, proposals: list[dict]) -> str | None:
    """RFQ-2: a ``counter`` answering the other member's turn names its sequence."""

    if not proposals:
        return None
    last = proposals[-1]
    if last["sender"] == parse_claim_reference(message["sender"]).identity:
        return None
    replies_to = message.get("refs", {}).get("repliesTo")
    if replies_to is None:
        return "replies-to-missing"
    return None if replies_to == last["sequence"] else "replies-to-mismatch"


def accepted_turn(message: dict, proposals: list[dict]) -> tuple[dict | None, str | None]:
    """RFQ-9: the turn this valid ``accept`` settles, or why it settles none.

    ``proposals`` holds every authenticated offer and counter so far, also
    those that gave no terms.
    """

    accepted = message["body"]["acceptedSequence"]
    if not proposals or proposals[-1]["sequence"] != accepted:
        return None, "not-the-most-recent-turn"
    proposal = proposals[-1]
    if proposal["sender"] == parse_claim_reference(message["sender"]).identity:
        return None, "own-turn"
    if proposal["terms"] is None:
        return None, "turn-gave-no-terms"
    replies_to = message.get("refs", {}).get("repliesTo")
    if replies_to is None:
        return None, "replies-to-missing"
    if replies_to != accepted:
        return None, "replies-to-mismatch"
    return proposal, None


def evaluate_negotiation(
    session: dict, messages: list, *, agreement_closed_after: int | None = None,
) -> dict:
    """Return one outcome per message, and the state at the end.

    ``agreement_closed_after`` is the trusted §8.3.3 agreement closure: this
    member's channel recorded it after that sequence, so every message with a
    higher sequence is late, even if no message here has that number. It comes
    from the caller, never from a message or from a count of signatures.
    """

    pricing = session["pricing"]
    last_sequence = 0
    seen = set()
    opened = False
    proposals: list[dict] = []
    final: dict = {"state": "open", "turnCount": 0}
    turns = []
    for message in messages:
        if not envelope_passes(session, message, last_sequence):
            # A previously unseen authenticated predecessor contradicts the
            # settled order. A replay or a bad signature proves no such thing.
            if envelope_passes(session, message, 0) and message["sequence"] not in seen:
                turns.append(_outcome("ends", "RFQ-5", "channel-failure"))
                return {"turns": turns, "final": {"state": "channel-failed"}}
            turns.append(_outcome("none", "RFQ-5", "envelope"))
            continue
        last_sequence = message["sequence"]
        seen.add(last_sequence)
        closed = agreement_closed_after is not None and last_sequence > agreement_closed_after
        kind, body = message["type"], message["body"]
        if closed or final["state"] == "ended":
            turns.append(_outcome("none", "RFQ-11", "already-closed"))
            continue
        if kind != "abort" and final["state"] == "terms-fixed":
            turns.append(_outcome("none", "RFQ-10", "terms-fixed"))
            continue
        if kind in REASONS:
            failure = body_failure(pricing, kind, body)
            final = {
                "state": "ended",
                "turnCount": final["turnCount"],
                "endedBy": {"type": kind, "reason": "unspecified" if failure else body["reason"]},
            }
            turns.append(_outcome("ends", "RFQ-11", failure))
            continue
        if kind == "accept":
            failure = body_failure(pricing, kind, body)
            rule = "RFQ-6" if failure else "RFQ-9"
            proposal = None
            if failure is None:
                proposal, failure = accepted_turn(message, proposals)
            if proposal is not None:
                final["state"] = "terms-fixed"
                final["acceptedTerms"] = proposal["terms"]
                final["acceptMessageHash"] = message_hash(message)
                turns.append(_outcome("accepts", "RFQ-9"))
                continue
            outcome = _outcome("none", rule, failure)
        elif kind in PROPOSALS:
            role = member_for(session, message["sender"])["role"]
            opened = opened or (kind == "offer" and role == session["rfqInitiator"])
            failure = body_failure(pricing, kind, body)
            rule = "RFQ-6" if failure else "RFQ-7"
            failure = failure or price_failure(pricing, body)
            if failure is None and not opened:
                rule, failure = "RFQ-5", "before-the-opening-offer"
            if failure is None and kind == "counter":
                reply_error = counter_reply_failure(message, proposals)
                if reply_error is not None:
                    rule, failure = "RFQ-2", reply_error
            proposals.append({
                "sequence": message["sequence"],
                "sender": parse_claim_reference(message["sender"]).identity,
                "terms": None if failure else without(body, "rfqBodyVersion"),
            })
            outcome = (
                _outcome("none", rule, failure) if failure else _outcome("gives-terms", "RFQ-5")
            )
        else:
            outcome = _outcome("none", "RFQ-8", "type-not-used-here")
        # RFQ-8: whatever reaches this line is a turn.
        final["turnCount"] += 1
        if final["turnCount"] > session["maxTurns"]:
            final["state"] = "ended"
            final["endedBy"] = {"type": "maxTurns"}
            outcome = _outcome("ends", "RFQ-8", "max-turns")
        turns.append(outcome)
    return {"turns": turns, "final": final}


def evaluate_delivery(session: dict, messages: list, views: dict) -> dict:
    """Apply each member's settled prefix, then compare the two reported views.

    An arrival includes a local send. The substrate supplies settledThrough,
    the last sequence whose place is certain, independently of arrival order.
    """
    by_sequence = {message["sequence"]: message for message in messages}
    prefixes = {}
    results = {}
    for member, events in views.items():
        arrived = {}
        applied = []
        history = []
        for event in events:
            number = event["arrival"]
            message = by_sequence[number]
            if not envelope_passes(session, message, 0):
                raise ValueError("delivery fixtures require authenticated messages")
            arrived[number] = message
            through = event["settledThrough"]
            ready = sorted(n for n in arrived if n <= through and n not in applied)
            applied.extend(ready)
            outcome = evaluate_negotiation(session, [arrived[n] for n in applied])
            history.append(outcome["final"]["state"])
            if history[-1] == "channel-failed":
                break
        prefixes[member] = applied
        results[member] = {"afterArrival": history, "final": outcome["final"]}

    # Different progress is allowed. Disagreement at a shared position is not.
    if any(a != b for a, b in zip(prefixes["buyer"], prefixes["seller"])):
        for result in results.values():
            result["final"] = {"state": "channel-failed"}
    return results


def unsigned_hash(agreement: Any) -> str | None:
    """Hash of the unsigned Agreement, or ``None`` without a CORE §B.2 form."""

    try:
        return canonical_hash(without(agreement, "signatures"))
    except (AttributeError, TypeError, ValueError):
        return None


def shape_failure(agreement: dict, version: str) -> str | None:
    """Required §8.5 members and their types."""

    top = {
        version: str, "jobId": str, "listingRef": dict, "parties": list, "terms": dict,
        "derivedFromPattern": str, "generatedAt": int, "signatures": list,
    }
    terms = {"deliverable": dict, "price": dict, "deadline": int}
    if version == "payeeBoundAgreementVersion":
        terms["payoutBindings"] = list
    for value, required in ((agreement, top), (agreement.get("terms"), terms)):
        if not isinstance(value, dict):
            return "wrong-type"
        if set(required) - set(value):
            return "missing-member"
        for name, kind in required.items():
            fits = (
                exact_safe_integer(value[name], minimum=0) if kind is int
                else isinstance(value[name], kind)
            )
            if not fits:
                return "wrong-type"
    return None if all(isinstance(p, dict) for p in agreement["parties"]) else "wrong-type"


def open_members(agreement: dict) -> dict:
    """The members that this module cannot derive from the turn or the session.

    RFQ-13: the side that signs has to agree to each of them.
    """

    rest = {
        name: value for name, value in agreement.items()
        if name not in DISCRIMINATORS | {
            "jobId", "listingRef", "parties", "derivedFromPattern", "signatures",
        }
    }
    rest["terms"] = {
        name: value for name, value in agreement["terms"].items()
        if name not in {"price", "meteredQuantity"}
    }
    if "derivedFromChannel" in rest:
        rest["derivedFromChannel"] = without(rest["derivedFromChannel"], "lastMessageHash")
    keys = {
        party["role"]: party["encryptionKey"]
        for party in agreement["parties"] if "encryptionKey" in party
    }
    return {**rest, "encryptionKeys": keys} if keys else rest


def agreement_failure(
    session: dict, final: dict, agreement: Any, agreed: dict,
) -> tuple[str, str] | None:
    """RFQ-13/RFQ-14: why a side must not sign this Agreement, or ``None``."""

    if final["state"] != "terms-fixed":
        return ("RFQ-11", "ended") if final["state"] == "ended" else ("RFQ-13", "no-accepted-turn")
    if unsigned_hash(agreement) is None:
        return "RFQ-13", "wrong-type"
    version = ARTIFACTS[session["commitmentPhase"]][0]
    if DISCRIMINATORS & set(agreement) != {version} or agreement[version] != "1":
        return "RFQ-13", "artifact"
    failure = shape_failure(agreement, version)
    if failure:
        return "RFQ-13", failure
    if agreement["derivedFromPattern"] != "rfq":
        return "RFQ-13", "pattern"
    for name in ("jobId", "listingRef"):
        if not canonical_equal(agreement[name], session[name]):
            return "RFQ-13", name
    expected = [{name: member[name] for name in PARTY_MEMBERS} for member in session["members"]]
    actual = [without(party, "encryptionKey") for party in agreement["parties"]]
    if sorted(map(canonical_hash, actual)) != sorted(map(canonical_hash, expected)):
        return "RFQ-13", "parties"
    negotiated = {
        name: agreement["terms"][name]
        for name in ("price", "meteredQuantity") if name in agreement["terms"]
    }
    for name in ("price", "meteredQuantity"):
        if (name in negotiated) != (name in final["acceptedTerms"]) or (
            name in negotiated
            and not canonical_equal(negotiated[name], final["acceptedTerms"][name])
        ):
            return "RFQ-13", name
    if price_failure(session["pricing"], negotiated):
        return "RFQ-13", "listing"
    if "derivedFromChannel" in agreement:
        channel = agreement["derivedFromChannel"]
        if not isinstance(channel, dict) or not all(
            isinstance(channel.get(name), str) for name in ("subnet", "lastMessageHash")
        ):
            return "RFQ-14", "derivedFromChannel"
        if channel["subnet"] != session["channelId"]:
            return "RFQ-14", "subnet"
        if channel["lastMessageHash"] != final["acceptMessageHash"]:
            return "RFQ-14", "lastMessageHash"
    if not canonical_equal(open_members(agreement), agreed):
        return "RFQ-13", "not-agreed"
    return None


def signers(session: dict, signatures: Any, checked: str) -> tuple[set[str], str | None]:
    """RFQ-15: the roles that signed ``checked``, or why a signature is refused."""

    domain = ARTIFACTS[session["commitmentPhase"]][1]
    roles: set[str] = set()
    if not isinstance(signatures, list):
        return roles, "signature-malformed"
    for signature in signatures:
        if not isinstance(signature, dict) or not all(
            isinstance(signature.get(name), str) for name in ("party", "algorithm", "value")
        ):
            return roles, "signature-malformed"
        member = member_for(session, signature["party"])
        if member is not None and member["role"] in roles:
            return roles, "signature-duplicate"
        if member is None or signature["algorithm"] != "ed25519" or not verify_signature(
            member["publicKey"], signature["value"], domain + checked.encode("ascii"),
        ):
            return roles, "signature"
        roles.add(member["role"])
    return roles, None


def evaluate_agreement(
    session: dict, final: dict, proposed: Any, returned: Any = None, *,
    agreed: dict, received_from: str | None = None, signed_before: str | None = None,
) -> dict:
    """Say whether ``proposed`` may be signed and whether ``returned`` completes it.

    ``agreed`` holds the open members as this side agreed to them.
    ``received_from`` is the role of the other side when that side constructed
    the Agreement. ``signed_before`` is the unsigned hash of the Agreement that
    this side has already signed for this ``jobId``.
    """

    # The verifier's own checked bytes decide, not a hash that came with them.
    checked = unsigned_hash(proposed)
    failure = agreement_failure(session, final, proposed, agreed)
    if failure is None and signed_before not in (None, checked):
        failure = "RFQ-15", "signed-another"
    if failure is None and received_from is not None:
        roles, detail = signers(session, proposed["signatures"], checked)
        if detail or roles != {received_from}:
            failure = "RFQ-12", detail or "first-signature-missing"
    if failure:
        return {"maySign": False, "complete": False, "rule": failure[0], "detail": failure[1]}
    result = {"maySign": True, "complete": False, "rule": "RFQ-13"}
    if returned is None:
        return result
    result["rule"] = "RFQ-15"
    if unsigned_hash(returned) != checked:
        return {**result, "detail": "other-unsigned-bytes"}
    roles, detail = signers(session, returned.get("signatures"), checked)
    if detail or roles != {"buyer", "seller"}:
        return {**result, "detail": detail or "signature-missing"}
    return {**result, "complete": True}


def evaluate_exchange(
    session: dict, final: dict, proposed: dict, returned: dict, agreed: dict, events: list,
) -> dict:
    """Replay local RFQ-15 events after the buyer has sent its signed proposal.

    Each verify event supplies the same bytes to that signer. Save denotes
    successful durable storage. Abort and timeout denote trusted local events.
    """
    states = {"first": "waiting", "second": "waiting"}
    outcomes = []
    for side, event in events:
        state = states[side]
        if event == "send":
            outcomes.append("sent" if side == "second" and state == "closed" else "withheld")
            continue
        if state in {"waiting", "verified"}:
            if event == "verify" and state == "waiting":
                # The second signer also checks the constructing party's signature.
                decision = evaluate_agreement(
                    session, final, proposed, returned, agreed=agreed,
                    received_from="buyer" if side == "second" else None,
                )
                if decision["complete"]:
                    states[side] = "verified"
            elif event == "save" and state == "verified":
                states[side] = "closed"
            elif event == "abort":
                states[side] = "aborted"
            elif event == "timeout":
                states[side] = "timed-out"
        outcomes.append(states[side])
    return {"afterEvent": outcomes, **states}
