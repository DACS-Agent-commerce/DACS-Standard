#!/usr/bin/env python3
"""Generate deterministic vectors for the demos-gcr-web2 method.

Covers DACS-2 §7.3.11 DGWR-1..DGWR-8 and DACS-1 §6.3.1 WCR-1..WCR-4. Every
expected value is written here by hand from the text. The evaluator lives in
tests/test_demos_gcr_web2_vectors.py and shares no code with this file.

Modes: ``--write`` or no argument writes the set, ``--check`` compares it byte
for byte.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "conformance" / "vectors" / "security" / "demos-gcr-web2-v0.6.json"

MAX_AGE_SEC = 31_536_000
INCLUSION_BLOCK = 1200
CHECKPOINT = 1202                     # its results are committed in block 1203
CLOSING = CHECKPOINT + 2              # the first block later than FETCHED_AT
LATER = 1204                          # a block that a use reads after checkedThrough
USE_CLOSING = 1208                    # the first block later than USED_AT
INCLUSION_TIME = 1_780_000_000        # block timestamps are in seconds
RECORDED_AT = INCLUSION_TIME * 1000   # DGWR-2: Unix milliseconds
FETCHED_AT = RECORDED_AT + 35_000
USED_AT = RECORDED_AT + 70_000
EXPIRY = RECORDED_AT + MAX_AGE_SEC * 1000

METHOD = "demos-gcr-web2"
SCHEME = "cci-web2"
NUMBER = "1234567"
NAME = "Example-User"
OTHER_NUMBER = "7654321"
OTHER_NAME = "Old-Name"
ISSUED_NONCE = "5a" * 16              # the verifier issued it for this presentation
OTHER_NONCE = "a5" * 16


def compact(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key(label: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


def account(private: Ed25519PrivateKey) -> str:
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def sign(private: Ed25519PrivateKey, *parts: str) -> str:
    """CORE §B.7 payload (separator and hex digests) and SIG-6 encoding."""
    return base64.urlsafe_b64encode(
        private.sign("".join(parts).encode("ascii"))).rstrip(b"=").decode("ascii")


OWNER = key("demos-gcr-web2-owner")
OTHER = key("demos-gcr-web2-other")
SESSION = key("demos-gcr-web2-session")
VERIFIER = key("demos-gcr-web2-verifier")

# One account per platform. Each stored username has an uppercase letter, so
# every passing case also exercises the WCR-1 lowercase form.
PROFILES = {
    "github": {
        "username": NAME, "userId": NUMBER,
        "proof": "https://gist.github.com/Example-User/0123456789abcdef",
    },
    "twitter": {
        "username": "Example_User", "userId": "2234567",
        "proof": "https://x.com/Example_User/status/1800000000000000000",
    },
    "discord": {
        "username": "Example.User", "userId": "3234567",
        "proof": "https://discord.com/channels/1/2/3",
    },
    "telegram": {
        "username": "Example_User", "userId": "4234567",
        "proof": {"payload": {"telegram_user_id": "4234567", "username": "Example_User",
                              "public_key": f"0x{account(OWNER)}"},
                  "signature": "ab" * 64},
    },
}


def transaction(kind: str, label: str, sender: Ed25519PrivateKey, result: str,
                **members: object) -> dict:
    return {
        "txHash": sha256_hex(f"demos-gcr-web2-tx:{label}".encode()),
        "sender": account(sender), "kind": kind, **members, "result": result,
    }


def link(platform: str = "github", *, label: str = "link", kind: str = "post-link",
         sender: Ed25519PrivateKey = OWNER, linked: Ed25519PrivateKey | None = None,
         result: str = "confirmed", **changes: object) -> dict:
    """The linked account is the sender unless ``linked`` states another one."""
    members = {"linkedAccount": account(linked or sender), "platform": platform,
               **copy.deepcopy(PROFILES[platform]), **changes}
    return transaction(kind, label, sender, result, **members)


def removal(platform: str = "github", *, label: str = "removal", kind: str = "link-removal",
            sender: Ed25519PrivateKey = OWNER, result: str = "confirmed", **names: object) -> dict:
    return transaction(kind, label, sender, result, platform=platform, **names)


def schedule(source: dict, rule: str | None = None, from_block: int = 0,
             through: int = CLOSING) -> dict:
    """The network's rule for this kind of link on this platform."""
    if rule is None:
        rule = ("notarized-response" if source["kind"] == "notarized-link"
                else "bot-attestation" if source["platform"] == "telegram" else "platform-post")
    return {
        "authenticated": True,
        "authenticatedThroughBlock": through,
        "blocksWithoutCompleteRecord": [],
        "entries": [{
            "fromBlock": from_block, "kind": source["kind"],
            "platform": source["platform"], "rule": rule,
        }],
    }


def block_time(number: int, shift: int = 0) -> int:
    """Seconds. ``shift`` moves every block after the inclusion block."""
    return (INCLUSION_TIME + 10 * (number - INCLUSION_BLOCK)
            + (shift if number > INCLUSION_BLOCK else 0))


def view(contents: dict[int, list[dict]] | None = None, *, source: dict | None = None,
         last: int = CLOSING, missing: tuple[int, ...] = (), shift: int = 0) -> dict:
    """The authenticated Demos view up to block ``last``. The link is first in block 1200."""
    source = source or link()
    contents = contents or {}
    transactions = {**contents, INCLUSION_BLOCK: [source, *contents.get(INCLUSION_BLOCK, [])]}
    return {
        "available": True,
        "blocks": [
            {
                "number": number,
                "timestamp": block_time(number, shift),
                "finalized": True,
                "resultsAuthenticated": number < last,
                "transactions": transactions.get(number, []),
            }
            for number in range(min(transactions), last + 1) if number not in missing
        ],
        "ruleSchedule": schedule(source, through=last),
    }


def changed(value: dict, **changes: object) -> dict:
    return {**copy.deepcopy(value), **changes}


def block_changed(value: dict, number: int, **changes: object) -> dict:
    value = copy.deepcopy(value)
    next(block for block in value["blocks"] if block["number"] == number).update(changes)
    return value


def metadata(source: dict | None = None, block: int = INCLUSION_BLOCK, **changes: object) -> dict:
    source = source or link()
    value = {
        "platform": source["platform"],
        "username": source["username"],
        "userId": source["userId"],
        "account": source["linkedAccount"],
        "proofDigest": sha256_hex(compact(source["proof"])),
        "sourceTransaction": {"txHash": source["txHash"], "blockNumber": block},
        "recordedAt": block_time(block) * 1000,
    }
    value.update(changes)
    return value


def claim(md: dict | None = None, ref: str | None = None) -> dict:
    md = metadata() if md is None else md
    if ref is None:
        ref = f"{md['platform']}:{md['username'].lower()}"
    return {"ref": f"{SCHEME}:{ref}", "metadata": {"demosGcrWeb2": md}}


def result_data(md: dict, through: int = CHECKPOINT, shift: int = 0) -> dict:
    """The values, and the two copies that a requirement can name (DGWR-2)."""
    return {"platform": md["platform"], "userId": md["userId"], "demosGcrWeb2": {
        **copy.deepcopy(md),
        "checkedThrough": {
            "blockNumber": through, "timestamp": block_time(through, shift) * 1000},
    }}


def verify_result(*, signer: Ed25519PrivateKey = VERIFIER, signed_digest: str | None = None,
                  **changes: object) -> dict:
    """A signed VerifyResult for the base claim (DACS-2 §7.5)."""
    unsigned = {
        "resultVersion": "1",
        "scheme": SCHEME,
        "identifier": f"github:{NAME.lower()}",
        "recipeVersion": 1,
        "method": METHOD,
        "decision": "pass",
        "reason": "link confirmed",
        "attestation": {
            "anchor": {"kind": "storage-program", "locator": "stor-demos-gcr-web2-evidence"},
            "contentHash": sha256_hex(b"demos-gcr-web2-evidence"),
        },
        "data": result_data(metadata()),
        "fetchedAt": FETCHED_AT,
        "verifiedAt": RECORDED_AT,
        "validUntil": EXPIRY,
        **changes,
    }
    unsigned = {name: member for name, member in unsigned.items() if member is not None}
    return {**unsigned, "signature": {
        "algorithm": "ed25519",
        "signer": f"key:{account(signer)}",
        "value": sign(signer, "dacs-verifyresult:v1:",
                      signed_digest or sha256_hex(compact(unsigned))),
    }}


def requirement(method: str = METHOD, *, asks: dict | None = None, **changes: object) -> dict:
    """``asks`` holds the parameters besides the method."""
    return {"scheme": SCHEME, "verificationRequired": True,
            "parameters": {"verificationMethod": method, **(asks or {})}, **changes}


RECIPE = {
    "scheme": SCHEME,
    "recipeVersion": 1,
    "defaultMethod": {"kind": METHOD},
    "defaultMaxAgeSec": MAX_AGE_SEC,
    "availability": "live",
}

# What a vector of each operation uses for each member that it does not state.
BASE = {
    "verify": {
        "claim": claim(), "recipe": RECIPE, "demosView": view(), "fetchedAt": FETCHED_AT},
    "admit-result": {
        "claim": claim(), "recipe": RECIPE, "requirement": requirement(),
        "demosView": view(), "fetchedAt": FETCHED_AT, "offeredResult": verify_result(),
        "expectedVerifier": f"key:{account(VERIFIER)}"},
    "use": {
        "storedResult": verify_result(), "recipe": RECIPE, "requirement": requirement(),
        "demosView": view(last=USE_CLOSING), "timeOfUse": {"kind": "current", "at": USED_AT},
        "sr1Roots": {}, "expectedVerifier": f"key:{account(VERIFIER)}",
        "issuedNonce": ISSUED_NONCE},
}


def vector(operation: str, name: str, expected: str, rule: str, note: str,
           **members: object) -> dict:
    stated = {member: value for member, value in members.items()
              if value is not None and value != BASE[operation].get(member)}
    return {"name": name, "operation": operation, "expected": expected,
            "rule": rule, "note": note, **stated}


def verify(name: str, expected: str, rule: str, note: str, *, source: dict | None = None,
           md: dict | None = None, ref: str | None = None, demos: dict | None = None,
           fetched_at: int = FETCHED_AT, shift: int = 0, number: str | None = None,
           through: int = CHECKPOINT, **members: object) -> dict:
    """``source`` is the link transaction; the claim and the view follow from it."""
    source = source or link()
    if md is None:
        md = metadata(source) if number is None else metadata(source, userId=number)
    want = None
    if expected == "pass":
        want = {"method": METHOD, "decision": "pass", "verifiedAt": md["recordedAt"],
                "fetchedAt": fetched_at, "data": result_data(md, through, shift)}
    return vector("verify", name, expected, rule, note, claim=claim(md, ref),
                  demosView=view(source=source, shift=shift) if demos is None else demos,
                  fetchedAt=fetched_at, want=want, **members)


def passing_cases() -> list[dict]:
    cases = [verify(
        "github-post-link", "pass", "DGWR-2",
        "An authenticated, confirmed link with a listed acceptance rule and no later removal.")]
    for platform, kind in (
        ("twitter", "notarized-link"), ("github", "notarized-link"),
        ("discord", "notarized-link"), ("discord", "post-link"),
        ("telegram", "post-link"),
    ):
        cases.append(verify(
            f"{platform}-{kind}", "pass", "DGWR-3", "A listed acceptance rule for this platform.",
            source=link(platform, kind=kind)))
    text_proof = link(kind="notarized-link", proof='{"version": "0.1", "data": "ab"}')
    list_without_link = changed(view(), indexerLinks=[])
    return [
        *cases,
        verify("leading-at-sign-is-kept", "pass", "WCR-1",
               "Only ASCII letter case changes between the stored username and the identifier.",
               source=link("telegram", username="@Example_User"), ref="telegram:@example_user"),
        verify("other-reserved-characters-are-kept", "pass", "WCR-1",
               "Only the question mark ends an identifier. The other characters stay as they are.",
               source=link("discord", username="A:b%c&d=e"), ref="discord:a:b%c&d=e"),
        verify("reference-with-a-parameter", "pass", "WCR-1",
               "Parameters are not part of the identifier (CF-3).",
               ref="github:example-user?note=x"),
        verify("user-number-as-json-number", "pass", "DGWR-2",
               "A safe integer and its decimal string are the same user number.",
               source=link(userId=1234567), number=NUMBER),
        verify("user-number-as-json-number-with-fraction-zero", "pass", "DGWR-2",
               "1234567.0 is the same JSON number as 1234567.",
               source=link(userId=1234567.0), number=NUMBER),
        verify("proof-carried-as-a-string", "pass", "DGWR-2",
               "A proof carried as a string is hashed as that JSON string, not as the object in it.",
               source=text_proof),
        verify("same-record-read-again", "pass", "DGWR-5",
               "The same source transaction read 200 days later keeps its verifiedAt.",
               shift=200 * 86_400, fetched_at=FETCHED_AT + 200 * 86_400_000),
        verify("inert-parser-rules-ignored", "pass", "PRA-4",
               "The method is method-native, so parserRules that would never match change nothing.",
               recipe={**RECIPE, "parserRules": {"format": "raw", "matcher": "never-matches"}}),
        verify("indexer-list-without-the-link", "pass", "DGWR-1",
               "An Indexer list is discovery data, so a missing entry there decides nothing.",
               demos=list_without_link),
    ]


def input_cases() -> list[dict]:
    no_number = metadata()
    del no_number["userId"]
    question = link("discord", username="who?x=1")
    source = {"txHash": link()["txHash"], "blockNumber": INCLUSION_BLOCK}
    decomposed = "Jose\u0301"
    lowercase_composes = "H\u0331x"
    return [
        verify("uppercase-identifier", "error", "WCR-1",
               "The stored spelling is not the identifier form, and a verifier does not repair it.",
               ref="github:Example-User"),
        verify("uppercase-platform", "error", "WCR-1",
               "The platform is lowercase in the identifier too.", ref="GitHub:example-user"),
        verify("empty-username", "error", "WCR-1", "An empty username has no claim form.",
               source=link("telegram", username="")),
        verify("username-with-a-question-mark", "error", "WCR-1",
               "The question mark would start the parameters.", source=link("discord", username="who?")),
        verify("question-mark-read-as-a-parameter", "error", "WCR-1",
               "The reference names who with a parameter, the stored username is another one.",
               source=question, ref="discord:who?x=1"),
        verify("username-with-whitespace", "error", "WCR-1",
               "The stored username starts with a space, so it has no claim form.",
               source=link("telegram", username=" Example_User")),
        verify("username-with-a-control-character", "error", "WCR-1",
               "U+200B has the general category Cf, so the username has no claim form.",
               source=link("discord", username="Example\u200bUser")),
        verify("username-not-in-nfc", "error", "WCR-1",
               "CF-1 would change the stored username, so no signed bundle can carry it.",
               source=link("discord", username=decomposed)),
        verify("lowercase-form-not-in-nfc", "error", "WCR-1",
               "CF-1 leaves the stored username as it is but would change its lowercase form.",
               source=link("discord", username=lowercase_composes)),
        {**verify("reference-of-another-scheme", "error", "WCR-1",
                  "The method verifies cci-web2 claims only."),
         "claim": {**claim(), "ref": "domain:example.com"}},
        verify("unregistered-platform", "error", "WCR-1",
               "The platform is outside the four registered values.",
               md=metadata(platform="mastodon")),
        verify("metadata-without-user-number", "error", "WCR-2",
               "The user number is a required part of the metadata.", md=no_number),
        verify("metadata-with-an-extra-field", "error", "WCR-2",
               "The metadata has exactly the members of its type.", md=metadata(displayName="Example")),
        verify("metadata-user-number-as-json-number", "error", "WCR-2",
               "In the metadata userId is a decimal string.", md=metadata(userId=1234567)),
        verify("metadata-user-number-with-leading-zero", "error", "WCR-2",
               "userId has no leading zeros.", md=metadata(userId="01234567")),
        verify("account-in-uppercase-hex", "error", "WCR-2",
               "account is 64 lowercase hex characters.",
               md=metadata(account=account(OWNER).upper())),
        verify("transaction-hash-too-short", "error", "WCR-2",
               "txHash is 64 lowercase hex characters.",
               md=metadata(sourceTransaction={**source, "txHash": "ab"})),
        verify("negative-block-number", "error", "WCR-2",
               "blockNumber is a non-negative safe integer.",
               md=metadata(sourceTransaction={**source, "blockNumber": -1})),
        verify("inclusion-time-beyond-the-safe-range", "error", "WCR-2",
               "recordedAt is a non-negative safe integer.", md=metadata(recordedAt=2**53)),
    ]


def resolution_cases() -> list[dict]:
    return [
        verify("demos-view-unavailable", "indeterminate", "DGWR-1",
               "No authenticated answer from Demos is not a refusal.", demos={"available": False}),
        verify("indexer-answer-alone", "indeterminate", "DGWR-1",
               "An Indexer entry equal to the metadata is discovery data only.",
               demos={"available": False, "indexerLinks": [metadata()]}),
        verify("source-transaction-unresolved", "indeterminate", "DGWR-1",
               "No authenticated block carries a transaction with this hash.",
               md=metadata(sourceTransaction={
                   "txHash": link(label="nowhere")["txHash"], "blockNumber": INCLUSION_BLOCK})),
        verify("inclusion-block-not-finalized", "indeterminate", "DGWR-1",
               "The block that carries the link transaction is not finalized.",
               demos=block_changed(view(), INCLUSION_BLOCK, finalized=False)),
        verify("committed-result-not-authenticated", "indeterminate", "DGWR-1",
               "The result of the link transaction can't be authenticated.",
               demos=block_changed(view(), INCLUSION_BLOCK, resultsAuthenticated=False)),
    ]


def account_cases() -> list[dict]:
    """The linked account, the sender and the account of a bot attestation (DGWR-2)."""
    for_owner = link("telegram", sender=OTHER, linked=OWNER)
    notarized = link("telegram", kind="notarized-link", sender=OTHER)
    return [
        verify("bot-attestation-sent-by-another-account-claimed-for-the-sender", "fail", "DGWR-2",
               "The account values do not agree; the claim names one of them.",
               md=metadata(for_owner, account=account(OTHER)), demos=view(source=for_owner)),
        verify("bot-attestation-sent-by-another-account-claimed-for-the-linked-account",
               "fail", "DGWR-2", "The account values do not agree; the claim names the other one.",
               source=for_owner),
        verify("bot-attestation-names-another-account", "fail", "DGWR-2",
               "The account of the attestation does not agree with the transaction.",
               source=link("telegram", sender=OTHER)),
        verify("notarized-link-with-another-attested-account", "fail", "DGWR-2",
               "DGWR-2 compares an attestation in every kind of link transaction. The schedule has "
               "the bot attestation, which DGWR-3 lists for telegram, so only the attested account "
               "is wrong.",
               source=notarized, demos=changed(
                   view(source=notarized), ruleSchedule=schedule(notarized, "bot-attestation"))),
        *(verify(f"{kind}-sent-by-another-account", "fail", "DGWR-2",
                 "The account values of the transaction do not agree.",
                 source=link(kind=kind, sender=OTHER, linked=OWNER))
          for kind in ("post-link", "notarized-link")),
    ]


def match_cases() -> list[dict]:
    payment = transaction("payment", "payment", OWNER, "confirmed")
    return [
        verify("leading-at-sign-removed", "fail", "DGWR-2",
               "The stored username starts with @, the identifier dropped it.",
               source=link("telegram", username="@Example_User"), ref="telegram:example_user"),
        verify("stored-username-trimmed", "error", "DGWR-2",
               "The stored username starts with a space and has no claim form. The claim dropped it.",
               md=metadata(link("telegram")),
               demos=view(source=link("telegram", username=" Example_User"))),
        verify("wrong-account", "fail", "DGWR-2",
               "The link transaction links the platform account to another Demos account.",
               md=metadata(account=account(OTHER))),
        verify("wrong-platform", "fail", "DGWR-2",
               "The link transaction names github, the claim names discord.",
               md=metadata(platform="discord")),
        verify("wrong-username", "fail", "DGWR-2", "The link transaction names another username.",
               md=metadata(username="Somebody-Else")),
        verify("identifier-names-another-username", "fail", "DGWR-2",
               "The metadata is right, the identifier is not its WCR-1 form.",
               ref="github:somebody-else"),
        verify("username-letter-case-changed-in-metadata", "fail", "DGWR-2",
               "The metadata username is compared byte for byte with the stored one.",
               md=metadata(username="example-user")),
        verify("wrong-user-number", "fail", "DGWR-2",
               "The same username with another user number is another platform account.",
               md=metadata(userId=OTHER_NUMBER)),
        verify("link-without-a-user-number", "fail", "DGWR-2",
               "null names no user number, so the claimed one has no source.",
               source=link(userId=None), number=NUMBER),
        verify("link-with-a-user-number-in-another-form", "error", "DGWR-2",
               "A userId with a leading zero is outside the two forms of a user number.",
               source=link(userId="0" + NUMBER), number=NUMBER),
        verify("link-username-without-a-claim-form", "error", "DGWR-2",
               "The transaction carries the decomposed spelling that CF-1 would change.",
               md=metadata(username="Jos\u00e9"),
               demos=view(source=link(username="Jose\u0301"))),
        verify("wrong-proof-reference", "fail", "DGWR-2", "proofDigest belongs to another proof.",
               md=metadata(proofDigest=sha256_hex(b"another proof"))),
        verify("wrong-source-transaction", "fail", "DGWR-2",
               "The hash resolves to an authenticated transaction that is not a link.",
               md=metadata(sourceTransaction={
                   "txHash": payment["txHash"], "blockNumber": INCLUSION_BLOCK}),
               demos=view({INCLUSION_BLOCK: [payment]})),
        verify("wrong-block-number", "fail", "DGWR-2",
               "The link transaction is in block 1200, the metadata names 1201.",
               md=metadata(sourceTransaction={
                   "txHash": link()["txHash"], "blockNumber": INCLUSION_BLOCK + 1})),
        verify("wrong-inclusion-time", "fail", "DGWR-2",
               "recordedAt differs from the authenticated inclusion block timestamp.",
               md=metadata(recordedAt=RECORDED_AT - 5_000)),
        verify("link-transaction-failed", "fail", "DGWR-2",
               "A block carries the transaction, and its committed result is failed.",
               source=link(result="failed")),
    ]


def acceptance_cases() -> list[dict]:
    base = view()
    return [
        verify("unknown-acceptance-rule", "indeterminate", "DGWR-3",
               "The network enforced a rule that DGWR-3 does not list.",
               demos=changed(base, ruleSchedule=schedule(link(), "unlisted-rule"))),
        verify("acceptance-rule-of-another-platform", "indeterminate", "DGWR-3",
               "The rule is listed, but not for github.",
               demos=changed(base, ruleSchedule=schedule(link(), "bot-attestation"))),
        verify("telegram-notarized-link", "indeterminate", "DGWR-3",
               "The notarized response is not listed for telegram.",
               source=link("telegram", kind="notarized-link")),
        verify("rule-schedule-not-authenticated", "indeterminate", "DGWR-3",
               "The rule in force can't be authenticated.",
               demos=changed(base, ruleSchedule={**schedule(link()), "authenticated": False})),
        verify("no-published-rule-schedule", "indeterminate", "DGWR-3",
               "The network publishes no authenticated rule schedule.",
               demos=changed(base, ruleSchedule=None)),
        verify("rule-schedule-ends-before-inclusion", "indeterminate", "DGWR-3",
               "The schedule ends at 1199. The rule at 1200 is unknown before the verifier "
               "considers the removal at 1202.",
               demos=changed(view({CHECKPOINT: [removal(userId=NUMBER)]}),
                             ruleSchedule=schedule(link(), through=INCLUSION_BLOCK - 1))),
        verify("listed-rule-starts-after-inclusion", "indeterminate", "DGWR-3",
               "A rule that activates after the inclusion block does not apply to that block.",
               demos=changed(base, ruleSchedule=schedule(
                   link(), from_block=INCLUSION_BLOCK + 1))),
    ]


def later_state_cases() -> list[dict]:
    """Every row of the removal table, then the read itself."""
    def after(name: str, expected: str, note: str, *later: dict, source: dict | None = None,
              earlier: dict[int, list[dict]] | None = None, missing: tuple[int, ...] = (),
              unread: int | None = None, **changes: object) -> dict:
        demos = view({CHECKPOINT: list(later), **(earlier or {})}, source=source, missing=missing)
        if unread is not None:
            demos = block_changed(demos, unread, resultsAuthenticated=False)
        return verify(name, expected, "DGWR-4", note, source=source,
                      demos=changed(demos, **changes))

    notarized = link(kind="notarized-link")
    second = link(label="second-link", username=OTHER_NAME, userId=OTHER_NUMBER)
    sent_by_another = link(label="second-link", username=OTHER_NAME, userId=OTHER_NUMBER,
                           sender=OTHER, linked=OWNER)
    same_number = link(label="earlier-link", username=OTHER_NAME)
    attested = link("telegram")
    by_other_name = removal(username=OTHER_NAME)
    first_in_block = view({INCLUSION_BLOCK: [removal(userId=NUMBER)]})
    first_in_block["blocks"][0]["transactions"].reverse()
    relink = link(label="relink")
    late_rules = schedule(link(), through=INCLUSION_BLOCK)
    no_record = {**schedule(link()), "blocksWithoutCompleteRecord": [INCLUSION_BLOCK + 1]}
    return [
        after("notarized-removal-of-a-post-link", "indeterminate",
              "The removal names this link and applies only to notarized links.",
              removal(kind="notarized-removal", username=NAME)),
        after("notarized-removal-of-another-user-number", "pass",
              "Without its restriction, the removal would not touch this link either.",
              removal(kind="notarized-removal", userId=OTHER_NUMBER)),
        after("notarized-removal-of-a-notarized-link", "fail", "The removal names the username.",
              removal(kind="notarized-removal", username=NAME), source=notarized),
        after("removal-with-a-user-number-in-another-form", "indeterminate",
              "A userId with a leading zero is outside the two forms of a user number.",
              removal(userId="0" + NUMBER)),
        after("removed-by-user-number", "fail", "The removal names the user number.",
              removal(userId=NUMBER)),
        after("removed-by-json-number", "fail",
              "1234567.0 is the same user number as the string 1234567.",
              removal(userId=1234567.0)),
        after("removed-by-user-number-with-null-username", "fail", "A null username names none.",
              removal(userId=NUMBER, username=None)),
        after("removed-by-both-names", "fail", "Both names match.",
              removal(userId=NUMBER, username=NAME)),
        after("removed-by-username", "fail", "The removal names only the exact stored username.",
              removal(username=NAME)),
        after("removed-by-username-with-null-user-number", "fail",
              "null names no user number, so the username decides.",
              removal(userId=None, username=NAME)),
        after("removed-by-username-with-empty-user-number", "fail",
              "An empty string names no user number, so the username decides.",
              removal(userId="", username=NAME)),
        after("removal-with-only-the-username-matching", "indeterminate",
              "The username matches, the user number is another one.",
              removal(userId=OTHER_NUMBER, username=NAME)),
        after("removal-with-only-the-user-number-matching", "indeterminate",
              "The user number matches, the username is another one.",
              removal(userId=NUMBER, username=OTHER_NAME)),
        after("removal-of-another-user-number", "pass", "The removal names another user number.",
              removal(userId=OTHER_NUMBER)),
        after("removal-of-another-username", "indeterminate",
              "The removal alone does not show which user number the other username stood for.",
              by_other_name),
        after("removal-with-another-letter-case", "indeterminate",
              "A username matches only byte for byte, so this is another username.",
              removal(username=NAME.lower())),
        after("removal-that-names-nothing", "indeterminate", "Neither name is given.", removal()),
        after("removal-of-a-second-link-by-username", "pass",
              "The other username stood for another user number, and nothing else was removed.",
              by_other_name, earlier={INCLUSION_BLOCK + 1: [second]}),
        after("removal-of-an-earlier-second-link-by-username", "pass",
              "The second link is older than this one, and every block since then was read.",
              by_other_name, earlier={INCLUSION_BLOCK - 1: [second]}),
        after("other-username-of-the-same-user-number", "indeterminate",
              "An earlier link with that username names the same user number, so it does not "
              "settle another platform account.",
              by_other_name, earlier={INCLUSION_BLOCK - 1: [same_number]}),
        after("second-link-sent-by-another-account", "indeterminate",
              "The account did not send the second link itself, so that link settles nothing.",
              by_other_name, earlier={INCLUSION_BLOCK - 1: [sent_by_another]}),
        after("removal-before-the-second-link-in-its-block", "pass",
              "The first removal comes before the second link in ledger order.",
              by_other_name, earlier={
                  INCLUSION_BLOCK - 1: [removal(label="first", userId=OTHER_NUMBER), second]}),
        after("other-username-whose-link-was-removed-before", "indeterminate",
              "The second link no longer stood, so the username stood for something else.",
              by_other_name,
              earlier={INCLUSION_BLOCK - 1: [second, removal(label="first", userId=OTHER_NUMBER)]}),
        after("other-username-whose-link-was-removed-in-the-same-block", "indeterminate",
              "Block 1202 removes the second link and then has the removal of its username.",
              removal(label="first", userId=OTHER_NUMBER), by_other_name,
              earlier={INCLUSION_BLOCK + 1: [second]}),
        after("unread-block-after-the-second-link", "indeterminate",
              "Block 1199 is missing, so the second link may have been removed there.",
              by_other_name, earlier={INCLUSION_BLOCK - 2: [second]},
              missing=(INCLUSION_BLOCK - 1,)),
        after("notarized-removal-with-a-second-post-link", "indeterminate",
              "The removal does not apply to the second link, so that link settles nothing.",
              removal(kind="notarized-removal", username=OTHER_NAME), source=notarized,
              earlier={INCLUSION_BLOCK + 1: [second]}),
        after("notarized-removal-with-a-second-notarized-link", "pass",
              "The removal applies to the second link, which stood for another user number.",
              removal(kind="notarized-removal", username=OTHER_NAME), source=notarized,
              earlier={INCLUSION_BLOCK + 1: [{**second, "kind": "notarized-link"}]}),
        after("replaced-by-a-later-link", "fail",
              "A later confirmed link of the same user number takes the place of this one.",
              link(label="replacement", username="Example-Renamed", userId=1234567)),
        after("later-link-without-a-user-number", "indeterminate",
              "The later link does not show which platform account it names.",
              link(label="no-number", userId=None)),
        after("later-link-with-a-user-number-in-another-form", "indeterminate",
              "A userId with a leading zero is outside the two forms of a user number.",
              link(label="other-form", userId="0" + NUMBER)),
        after("later-link-sent-by-another-account", "indeterminate",
              "The later link is for this account, and another account sent it.",
              link("telegram", label="sent-by-another", username="Somebody_Else",
                   userId=OTHER_NUMBER, sender=OTHER, linked=OWNER), source=attested),
        after("bot-attested-link-removed", "fail", "The linked account removed the link.",
              removal("telegram", userId="4234567"), source=attested),
        after("later-link-of-another-user-number", "pass",
              "An account can link several accounts of one platform.",
              link(label="another", username="Somebody-Else", userId=OTHER_NUMBER)),
        after("removal-on-another-platform", "pass",
              "The same names on discord do not touch a github link.",
              removal("discord", userId=NUMBER, username=NAME)),
        after("removal-by-another-account", "pass",
              "A removal takes away a link of the account that sends it.",
              removal(sender=OTHER, userId=NUMBER)),
        after("later-link-of-another-account", "pass",
              "A pass speaks only about the links of the named Demos account.",
              link(label="second-account", sender=OTHER)),
        after("removal-with-failed-result", "pass", "A removal that failed changed nothing.",
              removal(result="failed", userId=NUMBER)),
        after("unclear-then-removed", "fail", "One removal decides, whatever else is unclear.",
              by_other_name, removal(label="second-removal", userId=NUMBER)),
        after("removed-later-in-the-same-block", "fail",
              "Later means later in ledger order, also within the inclusion block.",
              earlier={INCLUSION_BLOCK: [removal(userId=NUMBER)]}),
        verify("removal-before-the-link-in-the-same-block", "pass", "DGWR-4",
               "The removal comes first in ledger order.", demos=first_in_block),
        after("removed-then-linked-again-old-source", "fail",
              "The new link does not revive the old source transaction.",
              relink, earlier={INCLUSION_BLOCK + 1: [removal(userId=NUMBER)]}),
        linked_again(relink),
        linked_again_with_the_same_attestation(),
        after("unread-block", "indeterminate",
              "Block 1201 is missing, so a removal there would go unseen.",
              missing=(INCLUSION_BLOCK + 1,)),
        after("removal-found-although-a-block-is-unread", "fail",
              "Block 1201 has no authenticated results. One confirmed removal decides, whatever that "
              "block holds.",
              removal(userId=NUMBER), unread=INCLUSION_BLOCK + 1),
        verify("block-results-not-authenticated", "indeterminate", "DGWR-4",
               "Without its results, block 1201 does not count as read.",
               demos=block_changed(view(), INCLUSION_BLOCK + 1, resultsAuthenticated=False)),
        after("later-rules-not-authenticated", "indeterminate",
              "The schedule is authenticated only up to block 1200, so 1201 does not count as read.",
              ruleSchedule=late_rules),
        after("removal-beyond-the-rule-schedule", "indeterminate",
              "The schedule ends at 1201. The confirmed removal in unread block 1202 is unclear.",
              removal(userId=NUMBER), ruleSchedule=schedule(link(), through=CHECKPOINT - 1)),
        after("later-rules-do-not-meet-the-condition", "indeterminate",
              "The rules in force at block 1201 do not satisfy DGWR-4's completeness requirement, "
              "so it does not count as read.",
              ruleSchedule=no_record),
        verify("view-ends-before-a-closing-block", "indeterminate", "DGWR-4",
               "Block 1203 is finalized and is the newest one the verifier has. It is not later than "
               "fetchedAt, so the view can lag.", demos=view(last=CLOSING - 1)),
        verify("closing-block-not-finalized", "indeterminate", "DGWR-4",
               "Block 1204 is later than fetchedAt and is not finalized, so it closes nothing.",
               demos=block_changed(view(), CLOSING, finalized=False)),
        after("gap-before-the-closing-block", "indeterminate",
              "Every block up to 1202 was read, but block 1203 is missing. It could be the closing "
              "block itself, so the checkpoint is unknown.", missing=(CLOSING - 1,)),
        verify("fetched-before-the-link-was-committed", "indeterminate", "DGWR-4",
               "Block 1201 commits the result of the link and is later than fetchedAt. The checkpoint "
               "is before the inclusion block.", fetched_at=RECORDED_AT + 5_000),
        after("removal-without-a-committed-result", "pass",
              "Block 1204 commits the results of block 1203 and is later than fetchedAt. The "
              "checkpoint is 1202.",
              earlier={CLOSING - 1: [removal(userId=NUMBER)]}),
        verify("first-later-block-closes", "pass", "DGWR-4",
               "Block 1203 is the first block later than fetchedAt, so the checkpoint is 1201. Block "
               "1204 states an earlier time and changes nothing, because ledger order decides. The "
               "removal in block 1202 counts at the next read.",
               demos=block_changed(block_changed(
                   view({CHECKPOINT: [removal(userId=NUMBER)]}, last=CLOSING + 1),
                   CLOSING - 1, timestamp=INCLUSION_TIME + 36),
                   CLOSING, timestamp=INCLUSION_TIME + 34), through=CHECKPOINT - 1),
    ]


def linked_again(source: dict) -> dict:
    demos = view({INCLUSION_BLOCK + 1: [removal(userId=NUMBER)], CHECKPOINT: [source]})
    return verify("linked-again-new-source", "pass", "DGWR-4",
                  "The new link passes with its own source transaction and inclusion time.",
                  md=metadata(source, block=CHECKPOINT), demos=demos)


def linked_again_with_the_same_attestation() -> dict:
    """The first link is in block 1200. Every later block is a year later."""
    proof = copy.deepcopy(PROFILES["telegram"]["proof"])
    proof["payload"]["timestamp"] = RECORDED_AT - 60_000
    first = link("telegram", proof=proof)
    again = link("telegram", label="relink", proof=proof)
    demos = view({
        INCLUSION_BLOCK + 1: [removal("telegram", userId=PROFILES["telegram"]["userId"])],
        CHECKPOINT: [again]}, source=first, shift=MAX_AGE_SEC)
    return verify(
        "telegram-linked-again-with-an-old-attestation", "pass", "DGWR-5",
        "The attestation states a time one minute before the first link. A year later the link is "
        "removed and made again with the same proof. The method authenticates no attestation time, "
        "so verifiedAt is the time of the new link.",
        md=metadata(again, block=CHECKPOINT,
                    recordedAt=block_time(CHECKPOINT, MAX_AGE_SEC) * 1000),
        demos=demos, fetched_at=FETCHED_AT + MAX_AGE_SEC * 1000, shift=MAX_AGE_SEC)


def result_cases() -> list[dict]:
    def admit(name: str, expected: str, rule: str, note: str, *, method: str = METHOD,
              fetched_at: int = FETCHED_AT, **changes: object) -> dict:
        return vector("admit-result", name, expected, rule, note, fetchedAt=fetched_at,
                      requirement=requirement(method), offeredResult=verify_result(**changes))

    extra = result_data(metadata())
    extra["demosGcrWeb2"]["displayName"] = "Example"
    no_checkpoint = result_data(metadata())
    del no_checkpoint["demosGcrWeb2"]["checkedThrough"]
    return [
        admit("conforming-result", "accept", "DGWR-5",
              "The result a conforming verifier writes for the base case."),
        admit("result-without-valid-until", "accept", "DGWR-5",
              "validUntil is optional; defaultMaxAgeSec then applies.", validUntil=None),
        admit("result-with-an-invalid-signature", "reject", "CRQ-1",
              "The verifier's signature belongs to another result. All else is as in the base case.",
              signed_digest="00" * 32),
        admit("result-signed-by-another-key", "reject", "CRQ-1",
              "The signature is valid, and its signer is not the authenticated verifier.",
              signer=OTHER),
        admit("verified-at-is-the-query-time", "reject", "DGWR-5",
              "Reading the record does not renew it.", verifiedAt=FETCHED_AT),
        admit("fetched-at-is-not-the-query-time", "reject", "DGWR-5",
              "fetchedAt says when the verifier read the record.", fetchedAt=FETCHED_AT + 1),
        admit("fetched-before-the-inclusion", "reject", "DGWR-5",
              "The query can't precede the block it read.",
              fetchedAt=RECORDED_AT - 1, fetched_at=RECORDED_AT - 1),
        admit("valid-until-beyond-the-outer-limit", "reject", "DGWR-5",
              "validUntil is one millisecond too late.", validUntil=EXPIRY + 1),
        admit("valid-until-before-the-inclusion", "reject", "DGWR-5",
              "The window would end before it starts.", validUntil=RECORDED_AT - 1),
        admit("valid-until-is-not-a-number", "reject", "DGWR-5",
              "A boolean is not a time.", validUntil=True),
        admit("result-data-with-an-extra-value", "reject", "DGWR-2",
              "Only the authenticated values and checkedThrough belong in the data.", data=extra),
        admit("result-data-without-checked-through", "reject", "DGWR-4",
              "A reader can't see how far removals were read.", data=no_checkpoint),
        admit("tlsnotary-result-for-this-method", "reject", "DGWR-7",
              "A TLSNotary check of a cci-tlsn claim is another family.", method="tlsnotary"),
        admit("oauth-attested-result-for-this-method", "reject", "DGWR-7",
              "A sign-in at the platform is another family.", method="oauth-attested"),
    ]


def family_cases() -> list[dict]:
    """The other direction of DGWR-7: this result for a requirement on another method."""
    return [
        vector("admit-result", f"this-result-for-{method}", "reject", "DGWR-7", note,
               requirement=requirement(method))
        for method, note in (
            ("tlsnotary", "The verifier did not check a TLSNotary proof itself."),
            ("oauth-attested", "Nobody signed in at the platform for this result."),
        )
    ]


def bundle(presenter: Ed25519PrivateKey, result: dict, sign_with, *, md: dict | None = None,
           presented_by: str | None = None, more: tuple[str, ...] = (),
           session_nonce: str | None = ISSUED_NONCE) -> dict:
    """An IdentityBundle: the presenter's key claim, then the linked account."""
    presenter_ref = f"key:{account(presenter)}"
    linked = claim(md)
    linked["verifiedBy"] = {
        "anchor": {"kind": "storage-program", "locator": "stor-demos-gcr-web2-result"},
        "contentHash": sha256_hex(compact(result)),
        "recipeVersion": 1,
    }
    unsigned = {
        "bundleVersion": "1",
        "presentedBy": presented_by or presenter_ref,
        "presentedAt": USED_AT - 1_000,
        "claims": [{"ref": presenter_ref}, *({"ref": ref} for ref in more), linked],
    }
    if session_nonce is not None:
        unsigned["sessionNonce"] = session_nonce
    return {**unsigned, "presentation": sign_with(sha256_hex(compact(unsigned)))}


def per_claim(*signers: tuple[str, Ed25519PrivateKey]):
    def build(digest: str) -> dict:
        return {"kind": "per-claim", "signatures": [
            {"ref": ref, "signature": sign(private, "dacs-bundle-presentation:v1:", digest)}
            for ref, private in signers]}
    return build


def siwd(wallet: Ed25519PrivateKey, *, bound_digest: str | None = None,
         nonce: str | None = ISSUED_NONCE, nonce_last: bool = False):
    """DACS-1 §6.3.2: the wallet signs a message with the nonce and the payload."""
    def build(digest: str) -> dict:
        payload = f"dacs-bundle-presentation:v1:{bound_digest or digest}".encode("ascii")
        address = f"0x{account(wallet)}"
        nonce_line = [] if nonce is None else [f"Nonce: {nonce}"]
        message = "\n".join((
            "agent.example wants you to sign in with your Demos account:", address, "",
            "Sign DACS bundle presentation", "", "URI: https://agent.example", "Version: 1",
            "Chain ID: 1", *([] if nonce_last else nonce_line),
            "Issued At: 2026-05-28T20:27:49Z",
            "Resources:", f"- dacs:{payload.hex()}", *(nonce_line if nonce_last else [])))
        return {"kind": "siwd", "message": message, "address": address,
                "signature": f"0x{wallet.sign(message.encode('utf-8')).hex()}"}
    return build


def session_key(root: Ed25519PrivateKey | None, *, bound_key: str | None = None,
                bound_digest: str | None = None, signed_digest: str | None = None):
    def build(digest: str) -> dict:
        value = {"kind": "session-key", "key": account(SESSION),
                 "signature": sign(SESSION, "dacs-bundle-presentation:v1:",
                                   signed_digest or digest)}
        if root is not None:
            value["rootBinding"] = sign(root, "dacs-session-binding:v1:",
                                        bound_key or account(SESSION), bound_digest or digest)
        return value
    return build


def sr1_root(root: Ed25519PrivateKey):
    def build(digest: str) -> dict:
        return {"kind": "sr1-root", "rootClaim": f"did:demos:agent:{account(root)}",
                "aggregateSignature": sign(root, "dacs-bundle-presentation:v1:", digest)}
    return build


def own(private: Ed25519PrivateKey) -> tuple[str, Ed25519PrivateKey]:
    return f"key:{account(private)}", private


def use_cases() -> list[dict]:
    def use(name: str, expected: str, rule: str, note: str, *,
            presenter: Ed25519PrivateKey = OWNER, sign_with=None, result: dict | None = None,
            md: dict | None = None, presented_by: str | None = None, more: tuple[str, ...] = (),
            member: str | None = None, controlled: bool = True, tier: str | None = None,
            session_nonce: str | None = ISSUED_NONCE, **members: object) -> dict:
        result = verify_result() if result is None else result
        member = member or expected
        presented = bundle(presenter, result, sign_with or per_claim(own(presenter)),
                           md=md, presented_by=presented_by, more=more,
                           session_nonce=session_nonce)
        # An error refuses the result itself, so there are no parts to state.
        want = None if expected == "error" else {
            "member": member, "presenterControlled": controlled,
            "identityTier": tier or ("verified" if member == "pass" else "self-declared")}
        return vector("use", name, expected, rule, note, bundle=presented, storedResult=result,
                      want=want, **members)

    def now(at: int, kind: str = "current") -> dict:
        return {"kind": kind, "at": at}

    def later(*transactions: dict, missing: tuple[int, ...] = ()) -> dict:
        return view({LATER: list(transactions)}, last=USE_CLOSING, missing=missing)

    def settled_before(missing: tuple[int, ...] = ()) -> dict:
        second = link(label="second-link", username=OTHER_NAME, userId=OTHER_NUMBER)
        return view({INCLUSION_BLOCK: [second], LATER: [removal(username=OTHER_NAME)]},
                    last=USE_CLOSING, missing=missing)

    # Another transaction than the base link, so it has its own hash.
    notarized = link(label="notarized-source", kind="notarized-link")
    by_notary = removal(kind="notarized-removal", username=NAME)
    disabled = {**RECIPE, "availability": "disabled"}
    agent = f"did:demos:agent:{account(OWNER)}"
    owner_key = f"key:{account(OWNER)}"
    did = f"did:demos:agent:{account(OTHER)}"
    removed = later(removal(userId=NUMBER))
    missing_platform = result_data(metadata())
    del missing_platform["platform"]
    telegram = link("telegram")
    attested = metadata(telegram)

    def telegram_use(name: str, expected: str, rule: str, note: str, data: dict,
                     **members: object) -> dict:
        return use(name, expected, rule, note, md=attested,
                   result=verify_result(identifier="telegram:example_user", data=data),
                   demosView=view(source=telegram, last=USE_CLOSING),
                   requirement=requirement(asks={"platform": "github"}), **members)

    return [
        use("presented-under-the-linked-account", "pass", "WCR-3",
            "The linked Demos account signs the bundle itself."),
        use("stored-pass-signed-by-another-key", "error", "CRQ-1",
            "The result's signature is valid, and its signer is not the expected verifier. The "
            "linked account presents the bundle.", result=verify_result(signer=OTHER)),
        use("co-signed-by-the-linked-account", "pass", "WCR-3",
            "Another key presents the bundle, and the linked account signs the same bundle.",
            presenter=OTHER, more=(agent,), sign_with=per_claim(own(OTHER), (agent, OWNER))),
        use("siwd-by-the-linked-account", "pass", "WCR-3",
            "The wallet of the linked account signs a message that carries this bundle.",
            sign_with=siwd(OWNER), session_nonce=None),
        use("siwd-by-another-account", "fail", "WCR-3",
            "The wallet of another account signs the message.",
            presenter=OTHER, sign_with=siwd(OTHER), session_nonce=None),
        use("siwd-for-another-bundle", "fail", "WCR-3",
            "The linked account signed the message, and its Resources carry another bundle.",
            sign_with=siwd(OWNER, bound_digest="00" * 32), session_nonce=None, controlled=False),
        use("siwd-without-a-nonce", "fail", "WCR-3",
            "The linked account signed the message for this bundle, and it has no Nonce line.",
            sign_with=siwd(OWNER, nonce=None), session_nonce=None, controlled=False),
        use("siwd-with-another-nonce", "fail", "WCR-3",
            "The linked account signed the message, and its Nonce is not the issued one.",
            sign_with=siwd(OWNER, nonce=OTHER_NONCE), session_nonce=None, controlled=False),
        use("siwd-with-the-nonce-behind-the-resources", "fail", "WCR-3",
            "The linked account signed the message with the issued nonce. Its Nonce line stands "
            "behind the Resources, so it is not the Nonce field of the message.",
            sign_with=siwd(OWNER, nonce_last=True), session_nonce=None, controlled=False),
        use("bundle-without-a-session-nonce", "fail", "WCR-3",
            "The linked account signed the bundle, and it carries no nonce for this session.",
            session_nonce=None, controlled=False),
        use("bundle-with-another-session-nonce", "fail", "WCR-3",
            "The linked account signed the bundle, and its sessionNonce is not the issued one.",
            session_nonce=OTHER_NONCE, controlled=False),
        use("copied-link", "fail", "WCR-3",
            "The link and its result are real, but another party presents them.", presenter=OTHER),
        use("copied-link-with-the-account-listed", "fail", "WCR-3",
            "The bundle lists the linked account, but that account did not sign.",
            presenter=OTHER, more=(owner_key,)),
        use("copied-link-with-changed-metadata", "fail", "WCR-3",
            "The bundle metadata names the presenter. The account in the result data counts.",
            presenter=OTHER, md=metadata(account=account(OTHER))),
        use("session-key-with-root-binding", "pass", "WCR-3",
            "The linked account signed a binding of this session key and this bundle.",
            presenter=SESSION, sign_with=session_key(OWNER)),
        use("session-key-without-root-binding", "fail", "WCR-3",
            "Nothing ties the session key to the linked account.",
            presenter=SESSION, sign_with=session_key(None)),
        use("session-key-signature-of-another-bundle", "fail", "WCR-3",
            "The root binding verifies, the signature of the session key does not.",
            presenter=SESSION, sign_with=session_key(OWNER, signed_digest="00" * 32),
            controlled=False),
        use("root-binding-of-another-bundle", "fail", "WCR-3",
            "The account signed this session key for another bundle.",
            presenter=SESSION, sign_with=session_key(OWNER, bound_digest="00" * 32)),
        use("root-binding-of-another-session-key", "fail", "WCR-3",
            "The account signed another session key for this bundle.",
            presenter=SESSION, sign_with=session_key(OWNER, bound_key=account(OTHER))),
        use("root-binding-by-another-account", "fail", "WCR-3",
            "Another Demos account signed the binding.",
            presenter=SESSION, sign_with=session_key(OTHER)),
        use("sr1-root-of-the-linked-account", "pass", "WCR-3",
            "SR-1 resolves the root key to the linked account.",
            sign_with=sr1_root(OWNER), sr1Roots={agent: account(OWNER)}),
        use("sr1-root-of-another-account", "fail", "WCR-3",
            "SR-1 resolves the root key to another account.",
            presenter=OTHER, sign_with=sr1_root(OTHER), sr1Roots={did: account(OTHER)}),
        use("link-as-presented-by", "fail", "WCR-4",
            "The claim supports the presenter and can't stand for one.",
            presented_by=claim()["ref"], member="pass", controlled=False),
        use("demos-view-unavailable-at-use", "indeterminate", "DGWR-8",
            "The consumer cannot authenticate the source transaction in an unavailable view.",
            demosView=changed(view(last=USE_CLOSING), available=False)),
        use("nothing-new-since-the-check", "pass", "DGWR-8",
            "The checkpoint is still the one in checkedThrough.",
            demosView=view(), timeOfUse=now(FETCHED_AT + 1_000)),
        use("removed-after-the-check", "fail", "DGWR-8",
            "Block 1204 removed the link after the result was stored.", demosView=removed),
        use("unclear-removal-after-the-check", "indeterminate", "DGWR-8",
            "Block 1204 has a removal of another username.",
            demosView=later(removal(username=OTHER_NAME))),
        use("unread-block-after-the-check", "indeterminate", "DGWR-8",
            "Block 1204 can't be read at the time of use.", demosView=later(missing=(LATER,))),
        use("notarized-source-removed-after-the-check", "fail", "DGWR-8",
            "Block 1204 has a removal that applies only to notarized links. The source transaction "
            "shows that this link is one; the stored result does not say so.",
            result=verify_result(data=result_data(metadata(notarized))), md=metadata(notarized),
            demosView=view({LATER: [by_notary]}, source=notarized, last=USE_CLOSING)),
        use("post-source-with-a-notarized-removal-after-the-check", "indeterminate", "DGWR-8",
            "The same removal, and the source transaction is a platform post.",
            demosView=later(by_notary)),
        use("source-transaction-unresolved-at-the-time-of-use", "indeterminate", "DGWR-8",
            "The consumer has every block after checkedThrough and can't resolve the source "
            "transaction, so it does not know which removals apply.",
            demosView=block_changed(view(last=USE_CLOSING), INCLUSION_BLOCK, transactions=[])),
        use("removal-of-a-second-link-from-before-the-check", "pass", "DGWR-8",
            "Block 1204 removes a second link by its username. That link is in block 1200, which "
            "the consumer reads again to settle the name.", demosView=settled_before()),
        use("unread-block-between-the-second-link-and-the-check", "indeterminate", "DGWR-8",
            "The same removal. Block 1201 can't be read, so the second link may have been removed "
            "there.", demosView=settled_before(missing=(INCLUSION_BLOCK + 1,))),
        use("recipe-not-live", "error", "CRQ-2",
            "The latest recipe version is disabled, and the requirement names no version. The "
            "preflight refuses it before the pass can count.", recipe=disabled),
        use("recipe-not-live-with-an-explicit-version", "error", "RAV-3",
            "The requirement names the disabled version itself.",
            recipe=disabled, requirement=requirement(recipeVersion=1)),
        use("live-recipe-with-a-schedule-that-ends-early", "indeterminate", "DGWR-8",
            "The recipe may be used. The rule schedule is complete only up to block 1203, so block "
            "1204 does not count as read.",
            demosView=changed(view(last=USE_CLOSING),
                              ruleSchedule=schedule(link(), through=LATER - 1))),
        use("checkpoint-unknown-at-the-time-of-use", "indeterminate", "DGWR-8",
            "The newest block the consumer has is block 1207. Its timestamp is the time of use and not "
            "later, so nothing shows that the view is complete.",
            demosView=view(last=USE_CLOSING - 1)),
        use("checkpoint-before-checked-through", "indeterminate", "DGWR-8",
            "The time of use is before fetchedAt of the stored result. Block 1203 closes it, so the "
            "checkpoint is 1201.", timeOfUse=now(RECORDED_AT + 25_000, "generatedAt")),
        use("reconstruction-before-the-removal", "pass", "DGWR-8",
            "Block 1205 commits the removal of block 1204 and is later than generatedAt.",
            demosView=removed, timeOfUse=now(RECORDED_AT + 45_000, "generatedAt")),
        use("reconstruction-with-an-unknown-checkpoint", "indeterminate", "DGWR-8",
            "Block 1203 is missing, so the checkpoint at generatedAt is unknown. The later removal is "
            "not looked at.",
            demosView=later(removal(userId=NUMBER), missing=(LATER - 1,)),
            timeOfUse=now(RECORDED_AT + 45_000, "generatedAt")),
        use("reconstruction-after-the-removal", "fail", "DGWR-8",
            "At generatedAt block 1205 had committed the removal of block 1204.",
            demosView=removed, timeOfUse=now(RECORDED_AT + 50_000, "generatedAt")),
        use("record-with-a-lagging-view", "indeterminate", "DGWR-8",
            "The producer of a composite record has blocks up to 1204, which carries a removal "
            "without a committed result. No block closes the time of use. A pass here would fail in a "
            "later reconstruction.",
            demosView=view({LATER: [removal(userId=NUMBER)]}, last=LATER)),
        use("record-with-a-complete-view", "pass", "DGWR-8",
            "The producer waited for block 1208, which closes the time of use. The checkpoint is "
            "1206, so the removal in block 1207 is after it.",
            demosView=view({USE_CLOSING - 1: [removal(userId=NUMBER)]}, last=USE_CLOSING)),
        use("reconstruction-at-the-same-generated-at", "pass", "DGWR-8",
            "The record's generatedAt is the producer's time of use. The later view has three more "
            "blocks and still gives checkpoint 1206.",
            demosView=view({USE_CLOSING - 1: [removal(userId=NUMBER)]}, last=USE_CLOSING + 3),
            timeOfUse=now(USED_AT, "generatedAt")),
        use("last-moment-of-the-outer-limit", "pass", "DGWR-5",
            "The result is fresh up to and including inclusion plus 31536000 seconds. Block 1208 is "
            "one second later.",
            demosView=block_changed(view(last=USE_CLOSING), USE_CLOSING,
                                    timestamp=INCLUSION_TIME + MAX_AGE_SEC + 1),
            timeOfUse=now(EXPIRY)),
        use("default-limit-without-valid-until", "fail", "DGWR-5",
            "The consumer sets no maxAge and the result no validUntil, so defaultMaxAgeSec applies.",
            result=verify_result(validUntil=None), timeOfUse=now(EXPIRY + 1)),
        use("consumer-max-age-met", "pass", "DGWR-5", "maxAge counts from verifiedAt.",
            requirement=requirement(maxAge=70)),
        use("consumer-max-age-exceeded", "fail", "DGWR-5",
            "The consumer's shorter limit is over while the recipe's is not.",
            requirement=requirement(maxAge=69), tier="verified"),
        use("consumer-max-age-cannot-widen", "fail", "DGWR-5",
            "A maxAge of two years does not extend the outer limit.",
            requirement=requirement(maxAge=2 * MAX_AGE_SEC), timeOfUse=now(EXPIRY + 1)),
        use("requirement-for-github-with-a-github-link", "pass", "CRQ-2",
            "The requirement asks for the platform github, and the result names it.",
            requirement=requirement(asks={"platform": "github"})),
        telegram_use("requirement-for-github-with-a-telegram-link", "fail", "CRQ-2",
                     "The Telegram link counts for this bundle, and the requirement asks for the "
                     "platform github.", result_data(attested), tier="verified"),
        use("requirement-for-the-user-number", "pass", "CRQ-2",
            "The requirement asks for the user number of the link, as a decimal string.",
            requirement=requirement(asks={"userId": NUMBER})),
        use("requirement-for-a-numeric-user-id", "fail", "CRQ-2",
            "The JSON number 1234567 does not match the decimal string in the result.",
            requirement=requirement(asks={"userId": int(NUMBER)}), tier="verified"),
        telegram_use("stored-pass-with-a-copy-of-another-platform", "error", "DGWR-2",
                     "The verifier signed a result whose top-level platform is github while the link "
                     "is one of telegram. The copy would satisfy the requirement.",
                     {**result_data(attested), "platform": "github"}),
        use("stored-pass-with-another-user-id", "error", "DGWR-2",
            "The signed userId copy differs from the linked user number.",
            result=verify_result(data={**result_data(metadata()), "userId": OTHER_NUMBER})),
        use("stored-pass-without-a-platform-copy", "error", "DGWR-2",
            "The signed result names the platform only inside demosGcrWeb2.",
            result=verify_result(data=missing_platform)),
        use("stored-pass-with-a-top-level-username", "error", "DGWR-2",
            "A fourth member of data is invalid even when it would match the requirement.",
            result=verify_result(data={**result_data(metadata()), "username": NAME}),
            requirement=requirement(asks={"username": NAME})),
    ]


def render(document: dict) -> str:
    """JSON with one line per member of a vector, so a diff shows whole members."""
    def text(value: object) -> str:
        return json.dumps(value, ensure_ascii=False)

    def members(value: dict, indent: str) -> str:
        return ",\n".join(f"{indent}{text(name)}: {text(member)}" for name, member in value.items())

    parts = []
    for name, value in document.items():
        if name == "vectors":
            body = ",\n".join(f"    {{\n{members(item, ' ' * 6)}\n    }}" for item in value)
            parts.append(f'  "vectors": [\n{body}\n  ]')
        elif name == "base":
            body = ",\n".join(
                f"    {text(operation)}: {{\n{members(item, ' ' * 6)}\n    }}"
                for operation, item in value.items())
            parts.append(f'  "base": {{\n{body}\n  }}')
        else:
            parts.append(f"  {text(name)}: {text(value)}")
    return "{\n" + ",\n".join(parts) + "\n}\n"


def build() -> str:
    vectors = [
        *passing_cases(), *input_cases(), *resolution_cases(), *account_cases(), *match_cases(),
        *acceptance_cases(), *later_state_cases(), *result_cases(), *family_cases(), *use_cases(),
    ]
    names = [item["name"] for item in vectors]
    if len(names) != len(set(names)):
        raise ValueError("vector names must be unique")
    return render({
        "set": "demos-gcr-web2-v0.6",
        "spec": "DACS-2 §7.3.11 DGWR-1..DGWR-8; DACS-1 §6.3.1 WCR-1..WCR-4",
        "tier": "candidate",
        "description": "Platform accounts linked to a Demos account: resolution, exact match, "
                       "acceptance rule, later removal, evidence time, family separation, and the "
                       "presenter condition and new read at every use.",
        "modelNotes": [
            "A vector that omits a member uses that member of base for its operation.",
            "verify runs the method; expected is its decision and want the result.",
            "admit-result compares an offered VerifyResult with what a conforming run writes.",
            "use lets a stored pass count for a bundle; expected is the overall decision for one "
            "required member, and want shows its parts. An error has no want.",
            "demosView is what the Demos binding authenticated, not a statement of the presenter. "
            "The results of block N are committed in block N + 1. It does not say which block is the "
            "newest one of the network, because no rule relies on that.",
            "authenticatedThroughBlock is the last block the authenticated rule schedule covers.",
            "blocksWithoutCompleteRecord lists the blocks whose rules do not satisfy DGWR-4's "
            "completeness requirement.",
            "The recipe is live here so that the method can run. The published recipe stays disabled "
            "until an authenticated rule schedule exists (DACS-2 §7.3.11).",
            "A link transaction and its bot attestation, if it has one, carry the account values "
            "that DGWR-2 compares. The attestation's own signature is a placeholder. The network "
            "checked the real one under its acceptance rule (DGWR-3).",
            "expectedVerifier is the verifier key that the reader authenticated itself, not a "
            "statement of the result.",
            "issuedNonce is the nonce that the verifier issued for this presentation in a session "
            "(DACS-1 §6.3.2). A siwd message carries it as its Nonce field, before Issued At, any "
            "other bundle as sessionNonce.",
            "Taken as given: the verifier's nonce ledger admitted this presentation and the nonce "
            "is unused (CORE SN-1..SN-4). The repository tests of dacs1-vet-golden-inputs-v0.1 and "
            "presence-only-claim-requirement-v0.7 check single use against the reference ledger.",
            "sr1Roots is what SR-1 resolved for a root claim.",
            "Block timestamps are in seconds. All other times are in milliseconds.",
            "Bundle, session-binding and VerifyResult signatures are real Ed25519 signatures over "
            "the CORE §B.7 payload, encoded under SIG-6. A siwd signature is a real Ed25519 "
            "signature over the UTF-8 message; it is not a SIG-6 value and is written as 0x and hex.",
            "rule names the rule that decides the case. Each refused case is valid for every "
            "earlier rule.",
        ],
        "provenance": {"generator": "scripts/generate_demos_gcr_web2_vectors.py"},
        "count": len(vectors),
        "hash": sha256_hex(compact(vectors)),
        "base": BASE,
        "vectors": vectors,
    })


def main() -> int:
    rendered = build()
    if sys.argv[1:] == ["--check"]:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != rendered:
            print(f"{OUT.relative_to(ROOT)} is stale; run this script with --write")
            return 1
        print(f"{OUT.relative_to(ROOT)} is up to date")
        return 0
    if sys.argv[1:] not in ([], ["--write"]):
        print("usage: generate_demos_gcr_web2_vectors.py [--write | --check]")
        return 2
    OUT.write_text(rendered, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
