"""Evaluate the demos-gcr-web2 vectors (DACS-2 §7.3.11, DACS-1 §6.3.1 WCR)."""
import base64
import copy
import hashlib
import json
import re
import sys
import unicodedata
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from dacs_reference import (  # noqa: E402
    canonical_hash, exact_safe_integer, parse_claim_reference, presentation_nonce,
)
from generate_demos_gcr_web2_vectors import OWNER, VERIFIER, sign  # noqa: E402

VECTORS = ROOT / "conformance" / "vectors" / "security" / "demos-gcr-web2-v0.6.json"
METHOD = "demos-gcr-web2"
HEX64 = re.compile(r"[0-9a-f]{64}")
DECIMAL = re.compile(r"0|[1-9][0-9]*")
SIG6 = re.compile(r"[A-Za-z0-9_-]+")
PLATFORMS = {"twitter", "github", "discord", "telegram"}
METADATA_FIELDS = {
    "platform", "username", "userId", "account", "proofDigest", "sourceTransaction", "recordedAt",
}
COPIES = ("platform", "userId")    # DGWR-2: also top-level members of the result data
ACCEPTED_RULES = {
    "platform-post": {"twitter", "github", "discord"},
    "notarized-response": {"twitter", "github", "discord"},
    "bot-attestation": {"telegram"},
}
LINK_KINDS = {"post-link", "notarized-link"}
REMOVAL_KINDS = {"link-removal", "notarized-removal"}
OTHER_FORM = object()    # a user number that is neither a safe integer nor a decimal string


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def ascii_lower(value):
    """WCR-1: only ASCII letters change."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in value)


def verifies(public_hex, signature, *payload):
    """One Ed25519 signature over a CORE §B.7 payload, in SIG-6 encoding."""
    if not isinstance(signature, str) or SIG6.fullmatch(signature) is None:
        return False
    try:
        raw = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
        if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != signature:
            return False
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
            raw, "".join(payload).encode("ascii"))
    except (ValueError, InvalidSignature):
        return False
    return True


def without(value, *names):
    return {name: member for name, member in value.items() if name not in names}


# --- the method: WCR-1, WCR-2 and DGWR-1..DGWR-4 ---

def has_claim_form(username):
    """WCR-1: not empty, no excluded character, and CF-1 changes neither spelling."""
    return (isinstance(username, str) and username != "" and "?" not in username
            and not any(unicodedata.category(c)[0] in "ZC" for c in username)
            and all(unicodedata.normalize("NFC", spelling) == spelling
                    for spelling in (username, ascii_lower(username))))


def malformed_metadata(md):
    if not isinstance(md, dict) or set(md) != METADATA_FIELDS:
        return True
    source = md["sourceTransaction"]
    return (
        not isinstance(md["userId"], str) or DECIMAL.fullmatch(md["userId"]) is None
        or any(not isinstance(md[name], str) or HEX64.fullmatch(md[name]) is None
               for name in ("account", "proofDigest"))
        or not isinstance(source, dict) or set(source) != {"txHash", "blockNumber"}
        or not isinstance(source["txHash"], str) or HEX64.fullmatch(source["txHash"]) is None
        or not exact_safe_integer(source["blockNumber"], minimum=0)
        or not exact_safe_integer(md["recordedAt"], minimum=0)
    )


def user_number(transaction, wrong=None):
    """The decimal string a transaction names, None for no number, or OTHER_FORM."""
    value = transaction.get("userId")
    if wrong == "compares-user-numbers-as-text":
        return None if "userId" not in transaction else str(value)
    if value is None or value == "":
        return None
    if exact_safe_integer(value, minimum=0):
        return str(int(value))
    if isinstance(value, str) and DECIMAL.fullmatch(value):
        return value
    return OTHER_FORM


def is_notarized(link):
    return link["kind"] == "notarized-link"


def account_of(transaction):
    """The account whose transaction this is: the linked account, or the sender of a removal."""
    return transaction["linkedAccount" if transaction["kind"] in LINK_KINDS else "sender"]


def attested_account(link):
    """The account of a bot attestation in a link transaction of any kind, or None."""
    payload = link["proof"].get("payload") if isinstance(link["proof"], dict) else None
    if not isinstance(payload, dict) or "public_key" not in payload:
        return None
    return payload["public_key"].removeprefix("0x")


def is_for_its_sender(link, wrong=None):
    """DGWR-2: linked account, sender and the account of a bot attestation are the same."""
    accounts = {link["linkedAccount"], link["sender"]}
    attested = attested_account(link)
    if attested is not None and not (
            wrong == "skips-the-attestation-of-a-notarized-link" and is_notarized(link)):
        accounts.add(attested)
    return len(accounts) == 1


class View:
    """What the Demos binding authenticated, in ledger order."""

    def __init__(self, view, wrong=None):
        self.schedule = view["ruleSchedule"] or {}
        self.blocks = {block["number"]: block for block in view["blocks"]}
        self.wrong = wrong

    def evidence(self, block):
        """DGWR-1: finality and committed results of one block."""
        return self.wrong == "ignores-finality" or (
            block["finalized"] is True and block["resultsAuthenticated"] is True)

    def covers(self, number):
        """The authenticated schedule includes its last block."""
        return (self.schedule.get("authenticated") is True
                and number <= self.schedule.get("authenticatedThroughBlock", -1))

    def is_read(self, number):
        """DGWR-4: transactions, results and suitable rules are authenticated."""
        block = self.blocks.get(number)
        return (
            block is not None and self.evidence(block)
            and self.covers(number)
            and number not in self.schedule["blocksWithoutCompleteRecord"]
        )

    def checkpoint(self, at, after):
        """The newest block whose results are committed before the closing block of ``at``.

        The closing block is the first block after block ``after`` that is later than ``at``. The
        results of a block are committed in the next one. None means unknown: a block is missing
        or not finalized, or the view ends first.
        """
        if self.wrong == "takes-the-newest-block-it-has":
            return max(number for number, block in self.blocks.items()
                       if block["finalized"] is True and block["timestamp"] * 1000 <= at) - 1
        for number in range(after + 1, max(self.blocks) + 1):
            block = self.blocks.get(number)
            if block is None or not (
                    block["finalized"] is True or self.wrong == "ignores-finality"):
                return None
            if block["timestamp"] * 1000 > at:
                return number - 2
        return None

    def rule(self, link, number):
        """DGWR-3: the last matching entry that starts at or before the block."""
        if not self.covers(number):
            return None
        matching = [entry for entry in self.schedule["entries"]
                    if (entry["kind"], entry["platform"]) == (link["kind"], link["platform"])
                    and entry["fromBlock"] <= number]
        return max(matching, key=lambda entry: entry["fromBlock"])["rule"] if matching else None

    def confirmed(self, link):
        """Only read blocks can establish a removal or replacement (DGWR-4)."""
        return [((number, index), transaction)
                for number in sorted(self.blocks) if self.is_read(number)
                for index, transaction in enumerate(self.blocks[number]["transactions"])
                if transaction["result"] == "confirmed"
                and account_of(transaction) == link["linkedAccount"]
                and transaction.get("platform") == link["platform"]]


def settled(view, link, at, removal, wrong=None):
    """Whether another username stood for another user number at the removal."""
    history = view.confirmed(link)
    for start, second in history:
        if (second["kind"] in LINK_KINDS and start < at
                and second["sender"] == second["linkedAccount"]
                and second["username"] == removal["username"]
                and user_number(second) not in (None, OTHER_FORM, user_number(link))
                and (removal["kind"] == "link-removal" or is_notarized(second))
                and all(view.is_read(number) for number in range(start[0], at[0] + 1))
                and not any(start < position < at and item["kind"] in REMOVAL_KINDS
                            and (wrong != "skips-the-two-end-blocks"
                                 or position[0] not in (start[0], at[0]))
                            for position, item in history)):
            return True
    return False


def names(transaction, link, wrong=None):
    """How each name in a transaction relates to the link: none, form, this or other."""
    number, username = user_number(transaction, wrong), transaction.get("username")
    return (
        "none" if number is None else "form" if number is OTHER_FORM
        else "this" if number == user_number(link, wrong) else "other",
        "none" if username is None else "this" if username == link["username"] else "other",
    )


# The DGWR-4 table, row for row: text, effect, condition.
# test_text_and_vectors_agree compares the first two columns with the specification.
REMOVAL_ROWS = [
    ("Removal with a user number in another form", "unclear",
     lambda c: c["removal"] and c["number"] == "form"),
    ("Removal that names this user number, with this username or none", "removed",
     lambda c: c["removal"] and c["number"] == "this" and c["username"] in ("this", "none")),
    ("Removal that names this username and no user number", "removed",
     lambda c: c["removal"] and c["number"] == "none" and c["username"] == "this"),
    ("Removal that names either this user number or this username, but a different value for "
     "the other", "unclear",
     lambda c: c["removal"] and {c["number"], c["username"]} == {"this", "other"}),
    ("Removal that names another user number", "none",
     lambda c: c["removal"] and c["number"] == "other"),
    ("Removal that names another username and no user number, when that name is settled as below",
     "none", lambda c: c["removal"] and c["username"] == "other" and c["settled"]()),
    ("Any other removal", "unclear", lambda c: c["removal"]),
    ("Link transaction that another account sent", "unclear",
     lambda c: c["link"] and c["foreign"]),
    ("Link transaction that names this user number", "replaced",
     lambda c: c["link"] and c["number"] == "this"),
    ("Link transaction that names no user number or has one in another form", "unclear",
     lambda c: c["link"] and c["number"] in ("none", "form")),
    ("Any other transaction", "none", lambda c: True),
]


def later_state(view, link, start, end, wrong=None, rows=None):
    """DGWR-4 over the positions after ``start`` up to the checkpoint ``end``."""
    beyond = wrong == "looks-past-the-time-of-use"
    if end is None and not beyond and wrong not in {
            "never-looks-for-a-removal", "ignores-unread-blocks"}:
        return "indeterminate"
    effects = set()
    for position, transaction in view.confirmed(link):
        if position <= start or (end is not None and position[0] > end and not beyond):
            continue
        number, username = names(transaction, link, wrong)
        condition = {
            "removal": transaction["kind"] in REMOVAL_KINDS,
            "link": transaction["kind"] in LINK_KINDS,
            "foreign": transaction["sender"] != link["linkedAccount"]
                       and wrong != "takes-the-linked-account-alone",
            "number": number, "username": username,
            "settled": lambda at=position, item=transaction: settled(view, link, at, item, wrong),
        }
        text, effect, _ = next(row for row in REMOVAL_ROWS if row[2](condition))
        if (effect == "removed" and transaction["kind"] == "notarized-removal"
                and not is_notarized(link)):
            effect = "none" if wrong == "drops-a-notarized-removal" else "unclear"
        if wrong == "takes-another-username-for-another-account" and number == "none" \
                and username == "other":
            effect = "none"
        if rows is not None:
            rows.add(text)
        effects.add(effect)
    if wrong == "never-looks-for-a-removal":
        return "pass"
    if effects & {"removed", "replaced"}:
        return "fail"
    unread = end is None or any(
        not view.is_read(number) for number in range(start[0], end + 1))
    if "unclear" in effects or (unread and wrong != "ignores-unread-blocks"):
        return "indeterminate"
    return "pass"


def find(view, tx_hash):
    found = [((number, index), transaction)
             for number, block in view.blocks.items()
             for index, transaction in enumerate(block["transactions"])
             if transaction["txHash"] == tx_hash]
    return found[0] if len(found) == 1 else (None, None)


def run_method(claim, demos_view, fetched_at, wrong=None, rows=None):
    """Return (decision, deciding rule, result). ``wrong`` names one witness."""
    md = claim["metadata"]["demosGcrWeb2"]
    ref = ascii_lower(claim["ref"]) if wrong == "repairs-the-identifier" else claim["ref"]
    try:
        parsed = parse_claim_reference(ref)
    except ValueError:
        return "error", "WCR-1", None
    identifier = parsed.identifier
    if parsed.scheme != "cci-web2" or ascii_lower(identifier) != identifier:
        return "error", "WCR-1", None
    if malformed_metadata(md):
        return "error", "WCR-2", None
    if md["platform"] not in PLATFORMS or not has_claim_form(md["username"]):
        return "error", "WCR-1", None

    # DGWR-1
    missing = "fail" if wrong == "refuses-missing-evidence" else "indeterminate"
    if demos_view["available"] is not True:
        if wrong == "trusts-the-indexer" and md in demos_view.get("indexerLinks", []):
            return "pass", None, None
        return missing, "DGWR-1", None
    view = View(demos_view, wrong)
    position, link = find(view, md["sourceTransaction"]["txHash"])
    if link is None:
        return missing, "DGWR-1", None
    inclusion = view.blocks[position[0]]
    if not view.evidence(inclusion):
        return "indeterminate", "DGWR-1", None

    # DGWR-2
    if link["kind"] not in LINK_KINDS or (
            link["result"] != "confirmed" and wrong != "ignores-the-result"):
        return "fail", "DGWR-2", None
    if not has_claim_form(link["username"]) or user_number(link, wrong) is OTHER_FORM:
        return "error", "DGWR-2", None
    if not is_for_its_sender(link, wrong) and wrong not in {
            "takes-the-sender-as-the-account", "takes-the-linked-account-alone"}:
        return "fail", "DGWR-2", None
    authenticated = {
        "platform": link["platform"],
        "username": link["username"],
        "userId": user_number(link, wrong),
        "account": link["sender" if wrong == "takes-the-sender-as-the-account"
                        else "linkedAccount"],
        "proofDigest": canonical_hash(link["proof"]),
        "sourceTransaction": {"txHash": link["txHash"], "blockNumber": inclusion["number"]},
        "recordedAt": inclusion["timestamp"] * 1000,
    }
    compared = METADATA_FIELDS - ({"userId"} if wrong == "skips-the-user-number" else set())
    if (any(md[name] != authenticated[name] for name in compared)
            or identifier != f"{link['platform']}:{ascii_lower(link['username'])}"):
        return "fail", "DGWR-2", None

    # DGWR-3
    if (link["platform"] not in ACCEPTED_RULES.get(view.rule(link, inclusion["number"]), set())
            and wrong != "accepts-any-rule"):
        return "indeterminate", "DGWR-3", None

    # DGWR-4
    checkpoint = view.checkpoint(fetched_at, position[0])
    if checkpoint is not None and checkpoint < position[0]:
        return "indeterminate", "DGWR-4", None
    decision = later_state(view, link, position, checkpoint, wrong, rows)
    if decision != "pass":
        return decision, "DGWR-4", None
    last = view.blocks.get(checkpoint, inclusion)
    return "pass", None, {
        "method": METHOD,
        "decision": "pass",
        "verifiedAt": fetched_at if wrong == "renews-on-every-read" else authenticated["recordedAt"],
        "fetchedAt": fetched_at,
        "data": {**{name: authenticated[name] for name in COPIES}, "demosGcrWeb2": {
            **authenticated,
            "checkedThrough": {
                "blockNumber": last["number"], "timestamp": last["timestamp"] * 1000},
        }},
    }


def copies_agree(data):
    """DGWR-2: exactly three members, with both copies equal to their sources."""
    if set(data) != {*COPIES, "demosGcrWeb2"}:
        return False
    linked = data["demosGcrWeb2"]
    return all(name in linked and compact(data[name]) == compact(linked[name]) for name in COPIES)


# --- an offered result: DGWR-2, DGWR-4, DGWR-5 and DGWR-7 ---

def result_signature_verifies(result, verifier):
    """CRQ-1: the authenticated verifier key signed exactly this result (§7.5)."""
    signature = result["signature"]
    return (signature["algorithm"], signature["signer"]) == ("ed25519", verifier) and verifies(
        verifier.removeprefix("key:"), signature["value"],
        "dacs-verifyresult:v1:", canonical_hash(without(result, "signature")))


def limits(result, recipe):
    """DGWR-5: the window of a result, or None when its times are not valid."""
    outer = result["verifiedAt"] + recipe["defaultMaxAgeSec"] * 1000
    until = result.get("validUntil", outer)
    if (not exact_safe_integer(until) or not result["verifiedAt"] <= until <= outer
            or not result["verifiedAt"] <= result["fetchedAt"]):
        return None
    return result["verifiedAt"], until


def evaluate_result(vector, wrong=None):
    """Admit an offered result only if a conforming run would have written it."""
    offered = vector["offeredResult"]
    required = vector["requirement"]["parameters"]["verificationMethod"]
    if (not result_signature_verifies(offered, vector["expectedVerifier"])
            and wrong != "skips-the-result-signature"):
        return "reject", "CRQ-1"
    if (offered["method"] != METHOD or required != METHOD) and wrong != "mixes-the-families":
        return "reject", "DGWR-7"
    if limits(offered, vector["recipe"]) is None:
        return "reject", "DGWR-5"
    decision, _, own = run_method(vector["claim"], vector["demosView"], vector["fetchedAt"])
    if decision != "pass" or offered["decision"] != "pass" or not copies_agree(offered["data"]):
        return "reject", "DGWR-2"
    offered_data = dict(offered["data"]["demosGcrWeb2"])
    own_data = dict(own["data"]["demosGcrWeb2"])
    if offered_data.pop("checkedThrough", None) != own_data.pop("checkedThrough"):
        return "reject", "DGWR-4"
    if offered_data != own_data:
        return "reject", "DGWR-2"
    if any(offered[name] != own[name] for name in ("verifiedAt", "fetchedAt")):
        return "reject", "DGWR-5"
    return "accept", None


# --- the use of a stored pass: WCR-3, WCR-4, DGWR-5 and DGWR-8 ---

def siwd_key(presentation, digest):
    """The wallet key of a valid siwd presentation (DACS-1 §6.3.2), or None."""
    resource = "dacs:" + f"dacs-bundle-presentation:v1:{digest}".encode("ascii").hex()
    listed = presentation["message"].partition("\nResources:\n")[2].split("\n")
    public = presentation["address"].removeprefix("0x")
    if f"- {resource}" not in listed:
        return None
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
            bytes.fromhex(presentation["signature"].removeprefix("0x")),
            presentation["message"].encode("utf-8"))
    except (ValueError, InvalidSignature):
        return None
    return public


def carries_the_issued_nonce(vector, wrong=None):
    """DACS-1 §6.3.2: the Nonce field of a siwd message, otherwise sessionNonce."""
    if presentation_nonce(vector["bundle"]) != vector["issuedNonce"]:
        return False
    presentation = vector["bundle"]["presentation"]
    if presentation["kind"] != "siwd" or wrong == "takes-a-nonce-line-anywhere":
        return True
    # EIP-4361 puts the Nonce field between Chain ID and Issued At, before the Resources.
    message = presentation["message"]
    field = re.search(r"\nChain ID: [0-9]+\nNonce: [A-Za-z0-9]{8,}\nIssued At: ", message)
    return field is not None and "\nResources:" not in message[:field.start()]


def signing_keys(vector, wrong=None):
    """Keys under which the presentation verifies (DACS-1 §6.3.2); empty if it is invalid."""
    bundle, sr1_roots = vector["bundle"], vector["sr1Roots"]
    digest = canonical_hash(without(bundle, "presentation"))
    presentation = bundle["presentation"]
    if not carries_the_issued_nonce(vector, wrong) and wrong != "skips-the-nonce":
        return set()
    if presentation["kind"] == "siwd":
        public = siwd_key(presentation, digest)
        return set() if public is None else {public}
    if presentation["kind"] == "per-claim":
        listed = {parse_claim_reference(claim["ref"]).identity for claim in bundle["claims"]}
        signers = []
        for item in presentation["signatures"]:
            identity = parse_claim_reference(item["ref"]).identity
            public = identity[1].removeprefix("demos:agent:")
            if identity not in listed or identity[0] not in {"key", "did"}:
                return set()
            signers.append((public, item["signature"]))
    elif presentation["kind"] == "session-key":
        signers = [(presentation["key"], presentation["signature"])]
    elif presentation["kind"] == "sr1-root" and presentation["rootClaim"] in sr1_roots:
        signers = [(sr1_roots[presentation["rootClaim"]], presentation["aggregateSignature"])]
    else:
        return set()
    if not all(verifies(public, signature, "dacs-bundle-presentation:v1:", digest)
               for public, signature in signers):
        return set()
    return {public for public, _ in signers}


def presented_under(vector, account, wrong=None):
    """WCR-3: a valid presentation is signed by the account or carries its root binding."""
    bundle = vector["bundle"]
    presentation = bundle["presentation"]
    signers = signing_keys(vector, wrong)
    return account in signers or (
        presentation["kind"] == "session-key" and "rootBinding" in presentation
        and (presentation["key"] in signers or wrong == "trusts-a-root-binding-alone")
        and verifies(account, presentation["rootBinding"], "dacs-session-binding:v1:",
                     presentation["key"], canonical_hash(without(bundle, "presentation"))))


def use_of_pass(vector, linked, wrong):
    """DGWR-8: the outcome a stored pass has for this bundle at this time."""
    data = vector["storedResult"]["data"]["demosGcrWeb2"]
    account = (linked["metadata"]["demosGcrWeb2"] if wrong == "trusts-the-bundle-metadata"
               else data)["account"]
    if wrong == "accepts-a-listed-account":
        listed = {claim["ref"].rpartition(":")[2] for claim in vector["bundle"]["claims"]}
        presented = account in listed or presented_under(vector, account)
    else:
        presented = presented_under(vector, account, wrong)
    if not presented and wrong != "accepts-any-presenter":
        return "fail", "WCR-3"
    if wrong == "uses-a-stored-pass-without-reading":
        return "pass", None
    if vector["demosView"]["available"] is not True:
        return "indeterminate", "DGWR-8"
    view = View(vector["demosView"], wrong if wrong == "takes-the-newest-block-it-has" else None)
    checked = data["checkedThrough"]["blockNumber"]
    # The kind of the source transaction decides which removals apply to this link.
    position, link = find(view, data["sourceTransaction"]["txHash"])
    if link is not None and not view.evidence(view.blocks[position[0]]):
        link = None
    if wrong == "reads-only-the-later-blocks":
        link = {**data, "kind": "post-link", "linkedAccount": data["account"]}
        for number, block in view.blocks.items():
            if number <= checked:
                view.blocks[number] = {**block, "transactions": []}
    checkpoint = view.checkpoint(vector["timeOfUse"]["at"], checked)
    if link is None or (checkpoint is not None and checkpoint < checked):
        return "indeterminate", "DGWR-8"
    # Every position in the block checkedThrough was read for the stored result.
    after = (checked, float("inf"))
    # Vectors of verify expose the other mistakes of later_state.
    return later_state(view, link, after, checkpoint, wrong if (
        wrong == "looks-past-the-time-of-use") else None), "DGWR-8"


def preflight(recipe, required):
    """§7.7.1 preflight_qualification: the rule that refuses this recipe version, or None."""
    if "recipeVersion" not in required:
        return None if recipe["availability"] == "live" else "CRQ-2"
    return "RAV-3" if recipe["availability"] in {"mocked", "disabled", "failed"} else None


def parameters_match(result, required):
    """§7.7.1: the method, and every other parameter against the top-level member of data."""
    return all(
        result["method"] == value if name == "verificationMethod"
        else name in result["data"] and compact(result["data"][name]) == compact(value)
        for name, value in required["parameters"].items())


def evaluate_use(vector, wrong=None):
    """One required member, the exact presenter and the tier (DACS-1 §6.3.2, DACS-2 §7.7.1)."""
    bundle, stored, now = vector["bundle"], vector["storedResult"], vector["timeOfUse"]["at"]
    linked = next(claim for claim in bundle["claims"] if claim["ref"].startswith("cci-web2:"))
    if (not result_signature_verifies(stored, vector["expectedVerifier"])
            and wrong != "skips-the-result-signature"):
        return "error", "CRQ-1", None
    refusal = preflight(vector["recipe"], vector["requirement"])
    if refusal is not None and wrong != "runs-a-recipe-that-is-not-live":
        return "error", refusal, None
    if not copies_agree(stored["data"]) and wrong != "trusts-the-copies":
        return "error", "DGWR-2", None
    assert linked["verifiedBy"]["contentHash"] == canonical_hash(stored)
    assert parse_claim_reference(linked["ref"]).identifier == stored["identifier"]

    issued, until = limits(stored, vector["recipe"])
    outcome, rule = ("fail", "DGWR-5") if not issued <= now <= until else use_of_pass(
        vector, linked, wrong)
    tier = "verified" if outcome == "pass" else "self-declared"
    max_age = vector["requirement"].get("maxAge")
    if max_age is not None and now > issued + max_age * 1000:
        outcome, rule = "fail", "DGWR-5"
    # CRQ-2: a pass with another value satisfies nothing here. Its tier stays.
    if (outcome == "pass" and not parameters_match(stored, vector["requirement"])
            and wrong != "ignores-the-other-parameters"):
        outcome, rule = "fail", "CRQ-2"

    # WCR-4: only the exact key: claim controls itself here; the link never does.
    scheme, identifier = parse_claim_reference(bundle["presentedBy"]).identity
    signers = signing_keys(vector, wrong)
    controlled = scheme == "key" and identifier in signers
    if wrong == "lets-the-link-control":
        controlled = controlled or (scheme == "cci-web2" and outcome == "pass")
    want = {"member": outcome, "presenterControlled": controlled, "identityTier": tier}
    if outcome != "fail" and not controlled:
        return "fail", "WCR-4", want
    return outcome, rule, want


# Each witness is one plausible wrong implementation, with every vector that
# must expose it.
UNREAD = {
    "unread-block", "block-results-not-authenticated", "later-rules-not-authenticated",
    "later-rules-do-not-meet-the-condition", "removal-beyond-the-rule-schedule",
    "view-ends-before-a-closing-block",
    "closing-block-not-finalized", "gap-before-the-closing-block",
}
OTHER_USERNAME = {
    "removal-of-another-username", "removal-with-another-letter-case",
    "other-username-of-the-same-user-number", "second-link-sent-by-another-account",
    "other-username-whose-link-was-removed-before",
    "other-username-whose-link-was-removed-in-the-same-block",
    "unread-block-after-the-second-link", "notarized-removal-with-a-second-post-link",
}
INVALID_RESULT_SIGNATURES = {
    "result-with-an-invalid-signature", "result-signed-by-another-key",
    "stored-pass-signed-by-another-key",
}
WRONG_NONCES = {
    "siwd-without-a-nonce", "siwd-with-another-nonce", "siwd-with-the-nonce-behind-the-resources",
    "bundle-without-a-session-nonce", "bundle-with-another-session-nonce",
}
INVALID_PRESENTATIONS = WRONG_NONCES | {
    "siwd-for-another-bundle", "session-key-signature-of-another-bundle",
}
WITNESSES = {
    "repairs-the-identifier": {"uppercase-identifier", "uppercase-platform"},
    "trusts-the-indexer": {"indexer-answer-alone"},
    "refuses-missing-evidence": {
        "demos-view-unavailable", "indexer-answer-alone", "source-transaction-unresolved",
    },
    "ignores-finality": {
        "inclusion-block-not-finalized", "committed-result-not-authenticated",
        "block-results-not-authenticated", "closing-block-not-finalized",
    },
    "takes-the-newest-block-it-has": {
        "view-ends-before-a-closing-block", "closing-block-not-finalized",
        "gap-before-the-closing-block", "first-later-block-closes",
        "checkpoint-unknown-at-the-time-of-use", "record-with-a-lagging-view",
    },
    "ignores-the-result": {"link-transaction-failed"},
    "takes-the-sender-as-the-account": {
        "bot-attestation-sent-by-another-account-claimed-for-the-sender",
        "bot-attestation-names-another-account",
        "notarized-link-with-another-attested-account",
    },
    "takes-the-linked-account-alone": {
        "notarized-link-with-another-attested-account",
        "bot-attestation-sent-by-another-account-claimed-for-the-linked-account",
        "bot-attestation-names-another-account", "post-link-sent-by-another-account",
        "notarized-link-sent-by-another-account", "later-link-sent-by-another-account",
    },
    "skips-the-attestation-of-a-notarized-link": {"notarized-link-with-another-attested-account"},
    "skips-the-user-number": {"wrong-user-number", "link-without-a-user-number"},
    "compares-user-numbers-as-text": {
        "user-number-as-json-number-with-fraction-zero",
        "link-with-a-user-number-in-another-form", "removed-by-json-number",
        "removal-with-a-user-number-in-another-form", "removed-by-username-with-null-user-number",
        "removed-by-username-with-empty-user-number", "later-link-without-a-user-number",
        "later-link-with-a-user-number-in-another-form",
    },
    "accepts-any-rule": {
        "unknown-acceptance-rule", "acceptance-rule-of-another-platform",
        "telegram-notarized-link", "listed-rule-starts-after-inclusion",
    },
    "never-looks-for-a-removal": UNREAD | OTHER_USERNAME | {
        "notarized-removal-of-a-post-link", "notarized-removal-of-a-notarized-link",
        "removal-with-a-user-number-in-another-form", "removed-by-user-number",
        "removed-by-json-number", "removed-by-user-number-with-null-username",
        "removed-by-both-names", "removed-by-username", "removed-by-username-with-null-user-number",
        "removed-by-username-with-empty-user-number", "removal-with-only-the-username-matching",
        "removal-with-only-the-user-number-matching", "removal-that-names-nothing",
        "replaced-by-a-later-link", "later-link-without-a-user-number", "unclear-then-removed",
        "later-link-with-a-user-number-in-another-form", "later-link-sent-by-another-account",
        "bot-attested-link-removed",
        "removed-later-in-the-same-block", "removed-then-linked-again-old-source",
        "removal-found-although-a-block-is-unread",
    },
    "ignores-unread-blocks": UNREAD,
    "takes-another-username-for-another-account": OTHER_USERNAME,
    "skips-the-two-end-blocks": {
        "other-username-whose-link-was-removed-before",
        "other-username-whose-link-was-removed-in-the-same-block",
    },
    "drops-a-notarized-removal": {"notarized-removal-of-a-post-link"},
    "skips-the-result-signature": INVALID_RESULT_SIGNATURES,
    "mixes-the-families": {
        "tlsnotary-result-for-this-method", "oauth-attested-result-for-this-method",
        "this-result-for-tlsnotary", "this-result-for-oauth-attested",
    },
    "skips-the-nonce": WRONG_NONCES,
    "takes-a-nonce-line-anywhere": {"siwd-with-the-nonce-behind-the-resources"},
    "accepts-any-presenter": WRONG_NONCES | {
        "copied-link", "copied-link-with-the-account-listed", "copied-link-with-changed-metadata",
        "session-key-without-root-binding", "root-binding-of-another-bundle",
        "root-binding-of-another-session-key", "root-binding-by-another-account",
        "sr1-root-of-another-account", "siwd-by-another-account", "siwd-for-another-bundle",
        "session-key-signature-of-another-bundle",
    },
    "trusts-a-root-binding-alone": {"session-key-signature-of-another-bundle"},
    "trusts-the-bundle-metadata": {"copied-link-with-changed-metadata"},
    "accepts-a-listed-account": WRONG_NONCES | {
        "copied-link-with-the-account-listed", "siwd-for-another-bundle",
    },
    "uses-a-stored-pass-without-reading": {
        "removed-after-the-check", "unclear-removal-after-the-check",
        "unread-block-after-the-check", "checkpoint-unknown-at-the-time-of-use",
        "checkpoint-before-checked-through", "reconstruction-after-the-removal",
        "reconstruction-with-an-unknown-checkpoint",
        "notarized-source-removed-after-the-check",
        "post-source-with-a-notarized-removal-after-the-check",
        "source-transaction-unresolved-at-the-time-of-use",
        "unread-block-between-the-second-link-and-the-check", "record-with-a-lagging-view",
        "live-recipe-with-a-schedule-that-ends-early", "demos-view-unavailable-at-use",
    },
    "runs-a-recipe-that-is-not-live": {
        "recipe-not-live", "recipe-not-live-with-an-explicit-version",
    },
    "reads-only-the-later-blocks": {
        "notarized-source-removed-after-the-check",
        "source-transaction-unresolved-at-the-time-of-use",
        "removal-of-a-second-link-from-before-the-check",
    },
    "looks-past-the-time-of-use": {
        "removal-without-a-committed-result", "first-later-block-closes",
        "reconstruction-before-the-removal", "reconstruction-with-an-unknown-checkpoint",
        "record-with-a-complete-view", "reconstruction-at-the-same-generated-at",
    },
    "lets-the-link-control": {"link-as-presented-by"},
    "ignores-the-other-parameters": {
        "requirement-for-github-with-a-telegram-link", "requirement-for-a-numeric-user-id",
    },
    "trusts-the-copies": {
        "stored-pass-with-a-copy-of-another-platform", "stored-pass-with-another-user-id",
        "stored-pass-without-a-platform-copy", "stored-pass-with-a-top-level-username",
    },
}


class DemosGCRWeb2VectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads(VECTORS.read_text(encoding="utf-8"))
        cls.vectors = {
            vector["name"]: {**cls.doc["base"][vector["operation"]], **vector}
            for vector in cls.doc["vectors"]}

    def evaluate(self, vector, wrong=None):
        """(verdict, deciding rule, want)"""
        if vector["operation"] == "verify":
            return run_method(vector["claim"], vector["demosView"], vector["fetchedAt"], wrong)
        if vector["operation"] == "use":
            return evaluate_use(vector, wrong)
        self.assertEqual("admit-result", vector["operation"])
        return (*evaluate_result(vector, wrong), None)

    def test_declared_hash_and_count(self):
        vectors = self.doc["vectors"]
        self.assertEqual(self.doc["count"], len(vectors))
        self.assertEqual(len(vectors), len(self.vectors))
        self.assertEqual(self.doc["hash"], hashlib.sha256(compact(vectors)).hexdigest())

    def test_every_vector(self):
        for name, vector in self.vectors.items():
            with self.subTest(vector=name):
                verdict, rule, want = self.evaluate(vector)
                self.assertEqual((vector["expected"], vector.get("want")), (verdict, want))
                if verdict not in {"pass", "accept"}:
                    self.assertEqual(vector["rule"], rule)

    def test_signatures_are_real(self):
        for name, vector in self.vectors.items():
            with self.subTest(vector=name):
                if vector["operation"] != "verify":
                    result = vector["storedResult" if vector["operation"] == "use"
                                    else "offeredResult"]
                    self.assertEqual(
                        name not in INVALID_RESULT_SIGNATURES,
                        result_signature_verifies(result, vector["expectedVerifier"]))
                if vector["operation"] == "use":
                    self.assertEqual(
                        name not in INVALID_PRESENTATIONS, bool(signing_keys(vector)))
                    # Only the nonce is wrong: the linked account really signed.
                    account = vector["storedResult"]["data"]["demosGcrWeb2"]["account"]
                    if name in WRONG_NONCES:
                        self.assertEqual({account}, signing_keys(vector, "skips-the-nonce"))
                    changed = {**vector, "bundle": {
                        **vector["bundle"], "presentedAt": vector["bundle"]["presentedAt"] + 1}}
                    self.assertEqual(set(), signing_keys(changed))
                    self.assertFalse(presented_under(changed, account))

    def test_wrong_implementations_are_exposed(self):
        for wrong, expected in WITNESSES.items():
            with self.subTest(wrong=wrong):
                exposed = set()
                for name, vector in self.vectors.items():
                    verdict, _, want = self.evaluate(vector, wrong)
                    if (verdict, want) != (vector["expected"], vector.get("want")):
                        exposed.add(name)
                self.assertEqual(expected, exposed)

    def test_record_and_reconstruction_share_one_checkpoint(self):
        record = self.vectors["record-with-a-complete-view"]
        replayed = self.vectors["reconstruction-at-the-same-generated-at"]
        self.assertEqual(record["timeOfUse"]["at"], replayed["timeOfUse"]["at"])
        checked = record["storedResult"]["data"]["demosGcrWeb2"]["checkedThrough"]["blockNumber"]
        self.assertEqual([1206, 1206], [
            View(vector["demosView"]).checkpoint(vector["timeOfUse"]["at"], checked)
            for vector in (record, replayed)])
        self.assertLess(len(record["demosView"]["blocks"]), len(replayed["demosView"]["blocks"]))

    def test_a_shorter_view_gives_the_same_outcome_or_indeterminate(self):
        # A lagging view never gives an outcome that a longer view of the same chain changes.
        shortened = 0
        for name, vector in self.vectors.items():
            if vector["operation"] == "admit-result" or not vector["demosView"]["available"]:
                continue
            blocks = vector["demosView"]["blocks"]
            for length in range(1, len(blocks)):
                kept = copy.deepcopy(blocks[:length])
                kept[-1]["resultsAuthenticated"] = False    # the next block commits them
                shorter = {**vector, "demosView": {**vector["demosView"], "blocks": kept}}
                verdict = self.evaluate(shorter)[0]
                shortened += verdict != vector["expected"]
                with self.subTest(vector=name, blocks=length):
                    self.assertIn(verdict, {vector["expected"], "indeterminate"})
        self.assertGreater(shortened, 0)

    def test_renewing_on_every_read_is_exposed(self):
        # This mistake changes the result of every passing case. Read again
        # 200 days later, the same link would look new.
        vector = self.vectors["same-record-read-again"]
        renewed = self.evaluate(vector, "renews-on-every-read")[2]
        self.assertGreater(renewed["verifiedAt"], vector["want"]["verifiedAt"])

    def test_the_age_covers_the_link_and_not_the_attestation(self):
        vector = self.vectors["telegram-linked-again-with-an-old-attestation"]
        first, again = (vector["demosView"]["blocks"][index]["transactions"][0] for index in (0, 2))
        self.assertNotEqual(first["txHash"], again["txHash"])
        self.assertEqual(first["proof"], again["proof"])
        self.assertEqual(again["txHash"],
                         vector["claim"]["metadata"]["demosGcrWeb2"]["sourceTransaction"]["txHash"])
        verdict, _, result = self.evaluate(vector)
        self.assertEqual("pass", verdict)
        age = result["verifiedAt"] - again["proof"]["payload"]["timestamp"]
        self.assertGreater(age, vector["recipe"]["defaultMaxAgeSec"] * 1000)
        # The first link carries the same attestation, and its removal still decides.
        old = copy.deepcopy(vector["claim"])
        old["metadata"]["demosGcrWeb2"].update(
            sourceTransaction={"txHash": first["txHash"], "blockNumber": 1200},
            recordedAt=vector["demosView"]["blocks"][0]["timestamp"] * 1000)
        self.assertEqual(("fail", "DGWR-4"), run_method(
            old, vector["demosView"], vector["fetchedAt"])[:2])

    def test_only_the_attested_account_decides_the_notarized_case(self):
        vector = self.vectors["notarized-link-with-another-attested-account"]
        skipped = self.evaluate(vector, "skips-the-attestation-of-a-notarized-link")
        self.assertEqual("pass", skipped[0])
        corrected = copy.deepcopy(vector)
        source = corrected["demosView"]["blocks"][0]["transactions"][0]
        source["proof"]["payload"]["public_key"] = f"0x{source['linkedAccount']}"
        # The attestation is part of the proof, so its digest follows.
        corrected["claim"]["metadata"]["demosGcrWeb2"]["proofDigest"] = canonical_hash(
            source["proof"])
        self.assertEqual("pass", self.evaluate(corrected)[0])

    def test_nonce_and_issued_at_behind_the_resources_are_refused(self):
        vector = copy.deepcopy(self.vectors["siwd-by-the-linked-account"])
        self.assertEqual("pass", self.evaluate(vector)[0])
        presentation = vector["bundle"]["presentation"]
        lines = presentation["message"].split("\n")
        moved = [line for line in lines if line.startswith(("Nonce: ", "Issued At: "))]
        self.assertEqual(2, len(moved))
        message = "\n".join([line for line in lines if line not in moved] + moved)
        presentation["message"] = message
        presentation["signature"] = f"0x{OWNER.sign(message.encode('utf-8')).hex()}"
        # The linked account signed the issued nonce; only the place of the lines is wrong.
        account = vector["storedResult"]["data"]["demosGcrWeb2"]["account"]
        self.assertEqual(vector["issuedNonce"], presentation_nonce(vector["bundle"]))
        self.assertEqual({account}, signing_keys(vector, "skips-the-nonce"))
        self.assertEqual("pass", self.evaluate(vector, "takes-a-nonce-line-anywhere")[0])
        self.assertEqual(("fail", "WCR-3"), self.evaluate(vector)[:2])

    def test_every_metadata_value_is_compared(self):
        vector = self.vectors["github-post-link"]
        other = {
            "platform": "discord", "username": "Other", "userId": "1", "account": "0" * 64,
            "proofDigest": "0" * 64, "recordedAt": 1,
            "sourceTransaction": {"txHash": vector["claim"]["metadata"]["demosGcrWeb2"]
                                  ["sourceTransaction"]["txHash"], "blockNumber": 1},
        }
        self.assertEqual(METADATA_FIELDS, set(other))
        for name, value in other.items():
            with self.subTest(field=name):
                claim = copy.deepcopy(vector["claim"])
                claim["metadata"]["demosGcrWeb2"][name] = value
                self.assertEqual(("fail", "DGWR-2"), run_method(
                    claim, vector["demosView"], vector["fetchedAt"])[:2])

    def test_both_copies_are_required_and_equal(self):
        for operation, name, member, accepted, refused in (
            ("admit-result", "conforming-result", "offeredResult", "accept", "reject"),
            ("use", "requirement-for-github-with-a-github-link", "storedResult", "pass", "error"),
        ):
            vector = self.vectors[name]
            self.assertEqual(operation, vector["operation"])
            self.assertEqual(accepted, self.evaluate(vector)[0])
            for copied in COPIES:
                # The number 1234567 is not the decimal string that DGWR-2 copies.
                for value in (None, "other", 1234567):
                    with self.subTest(operation=operation, copy=copied, value=value):
                        result = without(vector[member], "signature")
                        result["data"] = without(result["data"], copied)
                        if value is not None:
                            result["data"][copied] = value
                        signed = {**vector, member: {**result, "signature": {
                            **vector[member]["signature"],
                            "value": sign(
                                VERIFIER, "dacs-verifyresult:v1:", canonical_hash(result))}}}
                        self.assertEqual((refused, "DGWR-2"), self.evaluate(signed)[:2])

    def test_parameters_select_a_platform_or_a_user_number(self):
        github = self.vectors["requirement-for-github-with-a-github-link"]["storedResult"]
        telegram = self.vectors["requirement-for-github-with-a-telegram-link"]["storedResult"]
        whole = github["data"]["demosGcrWeb2"]
        for asked, for_github, for_telegram in (
            ({}, True, True),
            ({"platform": "github"}, True, False),
            ({"platform": "telegram"}, False, True),
            ({"userId": "1234567"}, True, False),
            ({"userId": 1234567}, False, False),
            ({"platform": "github", "userId": "4234567"}, False, False),
            ({"demosGcrWeb2": {"platform": "github"}}, False, False),
            ({"demosGcrWeb2": whole}, True, False),
            ({"username": "Example-User"}, False, False),
        ):
            required = {"parameters": {"verificationMethod": METHOD, **asked}}
            for result, expected in ((github, for_github), (telegram, for_telegram)):
                with self.subTest(asked=asked, platform=result["data"]["platform"]):
                    self.assertEqual(expected, parameters_match(result, required))

    def test_excluded_characters_are_those_of_the_reference_parser(self):
        for code in range(0x3100):
            username = f"a{chr(code)}b"
            if chr(code) == "?" or unicodedata.normalize("NFC", username) != username:
                continue
            try:
                parse_claim_reference(f"cci-web2:discord:{username}")
                accepted = True
            except ValueError:
                accepted = False
            with self.subTest(code=hex(code)):
                self.assertEqual(accepted, has_claim_form(username))

    def test_only_ascii_letters_change_case(self):
        self.assertEqual("@é-user_1 É", ascii_lower("@é-USER_1 É"))

    def test_every_removal_row_has_a_vector(self):
        rows = set()
        for vector in self.vectors.values():
            if vector["operation"] == "verify":
                run_method(vector["claim"], vector["demosView"], vector["fetchedAt"], rows=rows)
        self.assertEqual({text for text, _, _ in REMOVAL_ROWS}, rows)

    def test_text_and_vectors_agree(self):
        dacs2 = (ROOT / "spec" / "DACS-2-VET.md").read_text(encoding="utf-8")
        dacs1 = (ROOT / "spec" / "DACS-1-IDENTIFY.md").read_text(encoding="utf-8")
        section = dacs2.split("#### 7.3.11 demos-gcr-web2")[1].split("### 7.4 Recipe registry")[0]
        for number in range(1, 9):
            self.assertIn(f"- **(DGWR-{number}) ", section)
        for number in range(1, 5):
            self.assertIn(f"- **(WCR-{number}) ", dacs1)
        self.assertIn("method-native under PRA-1", section)
        self.assertIn("write `platform` and `userId` as top-level members of `data`", section)
        self.assertIn("cover the age of the link transaction, not of the evidence in it", next(
            line for line in section.splitlines() if line.startswith("- **(DGWR-5) ")))
        example = json.loads(section.split("```json\n")[1].split("```")[0])
        self.assertEqual({*COPIES, "demosGcrWeb2"}, set(example))
        self.assertTrue(copies_agree(example))
        self.assertIn('| { kind: "demos-gcr-web2" }', dacs2)
        for label, platforms in (
            ("Platform post", ACCEPTED_RULES["platform-post"]),
            ("Notarized response", ACCEPTED_RULES["notarized-response"]),
            ("Bot attestation", ACCEPTED_RULES["bot-attestation"]),
        ):
            row = next(line for line in section.splitlines() if line.startswith(f"| {label} |"))
            self.assertEqual(platforms, set(re.findall(r"`(\w+)`", row.split("|")[2])))
        table = section.split("| Confirmed later transaction of the account |")[1].split("\n\n")[0]
        self.assertEqual(
            [(text, effect) for text, effect, _ in REMOVAL_ROWS],
            [tuple(cell.strip() for cell in line.strip("|").split("|"))
             for line in table.splitlines()[2:]])
        row = next(line for line in dacs2.splitlines()
                   if line.startswith("| cci-web2 | demos-gcr-web2 |"))
        self.assertIn("The first version is `disabled` until", row)
        stated = int(re.search(r"`defaultMaxAgeSec` is (\d+)", row).group(1))
        self.assertEqual({stated}, {
            vector["recipe"]["defaultMaxAgeSec"] for vector in self.vectors.values()})

    def test_every_place_that_counts_a_pass_names_the_conditions(self):
        dacs1 = (ROOT / "spec" / "DACS-1-IDENTIFY.md").read_text(encoding="utf-8")
        dacs2 = (ROOT / "spec" / "DACS-2-VET.md").read_text(encoding="utf-8")

        def line(text, start):
            return next(item for item in text.splitlines() if item.startswith(start))

        for place in (line(dacs1, "5. **Decision**"),
                      line(dacs1, "**The tier is never trusted as self-reported.**")):
            self.assertIn("counts", place.split("`demos-gcr-web2` pass")[1])
            self.assertIn("only under WCR-3 and DACS-2 DGWR-8", place)
        find_claim = dacs1.split("find_claim(bundle, cr):\n")[1].split("  return fail")[0]
        self.assertIn('method == "demos-gcr-web2" AND its DGWR-8 outcome', find_claim)
        preflight = dacs2.split("\npreflight_qualification(")[1].split("\nclassify_verified_member(")[0]
        self.assertIn("DGWR-8 outcome for exactBundle", preflight)
        # A result that replaces a cached non-pass gets the DGWR-8 step too.
        self.assertRegex(preflight, r"(?s)with a newly executed result.*\n        r := that newly "
                                    r"executed result.*\n    if r\.method == \"demos-gcr-web2\"")
        for start in ("- (VP-C3)", "(CRQ-4)"):
            self.assertIn("DGWR-8", line(dacs2, start))
        self.assertNotIn("web2", line(dacs1, "6. **Control (mandatory"))
        mapping = (ROOT / "spec" / "DEMOS-MAPPING.md").read_text(encoding="utf-8")
        links = mapping.split("**Demos platform-account links.**")[1].split("\n**")[0]
        self.assertIn("in `from_ed25519_address` of that body", links)


if __name__ == "__main__":
    unittest.main()
