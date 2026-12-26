#!/usr/bin/env python3
"""Reference evaluator for DACS-2 §7.3.11 AVL-1..AVL-16 over a test-only protocol.

The evaluator applies the DACS rules: pins, limits, identifiers, delegation, chain,
withdrawal, state age, LEI equality, selection, holder binding and control. It
doesn't implement ACDC, KERI or CESR. In their place it uses ``TEST_PROTOCOL``,
made for this set:

- an identifier is ``TEST-`` plus the unpadded Base64URL SHA-256 of the RFC 8785
  form with the identifier member set to the empty string. A credential's blocks
  are first replaced by their own identifiers. Published vLEI SAIDs use Blake3-256;
  this test set does not model their ACDC/KERI/CESR encoding;
- a key event is a JSON object with a position, plain Ed25519 keys, a number as
  threshold and the digests of the next keys. Seals are plain identifiers;
- a recovery is a rotation that names the event it replaces, which can't be a
  rotation itself.

A pass here shows that the DACS rules are applied. It doesn't show that an
implementation can read a real vLEI credential.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
import raw_json_profile  # noqa: E402
from dacs_reference import parse_claim_reference  # noqa: E402
from jcs import canonicalize  # noqa: E402

TEST_PROTOCOL = "dacs-test-acdc-model-2"
HOLDER_BINDING_DOMAIN = "dacs-vlei-holder-binding:v1:"
METHOD = "acdc-vlei"
TEXT_PINS = ("protocol", "rootIssuer", "rootDelegator", "legalEntitySchema", "issuerSchema")
LIMIT_PINS = ("maxBytes", "maxJsonDepth", "maxEvents")
BLOCKS = ("a", "e", "r")
BINDING_TEXT = ("holderBindingVersion", "claim", "holder", "bundleHash", "sessionNonce")
SAFE_INT = 2**53 - 1


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def sha256_hex(value: object) -> str:
    return hashlib.sha256(canonicalize(value).encode("utf-8")).hexdigest()


def test_identifier(value: dict, member: str = "d") -> str:
    """The test-only identifier of an object (not a real self-addressing one)."""
    blanked = {**value, member: ""}
    return "TEST-" + b64url(hashlib.sha256(canonicalize(blanked).encode("utf-8")).digest())


def credential_identifier(credential: dict) -> str:
    """The identifier over the most compact form (AVL-3)."""
    form = dict(credential)
    for name in BLOCKS:
        if isinstance(form.get(name), dict):
            form[name] = test_identifier(form[name])
    if isinstance(form.get("s"), dict):
        form["s"] = test_identifier(form["s"], "$id")
    return test_identifier(form)


def key_digest(public_hex: str) -> str:
    return hashlib.sha256(public_hex.encode("ascii")).hexdigest()


def holder_binding_payload(binding: dict) -> bytes:
    unsigned = {key: value for key, value in binding.items() if key != "signatures"}
    return (HOLDER_BINDING_DOMAIN + sha256_hex(unsigned)).encode("utf-8")


def bundle_hash(bundle: dict) -> str:
    return sha256_hex({key: value for key, value in bundle.items() if key != "presentation"})


def positive_integer(value: object) -> bool:
    return type(value) is int and 0 < value <= SAFE_INT


def signature_bytes(value: object) -> bytes | None:
    """The 64 raw bytes of a canonical SIG-6 value, or None."""
    if not isinstance(value, str):
        return None
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == 64 and b64url(raw) == value else None


def signature_valid(public_hex: str, value: str, message: bytes) -> bool:
    raw = signature_bytes(value)
    if raw is None:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(raw, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def signed_keys(keys: list[str], signatures: list[dict], message: bytes) -> set[str]:
    """The distinct listed keys with a valid signature at their own position."""
    return {
        keys[item["keyIndex"]] for item in signatures
        if type(item["keyIndex"]) is int and 0 <= item["keyIndex"] < len(keys)
        and signature_valid(keys[item["keyIndex"]], item["value"], message)
    }


def threshold_met(keys: list[str], threshold: object, signatures: list[dict], message: bytes) -> bool:
    return positive_integer(threshold) and len(signed_keys(keys, signatures, message)) >= threshold


def json_depth(value: object) -> int:
    if isinstance(value, dict):
        return 1 + max((json_depth(item) for item in value.values()), default=0)
    if isinstance(value, list):
        return 1 + max((json_depth(item) for item in value), default=0)
    return 0


def parse_presented(text: str, limits: dict) -> dict | None:
    """A JSON object under CF-5 and the pinned limits, or None (AVL-2, AVL-15)."""
    raw = text.encode("utf-8")
    if len(raw) > limits["maxBytes"]:
        return None
    try:
        value = raw_json_profile.loads(raw)
    except raw_json_profile.RawJsonProfileError:
        return None
    if not isinstance(value, dict) or json_depth(value) > limits["maxJsonDepth"]:
        return None
    return value


def matches_schema(value: object, schema: dict) -> bool:
    """The JSON Schema keywords that the test schemas use."""
    if "oneOf" in schema:
        return sum(matches_schema(value, option) for option in schema["oneOf"]) == 1
    if "const" in schema and value != schema["const"]:
        return False
    if schema["type"] == "string":
        return isinstance(value, str)
    properties = schema["properties"]
    return (
        isinstance(value, dict)
        and all(name in value for name in schema["required"])
        and (schema["additionalProperties"] or all(name in properties for name in value))
        and all(matches_schema(item, properties[name]) for name, item in value.items() if name in properties)
    )


def with_schema_identifier(credential: dict, schema: dict) -> dict:
    """AVL-4: replace only an expanded `s` with the `$id` verified under AVL-3."""
    if isinstance(credential["s"], str):
        return credential
    return {**credential, "s": schema["$id"]}


def member(value: object, *path: str) -> object:
    """The value at a path of members, or None when a part of it is missing."""
    for name in path:
        value = value.get(name) if isinstance(value, dict) else None
    return value


def well_formed(event: object) -> bool:
    """Whether a value has the members and types of a key event of the test protocol."""
    def texts(value: object) -> bool:
        return isinstance(value, list) and all(isinstance(item, str) and item.isascii() for item in value)

    if not isinstance(event, dict):
        return False
    try:
        canonicalize(event).encode("utf-8")
    except (TypeError, ValueError):
        return False
    return (
        all(isinstance(event.get(name), str) for name in ("controller", "prior", "d"))
        and type(event.get("position")) is int
        and texts(event.get("seals")) and texts(event.get("witnesses")) and "witnessThreshold" in event
        and ("keys" not in event or (
            texts(event["keys"]) and texts(event.get("next")) and {"threshold", "nextThreshold"} <= set(event)
        ))
        and all(
            isinstance(event.get(name), list)
            and all(isinstance(item, dict) and {"keyIndex", "value"} <= set(item) for item in event[name])
            for name in ("signatures", "witnessSignatures")
        )
    )


def event_message(event: dict) -> bytes:
    unsigned = {key: value for key, value in event.items() if key not in ("signatures", "witnessSignatures")}
    return canonicalize(unsigned).encode("utf-8")


class History:
    """A verified key history: the state after its last event."""

    def __init__(self) -> None:
        self.keys: list[str] = []
        self.threshold: object = 0
        self.next: list[str] = []
        self.next_threshold: object = 0
        self.seals: set[str] = set()


def witnessed(event: dict, message: bytes) -> bool:
    """Witness signatures at the threshold that the event itself states."""
    return len(signed_keys(event["witnesses"], event["witnessSignatures"], message)) >= event["witnessThreshold"]


def in_place(event: dict, position: int, prior: str, holder: str) -> bool:
    """Whether a well-formed event has the right digest and names this place."""
    if not well_formed(event):
        return False
    unsigned = {key: value for key, value in event.items() if key not in ("signatures", "witnessSignatures")}
    return event["d"] == test_identifier(unsigned) and (
        (event["controller"], event["position"], event["prior"]) == (holder, position, prior)
    )


def controller_part_verifies(event: dict, position: int, prior: str, state: History, holder: str) -> bool:
    """AVL-5 for the event itself and what its controller supplied.

    Witness signatures and the delegator's seal come from others, so AVL-6 doesn't
    let their absence show that an event outside the listed history doesn't count.
    """
    if not in_place(event, position, prior, holder):
        return False
    message, keys, threshold = event_message(event), state.keys, state.threshold
    if "keys" in event:
        keys, threshold = event["keys"], event["threshold"]
        if position > 0:
            committed = [key if key_digest(key) in state.next else "" for key in keys]
            if not threshold_met(committed, state.next_threshold, event["signatures"], message):
                return False
    if position == 0:
        names = ("keys", "threshold", "next", "nextThreshold", "delegator")
        inception = {name: event[name] for name in names if name in event}
        if "keys" not in event or holder != test_identifier({**inception, "id": ""}, "id"):
            return False
    stated = event["witnessThreshold"]
    return threshold_met(keys, threshold, event["signatures"], message) and (
        "registrar" in event or type(stated) is int and stated >= 0
    )


def event_verifies(event: dict, position: int, prior: str, state: History, holder: str) -> bool:
    """AVL-5 for one event, without the delegator's seal."""
    return controller_part_verifies(event, position, prior, state, holder) and (
        "registrar" in event or witnessed(event, event_message(event))
    )


def recovers(event: dict, other: dict) -> bool:
    """The test protocol's recovery: a rotation naming the plain event it replaces."""
    return "keys" in event and event.get("recovers") == other["d"] and "keys" not in other


def verify_history(
    holder: str, record: dict, delegator: str | None = None, seals: set[str] | None = None,
) -> tuple[str, History]:
    """AVL-5 and AVL-6. ``seals`` is None when the delegator's state can't be relied on.

    Return ``valid``, ``invalid``, ``two-versions`` (whatever AVL-6 leaves
    `indeterminate`), ``registrar`` or ``unsealed`` (everything verifies except
    seals that can't be checked now), and the state.
    """
    state, prior, unsealed, known = History(), "", False, set()
    supplied = record.get("otherEvents", [])
    others = [event for event in supplied if well_formed(event)]

    def possible_others(position: int, prior: str) -> list[dict]:
        """AVL-6: events outside the listed history that verify here or lack only what others add."""
        return [other for other in others if controller_part_verifies(other, position, prior, state, holder)]

    for position, event in enumerate(record["events"]):
        if not event_verifies(event, position, prior, state, holder):
            return "invalid", state
        if "registrar" in event:
            return "registrar", state
        if position == 0 and event.get("delegator") != delegator:
            return "invalid", state
        if delegator is not None and "keys" in event:
            if seals is None:
                unsealed = True
            elif event["d"] not in seals:
                return "invalid", state
        # The recovery replaces the event whatever signatures were returned with it.
        replaced = [other["d"] for other in others if in_place(other, position, prior, holder) and recovers(event, other)]
        others_here = {other["d"] for other in possible_others(position, prior)} - {event["d"], *replaced}
        # A replaced event has no keys, so the state before it also holds after it.
        if others_here or any(possible_others(position + 1, item) for item in replaced):
            return "two-versions", state
        known.update([event["d"], *replaced])
        if "keys" in event:
            state.keys, state.threshold = event["keys"], event["threshold"]
            state.next, state.next_threshold = event["next"], event["nextThreshold"]
        state.seals.update(event["seals"])
        prior = event["d"]
    if not record["events"]:
        return "invalid", state
    # AVL-6: a malformed event, a possible one after the last listed event and one whose place isn't known.
    if (
        len(others) < len(supplied) or possible_others(len(record["events"]), prior)
        or any(other["position"] != 0 and other["prior"] not in known for other in others)
    ):
        return "two-versions", state
    return ("unsealed" if unsealed else "valid"), state


def own_reading(record: dict) -> bool:
    """AVL-10: the verifier read it itself; what only the presenter supplies doesn't count."""
    return record["readable"] and record["readBy"] == "verifier"


def state_current(record: dict | None, now: int, max_age_sec: int) -> bool:
    """AVL-10: the verifier's own reading, not in the future and not too old."""
    return (
        record is not None and own_reading(record)
        and 0 <= now - record["readAt"] <= max_age_sec * 1000
    )


def too_long(records: list[dict], limits: dict) -> bool:
    """AVL-2: every event of the verifier's own reading counts, other versions too."""
    return any(
        own_reading(record)
        and len(record.get("events", [])) + len(record.get("otherEvents", [])) > limits["maxEvents"]
        for record in records
    )


def pins_set(recipe: dict) -> bool:
    """AVL-1, read from the recipe alone, and the one protocol this model knows."""
    method = recipe["defaultMethod"]
    limits = method.get("limits")
    return (
        all(isinstance(method.get(name), str) and method[name] for name in TEXT_PINS)
        and positive_integer(method.get("maxStateAgeSec"))
        and isinstance(limits, dict) and all(positive_integer(limits.get(name)) for name in LIMIT_PINS)
        and method["protocol"] == TEST_PROTOCOL
    )


def recipe_usable(recipe: dict) -> bool:
    """AVL-1 and the availability values that RAV-3 turns into `error`."""
    return pins_set(recipe) and recipe["availability"] not in ("disabled", "failed", "mocked")


class Findings(list):
    def note(self, rule: str, outcome: str) -> None:
        if [rule, outcome] not in self:
            self.append([rule, outcome])

    def decision(self) -> str:
        """AVL-12: `fail` stands over `indeterminate`."""
        outcomes = {outcome for _, outcome in self}
        return "fail" if "fail" in outcomes else "indeterminate" if outcomes else "pass"


def computed_identifier(event: object) -> str | None:
    try:
        return test_identifier(event)
    except (TypeError, ValueError):
        return None


def remaining_events(record: dict, seals: set[str]) -> list[dict] | None:
    """AVL-7: the sealed events and those they follow, or None if a sealed one isn't intact."""
    shown = [
        (event.get("d"), computed_identifier(event), event)
        for event in [*record["events"], *record.get("otherEvents", [])] if isinstance(event, dict)
    ]
    intact = {computed: event for stated, computed, event in shown if computed is not None and stated == computed}
    # An event has a seal when the digest it states or its recomputed digest is sealed.
    sealed = [name for name in sorted(seals) if any(name in names for *names, _ in shown)]
    if any(name not in intact for name in sealed):
        return None
    remaining = {}
    for name in sealed:
        while isinstance(name, str) and name in intact and name not in remaining:
            remaining[name] = intact[name]
            name = intact[name].get("prior")
    return list(remaining.values())


def registry_events(record: dict, registry: str, credential: str, seals: set[str]) -> set[str] | None:
    """AVL-7: the types of the sealed events for a credential, or None if the chain breaks."""
    if record["registry"]["d"] != registry or registry != test_identifier(record["registry"]):
        return None
    remaining = remaining_events(record, seals)
    if remaining is None:
        return None
    prior, types = "", set()
    for position in range(len(remaining)):
        place = (registry, position, prior)
        event = next((
            event for event in remaining
            if (event.get("registry"), event.get("position"), event.get("prior")) == place
        ), None)
        if event is None:
            return None
        prior = event["d"]
        if event["d"] in seals and event.get("credential") == credential:
            types.add(event.get("type"))
    return types


def read_state(method: dict, links: list[tuple], evidence: dict, now: int, findings: Findings) -> list[int]:
    """AVL-5..AVL-7, AVL-9 and AVL-10 for ``(credential, issuer, registry, delegator)``."""
    max_age, reads, known = method["maxStateAgeSec"], [], {}

    def seals_of(holder: str, delegator: str | None) -> set[str] | None:
        link = (holder, delegator)
        if link in known:
            return known[link]
        known[link] = None
        above = None
        if delegator is not None:
            above = seals_of(delegator, method["rootDelegator"] if delegator == method["rootIssuer"] else None)
        record = evidence["histories"].get(holder)
        if not state_current(record, now, max_age):
            findings.note("AVL-10", "indeterminate")
            return None
        reads.append(record["readAt"])
        status, state = verify_history(holder, record, delegator, above)
        if status == "valid":
            known[link] = state.seals
        elif status == "invalid":
            findings.note("AVL-5", "fail")
        elif status == "registrar":
            findings.note("AVL-5", "indeterminate")
        elif status == "two-versions":
            findings.note("AVL-6", "indeterminate")
        return known[link]

    for credential, issuer, registry, delegator in links:
        seals = seals_of(issuer, delegator)
        record = evidence["registries"].get(registry)
        if not state_current(record, now, max_age):
            findings.note("AVL-10", "indeterminate")
            continue
        reads.append(record["readAt"])
        if seals is None:
            continue
        types = registry_events(record, registry, credential, seals)
        if types is None or "issued" not in types:
            findings.note("AVL-7", "fail")
        if types is not None and "withdrawn" in types:
            findings.note("AVL-9", "fail")
    return reads


def check(case: dict) -> dict:
    """Run AVL-1..AVL-13 and return decision, findings and data."""
    recipe, evidence, now = case["recipe"], case["evidence"], case["now"]
    method = recipe["defaultMethod"]

    def ended(rule: str, decision: str) -> dict:
        return {"decision": decision, "findings": [[rule, decision]], "data": None}

    if not recipe_usable(recipe):
        return ended("RAV-3" if pins_set(recipe) else "AVL-1", "error")
    limits = method["limits"]
    credentials = {role: parse_presented(text, limits) for role, text in evidence["credentials"].items()}
    if None in credentials.values():
        return ended("AVL-2", "fail")
    if too_long([*evidence["histories"].values(), *evidence["registries"].values()], limits):
        return ended("AVL-2", "error")

    findings = Findings()
    entity, issuer = credentials["legalEntity"], credentials["issuer"]
    for credential, pinned, needed in (
        (entity, method["legalEntitySchema"], ("a", "e")), (issuer, method["issuerSchema"], ("a",)),
    ):
        blocks = [credential[name] for name in BLOCKS if isinstance(credential.get(name), dict)]
        if credential.get("d") != credential_identifier(credential) or any(
            block.get("d") != test_identifier(block) for block in blocks
        ):
            findings.note("AVL-3", "fail")
        stated = credential.get("s")
        schema = evidence["schemas"].get(stated) if isinstance(stated, str) else stated
        if not isinstance(schema, dict) or schema.get("$id") != test_identifier(schema, "$id"):
            findings.note("AVL-3", "fail")
        else:
            working = with_schema_identifier(credential, schema)
            if working["s"] != schema["$id"] or working["s"] != pinned or not matches_schema(working, schema):
                findings.note("AVL-4", "fail")
        if any(not isinstance(credential.get(name), dict) for name in needed):
            findings.note("AVL-4", "fail")

    links = [
        (credential["d"], credential["i"], credential["ri"], delegator)
        for credential, delegator in ((entity, method["rootIssuer"]), (issuer, method["rootDelegator"]))
        if all(isinstance(credential.get(name), str) for name in ("d", "i", "ri"))
    ]
    reads = read_state(method, links, evidence, now, findings)

    named, above = member(entity, "e", "qvi", "n"), member(issuer, "a", "i")
    if (
        issuer.get("i") != method["rootIssuer"]
        or named is not None and named != issuer.get("d")
        or above is not None and above != entity.get("i")
    ):
        findings.note("AVL-8", "fail")
    lei = member(entity, "a", "LEI")
    if lei is not None and lei != case["identifier"]:
        findings.note("AVL-11", "fail")

    decision = findings.decision()
    if decision != "pass":
        return {"decision": decision, "findings": list(findings), "data": None}
    cap = now + recipe["defaultMaxAgeSec"] * 1000
    return {
        "decision": "pass",
        "findings": [],
        "data": {"acdcVlei": {
            "holder": entity["a"]["i"],
            "credential": entity["d"], "registry": entity["ri"],
            "issuer": entity["i"],
            "issuerCredential": issuer["d"], "issuerRegistry": issuer["ri"],
            "stateReadAt": min(reads),
        }},
        "validUntil": max(now, min(case.get("requestedValidUntil", cap), cap)),
    }


def result_fresh(result: dict, recipe: dict, now: int, max_age_sec: int | None) -> bool:
    """The §6.3.2 window with the AVL-13 cap, tightened by ClaimRequirement.maxAge."""
    verified = result["verifiedAt"]
    cap = verified + recipe["defaultMaxAgeSec"] * 1000
    until = result.get("validUntil", cap)
    if until < verified or result["method"] == METHOD and until > cap:
        return False
    if max_age_sec is not None:
        until = min(until, verified + max_age_sec * 1000)
    return verified <= now <= until


def state_usable(case: dict, now: int) -> bool:
    """AVL-16: a state reading without a finding, young enough at this use."""
    method, data = case["recipes"][METHOD]["defaultMethod"], case["result"]["data"]["acdcVlei"]
    reading = case.get("reading")
    if reading is None:
        return 0 <= now - data["stateReadAt"] <= method["maxStateAgeSec"] * 1000
    if too_long([*reading["histories"].values(), *reading["registries"].values()], method["limits"]):
        return False
    findings = Findings()
    read_state(method, [
        (data["credential"], data["issuer"], data["registry"], method["rootIssuer"]),
        (data["issuerCredential"], method["rootIssuer"], data["issuerRegistry"], method["rootDelegator"]),
    ], reading, now, findings)
    return not findings


def same_claim(left: str, right: str) -> bool:
    """CORE CF-3 over references in CF-2 form."""
    try:
        return parse_claim_reference(left).identity == parse_claim_reference(right).identity
    except ValueError:
        return False


def binding_shape(binding: dict | None) -> bool:
    """AVL-15: the exact closed shape, version, integer positions and SIG-6 values."""
    return (
        binding is not None and set(binding) == {*BINDING_TEXT, "signatures"}
        and all(isinstance(binding[name], str) for name in BINDING_TEXT)
        and binding["holderBindingVersion"] == "1"
        and isinstance(binding["signatures"], list)
        and all(
            isinstance(item, dict) and set(item) == {"keyIndex", "value"}
            and type(item["keyIndex"]) is int and item["keyIndex"] >= 0
            and signature_bytes(item["value"]) is not None
            for item in binding["signatures"]
        )
    )


def admitted_nonce(session: dict) -> str | None:
    """The nonce of exactly this bundle presentation; the ledger is only read."""
    entry = session["ledger"].get(session["presentation"])
    return entry["nonce"] if entry is not None and entry["admitted"] else None


def binding_rejection(case: dict, claim: str) -> str | None:
    """AVL-15: the first part that doesn't hold, or None when the binding is accepted."""
    session, method = case["session"], case["recipes"][METHOD]["defaultMethod"]
    if case.get("binding") is None:
        return "missing"
    binding = parse_presented(case["binding"], method["limits"])
    if not binding_shape(binding):
        return "shape"
    if not same_claim(binding["claim"], claim):
        return "claim"
    if binding["holder"] != case["result"]["data"]["acdcVlei"]["holder"]:
        return "holder"
    if binding["bundleHash"] != bundle_hash(session["bundle"]):
        return "bundle"
    if binding["sessionNonce"] != admitted_nonce(session):
        return "nonce"
    record, delegator, seals = case["holderHistory"], None, None
    records = [record]
    if record["events"] and "delegator" in record["events"][0]:
        delegator = record["events"][0]["delegator"]
        records.append(case.get("holderDelegatorHistory"))
    if not all(state_current(item, session["now"], method["maxStateAgeSec"]) for item in records):
        return "holder-state"
    if too_long(records, method["limits"]):
        return "holder-history"
    if delegator is not None:
        status, above = verify_history(delegator, records[1])
        if status != "valid":
            return "holder-history"
        seals = above.seals
    status, state = verify_history(binding["holder"], record, delegator, seals)
    if status != "valid":
        return "holder-history"
    if not threshold_met(state.keys, state.threshold, binding["signatures"], holder_binding_payload(binding)):
        return "signatures"
    return None


def control(case: dict) -> dict:
    """AVL-16: control needs a passing-and-fresh result, current state and a binding."""
    result, session, recipe = case["result"], case["session"], case["recipes"][METHOD]
    claim = session.get("claim", session["bundle"]["presentedBy"])

    def decided(verdict: str, part: str | None) -> dict:
        return {"verdict": verdict, "part": part, "resultDecision": result["decision"]}

    if not recipe_usable(recipe):
        return decided("error", "recipe")
    if not any(same_claim(item["ref"], claim) for item in session["bundle"]["claims"]):
        return decided("reject", "claim")
    if not (
        result["method"] == METHOD and result["decision"] == "pass"
        and same_claim(f"{result['scheme']}:{result['identifier']}", claim)
        and result_fresh(result, recipe, session["now"], None)
    ):
        return decided("reject", "result")
    if not state_usable(case, session["now"]):
        return decided("reject", "state")
    part = binding_rejection(case, claim)
    return decided("accept" if part is None else "reject", part)


def replay(case: dict) -> dict:
    """A later reader repeats the control decision from what the verifier kept."""
    kept = case["kept"]
    if "binding" not in kept or "holderHistory" not in kept:
        return {"verdict": "indeterminate", "part": "kept"}
    outcome = control({**case, **kept})
    if outcome["part"] == "state" and "reading" not in kept:
        return {"verdict": "indeterminate", "part": "kept"}
    return outcome


def select(case: dict) -> dict:
    """AVL-14 with CRQ-2 and AVL-16: does the offered result count for the requirement?"""
    requirement, result, now = case["requirement"], case["result"], case["now"]
    selected = requirement.get("parameters", {}).get("verificationMethod")

    def decided(verdict: str, part: str | None) -> dict:
        return {"verdict": verdict, "part": part}

    if selected == METHOD and not recipe_usable(case["recipes"][METHOD]):
        return decided("error", "recipe")
    if result["scheme"] != requirement["scheme"] or result["identifier"] != case["identifier"]:
        return decided("reject", "claim")
    if selected != result["method"] and (selected is not None or result["method"] == METHOD):
        return decided("reject", "family")
    if not result_fresh(result, case["recipes"][result["method"]], now, requirement.get("maxAge")):
        return decided("reject", "age")
    if result["decision"] != "pass":
        return decided("reject", "decision")
    if result["method"] == METHOD and not state_usable(case, now):
        return decided("reject", "state")
    return decided("accept", None)


def resolve(value: object, objects: dict) -> object:
    """Replace ``{"$object": <sha256>}`` with the stored value, checking its hash."""
    if isinstance(value, dict):
        if set(value) == {"$object"}:
            stored = objects[value["$object"]]
            if sha256_hex(stored) != value["$object"]:
                raise ValueError("stored object doesn't match its hash")
            return resolve(stored, objects)
        return {key: resolve(item, objects) for key, item in value.items()}
    if isinstance(value, list):
        return [resolve(item, objects) for item in value]
    return value


def evaluate(vector: dict, objects: dict) -> dict:
    """Return the verdict and details for one vector."""
    case = resolve(vector["input"], objects)
    if vector["operation"] == "check":
        outcome = check(case)
        return {"verdict": outcome["decision"], **outcome}
    return {"control": control, "replay": replay, "select": select}[vector["operation"]](case)
