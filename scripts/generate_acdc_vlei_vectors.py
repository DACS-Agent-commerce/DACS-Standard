#!/usr/bin/env python3
"""Generate the DACS-2 §7.3.11 AVL-1..AVL-16 vectors (``--write`` / ``--check``).

Every key, identifier, credential and LEI here is made for this set and labelled
TEST. No real company, issuer or credential is used. Expected results are written
by hand from the rule text; this file doesn't call the evaluator.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from acdc_vlei_reference import (  # noqa: E402
    TEST_PROTOCOL, b64url, bundle_hash, credential_identifier, event_message,
    holder_binding_payload, key_digest, sha256_hex, test_identifier,
)
from jcs import canonicalize  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SET = "acdc-vlei-v0.6"
OUTPUT = ROOT / "conformance" / "vectors" / "security" / f"{SET}.json"

NOW = 1_800_000_000_000
DAY = 86_400_000
YEAR_SEC = 31_536_000
STATE_AGE_SEC = 3600
READ_AT = NOW - 60_000
LEI = "TEST0000000000000001"
OTHER_LEI = "TEST0000000000000002"
NONCE = "0" * 31 + "1"
OTHER_NONCE = "0" * 31 + "2"
WITNESSES = ["witness-0", "witness-1"]
REGISTER = "consensus-backed-proxy"
OBJECTS: dict[str, object] = {}


def put(value: object) -> dict:
    """Store a value once under its SHA-256 and return the reference to it."""
    digest = sha256_hex(value)
    OBJECTS[digest] = value
    return {"$object": digest}


def private_key(label: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(f"dacs-acdc-vlei-test-only:{label}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_hex(label: str) -> str:
    return private_key(label).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def signatures(labels: list[str], indexes: list[int], message: bytes) -> list[dict]:
    return [
        {"keyIndex": index, "value": b64url(private_key(labels[index]).sign(message))}
        for index in indexes
    ]


class Party:
    """A test identifier with a signed and witnessed key history."""

    def __init__(
        self, name: str, count: int = 1, threshold: int = 1, delegator: Party | None = None,
        *, sealed: bool = True, labels: list[str] | None = None, signers: list[int] | None = None,
    ) -> None:
        self.name, self.count, self.threshold, self.delegator = name, count, threshold, delegator
        self.generation = 0
        self.signers = signers or list(range(threshold))
        self.labels = labels or self.key_labels(0)
        inception = {
            "keys": [public_hex(label) for label in self.labels], "threshold": threshold, **self.commitment(1),
        }
        if delegator is not None:
            inception["delegator"] = delegator.id
        self.id = test_identifier({**inception, "id": ""}, "id")
        self.events: list[dict] = []
        self.append([], **inception)
        if delegator is not None and sealed:
            delegator.append([self.events[0]["d"]])

    def key_labels(self, generation: int) -> list[str]:
        return [f"{self.name}-{generation}-{number}" for number in range(self.count)]

    def commitment(self, generation: int) -> dict:
        digests = [key_digest(public_hex(label)) for label in self.key_labels(generation)]
        return {"next": digests, "nextThreshold": self.threshold}

    def event(
        self, seals: list[str], *, labels: list[str] | None = None, signers: list[int] | None = None,
        witnesses: tuple[int, ...] = (0, 1), **extra: object,
    ) -> dict:
        event = {
            "controller": self.id, "position": len(self.events),
            "prior": self.events[-1]["d"] if self.events else "", "seals": seals,
            "witnesses": [public_hex(label) for label in WITNESSES], "witnessThreshold": 2, **extra, "d": "",
        }
        event["d"] = test_identifier(event)
        message = event_message(event)
        indexes = self.signers if signers is None else signers
        event["signatures"] = signatures(labels or self.labels, indexes, message)
        event["witnessSignatures"] = signatures(WITNESSES, list(witnesses), message)
        return event

    def append(self, seals: list[str], **options: object) -> None:
        self.events.append(self.event(seals, **options))

    def rotation(self, labels: list[str] | None = None, *, seals: tuple[str, ...] = (), **extra: object) -> dict:
        labels = labels or self.key_labels(self.generation + 1)
        keys = [public_hex(label) for label in labels]
        return self.event([*seals], labels=labels, keys=keys, threshold=self.threshold,
                          **{**self.commitment(self.generation + 2), **extra})

    def rotate(self, *, sealed: bool = True, labels: list[str] | None = None, **extra: object) -> None:
        event = self.rotation(labels, **extra)
        self.events.append(event)
        self.generation += 1
        self.labels = labels or self.key_labels(self.generation)
        if self.delegator is not None and sealed:
            self.delegator.append([event["d"]])


def object_schema(properties: dict, required: list[str]) -> dict:
    return {"type": "object", "additionalProperties": False, "required": required, "properties": properties}


def make_schema(title: str, edge_schema: str | None) -> dict:
    """Like the published schemas: `a` may be left out or given as an identifier. `r` may be given in full."""
    text = {"type": "string"}
    attributes = object_schema({name: text for name in ("d", "i", "dt", "LEI")}, ["d", "i", "dt", "LEI"])
    rules = object_schema({"d": text, "terms": text}, ["d", "terms"])
    properties = {
        **{name: text for name in ("d", "i", "ri", "s")},
        "a": {"oneOf": [text, attributes]}, "r": {"oneOf": [text, rules]},
    }
    required = ["d", "i", "ri", "s"]
    if edge_schema is not None:
        edge = object_schema({"n": text, "s": {"type": "string", "const": edge_schema}}, ["n", "s"])
        properties["e"] = {"oneOf": [text, object_schema({"d": text, "qvi": edge}, ["d", "qvi"])]}
        required += ["e", "r"]
    schema = {"$id": "", "title": f"TEST ONLY {title}", **object_schema(properties, required)}
    schema["$id"] = test_identifier(schema, "$id")
    return schema


ISSUER_SCHEMA = make_schema("issuer credential", None)
ENTITY_SCHEMA = make_schema("legal entity credential", ISSUER_SCHEMA["$id"])
OTHER_ISSUER_SCHEMA = make_schema("other issuer credential", None)
OTHER_ENTITY_SCHEMA = make_schema("other legal entity credential", ISSUER_SCHEMA["$id"])
SCHEMAS = (ISSUER_SCHEMA, ENTITY_SCHEMA, OTHER_ISSUER_SCHEMA, OTHER_ENTITY_SCHEMA)


def block(**members: object) -> dict:
    value = {"d": "", **members}
    value["d"] = test_identifier(value)
    return value


RULES = block(terms="TEST ONLY rules")


def seal(credential: dict) -> dict:
    credential["d"] = credential_identifier(credential)
    return credential


class World:
    """One complete chain. Options change one fact and keep the rest consistent."""

    def __init__(
        self, *, lei: str = LEI, issuer_by: str = "external", entity_by: str = "qualified",
        qualified_under: str | None = "external", external_sealed: bool = True, qualified_sealed: bool = True,
        entity_schema: dict = ENTITY_SCHEMA, issuer_schema: dict = ISSUER_SCHEMA,
        edge: dict | None = None, drop_date: bool = False, no_attributes: bool = False,
        not_issued: str = "", withdrawn: tuple[str, ...] = (), unsealed_withdrawal: str = "",
        holder: Party | None = None,
    ) -> None:
        self.root = Party("root")
        self.external = Party("external", delegator=self.root, sealed=external_sealed)
        self.parties = {"root": self.root, "external": self.external}
        if "other-external" in (issuer_by, qualified_under):
            self.parties["other-external"] = Party("other-external", delegator=self.root)
        above_qualified = None if qualified_under is None else self.parties[qualified_under]
        self.qualified = Party("qualified", 3, 2, above_qualified, sealed=qualified_sealed)
        self.parties["qualified"] = self.qualified
        if entity_by == "other-qualified":
            self.parties[entity_by] = Party("other-qualified", 3, 2, self.external)
        self.holder = holder or Party("holder", 3, 2)
        self.registries: dict[str, dict] = {}
        above, below = self.parties[issuer_by], self.parties[entity_by]
        self.issuer_registry = self.registry(above, "issuer registry")
        self.entity_registry = self.registry(below, "entity registry")
        self.issuer = seal({
            "d": "", "i": above.id, "ri": self.issuer_registry, "s": issuer_schema["$id"],
            "a": block(i=self.qualified.id, dt="2026-01-01T00:00:00Z", LEI=OTHER_LEI),
        })
        attributes = {"i": self.holder.id, "dt": "2026-02-01T00:00:00Z", "LEI": lei}
        if drop_date:
            del attributes["dt"]
        qvi = {"n": self.issuer["d"], "s": ISSUER_SCHEMA["$id"], **(edge or {})}
        entity = {
            "d": "", "i": below.id, "ri": self.entity_registry, "s": entity_schema["$id"],
            "a": block(**attributes), "e": block(qvi=qvi), "r": RULES["d"],
        }
        if no_attributes:
            del entity["a"]
        self.entity = seal(entity)
        for role, party, registry, credential in (
            ("issuer", above, self.issuer_registry, self.issuer),
            ("entity", below, self.entity_registry, self.entity),
        ):
            self.registry_event(party, registry, credential, "issued", sealed=role != not_issued)
            if role in withdrawn:
                self.registry_event(party, registry, credential, "withdrawn", sealed=role != unsealed_withdrawal)

    def registry(self, party: Party, label: str) -> str:
        registry = {"d": "", "i": party.id, "label": f"TEST ONLY {label}"}
        registry["d"] = test_identifier(registry)
        self.registries[registry["d"]] = {"registry": registry, "events": []}
        return registry["d"]

    def registry_event(self, party: Party, registry: str, credential: dict, kind: str, sealed: bool = True) -> None:
        events = self.registries[registry]["events"]
        event = {
            "d": "", "registry": registry, "position": len(events), "prior": events[-1]["d"] if events else "",
            "credential": credential["d"], "type": kind,
        }
        event["d"] = test_identifier(event)
        events.append(event)
        if sealed:
            party.append([event["d"]])

    def state(self, read_at: int = READ_AT) -> dict:
        """What the verifier reads: the histories and registries of this chain."""
        read = {"readAt": read_at, "readBy": "verifier", "readable": True}
        used = {self.root.id, self.external.id, self.issuer["i"], self.entity["i"]}
        return {
            "histories": {
                party.id: {**read, "events": copy.deepcopy(party.events)}
                for party in self.parties.values() if party.id in used
            },
            "registries": {key: {**read, **copy.deepcopy(value)} for key, value in self.registries.items()},
        }

    def evidence(self, *, entity: object = None, issuer: object = None) -> dict:
        """The presented credentials (or replacements for them), schemas and state."""
        def text(value: object) -> str:
            return value if isinstance(value, str) else canonicalize(value)
        return {
            "credentials": {
                "legalEntity": text(entity or self.entity), "issuer": text(issuer or self.issuer),
            },
            "schemas": {schema["$id"]: copy.deepcopy(schema) for schema in SCHEMAS
                        if schema["$id"] in (self.entity["s"], self.issuer["s"])},
            **self.state(),
        }


BASE = World()


def recipe(*, availability: str = "live", **method: object) -> dict:
    pins = {
        "kind": "acdc-vlei", "protocol": TEST_PROTOCOL,
        "rootIssuer": BASE.external.id, "rootDelegator": BASE.root.id,
        "legalEntitySchema": ENTITY_SCHEMA["$id"], "issuerSchema": ISSUER_SCHEMA["$id"],
        "maxStateAgeSec": STATE_AGE_SEC,
        "limits": {"maxBytes": 4096, "maxJsonDepth": 8, "maxEvents": 16},
    }
    return {
        "scheme": "lei", "defaultMethod": {**pins, **method}, "defaultMaxAgeSec": YEAR_SEC,
        "availability": availability,
    }


VECTORS: list[dict] = []


def stored_state(state: dict) -> dict:
    def record(value: dict) -> dict:
        lists = {
            name: put([put(event) for event in value[name]]) for name in ("events", "otherEvents") if name in value
        }
        return put({**value, **lists})
    return {group: {key: record(value) for key, value in state[group].items()} for group in ("histories", "registries")}


def stored(evidence: dict) -> dict:
    return {
        "credentials": {key: put(value) for key, value in evidence["credentials"].items()},
        "schemas": {key: put(value) for key, value in evidence["schemas"].items()},
        **stored_state(evidence),
    }


def add_check(
    name: str, expected: str, findings: list[list[str]], evidence: dict, note: str, *,
    identifier: str = LEI, use: dict | None = None, extra: dict | None = None, want: dict | None = None,
) -> None:
    VECTORS.append({
        "name": name, "operation": "check", "expected": expected, "note": note,
        "want": {"findings": findings, **(want or {})},
        "input": {
            "identifier": identifier, "now": NOW, "recipe": put(use or recipe()),
            "evidence": stored(evidence), **(extra or {}),
        },
    })


def data(world: World, read_at: int = READ_AT) -> dict:
    return {"acdcVlei": {
        "holder": world.holder.id, "credential": world.entity["d"], "registry": world.entity["ri"],
        "issuer": world.entity["i"], "issuerCredential": world.issuer["d"], "issuerRegistry": world.issuer["ri"],
        "stateReadAt": read_at,
    }}


def fail(*rules: int) -> list[list[str]]:
    return [[f"AVL-{rule}", "fail"] for rule in rules]


def unsure(rule: int) -> list[list[str]]:
    return [[f"AVL-{rule}", "indeterminate"]]


def pin_vectors(base: dict) -> None:
    error = [["AVL-1", "error"]]
    published = recipe(
        availability="disabled", protocol=None, rootIssuer=None, maxStateAgeSec=None,
        rootDelegator="EDP1vHcw_wc4M__Fj53-cJaBnZZASd-aMTaSyWEQ-PC2",
        legalEntitySchema="ENPXp1vQzRF6JwIuS-mp2U8Uf1MoADoP_GqQ62VsDZWY",
        issuerSchema="EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao",
        limits={"maxBytes": 1048576, "maxJsonDepth": 16, "maxEvents": 1000},
    )
    add_check("published-recipe-unusable", "error", error, base,
              "The recipe values printed in §7.4.2 have open pins, so the method stops.", use=published)
    for pin in ("protocol", "rootIssuer", "rootDelegator", "maxStateAgeSec"):
        add_check(f"unset-pin-{pin}", "error", error, base,
                  f"{pin} is null; an otherwise valid chain is not evaluated.", use=recipe(**{pin: None}))
    limits = recipe()["defaultMethod"]["limits"]
    for name, change, note in (
        ("absent-limit", {"limits": {key: limits[key] for key in ("maxBytes", "maxJsonDepth")}}, "`maxEvents` is absent."),
        ("empty-root-issuer", {"rootIssuer": ""}, "An empty string isn't a pin."),
        ("zero-state-age", {"maxStateAgeSec": 0}, "The state age isn't positive."),
        ("fractional-state-age", {"maxStateAgeSec": 0.5}, "The state age isn't an integer."),
        ("boolean-limit", {"limits": {**limits, "maxEvents": True}}, "A JSON boolean isn't an integer."),
    ):
        add_check(f"pin-{name}", "error", error, base, note, use=recipe(**change))
    add_check("pin-from-caller", "error", error, base, "The caller supplies the pin that the recipe leaves open; it's ignored.",
              use=recipe(rootIssuer=None), extra={"callerPins": {"rootIssuer": BASE.external.id}})
    add_check("recipe-disabled", "error", [["RAV-3", "error"]], base, "Every pin is set, but the recipe is disabled (RAV-3).",
              use=recipe(availability="disabled"))


def limit_vectors(base: dict) -> None:
    size = max(len(text.encode("utf-8")) for text in base["credentials"].values())
    events = max(len(item["events"]) for item in (*base["histories"].values(), *base["registries"].values()))
    exact = {"maxBytes": size, "maxJsonDepth": 3, "maxEvents": events}
    add_check("limits-reached", "pass", [], base, "Size, depth and event count are exactly at the limits.", use=recipe(limits=exact))
    for name, outcome in (("maxBytes", "fail"), ("maxJsonDepth", "fail"), ("maxEvents", "error")):
        add_check(f"limit-exceeded-{name}", outcome, [["AVL-2", outcome]], base,
                  f"{name} is one lower than this evidence needs.", use=recipe(limits={**exact, name: exact[name] - 1}))
    longest = max(BASE.parties.values(), key=lambda party: len(party.events))
    fork = copy.deepcopy(longest)
    fork.events = fork.events[:1]
    counted = copy.deepcopy(base)
    counted["histories"][longest.id]["otherEvents"] = [fork.event(["TEST-other-seal"], signers=[])]
    add_check("limit-exceeded-other-event", "error", [["AVL-2", "error"]], counted,
              "The history alone is exactly at `maxEvents`. The unsigned other event is no second version, but it counts.",
              use=recipe(limits=exact))
    world = World()
    for _ in range(events):
        world.registry_event(world.qualified, world.entity_registry, world.entity, "issued", sealed=False)
    counted = world.evidence()
    listed = counted["registries"][world.entity_registry]
    listed["otherEvents"] = [listed["events"].pop()]
    add_check("limit-exceeded-registry-other-event", "error", [["AVL-2", "error"]], counted,
              "The registry alone is exactly at `maxEvents`. The unsealed other event doesn't count for AVL-7, but it does for the limit.",
              use=recipe(limits=exact))
    counted = copy.deepcopy(base)
    counted["histories"][BASE.qualified.id].update(readBy="presenter", otherEvents=[{}] * events)
    add_check("limit-presenter-only-not-counted", "fail", [*unsure(10), *fail(11)], counted,
              "Only the presenter supplied this history, with more than `maxEvents` events. They're left out before counting, so the wrong LEI stays `fail`.",
              identifier=OTHER_LEI, use=recipe(limits=exact))
    gone = World(withdrawn=("entity",))
    padded = canonicalize(gone.entity) + " " * 4096
    add_check("withdrawn-credential-padded", "fail", fail(2), gone.evidence(entity=padded),
              "The presenter pads a withdrawn credential past `maxBytes`; the result isn't milder than `fail`.")
    text = canonicalize(BASE.entity)
    add_check("credential-unparseable", "fail", fail(2), BASE.evidence(entity=text[:-1]), "The last character is missing.")
    twice = text.replace(f'"LEI":"{LEI}"', f'"LEI":"{OTHER_LEI}","LEI":"{LEI}"')
    add_check("credential-duplicate-member", "fail", fail(2), BASE.evidence(entity=twice),
              "`a.LEI` appears twice, which CF-5 refuses; a lenient parser would keep the matching one.")
    add_check("limit-ends-check", "error", [["AVL-2", "error"]], base,
              "The LEI also differs, but an exceeded event limit ends the check (AVL-12).",
              identifier=OTHER_LEI, use=recipe(limits={**exact, "maxEvents": events - 1}))


def credential_vectors(base: dict) -> None:
    entity, issuer = BASE.entity, BASE.issuer
    wrong = block(i=entity["a"]["i"], dt=entity["a"]["dt"], LEI=OTHER_LEI)
    add_check("credential-changed", "fail", fail(3), BASE.evidence(entity={**entity, "a": wrong}),
              "The LEI was changed after issuance, with a new block identifier. It equals the claim, so only the credential's identifier shows it.",
              identifier=OTHER_LEI)
    add_check("block-identifier-wrong", "fail", fail(3),
              BASE.evidence(entity={**entity, "a": {**entity["a"], "d": "TEST-other-block"}}),
              "The block states an identifier that its content doesn't give.")
    add_check("rules-in-full", "pass", [], BASE.evidence(entity={**entity, "r": RULES}),
              "`r` is given in full; its identifier and the credential's stay right.")
    add_check("rules-identifier-wrong", "fail", fail(3),
              BASE.evidence(entity={**entity, "r": {**RULES, "d": "TEST-other-block"}}),
              "`r` in full states an identifier that its content doesn't give.")
    add_check("issuer-credential-changed", "fail", fail(3),
              BASE.evidence(issuer={**issuer, "a": block(i=issuer["a"]["i"], dt="2026-01-02T00:00:00Z", LEI=OTHER_LEI)}),
              "The issuer credential's date was changed.")
    changed = copy.deepcopy(base)
    changed["schemas"][ENTITY_SCHEMA["$id"]]["title"] = "TEST ONLY changed"
    add_check("schema-changed", "fail", fail(3), changed, "The schema text no longer gives the pinned identifier.")

    roomy = recipe(limits={"maxBytes": 8192, "maxJsonDepth": 16, "maxEvents": 16})
    add_check("schema-in-full", "pass", [], BASE.evidence(entity={**entity, "s": ENTITY_SCHEMA}),
              "The fully expanded form carries the schema itself; it gives the pinned identifier.", use=roomy)
    add_check("issuer-schema-in-full", "pass", [], BASE.evidence(issuer={**issuer, "s": ISSUER_SCHEMA}),
              "The issuer credential carries its schema itself. A working copy with the schema's `$id` in `s` validates.", use=roomy)
    other = World(entity_schema=OTHER_ENTITY_SCHEMA)
    add_check("schema-in-full-not-pinned", "fail", fail(4), other.evidence(entity={**other.entity, "s": OTHER_ENTITY_SCHEMA}),
              "The credential carries another schema in full. Its `$id` is right, but it isn't the pinned one.", use=roomy)
    hidden = {**OTHER_ENTITY_SCHEMA, "$id": ENTITY_SCHEMA["$id"]}
    add_check("schema-in-full-wrong-identifier", "fail", fail(3), BASE.evidence(entity={**entity, "s": hidden}),
              "The expanded `s` states the pinned `$id`, but it holds another schema, which gives another identifier.", use=roomy)
    add_check("entity-wrong-schema", "fail", fail(4), other.evidence(),
              "Correctly issued and sealed, but under a schema that isn't pinned.")
    mismatched = other.evidence()
    mismatched["schemas"][other.entity["s"]] = ENTITY_SCHEMA
    add_check("compact-schema-lookup-mismatch", "fail", fail(4), mismatched,
              "Both identifiers verify, but the pinned schema returned for `s` has a different `$id`.")
    add_check("issuer-wrong-schema", "fail", fail(4), World(issuer_schema=OTHER_ISSUER_SCHEMA).evidence(),
              "The issuer credential uses a schema that isn't pinned.")
    add_check("edge-names-other-schema", "fail", fail(4),
              World(edge={"s": OTHER_ISSUER_SCHEMA["$id"]}).evidence(), "`e.qvi.s` differs from the constant in the schema.")
    add_check("edge-extra-member", "fail", fail(4), World(edge={"o": "TEST-operator"}).evidence(),
              "The schema allows no other member in `e.qvi`.")
    add_check("required-member-missing", "fail", fail(4), World(drop_date=True).evidence(), "`a.dt` is missing.")
    add_check("attributes-omitted", "fail", fail(4), World(no_attributes=True).evidence(),
              "The schema doesn't require `a`, so the credential validates but shows no LEI.")
    add_check("attributes-withheld", "fail", fail(4), BASE.evidence(entity={**entity, "a": entity["a"]["d"]}),
              "The presenter gives `a` only as its identifier. The credential's identifier stays right, but the LEI is hidden.")
    add_check("issuer-attributes-withheld", "fail", fail(4), BASE.evidence(issuer={**issuer, "a": issuer["a"]["d"]}),
              "The issuer credential hides whom it names.")
    add_check("edges-withheld", "fail", fail(4), BASE.evidence(entity={**entity, "e": entity["e"]["d"]}),
              "The Legal Entity credential hides the credential it points to.")
    add_check("edges-withheld-wrong-lei", "fail", fail(4, 11), BASE.evidence(entity={**entity, "e": entity["e"]["d"]}),
              "The hidden block doesn't keep the LEI from being compared (AVL-12).", identifier=OTHER_LEI)
    broken = World(edge={"n": "TEST-other-credential"})
    add_check("attributes-withheld-broken-chain", "fail", fail(4, 8),
              broken.evidence(entity={**broken.entity, "a": broken.entity["a"]["d"]}),
              "The hidden block doesn't keep the chain from being compared (AVL-12).")

    # AVL-8 and AVL-11.
    add_check("chain-names-other-credential", "fail", fail(8), broken.evidence(),
              "`e.qvi.n` isn't the identifier of the issuer credential.")
    add_check("chain-issuer-not-holder-above", "fail", fail(8), World(entity_by="other-qualified").evidence(),
              "Another issuer below the same delegator issued it; the issuer credential names a different holder.")
    add_check("chain-other-external-issuer", "fail", fail(8), World(issuer_by="other-external").evidence(),
              "The issuer credential comes from another identifier that the root delegated, not from `rootIssuer`.")
    add_check("chain-issued-by-root", "fail", fail(5, 8), World(issuer_by="root").evidence(),
              "The root identifier issued the issuer credential itself. It delegates `rootIssuer`, but it isn't `rootIssuer`.")
    add_check("lei-mismatch", "fail", fail(11), base, "A valid credential for another LEI.", identifier=OTHER_LEI)
    add_check("lei-lower-case", "fail", fail(11), World(lei=LEI.lower()).evidence(),
              "The credential spells the LEI in lower case; it isn't folded.")


def history_vectors(base: dict) -> None:
    def with_event(name: str, note: str, outcome: list[list[str]], **options: object) -> None:
        world = World()
        world.qualified.append([], **options)
        add_check(name, outcome[0][1], outcome, world.evidence(), note)

    with_event("history-below-threshold", "The last event of the qualified issuer has one of two needed signatures.", fail(5), signers=[0])
    with_event("history-same-key-twice", "One key signs twice where two keys are needed.", fail(5), signers=[0, 0])
    with_event("history-too-few-witnesses", "The event states two witnesses, but one signed.", fail(5), witnesses=(0,))
    with_event("history-same-witness-twice", "One witness signs twice where the event states two.", fail(5), witnesses=(0, 0))
    with_event("history-ledger-registrar", "A ledger registrar backs the event in place of witnesses.", unsure(5),
               witnesses=(), registrar="TEST-registrar")
    changed = copy.deepcopy(base)
    events = changed["histories"][BASE.root.id]["events"]
    events[1]["signatures"] = events[0]["signatures"]
    add_check("history-wrong-signature", "fail", fail(5), changed, "A root event carries the signature of another event.")
    changed = copy.deepcopy(base)
    del changed["histories"][BASE.qualified.id]["events"][1]["signatures"]
    add_check("history-event-malformed", "fail", fail(5), changed,
              "An event of the history has no `signatures` member. Its digest is right, but the history doesn't verify.")
    world = World()
    world.qualified.append([])
    world.qualified.append([])
    skipped = world.evidence()
    del skipped["histories"][world.qualified.id]["events"][2]
    add_check("history-event-skipped", "fail", fail(5), skipped, "The source left out one event, so number and digest don't follow.")

    add_check("delegation-seal-missing-issuer", "fail", fail(5), World(qualified_sealed=False).evidence(),
              "The qualified issuer names `rootIssuer` as delegator, but `rootIssuer` never sealed it.")
    add_check("delegation-seal-missing-root-issuer", "fail", fail(5), World(external_sealed=False).evidence(),
              "`rootIssuer` names the root as delegator, but the root never sealed it.")
    add_check("issuer-not-delegated", "fail", fail(5), World(qualified_under=None).evidence(),
              "The qualified issuer's identifier names no delegator.")
    add_check("issuer-delegated-by-other", "fail", fail(5), World(qualified_under="other-external").evidence(),
              "The qualified issuer is delegated by an identifier that isn't `rootIssuer`.")
    world = World()
    world.qualified.rotate()
    add_check("issuer-rotated", "pass", [], world.evidence(), "The qualified issuer rotated to the keys it had committed to, with a seal.")
    world = World()
    world.qualified.rotate(sealed=False)
    add_check("rotation-seal-missing", "fail", fail(5), world.evidence(), "The rotation has no seal in the history of `rootIssuer`.")
    world = World()
    world.qualified.rotate(labels=["stranger-0", "stranger-1", "stranger-2"])
    add_check("rotation-uncommitted-keys", "fail", fail(5), world.evidence(), "The new keys sign, but the history never committed to them.")

    # AVL-6: two versions.
    for name, party in (("issuer", BASE.qualified), ("root", BASE.root)):
        fork = copy.deepcopy(party)
        fork.events = fork.events[:1]
        second = fork.event(["TEST-other-seal"])
        doubled = copy.deepcopy(base)
        doubled["histories"][party.id]["otherEvents"] = [second]
        add_check(f"two-histories-{name}", "indeterminate", unsure(6), doubled,
                  "Two verified events share one position and neither is a recovery.")
        if name == "issuer":
            forged = copy.deepcopy(doubled)
            forged["histories"][party.id]["otherEvents"][0]["signatures"] = []
            add_check("second-event-unsigned", "pass", [], forged, "An event without valid signatures is no second version.")
            unread = copy.deepcopy(forged)
            del unread["histories"][party.id]["otherEvents"][0]["position"]
            add_check("second-event-malformed", "indeterminate", unsure(6), unread,
                      "The other event states no position, so the verifier can't tell whether it's a second version.")
            backed = copy.deepcopy(base)
            backed["histories"][party.id]["otherEvents"] = [
                fork.event(["TEST-other-seal"], witnesses=(), registrar="TEST-registrar")]
            add_check("second-event-ledger-registrar", "indeterminate", unsure(6), backed,
                      "A ledger registrar backs the other event. AVL-5 can't check that, so the event isn't ignored.")
    gone = World(withdrawn=("entity",))
    fork = copy.deepcopy(gone.qualified)
    fork.events = fork.events[:1]
    doubled = gone.evidence()
    doubled["histories"][fork.id]["otherEvents"] = [fork.event(["TEST-other-seal"])]
    add_check("withdrawal-in-one-of-two-histories", "indeterminate", unsure(6), doubled,
              "The withdrawal depends on a history with two versions (AVL-12). It's never `pass`.")
    world = World()
    replaced = world.qualified.event(["TEST-other-seal"])
    world.qualified.rotate(recovers=replaced["d"])
    recovered = world.evidence()
    recovered["histories"][world.qualified.id]["otherEvents"] = [replaced]
    add_check("recovered-history", "pass", [], recovered, "A sealed recovery replaces the other event, so the two are reconciled.")
    world = World()
    replaced = world.qualified.rotation(nextThreshold=1)
    world.external.append([replaced["d"]])
    world.qualified.rotate(recovers=replaced["d"])
    unclear = world.evidence()
    unclear["histories"][world.qualified.id]["otherEvents"] = [replaced]
    add_check("recovery-not-allowed", "indeterminate", unsure(6), unclear,
              "The test protocol doesn't let a recovery replace a rotation, so two versions remain.")
    apart_vectors()


def withdrawn_by_rotation(**options: object) -> World:
    """A rotation of the qualified issuer itself seals the withdrawal; `rootIssuer` seals that rotation last."""
    world = World()
    world.registry_event(world.qualified, world.entity_registry, world.entity, "withdrawn", sealed=False)
    withdrawal = world.registries[world.entity_registry]["events"][-1]
    world.qualified.rotate(seals=(withdrawal["d"],), **options)
    return world


def apart(world: World, listed: list[dict], others: list[dict], *, seal_missing: bool = False) -> dict:
    """The reading returns ``others`` outside the qualified issuer's history. The last seal of `rootIssuer` can be missing."""
    state = world.evidence()
    state["histories"][world.qualified.id].update(events=listed, otherEvents=others)
    if seal_missing:
        state["histories"][world.external.id]["events"].pop()
    return state


def apart_vectors() -> None:
    """AVL-6: events that the reading returns outside the listed history of the qualified issuer."""
    def add(
        name: str, outcome: list[list[str]], world: World, listed: list[dict], others: list[dict], note: str,
        *, seal_missing: bool = False,
    ) -> None:
        state = apart(world, listed, others, seal_missing=seal_missing)
        add_check(name, outcome[0][1] if outcome else "pass", outcome, state, note)

    world = World()
    world.qualified.append([])
    world.registry_event(world.qualified, world.entity_registry, world.entity, "withdrawn")
    events = world.qualified.events
    add("last-event-returned-apart", unsure(6), world, events[:3], events[3:],
        "The verified event after the last listed one seals the withdrawal. It isn't in the history, but it can't be ignored.")
    add("event-behind-gap-withdrawal", unsure(6), world, events[:2], events[3:],
        "The event that seals the withdrawal is returned, but the one before it is missing.")
    add("event-behind-gap-unsigned", unsure(6), world, events[:2], [{**events[3], "signatures": []}],
        "Without the event before it, the place isn't known and the verifier can't check the event under AVL-5.")
    world = World()
    second = copy.deepcopy(world.qualified)
    world.qualified.append([])
    world.qualified.append([])
    second.append(["TEST-other-seal"])
    world.registry_event(second, world.entity_registry, world.entity, "withdrawn")
    add("second-history-latest-event", unsure(6), world, world.qualified.events, second.events[3:],
        "A second history parts at position 2, and only its latest event is returned. It names an event that isn't in the listed history.")

    world = World()
    old = copy.deepcopy(world.qualified)
    old.append(["TEST-other-seal"])
    replaced = old.events[2]
    old.append(["TEST-other-seal"])
    after = old.events[3]
    world.qualified.rotate(recovers=replaced["d"])
    events = world.qualified.events
    add("event-after-replaced-unsigned", [], world, events, [replaced, {**after, "signatures": []}],
        "The event follows one that a listed recovery replaced, so its place is known. It doesn't verify there and is ignored.")
    add("event-after-replaced-verified", unsure(6), world, events, [replaced, after],
        "The event verifies after the replaced one. In the test protocol the recovery replaces only the event it names.")
    add("event-after-replaced-missing", unsure(6), world, events, [{**after, "signatures": []}],
        "The listed recovery names the event before this one, but the reading doesn't return that event. So the place isn't known.")
    add("event-after-replaced-both-unsigned", [], world, events,
        [{**replaced, "signatures": []}, {**after, "signatures": []}],
        "The replaced event is returned without signatures. The recovery still replaced it, so the place after it is known.")
    add("replaced-event-under-witnessed", [], world, events, [{**replaced, "witnessSignatures": []}],
        "The replaced event lacks its witness signatures. A listed recovery replaced it, so it can't count and is ignored.")
    add("recovery-returned-apart", unsure(6), world, [*events[:2], replaced], events[2:],
        "The history lists the replaced event, and the recovery is returned outside it. The recovery counts, so it can't be ignored.")

    # An event outside the listed history that lacks what others add.
    world = withdrawn_by_rotation()
    events = world.qualified.events
    add("rotation-apart-seal-missing", unsure(6), world, events[:2], events[2:],
        "The rotation seals the withdrawal. It lacks only its delegator's seal, which the reading of `rootIssuer` doesn't show.",
        seal_missing=True)
    world = withdrawn_by_rotation(witnesses=(0,))
    events = world.qualified.events
    add("rotation-apart-seal-and-witness-missing", unsure(6), world, events[:2], events[2:],
        "The rotation seals the withdrawal. It lacks its delegator's seal and one of two witness signatures.", seal_missing=True)
    world = World()
    world.registry_event(world.qualified, world.entity_registry, world.entity, "withdrawn")
    events = world.qualified.events
    under = {**events[2], "witnessSignatures": events[2]["witnessSignatures"][:1]}
    add("event-apart-under-witnessed", unsure(6), world, events[:2], [under],
        "The event seals the withdrawal. It lacks only one of two witness signatures.")
    world = World()
    listed = list(world.qualified.events)
    del world.qualified.events[1]
    world.qualified.rotate(recovers=listed[1]["d"])
    add("recovery-apart-seal-missing", unsure(6), world, listed, world.qualified.events[1:],
        "The listed event that seals the issuance was replaced by a recovery. The recovery lacks only its delegator's seal.",
        seal_missing=True)
    world = World()
    listed = list(world.qualified.events)
    del world.qualified.events[1]
    world.qualified.rotate(recovers=listed[1]["d"], witnesses=(0,))
    add("recovery-apart-under-witnessed", unsure(6), world, listed, world.qualified.events[1:],
        "The listed event that seals the issuance was replaced by a recovery. The recovery lacks only one of two witness signatures.")
    for name, options, note in (
        ("rotation-apart-below-threshold", {"signers": [0]}, "one of two needed controller signatures"),
        ("rotation-apart-uncommitted-keys", {"labels": ["stranger-0", "stranger-1", "stranger-2"]},
         "keys that the history never committed to"),
    ):
        world = World()
        world.qualified.rotate(witnesses=(), **options)
        events = world.qualified.events
        add(name, [], world, events[:2], events[2:],
            f"The rotation has {note}, so it's ignored. That it also lacks its witnesses and its seal doesn't matter.",
            seal_missing=True)
    world = World()
    wrong = {**world.qualified.event([]), "d": "TEST-other-event"}
    wrong["signatures"] = signatures(world.qualified.labels, world.qualified.signers, event_message(wrong))
    wrong["witnessSignatures"] = signatures(WITNESSES, [0, 1], event_message(wrong))
    add("event-apart-wrong-digest", [], world, world.qualified.events, [wrong],
        "Controller and witnesses signed the event, but its content doesn't give the digest it states. So it's ignored.")


def state_vectors(base: dict) -> None:
    for role in ("entity", "issuer"):
        add_check(f"{role}-issuance-not-sealed", "fail", fail(7), World(not_issued=role).evidence(),
                  "The registry lists the issuance, but no key event seals it.")
    changed = copy.deepcopy(base)
    changed["registries"][BASE.entity_registry]["registry"]["label"] = "TEST ONLY changed"
    add_check("registry-changed", "fail", fail(7), changed, "The registry isn't the one that `ri` names.")
    gone = World(withdrawn=("entity",))
    broken = gone.evidence()
    broken["registries"][gone.entity_registry]["events"][0]["prior"] = "TEST-other-event"
    add_check("registry-chain-broken", "fail", fail(7), broken, "The first registry event was changed, so the chain doesn't verify.")
    add_check("withdrawal-not-sealed", "pass", [], World(withdrawn=("entity",), unsealed_withdrawal="entity").evidence(),
              "The registry lists a withdrawal, but its seal isn't in the issuer's history as read. It doesn't count and isn't noticed.")

    for name, outcome, sealed, note in (
        ("withdrawal-as-other-version", fail(9), True, "The reading returns the sealed withdrawal only as another version; it counts."),
        ("registry-other-event-unsealed", [], False, "The withdrawal returned as another version has no seal; it doesn't count."),
    ):
        world = World(withdrawn=("entity",), unsealed_withdrawal="" if sealed else "entity")
        state = world.evidence()
        listed = state["registries"][world.entity_registry]
        listed["otherEvents"] = [listed["events"].pop()]
        add_check(name, "fail" if outcome else "pass", outcome, state, note)
    world = World()
    issued = world.registries[world.entity_registry]["events"].pop()
    world.registry_event(world.qualified, world.entity_registry, world.entity, "withdrawn")
    state = world.evidence()
    state["registries"][world.entity_registry].update(
        events=[issued], otherEvents=world.registries[world.entity_registry]["events"])
    add_check("registry-two-sealed-versions", "fail", fail(7), state,
              "Two sealed events share the first position, so the registry's events don't follow each other.")
    world = World()
    world.qualified.append([test_identifier({"d": "", "label": "TEST ONLY unrelated"})])
    add_check("registry-complete-beside-unrelated-seal", "pass", [], world.evidence(),
              "The issuer's history also seals something that no returned event states. Nothing ties that seal to this registry, whose events are all returned.")
    registry_order_vectors()

    add_check("entity-withdrawn", "fail", fail(9), gone.evidence(), "The Legal Entity credential is withdrawn.")
    add_check("issuer-withdrawn", "fail", fail(9), World(withdrawn=("issuer",)).evidence(),
              "The issuer credential is withdrawn. AVL-9 applies no grace period, so this is `fail` at once.")
    add_check("withdrawn-attributes-withheld", "fail", fail(4, 9),
              gone.evidence(entity={**gone.entity, "a": gone.entity["a"]["d"]}),
              "The hidden block doesn't keep the withdrawal from being seen (AVL-12).")
    groups = (("registry", "registries", BASE.entity_registry), ("history", "histories", BASE.root.id))
    for label, group, key in groups:
        for name, change, note in (
            ("unreadable", {"readable": False}, "The state can't be read."),
            ("too-old", {"readAt": NOW - STATE_AGE_SEC * 1000 - 1}, "Read one millisecond before the allowed age."),
            ("from-future", {"readAt": NOW + 1}, "The read time is one millisecond later than the check."),
            ("only-from-presenter", {"readBy": "presenter"}, "Only the presenter supplied the state."),
        ):
            state = copy.deepcopy(base)
            state[group][key].update(change)
            add_check(f"{label}-{name}", "indeterminate", unsure(10), state, note)
    state = copy.deepcopy(base)
    state["registries"][BASE.entity_registry]["readAt"] = NOW - STATE_AGE_SEC * 1000
    add_check("registry-at-allowed-age", "pass", [], state,
              "Read exactly `maxStateAgeSec` before the check; `stateReadAt` is this earliest read time.",
              want={"data": data(BASE, NOW - STATE_AGE_SEC * 1000)})
    state = gone.evidence()
    state["registries"][gone.issuer_registry]["readable"] = False
    add_check("withdrawal-over-unreadable", "fail", [*unsure(10), *fail(9)], state,
              "One credential is withdrawn, the other registry can't be read; `fail` stands (AVL-12).")
    state = copy.deepcopy(base)
    state["histories"][BASE.root.id]["readable"] = False
    add_check("lei-mismatch-over-unreadable", "fail", [*unsure(10), *fail(11)], state,
              "The LEI differs and a history can't be read; `fail` stands (AVL-12).", identifier=OTHER_LEI)


def registry_order_vectors() -> None:
    """AVL-7: which registry events remain, and that they follow each other in whatever order they're returned."""
    other = {"d": "TEST-other-credential"}

    def add(name: str, outcome: list[list[str]], world: World, listed: list[dict], others: list[dict], note: str) -> None:
        state = world.evidence()
        state["registries"][world.entity_registry].update(events=listed, otherEvents=others)
        add_check(name, "fail" if outcome else "pass", outcome, state, note)

    def filled(*sealed: bool) -> tuple[World, list[dict]]:
        """The issuance, then one event for another credential for each argument."""
        world = World()
        for item in sealed:
            world.registry_event(world.qualified, world.entity_registry, other, "issued", sealed=item)
        return world, world.registries[world.entity_registry]["events"]

    world, events = filled()
    issued = [events.pop()]
    world.registry_event(world.qualified, world.entity_registry, world.entity, "withdrawn", sealed=False)
    add("registry-unsealed-listed-beside-sealed", [], world, events, issued,
        "The registry lists an event without a seal, and the sealed issuance at the same position is returned as another version.")
    add("registry-other-event-malformed", [], world, issued, [{"credential": world.entity["d"], "type": "withdrawn"}],
        "The other version has only two members and no seal; it's ignored.")
    world, events = filled(True, True)
    add("registry-sealed-out-of-order", [], world, events[1:2], [events[2], events[0]],
        "Three sealed events are returned out of order. They follow each other by number and digest.")
    add("registry-event-missing", fail(7), world, [events[0], events[2]], [],
        "The second of three sealed events is missing, so the third doesn't follow the first.")
    world, events = filled(False, False, True)
    add("registry-unsealed-between-sealed", [], world, events, [],
        "Two events have no seal, but a sealed event follows them. They remain in the order and don't count.")
    world = World(withdrawn=("entity",))
    issued, withdrawal = world.registries[world.entity_registry]["events"]
    add("registry-sealed-event-altered", fail(7), world, [issued], [{**withdrawal, "type": "issued"}],
        "The sealed withdrawal is returned with another `type` and its old digest. The digest it states is sealed, but doesn't fit.")
    add("registry-sealed-event-other-digest", fail(7), world, [issued], [{**withdrawal, "d": "TEST-other-event"}],
        "The sealed withdrawal states another digest. Its recomputed digest is sealed, so the event has a seal.")
    add("registry-altered-event-both-digests-sealed", fail(7), world, [issued], [{**withdrawal, "d": issued["d"]}],
        "The sealed withdrawal states the digest of the sealed issuance. Only the issuance is also returned unchanged.")
    world, events = filled()
    add("registry-altered-copy-beside-sealed", [], world, events, [{**events[0], "type": "withdrawn"}],
        "A copy of the sealed issuance is altered, but the issuance is also returned unchanged. The copy doesn't count.")


def check_vectors() -> None:
    cap = NOW + YEAR_SEC * 1000
    base = BASE.evidence()
    add_check("valid-chain", "pass", [], base, "Every rule holds; the data names holder, issuer, credentials and registries.",
              want={"data": data(BASE), "validUntil": cap})
    add_check("valid-until-capped", "pass", [], base, "A later validUntil is cut to verifiedAt plus defaultMaxAgeSec (AVL-13).",
              extra={"requestedValidUntil": cap + 1}, want={"validUntil": cap})
    add_check("valid-until-not-before-verified", "pass", [], base,
              "A validUntil one millisecond before verifiedAt isn't emitted; it's raised to verifiedAt (AVL-13).",
              extra={"requestedValidUntil": NOW - 1}, want={"validUntil": NOW})
    pin_vectors(base)
    limit_vectors(base)
    credential_vectors(base)
    history_vectors(base)
    state_vectors(base)


def verify_result(
    world: World = BASE, *, method: str = "acdc-vlei", verified_at: int = NOW, decision: str = "pass", **members: object,
) -> dict:
    result = {
        "scheme": "lei", "identifier": LEI, "method": method, "decision": decision, "verifiedAt": verified_at, **members,
    }
    if method == "acdc-vlei" and decision == "pass":
        result["data"] = data(world, verified_at - 60_000)
    return result


def recipes(use: dict | None = None) -> dict:
    register = {
        "scheme": "lei", "defaultMethod": {"kind": REGISTER}, "defaultMaxAgeSec": 30 * 86_400, "availability": "live",
    }
    return {"acdc-vlei": put(use or recipe()), REGISTER: put(register)}


def bundle(nonce: str | None = NONCE, presented: str = f"lei:{LEI}", others: tuple[str, ...] = (f"lei:{OTHER_LEI}",)) -> dict:
    value = {
        "bundleVersion": "1", "presentedBy": presented, "presentedAt": NOW,
        "claims": [{"ref": f"lei:{LEI}"}, *({"ref": ref} for ref in others)],
    }
    return value if nonce is None else {**value, "sessionNonce": nonce}


def bind(
    holder: Party, *, over: dict | None = None, nonce: str = NONCE, signers: list[int] | None = None,
    labels: list[str] | None = None, domain: str | None = None, **changes: object,
) -> dict:
    binding = {
        "holderBindingVersion": "1", "claim": f"lei:{LEI}", "holder": holder.id,
        "bundleHash": bundle_hash(over or bundle()), "sessionNonce": nonce, **changes,
    }
    message = holder_binding_payload(binding)
    if domain is not None:
        message = domain.encode("utf-8") + message.split(b":v1:", 1)[1]
    binding["signatures"] = signatures(labels or holder.labels, [0, 2] if signers is None else signers, message)
    return binding


def holder_history(holder: Party, **state: object) -> dict:
    record = {"readAt": NOW, "readBy": "verifier", "readable": True, **state}
    return put({**record, "events": put([put(event) for event in holder.events])})


def control_case(binding: dict | str | None, **options: object) -> dict:
    """The input of a control decision; options replace one part of it."""
    presented = options.get("over") or bundle()
    ledger = {
        "bundle": {"nonce": NONCE, "consumed": True, "admitted": True},
        "verifier-identity": {"nonce": OTHER_NONCE, "consumed": True, "admitted": True},
    }
    holder = options.get("holder") or BASE.holder
    case = {
        "recipes": recipes(options.get("use")), "result": put(options.get("result") or verify_result()),
        "session": {
            "bundle": put(presented), "now": NOW, "presentation": "bundle", "ledger": options.get("ledger") or ledger,
        },
        "holderHistory": holder_history(holder, **(options.get("state") or {})),
    }
    if "claim" in options:
        case["session"]["claim"] = options["claim"]
    if holder.delegator is not None:
        case["holderDelegatorHistory"] = holder_history(holder.delegator)
    if "reading" in options:
        case["reading"] = stored_state(options["reading"])
    if binding is not None:
        case["binding"] = put(binding if isinstance(binding, str) else canonicalize(binding))
    return case


def add_control(name: str, part: str | None, binding: dict | str | None, note: str, **options: object) -> None:
    result = options.get("result") or verify_result()
    VECTORS.append({
        "name": f"control-{name}", "operation": "control",
        "expected": "accept" if part is None else "error" if part == "recipe" else "reject", "note": note,
        "want": {"part": part, "resultDecision": result["decision"]}, "input": control_case(binding, **options),
    })


def binding_vectors() -> None:
    holder = BASE.holder
    good = bind(holder)
    add_control("full-threshold", None, good, "Two of three current keys sign this bundle and nonce.")
    add_control("no-binding", "missing", None, "The result stays `pass`, but it is existence only.")

    # The closed shape.
    add_control("unknown-member", "shape", bind(holder, comment="TEST"), "Signed correctly, but the shape is closed.")
    add_control("wrong-version", "shape", bind(holder, holderBindingVersion="999"), "Signed correctly under another version.")
    first, second = good["signatures"]
    add_control("boolean-index", "shape", {**good, "signatures": [{**first, "keyIndex": False}, second]},
                "`false` isn't an integer, although some languages read it as 0.")
    add_control("negative-index", "shape", {**good, "signatures": [first, {**second, "keyIndex": -1}]},
                "-1 isn't a position, although some languages read it as the last key.")
    add_control("padded-signature", "shape", {**good, "signatures": [{**first, "value": first["value"] + "=="}, second]},
                "The value isn't in SIG-6 form.")
    text = canonicalize(good)
    add_control("duplicate-member", "shape", text.replace('"sessionNonce":', f'"sessionNonce":"{OTHER_NONCE}","sessionNonce":'),
                "A member appears twice, which CF-5 refuses.")
    add_control("binding-too-large", "shape", text + " " * 4096, "The binding exceeds `maxBytes`.")

    # Claim, holder, bundle and nonce.
    add_control("claim-with-parameter", None, bind(holder, claim=f"lei:{LEI}?role=seller"),
                "Parameters aren't part of the CF-3 identity.")
    add_control("other-claim", "claim", bind(holder, claim=f"lei:{OTHER_LEI}"), "The binding names another included claim.")
    key_first = bundle(presented=f"key:{public_hex('presenter')}", others=(f"key:{public_hex('presenter')}",))
    add_control("claim-beside-presenter", None, bind(holder, over=key_first), over=key_first, claim=f"lei:{LEI}",
                note="The LEI isn't `presentedBy`, but its control is decided by the same rule.")
    other = Party("other-holder", 3, 2)
    add_control("other-holder", "holder", bind(other), holder=other,
                note="Another holder of a credential for the same LEI signs correctly, but the result names this one.")
    add_control("other-bundle", "bundle", bind(holder, over=bundle(presented=f"lei:{OTHER_LEI}")),
                "Signed for another bundle in this session.")
    add_control("other-presentation-nonce", "nonce", bind(holder, nonce=OTHER_NONCE),
                "The nonce was admitted in this session, but for the verifier's own presentation.")
    plain = bundle(None)
    ledger = {
        "first": {"nonce": NONCE, "consumed": True, "admitted": True},
        "bundle": {"nonce": OTHER_NONCE, "consumed": True, "admitted": True},
    }
    add_control("siwd-nonce", None, bind(holder, over=plain, nonce=OTHER_NONCE), over=plain, ledger=ledger,
                note="The nonce is in the SIWD message, not in the bundle. It's compared with the admission of this presentation.")
    add_control("earlier-attempt", "nonce", bind(holder, over=plain), over=plain, ledger=ledger,
                note="The same bundle was presented before; the binding carries that attempt's nonce.")
    refused = {"bundle": {"nonce": NONCE, "consumed": True, "admitted": False}}
    add_control("nonce-not-admitted", "nonce", good, "The presentation used up its nonce but wasn't admitted.", ledger=refused)

    # Keys and thresholds.
    add_control("too-few-signatures", "signatures", bind(holder, signers=[0]), "One of two needed signatures.")
    add_control("same-index-twice", "signatures", bind(holder, signers=[0, 0]), "One key position counts once.")
    add_control("index-out-of-range", "signatures",
                {**good, "signatures": [first, {**second, "keyIndex": 3}]}, "No current key has position 3.")
    double = Party("double", 3, 2, labels=["double-0-0", "double-0-0", "double-0-2"], signers=[0, 2])
    add_control("key-listed-twice", "signatures", bind(double, signers=[0, 1]),
                "One key stands at two positions of the list; it counts once.", holder=double, result=verify_result(World(holder=double)))
    open_holder = Party("open-holder", 1, 0)
    add_control("zero-threshold", "holder-history", bind(open_holder, signers=[]),
                "The holder's history states a threshold of zero, so nobody signs.",
                holder=open_holder, result=verify_result(World(holder=open_holder)))
    add_control("other-domain", "signatures", bind(holder, domain="dacs-bundle-presentation:v1:"),
                "The same hash is signed under another signature domain.")
    rotated = copy.deepcopy(holder)
    rotated.rotate()
    add_control("old-keys", "signatures", bind(rotated, labels=holder.labels), "Signed with keys that were replaced.", holder=rotated)
    add_control("new-keys", None, bind(rotated), "Signed with the keys in force after the replacement.", holder=rotated)

    # The holder's history.
    add_control("holder-history-too-long", "holder-history", bind(rotated), "Two events where the limit is one.",
                holder=rotated, use=recipe(limits={"maxBytes": 4096, "maxJsonDepth": 8, "maxEvents": 1}))
    for name, read_at, note in (
        ("old-holder-state", NOW - STATE_AGE_SEC * 1000 - 1, "The holder's history was read too long ago."),
        ("future-holder-state", NOW + 1, "The read time is later than the decision."),
    ):
        add_control(name, "holder-state", good, note, state={"readAt": read_at})
    fork = copy.deepcopy(holder)
    fork.events = []
    inception = {name: holder.events[0][name] for name in ("keys", "threshold", "next", "nextThreshold")}
    add_control("two-holder-histories", "holder-history", good, "The holder's own history has two versions.",
                state={"otherEvents": put([put(fork.event(["TEST-other-seal"], **inception))])})
    turned = copy.deepcopy(holder)
    turned.append([])
    turned.rotate()
    add_control("replaced-keys-behind-gap", "holder-history", good,
                "The reading returns the rotation that replaced these keys, but the event before it is missing.",
                state={"otherEvents": put([put(turned.events[2])])})
    turned = copy.deepcopy(holder)
    turned.rotate(witnesses=(0,))
    add_control("replaced-keys-under-witnessed", "holder-history", good,
                "The rotation that replaced these keys is returned outside the history. It lacks only one of two witness signatures.",
                state={"otherEvents": put([put(turned.events[1])])})
    child = Party("child", 3, 2, Party("parent"))
    turned = copy.deepcopy(child)
    turned.rotate()
    add_control("replaced-keys-seal-missing", "holder-history", bind(child),
                "The rotation that replaced these keys is returned outside the history. It lacks only the seal of the holder's delegator.",
                holder=child, result=verify_result(World(holder=child)), state={"otherEvents": put([put(turned.events[1])])})
    parent = Party("parent")
    for name, part, child, note in (
        ("delegated-holder", None, Party("child", 3, 2, parent), "The holder's delegator sealed its identifier."),
        ("delegated-holder-unsealed", "holder-history", Party("child", 3, 2, Party("parent"), sealed=False),
         "The holder names a delegator that never sealed it."),
        ("holder-two-levels", "holder-history", Party("child", 3, 2, Party("middle", delegator=Party("parent"))),
         "The holder's delegator is delegated itself."),
    ):
        add_control(name, part, bind(child), note, holder=child, result=verify_result(World(holder=child)))


def use_vectors() -> None:
    good = bind(BASE.holder)
    old = verify_result(verified_at=NOW - 100 * DAY)
    withdrawn = World(withdrawn=("entity",)).state()
    add_control("reused-pass-new-reading", None, good, "A pass from 100 days ago, a new state reading and a binding for this session.",
                result=old, reading=BASE.state())
    add_control("reused-pass-no-reading", "state", good, "The binding is good, but nobody read the state again.", result=old)
    add_control("reused-pass-old-reading", "state", good, "The new reading is itself older than `maxStateAgeSec`.",
                result=old, reading=BASE.state(NOW - STATE_AGE_SEC * 1000 - 1))
    add_control("withdrawn-since-pass", "state", good, "The new reading shows a withdrawal; the stored pass doesn't hide it.",
                result=old, reading=withdrawn)
    add_control("stale-pass", "result", good, "The pass is one millisecond past the outer limit.",
                result=verify_result(verified_at=NOW - YEAR_SEC * 1000 - 1), reading=BASE.state())
    for name, members, note in (
        ("valid-until-beyond-limit", {"validUntil": NOW + YEAR_SEC * 1000 + 1}, "`validUntil` goes past the outer limit."),
        ("valid-until-before-verified", {"validUntil": NOW - 1}, "`validUntil` lies before `verifiedAt`."),
    ):
        add_control(name, "result", good, note, result=verify_result(**members))
    add_control("result-from-future", "result", good, "`verifiedAt` lies after the decision.", result=verify_result(verified_at=NOW + 1))
    add_control("failed-result", "result", good, "A good binding doesn't repair a failed check.", result=verify_result(decision="fail"))
    add_control("register-result", "result", good, "A register look-up offered with a holder binding.", result=verify_result(method=REGISTER))
    add_control("unset-pin", "recipe", good, "`rootIssuer` is null, so there is no control decision.", use=recipe(rootIssuer=None))
    add_control("unset-state-age", "recipe", good, "`maxStateAgeSec` is null, so there is no control decision.",
                use=recipe(maxStateAgeSec=None))
    add_control("recipe-disabled", "recipe", good, "Every pin is set, but the recipe is disabled (RAV-3).",
                use=recipe(availability="disabled"))

    # A later reader repeats the decision from what was kept.
    rotated = copy.deepcopy(BASE.holder)
    rotated.rotate()
    kept = {"binding": put(canonicalize(good)), "holderHistory": holder_history(BASE.holder)}
    foreign = {**kept, "binding": put(canonicalize(bind(BASE.holder, nonce=OTHER_NONCE)))}
    history_only = {"holderHistory": kept["holderHistory"]}
    for name, expected, part, use_kept, result, note in (
        ("after-rotation", "accept", None, kept, None, "The holder rotated afterwards; the kept history decides."),
        ("wrong-binding", "reject", "nonce", foreign, None, "The kept binding was made for another presentation."),
        ("binding-lost", "indeterminate", "kept", history_only, None, "The binding wasn't kept."),
        ("reading-lost", "indeterminate", "kept", kept, old, "The pass was reused, but the new state reading wasn't kept."),
    ):
        VECTORS.append({
            "name": f"replay-{name}", "operation": "replay", "expected": expected, "note": note, "want": {"part": part},
            "input": {**control_case(None, holder=rotated, result=result), "kept": use_kept},
        })


def add_select(
    name: str, part: str | None, requirement: dict, result: dict, note: str, *,
    use: dict | None = None, reading: dict | None = None,
) -> None:
    case = {
        "identifier": LEI, "now": NOW, "recipes": recipes(use), "result": put(result),
        "requirement": {"scheme": "lei", "verificationRequired": True, **requirement},
    }
    if reading is not None:
        case["reading"] = stored_state(reading)
    VECTORS.append({
        "name": name, "operation": "select", "expected": "accept" if part is None else "error" if part == "recipe" else "reject",
        "note": note, "want": {"part": part}, "input": case,
    })


def select_vectors() -> None:
    chain, register = verify_result(), verify_result(method=REGISTER)
    vlei, lookup = ({"parameters": {"verificationMethod": name}} for name in ("acdc-vlei", REGISTER))
    unset = recipe(rootIssuer=None)
    add_select("vlei-asked-vlei-offered", None, vlei, chain, "The selected family.")
    add_select("vlei-asked-register-offered", "family", vlei, register, "A register look-up isn't a vLEI proof (AVL-14).")
    add_select("register-asked-vlei-offered", "family", lookup, chain, "A vLEI proof isn't a register look-up (AVL-14).")
    add_select("register-asked-register-offered", None, lookup, register, "The selected family.")
    add_select("no-method-vlei-offered", "family", {}, chain, "A vLEI result counts only when the requirement names the method (AVL-14).")
    add_select("no-method-register-offered", None, {}, register, "A requirement that names no method keeps the register look-up.")
    add_select("no-method-vlei-offered-unset-pin", "family", {}, chain,
               "The result isn't a candidate, so its unusable recipe isn't resolved and causes no `error`.", use=unset)
    add_select("vlei-asked-unset-pin", "recipe", vlei, chain, "`rootIssuer` is null, so the selection gives `error`.", use=unset)
    add_select("vlei-asked-recipe-disabled", "recipe", vlei, chain, "Every pin is set, but the recipe is disabled.",
               use=recipe(availability="disabled"))
    add_select("vlei-asked-failed-result", "decision", vlei, verify_result(decision="fail"), "The method matches, but the check failed.")
    old = verify_result(verified_at=NOW - 100 * DAY)
    add_select("reuse-new-reading", None, vlei, old, "Accepted after 100 days, because the state was read again.", reading=BASE.state())
    add_select("reuse-no-reading", "state", vlei, old, "Inside the outer limit, but the state wasn't read again.")
    add_select("reuse-withdrawn-since", "state", vlei, old, "The new reading shows that the issuer credential is withdrawn.",
               reading=World(withdrawn=("issuer",)).state())
    world = withdrawn_by_rotation()
    events = world.qualified.events
    add_select("reuse-rotation-seal-missing", "state", vlei, old,
               "The new reading is `indeterminate`: a rotation outside the history lacks only its delegator's seal. It seals the withdrawal.",
               reading=apart(world, events[:2], events[2:], seal_missing=True))
    add_select("reuse-tighter-max-age", "age", {**vlei, "maxAge": 30 * 86_400}, old, "The consumer allows 30 days.", reading=BASE.state())
    add_select("max-age-cannot-widen", "age", {**vlei, "maxAge": 2 * YEAR_SEC},
               verify_result(verified_at=NOW - YEAR_SEC * 1000 - 1), "A longer maxAge doesn't extend the outer limit.", reading=BASE.state())


def build_document() -> dict:
    VECTORS.clear()
    OBJECTS.clear()
    check_vectors()
    binding_vectors()
    use_vectors()
    select_vectors()
    encoded_vectors = json.dumps(VECTORS, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {
        "set": SET,
        "spec": "DACS-2 §7.3.11 AVL-1..AVL-16 vLEI credential chain and holder binding",
        "tier": "candidate",
        "description": (
            "Test-only model: identifiers are SHA-256 over JSON, not real self-addressing identifiers, and key "
            "events are plain JSON. The set checks the DACS rules, not ACDC, KERI or CESR encodings. "
            "All keys, identifiers, credentials and LEIs are made for this set."
        ),
        "count": len(VECTORS),
        "hash": hashlib.sha256(encoded_vectors.encode("utf-8")).hexdigest(),
        "vectors": VECTORS,
        "objects": dict(sorted(OBJECTS.items())),
    }


def encoded() -> str:
    return json.dumps(build_document(), indent=1, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    expected = encoded()
    if args.write:
        OUTPUT.write_text(expected, encoding="utf-8")
        print(f"wrote {OUTPUT.relative_to(ROOT)}")
        return 0
    current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else None
    if current != expected:
        print(f"stale: {OUTPUT.relative_to(ROOT)}")
        return 1
    print(f"OK — {OUTPUT.relative_to(ROOT)} is deterministic")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
