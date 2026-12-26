"""DACS-2 §7.3.11 AVL-1..AVL-16: run the vectors and check wrong implementations."""
import base64
import copy
import itertools
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import acdc_vlei_reference as reference  # noqa: E402

VECTORS = ROOT / "conformance" / "vectors" / "security" / "acdc-vlei-v0.6.json"
GENERATOR = ROOT / "scripts" / "generate_acdc_vlei_vectors.py"
VET = ROOT / "spec" / "DACS-2-VET.md"
IDENTIFY = ROOT / "spec" / "DACS-1-IDENTIFY.md"


class AcdcVleiVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = json.loads(VECTORS.read_text(encoding="utf-8"))
        cls.vectors = {vector["name"]: vector for vector in cls.document["vectors"]}

    def run_vector(self, name):
        return reference.evaluate(self.vectors[name], self.document["objects"])

    def test_generator_is_deterministic(self):
        subprocess.run([sys.executable, str(GENERATOR), "--check"], cwd=ROOT, check=True)

    def test_every_vector_and_only_its_own_rule(self):
        self.assertEqual(self.document["count"], len(self.vectors))
        for name, vector in self.vectors.items():
            with self.subTest(vector=name):
                result = self.run_vector(name)
                self.assertEqual(vector["expected"], result["verdict"])
                for member, value in vector["want"].items():
                    if member == "findings":
                        self.assertEqual(sorted(value), sorted(result["findings"]))
                    else:
                        self.assertEqual(value, result[member])

    def test_every_stored_object_matches_its_hash(self):
        for digest, value in self.document["objects"].items():
            self.assertEqual(digest, reference.sha256_hex(value))

    def test_every_refusing_rule_has_a_vector(self):
        rules = {
            rule for vector in self.vectors.values()
            for rule, _ in vector["want"].get("findings", [])
        }
        self.assertEqual({"RAV-3", *(f"AVL-{number}" for number in range(1, 12))}, rules)

    def test_test_identifiers_are_labelled(self):
        leis = re.findall(r'\\?"LEI\\?": ?\\?"([^"\\]*)', VECTORS.read_text(encoding="utf-8"))
        self.assertTrue(leis)
        for lei in leis:
            self.assertTrue(lei.upper().startswith("TEST"), lei)
        self.assertIn("Test-only model", self.document["description"])

    def test_the_check_does_not_consume_a_nonce(self):
        case = reference.resolve(self.vectors["control-full-threshold"]["input"], self.document["objects"])
        before = copy.deepcopy(case)
        for _ in range(2):
            self.assertEqual("accept", reference.control(case)["verdict"])
        self.assertEqual(before, case)

    def test_a_malformed_other_event_is_never_an_exception(self):
        vector = self.vectors["second-event-unsigned"]
        clean = reference.resolve(vector["input"], self.document["objects"])
        holder, record = next(
            item for item in clean["evidence"]["histories"].items() if "otherEvents" in item[1])
        other = record["otherEvents"][0]
        rotation = {"keys": [], "threshold": 1, "next": [], "nextThreshold": 1}
        malformed = [None, 1, "TEST", [], {}, {**other, "note": "\ud800"}, {**other, "position": True},
                     {**other, "witnessSignatures": [{"keyIndex": 0}]}, {**other, "seals": [{}]}]
        malformed += [{key: value for key, value in other.items() if key != name} for name in other]
        malformed += [
            {key: value for key, value in {**other, **rotation}.items() if key != name}
            for name in rotation if name != "keys"
        ]
        for event in malformed:
            with self.subTest(event=repr(event)):
                case = copy.deepcopy(clean)
                case["evidence"]["histories"][holder]["otherEvents"] = [event]
                self.assertEqual([["AVL-6", "indeterminate"]], reference.check(case)["findings"])

    def test_an_event_past_the_end_is_not_ignored(self):
        clean = reference.resolve(self.vectors["valid-chain"]["input"], self.document["objects"])
        for holder, witnesses in itertools.product(clean["evidence"]["histories"], (2, 1, 0)):
            with self.subTest(holder=holder, witnesses=witnesses):
                case = copy.deepcopy(clean)
                last = case["evidence"]["histories"][holder]["events"].pop()
                del last["witnessSignatures"][witnesses:]
                case["evidence"]["histories"][holder]["otherEvents"] = [last]
                self.assertIn(["AVL-6", "indeterminate"], reference.check(case)["findings"])
                self.assertNotEqual("pass", reference.check(case)["decision"])

    def test_a_malformed_other_registry_event_is_never_an_exception(self):
        vector = self.vectors["withdrawal-as-other-version"]
        clean = reference.resolve(vector["input"], self.document["objects"])
        registry, record = next(
            item for item in clean["evidence"]["registries"].items() if "otherEvents" in item[1])
        other = record["otherEvents"][0]
        unsealed = [None, 1, "TEST", [], {}, {"d": []}]
        sealed = [{**other, "note": "\ud800"}, {**other, "position": 0}, {**other, "d": ""}, {"d": other["d"]}]
        for event in unsealed + sealed:
            with self.subTest(event=repr(event)):
                case = copy.deepcopy(clean)
                case["evidence"]["registries"][registry]["otherEvents"] = [event]
                self.assertEqual(
                    [["AVL-7", "fail"]] if event in sealed else [], reference.check(case)["findings"])

    def test_wrong_implementations_are_caught(self):
        """Each wrong rule changes the verdict of the vectors made for it."""
        history, identifier = reference.verify_history, reference.test_identifier
        met, binding_rejection = reference.threshold_met, reference.binding_rejection
        event_verifies, registry_events = reference.event_verifies, reference.registry_events
        recovers = reference.recovers

        def counted(record):
            return len(record["events"]) + len(record.get("otherEvents", []))

        def registry_versions_ignored(record, registry, credential, seals):
            return registry_events({**record, "otherEvents": []}, registry, credential, seals)

        def one_version(holder, record, delegator=None, seals=None):
            return history(holder, {**record, "otherEvents": []}, delegator, seals)

        def malformed_ignored(holder, record, delegator=None, seals=None):
            others = [event for event in record.get("otherEvents", []) if reference.well_formed(event)]
            return history(holder, {**record, "otherEvents": others}, delegator, seals)

        def registrar_version_ignored(holder, record, delegator=None, seals=None):
            others = [event for event in record.get("otherEvents", []) if "registrar" not in event]
            return history(holder, {**record, "otherEvents": others}, delegator, seals)

        def unknown_place_ignored(holder, record, delegator=None, seals=None):
            listed = {event["d"] for event in record["events"]}
            others = [event for event in record.get("otherEvents", []) if event["prior"] in listed]
            return history(holder, {**record, "otherEvents": others}, delegator, seals)

        def unsealed_other_ignored(holder, record, delegator=None, seals=None):
            others = [
                event for event in record.get("otherEvents", [])
                if seals is None or "keys" not in event or event["d"] in seals
            ]
            return history(holder, {**record, "otherEvents": others}, delegator, seals)

        def witnessed(event):
            return reference.witnessed(event, reference.event_message(event))

        def under_witnessed_other_ignored(holder, record, delegator=None, seals=None):
            others = [event for event in record.get("otherEvents", []) if witnessed(event)]
            return history(holder, {**record, "otherEvents": others}, delegator, seals)

        def under_witnessed_beside_listed_ignored(holder, record, delegator=None, seals=None):
            others = [
                event for event in record.get("otherEvents", [])
                if not reference.well_formed(event) or "registrar" in event or witnessed(event)
                or event["position"] >= len(record["events"])
            ]
            return history(holder, {**record, "otherEvents": others}, delegator, seals)

        def under_witnessed_other_never_ignored(holder, record, delegator=None, seals=None):
            status, state = history(holder, record, delegator, seals)
            return (status if all(map(witnessed, record.get("otherEvents", []))) else "two-versions"), state

        def replaced_event_not_needed(holder, record, delegator=None, seals=None):
            replaced = {event.get("recovers") for event in record["events"]}
            others = [event for event in record.get("otherEvents", []) if event["prior"] not in replaced]
            return history(holder, {**record, "otherEvents": others}, delegator, seals)

        def past_the_end_ignored(holder, record, delegator=None, seals=None):
            others = [event for event in record.get("otherEvents", []) if event["position"] < len(record["events"])]
            return history(holder, {**record, "otherEvents": others}, delegator, seals)

        def past_the_end_appended(holder, record, delegator=None, seals=None):
            events = [*record["events"], *record.get("otherEvents", [])]
            return history(holder, {**record, "events": events, "otherEvents": []}, delegator, seals)

        def recovery_taken_over(holder, record, delegator=None, seals=None):
            recoveries = {event.get("recovers"): event for event in record.get("otherEvents", [])}
            events = [recoveries.get(event["d"], event) for event in record["events"]]
            return history(holder, {**record, "events": events, "otherEvents": []}, delegator, seals)

        def returned(record):
            return [*record["events"], *record.get("otherEvents", [])]

        def returned_order_needed(record, registry, credential, seals):
            positions = [event["position"] for event in returned(record) if event["d"] in seals]
            return registry_events(record, registry, credential, seals) if positions == sorted(positions) else None

        def registry_order_unchecked(record, registry, credential, seals):
            return {
                event["type"] for event in returned(record)
                if event["d"] in seals and event["credential"] == credential
            }

        # Isolate the Legal Entity registry. The issuer credential's history also seals a delegation.
        vector = self.vectors["registry-complete-beside-unrelated-seal"]
        evidence = reference.resolve(vector["input"]["evidence"], self.document["objects"])
        entity_registry = json.loads(evidence["credentials"]["legalEntity"])["ri"]

        def every_seal_needs_an_event(record, registry, credential, seals):
            shown = {event.get("d") for event in returned(record)}
            if registry == entity_registry and any(re.fullmatch(r"TEST-[A-Za-z0-9_-]{43}", s) for s in seals - shown):
                return None
            return registry_events(record, registry, credential, seals)

        def altered(event):
            return event.get("d") != identifier(event)

        def altered_ignored(record, registry, credential, seals):
            others = [event for event in record.get("otherEvents", []) if not altered(event)]
            return registry_events({**record, "otherEvents": others}, registry, credential, seals)

        def one_sealed_digest_enough(record, registry, credential, seals):
            unchanged = {event["d"] for event in returned(record) if not altered(event)} & seals
            others = [
                event for event in record.get("otherEvents", [])
                if not altered(event) or not unchanged & {event.get("d"), identifier(event)}
            ]
            return registry_events({**record, "otherEvents": others}, registry, credential, seals)

        def altered_refused(record, registry, credential, seals):
            return None if any(map(altered, returned(record))) else registry_events(record, registry, credential, seals)

        def every_other_is_a_version(holder, record, delegator=None, seals=None):
            status, state = history(holder, record, delegator, seals)
            return ("two-versions" if record.get("otherEvents") else status), state

        def unsealed_accepted(holder, record, delegator=None, seals=None):
            status, state = history(holder, record, delegator, None)
            return ("valid" if status == "unsealed" else status), state

        def registrar_accepted(holder, record, delegator=None, seals=None):
            events = [{key: value for key, value in event.items() if key != "registrar"} for event in record["events"]]
            with mock.patch.object(reference, "event_verifies", lambda *_: True):
                return history(holder, {**record, "events": events}, delegator, seals)

        def one_signature(keys, threshold, signatures, message):
            return met(keys, 1, signatures, message)

        def repeated_signature(keys, threshold, signatures, message):
            return sum(met(keys, 1, [item], message) for item in signatures) >= threshold

        def zero_threshold(keys, threshold, signatures, message):
            return threshold == 0 or met(keys, threshold, signatures, message)

        def any_index(keys, signatures, message):
            return {
                keys[item["keyIndex"]] for item in signatures
                if reference.signature_valid(keys[item["keyIndex"]], item["value"], message)
            }

        def stated_identifier(value, member="d"):
            return value[member] or identifier(value, member)

        def uncommitted_rotation(event, position, prior, state, holder):
            return event_verifies({**event}, position, prior, state, holder) or (
                "keys" in event and position > 0
                and met(event["keys"], event["threshold"], event["signatures"], reference.event_message(event))
            )

        def any_admitted_nonce(case, claim):
            session = case["session"]
            nonce = json.loads(case["binding"]).get("sessionNonce") if case.get("binding") else None
            for name, entry in session["ledger"].items():
                if entry["nonce"] == nonce:
                    case = {**case, "session": {**session, "presentation": name}}
            return binding_rejection(case, claim)

        def unsure_first(findings):
            outcomes = {outcome for _, outcome in findings}
            return "indeterminate" if "indeterminate" in outcomes else "fail" if outcomes else "pass"

        def any_family(case):
            result = case["result"]
            if result["decision"] != "pass":
                return {"verdict": "reject", "part": "decision"}
            return {"verdict": "accept", "part": None}

        cases = (
            ("pins_set", lambda recipe: True, {
                "unset-pin-rootDelegator", "pin-zero-state-age", "pin-fractional-state-age",
            }),
            ("recipe_usable", lambda recipe: True, {
                "recipe-disabled", "control-recipe-disabled", "vlei-asked-recipe-disabled", "vlei-asked-unset-pin",
            }),
            ("too_long", lambda records, limits: False, {
                "limit-exceeded-maxEvents", "control-holder-history-too-long",
            }),
            ("too_long", lambda records, limits: any(len(item["events"]) > limits["maxEvents"] for item in records), {
                "limit-exceeded-other-event", "limit-exceeded-registry-other-event",
            }),
            ("too_long", lambda records, limits: any(counted(item) > limits["maxEvents"] for item in records), {
                "limit-presenter-only-not-counted",
            }),
            ("too_long", lambda records, limits: any(
                "registry" not in item and counted(item) > limits["maxEvents"] for item in records
            ), {"limit-exceeded-registry-other-event"}),
            ("registry_events", registry_versions_ignored, {
                "withdrawal-as-other-version", "registry-two-sealed-versions",
            }),
            ("registry_events", returned_order_needed, {"registry-sealed-out-of-order"}),
            ("registry_events", registry_order_unchecked, {"registry-event-missing"}),
            ("registry_events", every_seal_needs_an_event, {"registry-complete-beside-unrelated-seal"}),
            ("remaining_events", lambda record, seals: returned(record), {
                "registry-unsealed-listed-beside-sealed", "registry-other-event-malformed",
            }),
            ("remaining_events", lambda record, seals: [event for event in returned(record) if event["d"] in seals], {
                "registry-unsealed-between-sealed", "registry-sealed-event-altered",
                "registry-sealed-event-other-digest", "registry-altered-copy-beside-sealed",
            }),
            ("registry_events", altered_ignored, {
                "registry-sealed-event-altered", "registry-sealed-event-other-digest",
            }),
            ("registry_events", one_sealed_digest_enough, {"registry-altered-event-both-digests-sealed"}),
            ("registry_events", altered_refused, {"registry-altered-copy-beside-sealed"}),
            ("BLOCKS", ("a", "e"), {"rules-in-full"}),
            ("parse_presented", lambda text, limits: json.loads(text), {
                "limit-exceeded-maxBytes", "limit-exceeded-maxJsonDepth", "credential-duplicate-member",
                "control-duplicate-member", "control-binding-too-large",
            }),
            ("test_identifier", stated_identifier, {
                "credential-changed", "issuer-credential-changed", "schema-changed", "registry-changed",
                "event-apart-wrong-digest", "schema-in-full-wrong-identifier",
            }),
            ("with_schema_identifier", lambda credential, schema: credential, {
                "schema-in-full", "issuer-schema-in-full",
            }),
            ("with_schema_identifier", lambda credential, schema: {**credential, "s": schema["$id"]}, {
                "compact-schema-lookup-mismatch",
            }),
            ("matches_schema", lambda value, schema: True, {
                "edge-names-other-schema", "edge-extra-member", "required-member-missing",
            }),
            ("threshold_met", one_signature, {
                "history-below-threshold", "control-too-few-signatures",
            }),
            ("threshold_met", repeated_signature, {"history-same-key-twice", "control-same-index-twice"}),
            ("threshold_met", zero_threshold, {"control-zero-threshold"}),
            ("event_verifies", uncommitted_rotation, {"rotation-uncommitted-keys"}),
            ("witnessed", lambda event, message: True, {
                "history-too-few-witnesses", "history-same-witness-twice",
            }),
            ("verify_history", registrar_accepted, {"history-ledger-registrar"}),
            ("verify_history", unsealed_accepted, {
                "delegation-seal-missing-issuer", "delegation-seal-missing-root-issuer", "rotation-seal-missing",
                "control-delegated-holder-unsealed",
            }),
            ("verify_history", one_version, {
                "two-histories-issuer", "two-histories-root", "withdrawal-in-one-of-two-histories",
                "recovery-not-allowed", "control-two-holder-histories",
            }),
            ("verify_history", malformed_ignored, {"second-event-malformed"}),
            ("verify_history", registrar_version_ignored, {"second-event-ledger-registrar"}),
            ("verify_history", unknown_place_ignored, {
                "event-behind-gap-withdrawal", "event-behind-gap-unsigned", "second-history-latest-event",
                "event-after-replaced-verified", "control-replaced-keys-behind-gap",
            }),
            ("verify_history", unsealed_other_ignored, {
                "rotation-apart-seal-missing", "rotation-apart-seal-and-witness-missing", "recovery-apart-seal-missing",
                "control-replaced-keys-seal-missing", "reuse-rotation-seal-missing",
            }),
            ("verify_history", under_witnessed_other_ignored, {
                "event-apart-under-witnessed", "rotation-apart-seal-and-witness-missing",
                "control-replaced-keys-under-witnessed",
            }),
            ("verify_history", under_witnessed_beside_listed_ignored, {"recovery-apart-under-witnessed"}),
            ("verify_history", under_witnessed_other_never_ignored, {
                "rotation-apart-below-threshold", "rotation-apart-uncommitted-keys", "replaced-event-under-witnessed",
            }),
            ("verify_history", replaced_event_not_needed, {"event-after-replaced-missing"}),
            ("recovers", lambda event, other: recovers(event, other) and other["signatures"], {
                "event-after-replaced-both-unsigned",
            }),
            ("verify_history", past_the_end_ignored, {"last-event-returned-apart"}),
            ("verify_history", past_the_end_appended, {"last-event-returned-apart"}),
            ("verify_history", recovery_taken_over, {"recovery-returned-apart"}),
            ("verify_history", every_other_is_a_version, {
                "second-event-unsigned", "recovered-history", "event-after-replaced-unsigned",
            }),
            ("recovers", lambda event, other: False, {"recovered-history"}),
            ("recovers", lambda event, other: True, {"two-histories-issuer", "recovery-not-allowed"}),
            ("state_current", lambda record, now, max_age_sec: record is not None, {
                "registry-unreadable", "registry-too-old", "registry-from-future", "registry-only-from-presenter",
                "history-unreadable", "control-old-holder-state",
            }),
            ("Findings.decision", unsure_first, {"withdrawal-over-unreadable", "lei-mismatch-over-unreadable"}),
            ("state_usable", lambda case, now: True, {
                "control-reused-pass-no-reading", "control-withdrawn-since-pass", "reuse-withdrawn-since",
            }),
            ("result_fresh", lambda result, recipe, now, max_age_sec: True, {
                "control-stale-pass", "control-valid-until-beyond-limit", "max-age-cannot-widen",
            }),
            ("binding_shape", lambda binding: binding is not None, {
                "control-unknown-member", "control-wrong-version",
            }),
            ("signature_bytes", lambda value: base64.urlsafe_b64decode(value + "=="), {"control-padded-signature"}),
            ("binding_rejection", any_admitted_nonce, {
                "control-other-presentation-nonce", "control-earlier-attempt",
            }),
            ("binding_rejection", lambda case, claim: None, {
                "control-no-binding", "control-other-bundle", "control-old-keys",
                "control-other-domain", "control-other-claim", "control-other-holder",
            }),
            ("select", any_family, {
                "no-method-vlei-offered", "vlei-asked-register-offered", "register-asked-vlei-offered",
            }),
        )
        for name, wrong, caught in cases:
            for vector in sorted(caught):
                with self.subTest(wrong=name, vector=vector), mock.patch(f"acdc_vlei_reference.{name}", wrong):
                    self.assertNotEqual(self.vectors[vector]["expected"], self.run_vector(vector)["verdict"])
        with mock.patch.multiple(reference, binding_shape=bool, signed_keys=any_index):
            for vector in ("control-boolean-index", "control-negative-index"):
                self.assertEqual("accept", self.run_vector(vector)["verdict"], vector)

    def test_spec_recipe_values_equal_the_unusable_vector(self):
        text = VET.read_text(encoding="utf-8")
        block = text[text.index("*Recipe values (`lei`, `acdc-vlei`):*"):]
        block = block[:block.index("**Authority API stability.**")]
        case = reference.resolve(
            self.vectors["published-recipe-unusable"]["input"], self.document["objects"])
        method = case["recipe"]["defaultMethod"]
        for member in ("rootDelegator", "legalEntitySchema", "issuerSchema"):
            self.assertIn(f'{member}: "{method[member]}"', block)
        for member in ("protocol", "rootIssuer", "maxStateAgeSec"):
            self.assertIsNone(method[member])
            self.assertIn(f"{member}: null", block)
        for member, value in method["limits"].items():
            self.assertIn(f"{member}: {value}", block)
        self.assertIn(f"defaultMaxAgeSec: {case['recipe']['defaultMaxAgeSec']}", block)
        self.assertIn('availability: "disabled"', block)

    def test_spec_states_every_rule_once_and_points_to_selection(self):
        text = VET.read_text(encoding="utf-8")
        for number in range(1, 17):
            self.assertEqual(1, text.count(f"- **(AVL-{number}) "))
        self.assertIn("adds the method-native `acdc-vlei`", text)
        self.assertIn("| lei | acdc-vlei | vLEI credential chain; a separate family (RA-6)", text)
        criterion = next(line for line in text.splitlines() if line.startswith("(CRQ-2)"))
        preflight = text[text.index("preflight_qualification("):]
        self.assertIn("AVL-14", criterion)
        self.assertIn("AVL-14", preflight[:preflight.index("```")])
        self.assertIn('cr.parameters.verificationMethod != "acdc-vlei"', IDENTIFY.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
