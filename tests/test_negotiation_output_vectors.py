"""Negotiation output vectors (DACS-3 §8.4.1, §8.4.2, §8.6 CA-4).

``violations`` is a small reference reader. It recomputes the agreement hash
from the signed agreement and reports every rule an output breaks, so the test
can show that each negative vector fails at its own rule and at no other. The
CA-1 payment gate checks the commitment handler result and reuses the receipt
check of the SR-2 lifecycle vectors.
"""
import base64
import copy
import hashlib
import importlib.util
import json
import re
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
SET = ROOT / "conformance" / "vectors" / "security" / "negotiation-output-v0.6.json"
LAA_SET = SET.with_name("legacy-agreement-admission-v0.8.json")
SPEC = ROOT / "spec" / "DACS-3-NEGOTIATE.md"
PLAN = ROOT / "spec" / "CONFORMANCE-PLAN.md"
LOWER_HEX = re.compile(r"[0-9a-f]{64}")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GENERATOR = load(
    "generate_negotiation_output_vectors",
    ROOT / "scripts" / "generate_negotiation_output_vectors.py",
)
LISTING_ARTIFACT = load(
    "listing_artifact_for_negotiation_output", ROOT / "scripts" / "listing_artifact.py",
)
LIFECYCLE = load(
    "sr2_anchor_lifecycle_for_negotiation_output",
    ROOT / "tests" / "test_sr2_anchor_lifecycle_vectors.py",
)


def canonical(value):
    """JCS for this set: its agreements hold only ASCII strings and integers."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def agreement_hash(agreement):
    unsigned = {key: value for key, value in agreement.items() if key != "signatures"}
    return hashlib.sha256(canonical(unsigned)).hexdigest()


def is_anchored(receipt):
    """CORE §B.2 "Anchored": authenticated ``included`` or stronger evidence (§5.1)."""
    return (
        receipt.get("state") in {"included", "finalized"}
        and receipt.get("observationDisposition") == "established"
        and receipt.get("authenticatedEvidence") is True
        and receipt.get("blockRef") is True
        and receipt.get("bindingsMatch") is True
    )


def violations(phase, output, agreement, anchors):
    """Every CA-4 rule the output of ``phase`` breaks; an empty list accepts it."""
    found = []
    if output["ok"] is not True:
        return ["failed-phase-with-context-delta"] if "contextDelta" in output else []
    if phase not in output.get("contextDelta", {}):
        return ["phase-output-missing"]
    delta = output["contextDelta"][phase]

    expected = agreement_hash(agreement)
    value = delta.get("agreementHash")
    if "agreementHash" not in delta:
        found.append("agreement-hash-missing")
    elif not isinstance(value, str) or not LOWER_HEX.fullmatch(value):
        found.append("agreement-hash-form")
    elif value != expected:
        found.append("agreement-hash-mismatch")

    if "agreementRef" not in delta:
        return found
    ref = delta["agreementRef"]
    if not LISTING_ARTIFACT._valid_attestation_ref(ref):
        found.append("agreement-ref-malformed")
        return found
    if ref["contentHash"] != expected:
        found.append("agreement-ref-content-hash-mismatch")
    stored = [
        held["receipt"]["contentHash"] for held in anchors
        if held["anchor"] == ref["anchor"] and is_anchored(held["receipt"])
    ]
    if not stored:
        found.append("agreement-ref-not-anchored")
    elif expected not in stored:
        found.append("agreement-ref-anchor-content-mismatch")
    return found


def evaluate(vector, agreements):
    found = violations(
        vector["phase"], vector["output"], agreements[vector["phase"]], vector["separateAnchors"]
    )
    if "payment" in vector:
        payment = vector["payment"]
        if payment.get("commitmentOk") is not True:
            found.append("commitment-failed")
        if not LIFECYCLE.receipt_is_final(payment["commitmentReceipt"]):
            found.append("commitment-not-finalized")
    return found


class NegotiationOutputVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(SET.read_text(encoding="utf-8"))
        cls.agreements = cls.data["agreements"]
        cls.by_name = {vector["name"]: vector for vector in cls.data["vectors"]}

    def test_committed_set_is_what_the_generator_produces(self):
        rendered = json.dumps(GENERATOR.document(), indent=2, ensure_ascii=False) + "\n"
        self.assertEqual(SET.read_text(encoding="utf-8"), rendered)
        self.assertEqual(self.data["count"], len(self.by_name))
        self.assertEqual(self.data["hash"], hashlib.sha256(canonical(self.data["vectors"])).hexdigest())

    def test_set_names_the_corrective_profile(self):
        """The same pin as the LAA set, whose tuple is tied to CORE and PROFILE."""
        self.assertEqual(self.data["profile"], json.loads(LAA_SET.read_text(encoding="utf-8"))["profile"])

    def test_agreements_are_signed_and_hash_as_stated(self):
        for phase, agreement in self.agreements.items():
            digest = agreement_hash(agreement)
            self.assertEqual(digest, self.data["agreementHashes"][phase])
            payload = f"dacs-payee-bound-agreement:v1:{digest}".encode()
            self.assertEqual(
                [entry["party"] for entry in agreement["signatures"]],
                [party["primaryClaim"] for party in agreement["parties"]],
            )
            for entry in agreement["signatures"]:
                with self.subTest(phase=phase, party=entry["party"]):
                    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(entry["party"].split(":")[1]))
                    key.verify(base64.urlsafe_b64decode(entry["value"] + "=="), payload)

    def test_every_vector_breaks_exactly_its_own_rule(self):
        for vector in self.data["vectors"]:
            with self.subTest(vector=vector["name"]):
                want = [vector["want"]["rejection"]] if vector["expected"] == "reject" else []
                self.assertEqual(evaluate(vector, self.agreements), want)

    def test_both_phases_accept_both_forms(self):
        accepted = {
            (vector["phase"], "agreementRef" in vector["output"]["contextDelta"][vector["phase"]])
            for vector in self.data["vectors"] if vector["expected"] == "accept"
        }
        self.assertEqual(accepted, {
            (phase, with_ref)
            for phase in ("negotiate-fixed-price", "negotiate-rfq") for with_ref in (False, True)
        })

    def test_any_one_of_several_anchors_may_be_named(self):
        vector = copy.deepcopy(self.by_name["fixed-price-with-separate-anchor"])
        second = copy.deepcopy(vector["separateAnchors"][0])
        second["anchor"]["locator"] += "-2"
        vector["separateAnchors"].append(second)
        ref = vector["output"]["contextDelta"][vector["phase"]]["agreementRef"]
        for held in vector["separateAnchors"]:
            ref["anchor"] = held["anchor"]
            self.assertEqual(evaluate(vector, self.agreements), [])

    def test_malformed_output_or_receipt_is_refused(self):
        valid = self.by_name["fixed-price-with-separate-anchor"]
        phase = valid["phase"]

        def broken(change):
            vector = copy.deepcopy(valid)
            change(vector, vector["output"]["contextDelta"][phase])
            return evaluate(vector, self.agreements)

        cases = {
            "agreement-ref-not-anchored": lambda vector, _: (
                vector["separateAnchors"][0]["receipt"].update(blockRef=False)),
            "agreement-ref-malformed": lambda _, delta: delta.update(agreementRef=None),
            "agreement-hash-form": lambda _, delta: delta.update(agreementHash=None),
            "phase-output-missing": lambda vector, delta: (
                vector["output"].update(contextDelta={"negotiate-rfq": delta})),
            "failed-phase-with-context-delta": lambda vector, _: (
                vector["output"].update(ok=False, contextDelta={})),
        }
        for want, change in cases.items():
            with self.subTest(want=want):
                self.assertEqual(broken(change), [want])

    def test_wrong_readers_disagree_with_the_set(self):
        def delta(vector):
            return vector["output"].get("contextDelta", {}).get(vector["phase"], {})

        def requires_agreement_ref(vector):
            return not evaluate(vector, self.agreements) and "agreementRef" in delta(vector)

        def requires_held_anchor(vector):
            return requires_agreement_ref(vector) or (
                not evaluate(vector, self.agreements) and not vector["separateAnchors"])

        def trusts_receipt(**fields):
            def reader(vector):
                changed = copy.deepcopy(vector)
                for held in changed["separateAnchors"]:
                    held["receipt"].update(fields)
                return not evaluate(changed, self.agreements)
            return reader

        def ignores_anchor_content(vector):
            digest = agreement_hash(self.agreements[vector["phase"]])
            return trusts_receipt(contentHash=digest)(vector)

        def normalizes_the_hash(vector):
            changed = copy.deepcopy(vector)
            value = delta(changed).get("agreementHash")
            if value:
                delta(changed)["agreementHash"] = value.lower().removeprefix("sha256:")
            return not evaluate(changed, self.agreements)

        def pays_on_agreement_ref(vector):
            found = evaluate(vector, self.agreements)
            return not found or (found == ["commitment-not-finalized"] and "agreementRef" in delta(vector))

        def pays_on_finality_alone(vector):
            changed = copy.deepcopy(vector)
            if "payment" in changed:
                changed["payment"]["commitmentOk"] = True
            return not evaluate(changed, self.agreements)

        accepts_accepted = trusts_receipt(state="included", blockRef=True)
        cases = {
            requires_agreement_ref: {
                "fixed-price-hash-only", "rfq-hash-only", "separate-anchor-not-returned",
                "hash-only-with-finalized-commitment-opens-payment",
            },
            requires_held_anchor: {"separate-anchor-not-returned"},
            accepts_accepted: {"agreement-ref-anchor-only-accepted"},
            ignores_anchor_content: {"agreement-ref-anchor-holds-ciphertext"},
            normalizes_the_hash: {"agreement-hash-prefixed", "agreement-hash-uppercase"},
            pays_on_agreement_ref: {
                "agreement-ref-without-commitment-opens-no-payment",
                "agreement-ref-with-nonfinal-commitment-opens-no-payment",
            },
            pays_on_finality_alone: {"failed-commitment-with-finalized-receipt-opens-no-payment"},
        }
        for reader, want in cases.items():
            with self.subTest(reader=reader.__name__):
                wrong = {
                    vector["name"] for vector in self.data["vectors"]
                    if reader(vector) != (vector["expected"] == "accept")
                }
                self.assertEqual(wrong, want)

    def test_spec_and_plan_state_the_rule(self):
        text = SPEC.read_text(encoding="utf-8")
        for phase in ("negotiate-fixed-price", "negotiate-rfq"):
            block = text.split(f'    "{phase}": {{\n', 1)[1].split("    }\n", 1)[0]
            self.assertRegex(block, r"(?m)^      agreementHash: string$")
            self.assertRegex(block, r"(?m)^      agreementRef\?: AttestationRef ")
        rule = text.split("- (CA-4) ", 1)[1].split("- (CA-5) ", 1)[0]
        for sentence in (
            "The phase itself anchors nothing for the agreement.",
            "It MAY also carry `agreementRef`, naming any one separate anchor, but only when the "
            "orchestrator has verified that the agreement is Anchored there",
            "The reference's `contentHash` MUST equal `agreementHash`",
        ):
            self.assertIn(sentence, rule)
        self.assertIn(SET.name, PLAN.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
