"""Execute the DACS-3 §8.4.2 RFQ-5..RFQ-15 vectors against the reference."""
import json
import re
import sys
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

import generate_rfq_turn_vectors as generator  # noqa: E402
import rfq_turn_reference as reference  # noqa: E402
import test_channel_message_vectors as channel_oracle  # noqa: E402


VECTORS = ROOT / "conformance" / "vectors" / "security" / "rfq-turn-bodies-v0.6.json"
SPEC = ROOT / "spec" / "DACS-3-NEGOTIATE.md"
FLOW_TRACE = ROOT / "docs" / "flow-trace.md"


class RfqTurnVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = json.loads(VECTORS.read_text(encoding="utf-8"))
        cls.vectors = {vector["name"]: vector for vector in cls.document["vectors"]}
        cls.spec = SPEC.read_text(encoding="utf-8").split(
            "#### 8.4.2 negotiate-rfq", 1
        )[1].split("#### 8.4.3 ", 1)[0]

    def surface(self, name):
        return [v for v in self.document["vectors"] if v["surface"] == name]

    def negotiate(self, vector):
        return reference.evaluate_negotiation(
            self.document["sessions"][vector["session"]], vector["messages"],
            agreement_closed_after=vector.get("agreementClosedAfter"),
        )

    def run_vector(self, vector):
        if vector["surface"] == "exchange":
            agreement = self.vectors[vector["agreement"]]
            final = self.negotiate(self.vectors[agreement["negotiation"]])["final"]
            return reference.evaluate_exchange(
                self.document["sessions"][vector["session"]], final, agreement["proposed"],
                agreement["returned"], agreement["agreed"], vector["events"])
        if vector["surface"] == "delivery":
            return reference.evaluate_delivery(
                self.document["sessions"][vector["session"]], vector["messages"], vector["views"])
        if vector["surface"] == "negotiation":
            return self.negotiate(vector)
        final = self.negotiate(self.vectors[vector["negotiation"]])["final"]
        return reference.evaluate_agreement(
            self.document["sessions"][vector["session"]], final,
            vector["proposed"], vector.get("returned"), agreed=vector["agreed"],
            received_from=vector.get("receivedFrom"), signed_before=vector.get("signedBefore"),
        )

    def failing(self):
        return {
            vector["name"] for vector in self.document["vectors"]
            if self.run_vector(vector) != vector["want"]
        }

    def test_generator_is_byte_deterministic(self):
        self.assertEqual(VECTORS.read_text(encoding="utf-8"), generator.render())

    def test_every_vector_evaluates_as_written(self):
        self.assertEqual(self.document["count"], len(self.vectors))
        for vector in self.document["vectors"]:
            with self.subTest(vector["name"]):
                self.assertEqual(vector["want"], self.run_vector(vector))

    def test_every_new_rule_decides_a_vector_or_is_checked_here(self):
        decided = set()
        for vector in self.surface("negotiation") + self.surface("agreement"):
            want = vector["want"]
            decided |= {item["rule"] for item in want.get("turns", [want])}
        self.assertEqual(decided, {f"RFQ-{n}" for n in (2, *range(5, 16))})
        for number in range(1, 16):
            self.assertEqual(1, self.spec.count(f"(RFQ-{number}) "), number)

    def channel(self):
        issuer = channel_oracle.trusted_live_issuer(
            channel_oracle.RetainedChannelRegistry(), generator.CHANNEL_ID
        )
        return issuer, issuer.issue(generator.CHANNEL_ID)

    def test_envelope_result_matches_the_channel_reference(self):
        """Every refused body is a valid CH-7..CH-10 message, so only the RFQ
        rule under test refuses it."""
        for vector in self.surface("negotiation"):
            issuer, state = self.channel()
            closed_after = vector.get("agreementClosedAfter")
            for message, want in zip(vector["messages"], vector["want"]["turns"], strict=True):
                if closed_after is not None and message["sequence"] > closed_after:
                    self.assertTrue(issuer.record_agreement(state))
                    closed_after = None
                with self.subTest(vector["name"], sequence=message["sequence"]):
                    failed = want.get("detail") == "envelope" or state.terminal_status is not None
                    verdict = channel_oracle.evaluate(
                        message, "current-read", channel_oracle.AUTHORITY, state
                    )
                    self.assertEqual("fail" if failed else "pass", verdict)
            self.assertIsNone(closed_after)  # every closure decides a message

    def test_crossing_abort_gives_the_members_different_ends(self):
        """RFQ-11: the same messages, with and without the closure on record."""
        before = self.vectors["abort-after-accept-ends"]
        after = self.vectors["abort-after-agreement-closure-is-late"]
        self.assertEqual(before["messages"], after["messages"])
        self.assertEqual("ended", self.negotiate(before)["final"]["state"])
        self.assertEqual("terms-fixed", self.negotiate(after)["final"]["state"])

    def test_malformed_agreements_are_refused_without_an_exception(self):
        """No missing member and no wrong type raises, at the top or one level down."""
        vector = self.vectors["agreement-complete"]
        session = self.document["sessions"][vector["session"]]
        final = self.negotiate(self.vectors[vector["negotiation"]])["final"]
        good, returned = vector["proposed"], vector["returned"]

        def broken(value, junk=(None, [], {}, "x", 1.5, True, float("nan"))):
            yield from junk
            for name in value:
                yield {key: item for key, item in value.items() if key != name}
                yield from ({**value, name: item} for item in junk)

        proposals = [
            *broken(good),
            *({**good, "terms": terms} for terms in broken(good["terms"])),
            *({**good, "parties": [party, good["parties"][1]]}
              for party in broken(good["parties"][0])),
            *({**good, "derivedFromChannel": link}
              for link in broken(good["derivedFromChannel"])),
        ]
        for proposed in proposals:
            result = reference.evaluate_agreement(session, final, proposed, agreed=vector["agreed"])
            same = {**good, "signatures": None}
            if isinstance(proposed, dict) and {**proposed, "signatures": None} == same:
                continue  # only `signatures` differs, which is not part of the unsigned bytes
            self.assertFalse(result["maySign"], proposed)
            self.assertTrue(result["detail"])
        answers = [
            *broken(returned),
            *({**returned, "signatures": [signature, returned["signatures"][1]]}
              for signature in broken(returned["signatures"][0])),
        ]
        for answer in answers:
            if answer is None:
                continue  # no answer yet
            result = reference.evaluate_agreement(
                session, final, good, answer, agreed=vector["agreed"])
            self.assertFalse(result["complete"], answer)
            self.assertTrue(result["detail"])

    def test_agreement_is_not_a_channel_message(self):
        """RFQ-12: no envelope, sequence number, or message type carries it."""
        artifact = self.vectors["agreement-complete"]["returned"]
        _, state = self.channel()
        self.assertEqual("error", channel_oracle.evaluate(
            artifact, "current-read", channel_oracle.AUTHORITY, state))
        self.assertEqual(0, state.last_sequence)
        wrapped = generator.turn(4, "buyer", "agreement", artifact)
        self.assertEqual("error", channel_oracle.evaluate(
            wrapped, "current-read", channel_oracle.AUTHORITY, state))

    def test_missing_replies_to_on_accept_reject_and_abort(self):
        """RFQ-2: missing refs.repliesTo stops accept, never reject or abort."""
        offer = generator.turn(1, "buyer", "offer", generator.price("8.99"))
        session = self.document["sessions"]["negotiable"]
        accept = reference.evaluate_negotiation(
            session, [offer, generator.turn(2, "seller", "accept", generator.accept(1))]
        )
        self.assertEqual(
            {"effect": "none", "rule": "RFQ-9", "detail": "replies-to-missing"},
            accept["turns"][1],
        )
        self.assertEqual(2, accept["final"]["turnCount"])
        for kind, why in (("reject", "price"), ("abort", "withdrawn")):
            ended = reference.evaluate_negotiation(
                session, [offer, generator.turn(2, "seller", kind, generator.reason(why))]
            )
            self.assertEqual("ended", ended["final"]["state"], kind)
            self.assertEqual("RFQ-11", ended["turns"][1]["rule"], kind)

    def test_failed_turn_keeps_its_sequence_number(self):
        """RFQ-8: a second message cannot reuse the number of a failed turn."""
        vector = self.vectors["price-just-below-band"]
        again = generator.turn(1, "buyer", "offer", generator.price("9.5"))
        result = reference.evaluate_negotiation(
            self.document["sessions"]["negotiable"], [*vector["messages"], again])
        self.assertEqual("envelope", result["turns"][1]["detail"])
        self.assertEqual(1, result["final"]["turnCount"])

    def test_number_2_0_is_the_integer_2(self):
        """JCS writes both as `2`, so the signature over `2` covers `2.0` as well.

        The vector file cannot hold this case: its own hash uses plain JSON text.
        """
        vector = self.vectors["negotiable-both-band-ends-then-accept"]
        *turns, accept = vector["messages"]
        spelled = {**accept, "body": {**accept["body"], "acceptedSequence": 2.0}}
        self.assertEqual(
            vector["want"], self.negotiate({**vector, "messages": [*turns, spelled]}))

    def test_witness_arrival_order_fixes_stale_terms(self):
        """A reader that advances its cursor on arrival drops the delayed revision."""
        for name, member in (("revision-before-accept", "seller"),
                             ("revision-before-accept-reversed", "buyer")):
            vector = self.vectors[name]
            session = self.document["sessions"][vector["session"]]
            by_sequence = {m["sequence"]: m for m in vector["messages"]}
            cursor = 0
            consumed = []
            for event in vector["views"][member]:
                message = by_sequence[event["arrival"]]
                if reference.envelope_passes(session, message, cursor):
                    cursor = message["sequence"]
                    consumed.append(message)
            wrong = reference.evaluate_negotiation(session, consumed)["final"]
            self.assertEqual("9", wrong["acceptedTerms"]["price"]["amount"])
            self.assertEqual(1, wrong["turnCount"])
            self.assertNotEqual(vector["want"][member]["final"], wrong)

    def test_failed_order_precludes_signing(self):
        for name in ("authenticated-predecessor", "contradictory-views"):
            vector = self.vectors[name]
            for result in self.run_vector(vector).values():
                self.assertEqual({"state": "channel-failed"}, result["final"])
                agreement = self.vectors["agreement-may-be-signed"]
                decision = reference.evaluate_agreement(
                    self.document["sessions"][vector["session"]], result["final"],
                    agreement["proposed"], agreed=agreement["agreed"])
                self.assertFalse(decision["maySign"])
                self.assertEqual("no-accepted-turn", decision["detail"])

    def test_witness_accept_means_last_message_of_the_other_side(self):
        """A reader that ignores acceptedSequence settles stale accepts."""
        def last_of_the_other_side(message, proposals):
            sender = reference.parse_claim_reference(message["sender"]).identity
            others = [turn for turn in proposals if turn["sender"] != sender]
            if others and others[-1]["terms"]:
                return others[-1], None
            return None, "nothing-to-accept"

        with mock.patch.object(reference, "accepted_turn", last_of_the_other_side):
            for name in ("stale-accept-after-counter-by-same-side",
                         "stale-accept-after-own-counter"):
                result = self.negotiate(self.vectors[name])
                self.assertEqual("terms-fixed", result["final"]["state"], name)
            # The mistake is invisible when the accept is the expected one.
            self.assertNotIn("negotiable-both-band-ends-then-accept", self.failing())

    def test_witness_passing_checks_mean_agreement(self):
        """A reader that never asks whether this side agreed signs added terms."""
        with mock.patch.object(reference, "open_members", lambda _: vector["agreed"]):
            for name in ("agreement-with-added-term", "agreement-with-other-deadline"):
                vector = self.vectors[name]
                self.assertTrue(self.run_vector(vector)["maySign"], name)

    def test_witness_valid_envelope_means_valid_terms(self):
        """A reader without the body and price checks fails every such case."""
        self.assertEqual(set(), self.failing())
        with mock.patch.object(reference, "price_failure", return_value=None):
            missed = self.failing()
        self.assertEqual(missed, {
            name for name, vector in self.vectors.items()
            if any(item["rule"] == "RFQ-7" for item in vector["want"].get("turns", []))
        })
        self.assertIn("accept-around-invalid-later-turn", missed)
        with mock.patch.object(reference, "body_failure", return_value=None), \
                mock.patch.object(reference, "price_failure", return_value=None):
            for name in ("body-without-version", "body-with-unknown-member",
                         "metered-quantity-superfluous", "price-amount-not-canonical"):
                result = self.negotiate(self.vectors[name])
                self.assertEqual("gives-terms", result["turns"][0]["effect"], name)

    def test_spec_forms_equal_the_executed_forms(self):
        for kind, name in (("reject", "RfqRejectBody"), ("abort", "RfqAbortBody")):
            block = self.spec.split(f"type {name} = ", 1)[1].split("\n}", 1)[0]
            listed = re.findall(r'"([a-z-]+)"', block.split("reason:", 1)[1])
            self.assertEqual(reference.REASONS[kind], set(listed))
            self.assertEqual(len(listed), len(set(listed)))
        members = re.findall(r"^  (\w+\??):", self.spec.split(
            "type RfqProposalBody = {", 1)[1].split("type RfqRejectBody", 1)[0], re.M)
        self.assertEqual(members, [
            "rfqBodyVersion", "price", "meteredQuantity?", "rfqBodyVersion", "acceptedSequence",
        ])

    def test_flow_trace_bodies_are_valid(self):
        """The documented bodies pass RFQ-6, and the accept names the last counter."""
        text = FLOW_TRACE.read_text(encoding="utf-8")
        section = text.split("async function negotiateRFQ(", 1)[1].split(
            "async function sendChannelMsg(", 1)[0]
        turns = re.findall(
            r'sequence: (\d+),\n\s+type: "(\w+)",\n(?:\s+refs: .*\n)?\s+body: (\{.*\}),\n', section)
        self.assertEqual([kind for _, kind, _ in turns], ["offer", "counter", "counter", "accept"])
        pricing = {"kind": "negotiable"}
        for _, kind, source in turns:
            body = json.loads(re.sub(r"(\w+):", r'"\1":', source))
            self.assertIsNone(reference.body_failure(pricing, kind, body), source)
        self.assertEqual(int(turns[2][0]), body["acceptedSequence"])


if __name__ == "__main__":
    unittest.main()
