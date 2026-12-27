"""Execute the DACS-3 §8.3.4 acknowledgement vectors for a two-member channel.

The reply path runs the CH-7..CH-9 ``current-read`` evaluator of the canonical
channel-message tests.  The receipt path is evaluated here.  Membership and
keys come from that module's verifier-owned fixtures, never from a vector.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import test_channel_message_vectors as channel_oracle  # noqa: E402


VECTORS = (
    ROOT / "conformance" / "vectors" / "security"
    / "channel-receipt-v0.6.json"
)
GENERATOR = ROOT / "scripts" / "generate_channel_receipt_vectors.py"
DACS3 = ROOT / "spec" / "DACS-3-NEGOTIATE.md"
CORE = ROOT / "spec" / "CORE.md"
RECEIPT_DOMAIN = b"dacs-channel-receipt:v1:"
ROTATING_REF = "did:example:receipt-member"
REPLACEMENT_PUBLIC = "acb416dc21892b4025b5c8c153f97c3d7f2227d4c7adb1d1e4e624eb4b3ca949"
RECEIPT_MEMBERS = {
    "channelReceiptVersion", "channelId", "sequence", "messageHash",
    "receiver", "signature",
}
SIGNATURE_MEMBERS = {"signatureVersion", "signer", "algorithm", "value"}
LOWER_HEX_64 = re.compile(r"[0-9a-f]{64}")
claim_identity = channel_oracle.parse_current_claim_ref


def unsigned(value):
    return {key: item for key, item in value.items() if key != "signature"}


class AcknowledgementTimer:
    """CH-11..CH-13. All readings come from the sender, in seconds."""

    def __init__(self, timing):
        source = ("timeoutSec" if timing["pattern"] == "negotiate-rfq"
                  else "agreedDurationSec")
        duration = timing.get(source)
        if not duration or duration <= 0:
            raise ValueError("no acknowledgement duration at channel opening")
        self.deadline = timing["submissions"][0] + duration
        self.timed_out = False
        self.acknowledged = False
        if "restart" in timing:
            restart = timing["restart"]
            gap = restart["downtimeBoundSec"]
            if gap is None:
                self.timed_out = True
            else:
                remaining = self.deadline - restart["stopped"] - gap
                self.deadline = restart["resumed"] + remaining
        if "timeoutCheck" in timing:
            self.expired(timing["timeoutCheck"])

    def expired(self, now):
        if not self.acknowledged and now > self.deadline:
            self.timed_out = True
        return self.timed_out


class WaitingMember:
    """The member who waits: its own sent message and trusted channel state."""

    def __init__(self, vector):
        self.timer = AcknowledgementTimer(vector["timing"]) if "timing" in vector else None
        self.read_messages = set()
        sent = vector["sentMessage"]
        self.sent = sent
        self.me = claim_identity(vector["waitingMember"])
        fixtures = channel_oracle.current_members()
        bob = next(m for m in fixtures if m["claim"] == channel_oracle.BOB_REF)
        fixtures.append(dict(bob, claim=ROTATING_REF))
        members = [member for member in fixtures if member["claim"] in vector["members"]]
        others = [m for m in members if claim_identity(m["claim"]) != self.me]
        if len(members) != 2 or len(others) != 1:
            raise ValueError("the fixture channel must have exactly two members")
        self.other = claim_identity(others[0]["claim"])
        self.other_claim = others[0]["claim"]
        self.authority = channel_oracle.AuthenticatedChannelAuthority(
            {sent["channelId"]: members}
        )
        issuer = channel_oracle.trusted_live_issuer(
            channel_oracle.RetainedChannelRegistry(), sent["channelId"]
        )
        self.state = issuer.issue(sent["channelId"], sent["sequence"] - 1)
        # Its own record: the sent message is genuine and consumes its number.
        if self.read(sent) != "pass" or claim_identity(sent["sender"]) != self.me:
            raise ValueError("the fixture message was not sent by the waiting member")
        for earlier in vector.get("alreadyRead", []):
            if self.read(earlier) != "pass":
                raise ValueError("an earlier fixture message was not accepted")
        if vector.get("membershipBinding") == "unavailable":
            self.authority = channel_oracle.AuthenticatedChannelAuthority(
                {"another-channel": members}
            )
        self.opening = self.authority
        if vector.get("keyChange") == "rotated-without-revocation":
            updated = [dict(m, publicKey=REPLACEMENT_PUBLIC) if m["claim"] == ROTATING_REF
                       else m for m in members]
            self.authority = channel_oracle.AuthenticatedChannelAuthority(
                {sent["channelId"]: updated}
            )
        if vector.get("firstRead", {}).get("membershipBinding") == "unavailable":
            self.authority = None
            self.first_result = self.check(dict(vector["firstRead"], reply=vector["reply"]))
            self.authority = self.opening

    def read(self, message):
        result = channel_oracle.evaluate(
            message, "current-read", self.authority, self.state
        )
        if result != "error":
            self.read_messages.add(channel_oracle.canonical_bytes(message))
        return result

    def check_reply(self, reply):
        """CH-14. Read the envelope even if its first read was indeterminate."""

        # Without trusted state the reader decides only malformed or not.
        if channel_oracle.evaluate(reply, "current-read", None, None) == "error":
            return "error", ["envelope"]
        # The member's own message is no reply, so it must not consume a number.
        if claim_identity(reply["sender"]) == self.me:
            return "fail", ["sender"]
        first = channel_oracle.canonical_bytes(reply) not in self.read_messages
        self.reply_result = self.read(reply)
        if self.reply_result != "pass":
            return self.reply_result, ["envelope"]
        if not first:
            return "fail", ["firstRead"]
        if reply.get("refs", {}).get("repliesTo") != self.sent["sequence"]:
            return "fail", ["repliesTo"]
        return "pass", []

    def check_receipt(self, receipt):
        """§8.3.4 items 3 and 4: error, then proven fail, then indeterminate."""

        if receipt_signature_bytes(receipt) is None:
            return "error", ["shape"]
        failed = [
            name for name in ("channelId", "sequence")
            if receipt[name] != self.sent[name]
        ]
        sent_hash = channel_oracle.message_digest(unsigned(self.sent)).hex()
        if receipt["messageHash"] != sent_hash:
            failed.append("messageHash")
        receiver = claim_identity(receipt["receiver"])
        signer = claim_identity(receipt["signature"]["signer"])
        if self.other_key()[1] is not None:
            if receiver != self.other:
                failed.append("receiver")
            if signer != self.other:
                failed.append("signer")
        else:
            # No authenticated member set: only the waiting member itself and
            # two different parties are proven not to be the other member.
            if receiver == self.me:
                failed.append("receiver")
            if signer == self.me or signer != receiver:
                failed.append("signer")
        if failed:
            return "fail", failed
        return self.check_receipt_signature(receipt)

    def other_key(self):
        """CH-15 uses the authenticated binding at channel opening."""

        if self.opening is None:
            return "unavailable", None, None
        return channel_oracle.resolve_signing_key(
            self.other_claim, self.sent["channelId"], self.opening
        )

    def check_receipt_signature(self, receipt):
        resolution, algorithm, key = self.other_key()
        if algorithm is None:
            return "indeterminate", ["binding"]
        if receipt["signature"]["algorithm"] != algorithm:
            return "fail", ["algorithm"]
        if resolution != "resolved":
            return "indeterminate", ["key"]
        if not channel_oracle.verify_algorithm(
            algorithm, key, receipt_signature_bytes(receipt), receipt_payload(receipt)
        ):
            return "fail", ["signature"]
        return "pass", []

    def shows_contradictory_view(self, receipt):
        """§8.3.4 item 6: only the hash differs and the signature is valid."""

        return (
            self.check_receipt(receipt) == ("fail", ["messageHash"])
            and self.check_receipt_signature(receipt) == ("pass", [])
        )

    def check(self, vector):
        if "reply" in vector:
            result = self.check_reply(vector["reply"])
        else:
            result = self.check_receipt(vector["receipt"])
        if self.timer and result[0] == "pass":
            if self.timer.expired(vector["verified"]):
                return "fail", ["deadline"]
            self.timer.acknowledged = True
        return result

    def is_answered_by(self, item):
        """RFQ-2: in these cases a counter answers the offer even if it gives no terms."""

        return (
            self.read(item) == "pass"
            and claim_identity(item["sender"]) == self.other
            and item["type"] in {"counter", "accept", "reject"}
        )


def receipt_signature_bytes(receipt):
    """Return the raw signature of a well-formed closed receipt, else None."""

    if not isinstance(receipt, dict) or set(receipt) != RECEIPT_MEMBERS:
        return None
    signature = receipt["signature"]
    sequence = receipt["sequence"]
    if (
        receipt["channelReceiptVersion"] != "1"
        or not isinstance(receipt["channelId"], str)
        or not receipt["channelId"]
        or not isinstance(sequence, int)
        or isinstance(sequence, bool)
        or sequence < 1
        or not isinstance(receipt["messageHash"], str)
        or LOWER_HEX_64.fullmatch(receipt["messageHash"]) is None
        or not isinstance(signature, dict)
        or set(signature) != SIGNATURE_MEMBERS
        or signature["signatureVersion"] != "1"
        or not isinstance(signature["algorithm"], str)
        or signature["algorithm"] not in channel_oracle.ALGORITHMS
    ):
        return None
    try:
        claim_identity(receipt["receiver"])
        claim_identity(signature["signer"])
        channel_oracle.canonical_bytes(unsigned(receipt))  # CF-5 safe integer
        return channel_oracle.decode_b64url(signature["value"])
    except (TypeError, ValueError):
        return None


def receipt_payload(receipt):
    digest = channel_oracle.message_digest(unsigned(receipt))
    return RECEIPT_DOMAIN + digest.hex().encode("ascii")


def later_item_acknowledges_everything(vector):
    """Wrong implementation: any later item of the other side covers all before."""

    waiting = WaitingMember(vector)
    verdict, failed = waiting.check(vector)
    if "reply" in vector:
        return "pass" if failed == ["repliesTo"] else verdict
    receipt = vector["receipt"]
    if (
        failed
        and set(failed) <= {"sequence", "messageHash"}
        and receipt["sequence"] > waiting.sent["sequence"]
    ):
        _, algorithm, key = channel_oracle.resolve_signing_key(
            waiting.other_claim, waiting.sent["channelId"], waiting.opening
        )
        if channel_oracle.verify_algorithm(
            algorithm, key, receipt_signature_bytes(receipt), receipt_payload(receipt)
        ):
            return "pass"
    return verdict


class ChannelReceiptVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = json.loads(VECTORS.read_text(encoding="utf-8"))
        cls.vectors = {v["name"]: v for v in cls.document["vectors"]}

    def test_generator_is_byte_deterministic(self):
        subprocess.run(
            [sys.executable, str(GENERATOR), "--check"], cwd=ROOT, check=True
        )

    def test_header_count_hash_and_unique_names(self):
        vectors = self.document["vectors"]
        self.assertEqual(self.document["count"], len(vectors))
        self.assertEqual(len(self.vectors), len(vectors))
        self.assertEqual(
            self.document["hash"],
            hashlib.sha256(channel_oracle.canonical_bytes(vectors)).hexdigest(),
        )

    def test_all_vectors_execute(self):
        for name, vector in self.vectors.items():
            with self.subTest(vector=name):
                self.assertEqual(
                    (vector["expected"], vector["failedChecks"]),
                    WaitingMember(vector).check(vector),
                )
                self.assertEqual(vector["expected"] == "pass", not vector["failedChecks"])

    def test_every_check_has_a_refusal(self):
        reply_checks, receipt_checks = set(), set()
        for vector in self.vectors.values():
            target = reply_checks if "reply" in vector else receipt_checks
            target.update(vector["failedChecks"])
        self.assertEqual({"envelope", "sender", "repliesTo", "deadline", "firstRead"},
                         reply_checks)
        self.assertEqual(
            {"shape", "channelId", "sequence", "messageHash", "receiver",
             "signer", "algorithm", "binding", "key", "signature", "deadline"},
            receipt_checks,
        )

    def test_duration_required_before_opening(self):
        for name, field in (("receipt-rfq-9s", "timeoutSec"),
                            ("receipt-agreed-9s", "agreedDurationSec")):
            vector = copy.deepcopy(self.vectors[name])
            del vector["timing"][field]
            with self.assertRaisesRegex(ValueError, "no acknowledgement duration"):
                WaitingMember(vector)
            vector["timing"][field] = 8
            self.assertEqual(("fail", ["deadline"]), WaitingMember(vector).check(vector))

    def test_acknowledgement_stops_only_its_timer(self):
        vector = self.vectors["receipt-rfq-10s"]
        waiting = WaitingMember(vector)
        self.assertEqual(("pass", []), waiting.check(vector))
        self.assertFalse(waiting.timer.expired(13))
        self.assertFalse(waiting.is_answered_by(vector["receipt"]))
        late = self.vectors["receipt-after-timeout"]
        waiting = WaitingMember(late)
        self.assertTrue(waiting.timer.timed_out)
        self.assertEqual(("fail", ["deadline"]), waiting.check(late))
        self.assertTrue(waiting.timer.timed_out)
        self.assertFalse(waiting.timer.acknowledged)

    def test_wrong_deadlines_disagree(self):
        construction, resend, late = set(), set(), set()
        for name, vector in self.vectors.items():
            timing = vector.get("timing")
            if not timing or "restart" in timing:
                continue
            with self.subTest(vector=name):
                expected = vector["expected"]
                self.assertEqual(expected, WaitingMember(vector).check(vector)[0])
                for start, errors in ((timing["constructed"], construction),
                                      (timing["submissions"][-1], resend)):
                    wrong = dict(vector, timing=dict(timing, submissions=[start]))
                    if WaitingMember(wrong).check(wrong)[0] != expected:
                        errors.add(name)
                if "receipt" in vector:
                    # Ignore time but still enforce every receipt check.
                    if WaitingMember(vector).check_receipt(vector["receipt"])[0] != expected:
                        late.add(name)
        self.assertEqual({"receipt-rfq-9s", "receipt-rfq-10s", "receipt-agreed-9s",
                          "receipt-agreed-10s", "reply-at-deadline"}, construction)
        self.assertEqual({"reply-after-resend"}, resend)
        self.assertEqual({"receipt-rfq-11s", "receipt-agreed-11s",
                          "receipt-after-timeout"}, late)

    def test_comparison_negatives_carry_a_genuine_signature(self):
        """A failed comparison is the only defect: the claimed signer did sign."""

        comparisons = {"channelId", "sequence", "messageHash", "receiver", "signer"}
        checked = 0
        for name, vector in self.vectors.items():
            if "receipt" not in vector or not comparisons & set(vector["failedChecks"]):
                continue
            with self.subTest(vector=name):
                receipt = vector["receipt"]
                scheme, identifier = claim_identity(receipt["signature"]["signer"])
                self.assertEqual("key", scheme)
                key = channel_oracle.Ed25519PublicKey.from_public_bytes(
                    bytes.fromhex(identifier)
                )
                self.assertTrue(channel_oracle.verify_ed25519(
                    key, receipt_signature_bytes(receipt), receipt_payload(receipt)
                ))
                checked += 1
        self.assertEqual(9, checked)

    def test_closed_shape_negatives_carry_a_genuine_signature(self):
        """Unknown member, missing member and version fail on shape alone."""

        for name in ("receipt-unknown-member", "receipt-missing-member",
                     "receipt-unknown-version", "receipt-uppercase-hash",
                     "receipt-non-canonical-receiver"):
            with self.subTest(vector=name):
                receipt = self.vectors[name]["receipt"]
                key = channel_oracle.Ed25519PublicKey.from_public_bytes(
                    channel_oracle.BOB_PUBLIC
                )
                raw = channel_oracle.decode_b64url(receipt["signature"]["value"])
                self.assertTrue(
                    channel_oracle.verify_ed25519(key, raw, receipt_payload(receipt))
                )

    def test_reused_signature_is_genuine_on_its_own_message(self):
        reused = self.vectors["message-signature-reused-as-receipt"]
        reply = self.vectors["reply-acknowledges"]
        self.assertEqual(reused["receipt"]["signature"], reply["reply"]["signature"])
        self.assertEqual("pass", WaitingMember(reply).read(reply["reply"]))

    def test_receipt_is_no_answer_and_uses_no_sequence_number(self):
        answers = {
            name: vector["answersMessage"]
            for name, vector in self.vectors.items() if "answersMessage" in vector
        }
        self.assertEqual({
            "reply-acknowledges": True,
            "reply-without-replies-to": True,
            "receipt-acknowledges": False,
        }, answers)
        for name, expected in answers.items():
            with self.subTest(vector=name):
                vector = self.vectors[name]
                item = vector.get("reply", vector.get("receipt"))
                self.assertEqual(expected, WaitingMember(vector).is_answered_by(item))
        vector = self.vectors["receipt-acknowledges"]
        waiting = WaitingMember(vector)
        self.assertEqual(("pass", []), waiting.check(vector))
        self.assertEqual("error", waiting.read(vector["receipt"]))
        self.assertEqual(vector["sentMessage"]["sequence"], waiting.state.last_sequence)
        # The next message of the other member still takes the next number.
        reply = self.vectors["reply-acknowledges"]["reply"]
        self.assertEqual(vector["sentMessage"]["sequence"] + 1, reply["sequence"])
        self.assertEqual("pass", waiting.read(reply))

    def test_unavailable_binding_keeps_the_order_of_results(self):
        """Item 4: malformed, then proven contradiction, then unavailable."""

        still_failing = {
            "receipt-for-later-message-not-earlier", "receipt-other-channel",
            "receipt-channel-id-only", "receipt-other-sequence",
            "receipt-other-message-same-sequence", "receipt-by-waiting-member",
            "receipt-signer-not-receiver", "receipt-receiver-not-signer",
        }
        elsewhere = WaitingMember(self.vectors["receipt-binding-unavailable"]).authority
        for authority in (None, elsewhere):
            failing = set()
            for name, vector in self.vectors.items():
                if "receipt" not in vector:
                    continue
                with self.subTest(vector=name, authority=authority):
                    waiting = WaitingMember(vector)
                    waiting.opening = authority
                    result = waiting.check(vector)
                    if vector["expected"] == "error":
                        self.assertEqual(("error", ["shape"]), result)
                    elif result[0] == "fail":
                        failing.add(name)
                    else:
                        self.assertEqual(("indeterminate", ["binding"]), result)
            self.assertEqual(still_failing, failing)
            waiting = WaitingMember(self.vectors["reply-acknowledges"])
            waiting.authority = authority
            self.assertEqual(
                ("indeterminate", ["envelope"]),
                waiting.check(self.vectors["reply-acknowledges"]),
            )

    def test_algorithm_mismatch_fails_without_key_bytes(self):
        vector = self.vectors["receipt-key-unavailable"]
        receipt = copy.deepcopy(vector["receipt"])
        receipt["signature"]["algorithm"] = "sr1-aggregate"
        self.assertEqual(
            ("fail", ["algorithm"]), WaitingMember(vector).check_receipt(receipt)
        )

    def test_receipt_key_is_fixed_at_opening(self):
        for name, opening, refreshed in (
            ("receipt-opening-key", ("pass", []), ("fail", ["signature"])),
            ("receipt-replacement-key", ("fail", ["signature"]), ("pass", [])),
        ):
            with self.subTest(vector=name):
                vector = self.vectors[name]
                waiting = WaitingMember(vector)
                self.assertEqual(ROTATING_REF, waiting.other_claim)
                self.assertEqual(opening, waiting.check(vector))
                # Wrong reader: refresh the receipt binding after the offer.
                waiting.opening = waiting.authority
                self.assertEqual(refreshed, waiting.check(vector))

    def test_only_a_receipt_states_the_content(self):
        """Item 6: two messages with sequence 1, one reply and one receipt."""

        offer = self.vectors["receipt-acknowledges"]
        bid = self.vectors["reply-without-pattern-effect-acknowledges"]
        self.assertEqual(offer["sentMessage"]["sequence"], bid["sentMessage"]["sequence"])
        self.assertNotEqual(offer["sentMessage"], bid["sentMessage"])
        reply = self.vectors["reply-acknowledges"]["reply"]
        for vector in (offer, bid):
            self.assertEqual(("pass", []), WaitingMember(vector).check_reply(reply))
        waiting = WaitingMember(bid)
        self.assertEqual(
            ("fail", ["messageHash"]), waiting.check_receipt(offer["receipt"])
        )
        self.assertTrue(waiting.shows_contradictory_view(offer["receipt"]))
        receipt = self.vectors["receipt-agreed-10s"]["receipt"]
        self.assertEqual(("pass", []), waiting.check_receipt(receipt))

    def test_contradictory_view_needs_a_valid_signature(self):
        shown = {
            name for name, vector in self.vectors.items()
            if "receipt" in vector
            and WaitingMember(vector).shows_contradictory_view(vector["receipt"])
        }
        self.assertEqual(
            {name for name, v in self.vectors.items() if v.get("contradictoryView")},
            shown,
        )
        self.assertEqual({"receipt-other-message-same-sequence"}, shown)
        vector = self.vectors["receipt-other-message-same-sequence"]
        forged = copy.deepcopy(vector["receipt"])
        forged["signature"] = self.vectors["receipt-acknowledges"]["receipt"]["signature"]
        waiting = WaitingMember(vector)
        self.assertEqual(("fail", ["messageHash"]), waiting.check_receipt(forged))
        self.assertFalse(waiting.shows_contradictory_view(forged))

    def test_reply_counts_on_its_first_read_only(self):
        accepted = self.vectors["reply-acknowledges"]
        delayed = self.vectors["reply-delayed"]
        self.assertEqual(accepted["reply"], delayed["reply"])
        self.assertEqual(accepted["sentMessage"], delayed["sentMessage"])
        self.assertNotIn("refs", delayed["alreadyRead"][0])

    def test_indeterminate_reply_then_receipt(self):
        vector = self.vectors["reply-read-again"]
        waiting = WaitingMember(vector)
        self.assertEqual((vector["firstRead"]["expected"], ["envelope"]), waiting.first_result)
        self.assertEqual(vector["sentMessage"]["sequence"], waiting.state.last_sequence)
        self.assertEqual(("fail", ["firstRead"]), waiting.check(copy.deepcopy(vector)))
        self.assertEqual(vector["expectedEnvelope"], waiting.reply_result)
        self.assertEqual(vector["reply"]["sequence"], waiting.state.last_sequence)
        self.assertFalse(waiting.timer.acknowledged)
        follow_up = vector["followUp"]
        self.assertEqual((follow_up["expected"], []), waiting.check(follow_up))
        self.assertTrue(waiting.timer.acknowledged)

    def test_own_message_leaves_the_sequence_free_for_the_reply(self):
        vector = self.vectors["own-message-as-reply"]
        reply = self.vectors["reply-acknowledges"]["reply"]
        self.assertEqual(vector["reply"]["sequence"], reply["sequence"])
        waiting = WaitingMember(vector)
        self.assertEqual(("fail", ["sender"]), waiting.check(vector))
        self.assertEqual(vector["sentMessage"]["sequence"], waiting.state.last_sequence)
        self.assertEqual(("pass", []), waiting.check_reply(reply))

    def test_receipt_for_abort_does_not_reopen_the_channel(self):
        vector = self.vectors["receipt-for-abort"]
        waiting = WaitingMember(vector)
        self.assertEqual("abort", waiting.state.terminal_status)
        self.assertEqual(("pass", []), waiting.check(vector))
        self.assertEqual("abort", waiting.state.terminal_status)
        reply = self.vectors["reply-acknowledges"]["reply"]
        self.assertEqual(("fail", ["envelope"]), waiting.check_reply(reply))

    def test_malformed_receipt_containers_return_controlled_errors(self):
        vector = self.vectors["receipt-acknowledges"]
        waiting = WaitingMember(vector)
        bad = {
            "channelReceiptVersion": [1, None, ["1"]],
            "channelId": ["", None, 1],
            "sequence": [0, True, 1.5, "1", 2 ** 53],
            "messageHash": [None, "ab", ["ab" * 32]],
            "receiver": [None, "", "cci:" + "ab" * 32],
            "signature": [None, "ab", {}, []],
        }
        for member, values in bad.items():
            for value in values:
                with self.subTest(member=member, value=value):
                    receipt = copy.deepcopy(vector["receipt"])
                    receipt[member] = value
                    self.assertEqual(("error", ["shape"]), waiting.check_receipt(receipt))
        for member, values in {
            "signatureVersion": ["2", 1], "algorithm": ["rsa", ["ed25519"]],
            "signer": [None, "key:ab"], "value": [None, ""],
        }.items():
            for value in values:
                with self.subTest(signature_member=member, value=value):
                    receipt = copy.deepcopy(vector["receipt"])
                    receipt["signature"][member] = value
                    self.assertEqual(("error", ["shape"]), waiting.check_receipt(receipt))

    def test_wrong_implementation_is_exposed(self):
        """'Every later item acknowledges everything before it' accepts these."""

        diverging = {
            name for name, vector in self.vectors.items()
            if later_item_acknowledges_everything(vector) != vector["expected"]
        }
        self.assertEqual({
            "reply-without-replies-to",
            "reply-names-another-message",
            "receipt-for-later-message-not-earlier",
            "receipt-other-sequence",
        }, diverging)

    def test_spec_defines_the_receipt_once(self):
        dacs3 = DACS3.read_text(encoding="utf-8")
        section = dacs3.split("#### 8.3.4 ", 1)[1].split("\n### 8.4 ", 1)[0]
        declared = section.split("type ChannelReceipt = {", 1)[1].split("}", 1)[0]
        self.assertEqual(
            RECEIPT_MEMBERS, set(re.findall(r"^  (\w+)\??:", declared, re.MULTILINE))
        )
        self.assertEqual(1, dacs3.count('"dacs-channel-receipt:v1:"'))
        self.assertEqual(1, dacs3.count("type ChannelReceipt = {"))
        core = CORE.read_text(encoding="utf-8")
        self.assertIn(
            '| DACS-3 channel receipt | "dacs-channel-receipt:v1:" | §8.3.4 |', core
        )


if __name__ == "__main__":
    unittest.main()
