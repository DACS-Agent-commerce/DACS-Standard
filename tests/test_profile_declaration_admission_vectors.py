"""CORE §11.1.2 profile declaration (CPA-1..CPA-10): vectors, witnesses, consumers."""
import base64
import copy
import hashlib
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

import dacs5_reference as R
import test_ap2_handler_safety_vectors as ap2
import test_channel_message_vectors as channel
import test_job_id_grammar_vectors as job_ids
import test_revocation_state_completeness_vectors as rsc
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import profile_declaration_reference as P  # noqa: E402
import validate_implementation_manifests  # noqa: E402

GENERATOR = ROOT / "scripts" / "generate_profile_declaration_vectors.py"
CORPUS = (ROOT / "conformance" / "vectors" / "security"
          / "profile-declaration-admission-v0.3.json")
DATA = json.loads(CORPUS.read_text(encoding="utf-8"))
VECTORS = {vector["name"]: vector for vector in DATA["vectors"]}


def observed(outcome):
    seen = {"verdict": outcome.verdict}
    if outcome.rule is not None:
        seen.update(rule=outcome.rule, check=outcome.check)
    if outcome.declaration is not None:
        seen["declaration"] = outcome.declaration
    return seen


def last_outcome(name, party_class=P.Party):
    return P.run(DATA["fixture"], VECTORS[name], party_class)[-1]


def without(*checks):
    """A wrong implementation that leaves out the named checks."""
    class Witness(P.Party):
        def _require(self, rule, check, holds):
            if check not in checks:
                super()._require(rule, check, holds)
    return Witness


class AnyNonce(P.Party):
    """Accepts a nonce that it did not issue."""
    def _challenge(self, nonce, job_id, participant):
        known = super()._challenge(nonce, job_id, participant)
        return known or next(iter(self.challenges.values()), None)


class LenientParser(P.Party):
    """Keeps the last repeated member and ignores data after the first value."""
    def _parse(self, raw):
        return json.JSONDecoder().raw_decode(raw.decode("utf-8"))[0]


class LenientSignatureValue(P.Party):
    def _decode(self, value):
        return base64.urlsafe_b64decode(value.rstrip("=") + "=" * (-len(value.rstrip("=")) % 4))


class ReadsAnyValue(P.Party):
    """Treats a JSON value that is no object as an empty one."""
    def _parse(self, raw):
        value = super()._parse(raw)
        return value if isinstance(value, dict) else {}


class CaseFoldedNonce(P.Party):
    def _challenge(self, nonce, job_id, participant):
        return super()._challenge(nonce.lower(), job_id, participant)


class AnyKnownKey(P.Party):
    """Uses whatever key it can find for a claim, without a control proof."""
    def _control_key(self, claim):
        return super()._control_key(claim) or self.linkages[P.cf3(claim)]["key"]


class KeyClaimWithoutParameters(P.Party):
    """Reads the key from the whole reference, so a parameter hides it."""
    def _control_key(self, claim):
        return None if "?" in claim else super()._control_key(claim)


class AnyImplementedPin(P.Party):
    """Negotiates: accepts each profile that it implements."""
    def _pin_for(self, document):
        stated = {"release": document["release"], "moduleVersions": document["moduleVersions"]}
        return stated if stated in self.configuration["alsoImplements"] else self._pin()


class TagObjectAsRelease(P.Party):
    def _pin(self):
        return {**super()._pin(), "release": self.configuration["release"]["tagObject"]}


class ConsumesOnSuccessOnly(P.Party):
    def _consume(self, challenge):
        """Nothing: the witness marks the nonce after the last check only."""

    def receive(self, job_id, participant, raw, now):
        outcome = super().receive(job_id, participant, raw, now)
        for challenge in self.challenges.values():
            challenge["consumed"] = True
        return outcome


class EchoesTheOfferedPin(P.Party):
    def _answer_pin(self, challenge):
        return challenge.get("offeredPin") or self._pin()


class AnyRecordOfTheSession(P.Party):
    def _records_for(self, job_id, claim):
        return [record for record in self.records if record["jobId"] == job_id][:1]


class AnyRecordOfTheParticipant(P.Party):
    def _records_for(self, job_id, claim):
        return [record for record in self.records
                if P.cf3(record["participant"]) == P.cf3(claim)]


class IssuedChallengeIsEnough(P.Party):
    """Treats a challenge or an unchecked declaration as admission."""
    def _records_for(self, job_id, claim):
        return super()._records_for(job_id, claim) or [self._pin()]


class IssuedChallengeIsAlwaysEnough(IssuedChallengeIsEnough):
    """The same, and it does not look at the refusal either."""
    def _is_refused(self, job_id, *participants):
        return False


class RefusesOnlyThatClaim(P.Party):
    """Ties the refusal to the claim that stated the other pin, not to the session."""
    def _refuse(self, job_id, participant):
        self.refused.add((job_id, P.cf3(participant)))

    def _is_refused(self, job_id, *participants):
        return any((job_id, P.cf3(claim)) in self.refused for claim in participants)


class ForgetsTheRefusalAtExpiry(P.Party):
    def issue(self, job_id, participant, nonce, now, *rest):
        if all(now > challenge["expiresAt"] for challenge in self.challenges.values()):
            self.refused.clear()
        return super().issue(job_id, participant, nonce, now, *rest)


class RefusesEverySession(P.Party):
    """Refuses the participant for good instead of the one jobId."""
    def _is_refused(self, job_id, *participants):
        return bool(self.refused)


class ComparesThePinFirst(P.Party):
    """Looks at the stated pin before any other check, so anyone can refuse a session."""
    def receive(self, job_id, participant, raw, now):
        document = json.loads(raw)
        if document["release"] != self._pin()["release"]:
            self._refuse(job_id, participant)
        return super().receive(job_id, participant, raw, now)


class AnyDottedDigits(P.Party):
    """Reads a misspelled version as another version, so it ends the session."""
    def _is_version(self, value):
        return bool(re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", value))


class OneChallengeForEachSpelling(P.Party):
    """Counts a claim with another parameter as another participant."""
    def _open_challenges(self, job_id, participant, now):
        return [challenge for challenge in super()._open_challenges(job_id, participant, now)
                if challenge["participant"] == P.cf2(participant)]


class ExpiredStaysOpen(P.Party):
    def _open_challenges(self, job_id, participant, now):
        return super()._open_challenges(job_id, participant, 0)


class ConsumesOnUnparsedBytes(P.Party):
    def _parse(self, raw):
        try:
            return super()._parse(raw)
        except P.Refusal:
            for challenge in self.challenges.values():
                self._consume(challenge)
            raise


class NeedsAJobIdFirst(P.Party):
    """Answers only for a jobId that it knew before the challenge."""
    def answer(self, challenge, job_id, verifier):
        self._require("CPA-3", "intended-session", job_id is not None)
        return super().answer(challenge, job_id, verifier)


class NeedsANewJobId(P.Party):
    """Refuses every jobId that it knows, not only on first contact."""
    def answer(self, challenge, job_id, verifier):
        return super().answer(challenge, None, verifier)


class OwnClaimByIdentity(P.Party):
    """Compares the own claim in CF-3 form, so it signs a parameter that it never presented."""
    def _is_own_claim(self, claim):
        return P.cf3(claim) == P.cf3(self.claim)


class BelievesWhomTheChallengeNames(P.Party):
    """Takes the challenge's word for it that its issuer acts for the intended party."""
    def answer(self, challenge, job_id, verifier):
        represents = challenge.get("onBehalfOf") == verifier
        return super().answer(challenge, job_id,
                              challenge["verifier"] if represents else verifier)


class DeclaresToTheRepresentedParty(P.Party):
    """Names the party behind the orchestrator as `verifier`, not the orchestrator."""
    def answer(self, challenge, job_id, verifier):
        outcome = super().answer(challenge, job_id, verifier)
        outcome.declaration["verifier"] = challenge["onBehalfOf"]
        return outcome


class FixesTheParticipantsAtTheStart(P.Party):
    """Keeps the participants that it expected at the first challenge of a session."""
    def issue(self, job_id, participant, nonce, now, expires_at, expected, *rest):
        self.at_the_start = getattr(self, "at_the_start", {})
        first = self.at_the_start.setdefault(job_id, expected)
        return super().issue(job_id, participant, nonce, now, expires_at, first, *rest)


class DropsItsRecordsAtAPinChange(P.Party):
    """Removes a record for good instead of comparing its pin at each action."""
    def configure(self, release, module_versions):
        self.records.clear()
        return super().configure(release, module_versions)


class FallsBackToTheArchive(P.Party):
    def next_path(self, job_id, participant):
        path = super().next_path(job_id, participant)
        return "archival" if path == "none" else path


# One witness per rejected vector. The witness is wrong only in the point that
# the vector is for, and accepts what the rule refuses. A witness that leaves out
# two checks belongs to a record that both of them refuse.
WITNESSES = {
    "challenge-to-itself": without("different-parties"),
    "nonce-issued-twice": without("nonce-new"),
    "nonce-below-128-bits": without("nonce-form"),
    "challenge-that-has-already-expired": without("expiry-not-past"),
    "challenge-with-a-lowercase-jobid": without("jobid-grammar"),
    "answer-to-a-challenge-for-another-participant": without("own-claim"),
    "answer-to-a-challenge-with-another-parameter": OwnClaimByIdentity,
    "answer-to-itself": without("different-parties"),
    "answer-on-first-contact-with-a-known-jobid": without("jobid-new"),
    "answer-in-a-refused-session": without("jobid-not-refused"),
    "answer-to-a-challenge-for-another-session": without("intended-session"),
    "answer-to-a-challenge-of-another-verifier": without("intended-verifier"),
    "orchestrator-challenge-when-the-context-names-only-the-buyer": (
        BelievesWhomTheChallengeNames),
    "answer-to-a-malformed-jobid": without("jobid-grammar"),
    "answer-to-a-short-nonce": without("nonce-form"),
    "answer-to-a-verifier-in-another-spelling": without("claim-form"),
    "challenge-asked-for-by-a-stranger": without("expected-participant"),
    "second-open-challenge": without("no-open-challenge"),
    "second-open-challenge-under-another-parameter": OneChallengeForEachSpelling,
    "challenge-when-a-record-exists": without("no-record"),
    "nonce-never-issued": AnyNonce,
    "nonce-in-uppercase": CaseFoldedNonce,
    "second-attempt-after-a-failed-one": ConsumesOnSuccessOnly,
    "nonce-issued-for-a-bundle-presentation": without("nonce-purpose"),
    "declaration-nonce-used-for-a-bundle-presentation": without("nonce-purpose"),
    "declaration-of-another-session": without("nonce-session"),
    "declaration-of-another-participant": without("nonce-participant"),
    "one-millisecond-late": without("not-late"),
    "unknown-member": without("closed-members"),
    "unknown-signature-member": without("closed-members"),
    "module-stated-twice": LenientParser,
    "data-after-the-record": LenientParser,
    "other-version-literal": without("spelling"),
    "jobid-of-another-session": without("bound-jobId"),
    "declared-to-another-verifier": without("bound-verifier"),
    "nonce-passed-to-another-participant": without("bound-participant"),
    "own-declaration-sent-back": without("bound-participant", "bound-verifier"),
    "participant-in-another-spelling": without("bound-participant"),
    "signer-names-another-claim": without("signer-is-participant"),
    "signed-with-another-key": without("signature"),
    "changed-after-signing": without("signature"),
    "signed-under-another-domain": without("signature"),
    "padded-signature-value": LenientSignatureValue,
    "lei-claim-has-no-control-key": AnyKnownKey,
    "did-claim-has-no-control-key": AnyKnownKey,
    "did-demos-agent-claim-has-no-control-key": AnyKnownKey,
    "domain-claim-has-no-control-key": AnyKnownKey,
    "key-claim-with-a-longer-key": without("signature"),
    "cci-xm-linkage-not-finalized": without("linkage-finalized"),
    "cci-xm-linkage-revoked": without("linkage-not-revoked"),
    "cci-xm-linkage-from-an-index-alone": without("linkage-authoritative"),
    "cci-xm-linkage-not-readable": without("linkage-readable", "linkage-authoritative"),
    "cci-xm-claim-without-a-linkage": without("control-key", "signature"),
    "cci-xm-claim-linked-to-another-key": without("signature"),
    "other-release-commit": without("release-equal"),
    "other-module-version": without("modules-equal"),
    "annotated-tag-object": TagObjectAsRelease,
    "older-pin-that-the-verifier-also-implements": AnyImplementedPin,
    "right-pin-under-the-same-challenge": without("nonce-unconsumed", "session-not-refused"),
    "new-challenge-after-another-pin": without("session-not-refused"),
    "other-claim-after-another-pin": RefusesOnlyThatClaim,
    "open-challenge-of-another-participant-after-another-pin": RefusesOnlyThatClaim,
    "record-of-another-participant-after-another-pin": RefusesOnlyThatClaim,
    "later-participant-with-another-pin": RefusesOnlyThatClaim,
    "refused-session-with-no-other-participant-named": without("session-not-refused"),
    "earlier-orchestrator-record-after-another-pin": without("session-not-refused"),
    "later-orchestrator-record-after-another-pin": without("session-not-refused"),
    "record-of-an-orchestrator-that-refused-the-session": RefusesOnlyThatClaim,
    "refusal-outlives-the-challenge": ForgetsTheRefusalAtExpiry,
    "refusal-selects-no-other-path": IssuedChallengeIsAlwaysEnough,
    "declaration-is-not-context": IssuedChallengeIsEnough,
    "other-claim-of-the-same-key": AnyRecordOfTheSession,
    "did-demos-agent-claim-of-the-same-key": AnyRecordOfTheSession,
    "party-that-passed-the-declaration-on": AnyRecordOfTheSession,
    "reverse-direction-without-a-record": IssuedChallengeIsEnough,
    "one-of-two-others-without-a-record": AnyRecordOfTheSession,
    "record-of-another-session": AnyRecordOfTheParticipant,
    "two-records-for-one-participant": without("record-unique"),
    "own-pin-changed-after-admission": without("record-pin-current"),
    "orchestrator-record-for-another-pin": without("record-pin-current"),
}

# A later check refuses these records as well, for example because they also
# differ from the verifier's pin. The first check is still the named one.
REFUSED_AGAIN_LATER = {
    "not-an-object": (ReadsAnyValue, "nonce-issued"),
    "declaration-used-twice": (without("nonce-unconsumed"), "record-new"),
    "jobid-in-lowercase": (without("spelling"), "bound-jobId"),
    "unknown-signature-algorithm": (without("spelling"), "signature-algorithm"),
    "nonce-missing": (AnyNonce, "closed-members"),
    "padded-signature-value-for-an-unreadable-linkage": (
        LenientSignatureValue, "linkage-readable"),
    "one-byte-signature-value-for-an-unreadable-linkage": (
        without("signature-length"), "linkage-readable"),
    "unsupported-signature-algorithm-for-an-unreadable-linkage": (
        without("signature-algorithm"), "linkage-readable"),
    "module-missing": (without("closed-members"), "modules-equal"),
    "module-added": (without("closed-members"), "modules-equal"),
    "release-is-a-tag-name": (without("spelling"), "release-equal"),
    "release-is-abbreviated": (without("spelling"), "release-equal"),
    "release-is-uppercase": (without("spelling"), "release-equal"),
    "module-version-with-a-prefix": (without("spelling"), "modules-equal"),
    "module-version-as-a-number": (without("spelling"), "modules-equal"),
}

# Accepting vectors and next-path steps that a too strict or too free
# implementation gets wrong at some step.
STEP_WITNESSES = {
    "received-at-the-expiry-instant": type("StrictExpiry", (P.Party,), {
        "receive": lambda self, job_id, participant, raw, now:
            P.Party.receive(self, job_id, participant, raw, now + 1)}),
    "answer-states-the-own-pin": EchoesTheOfferedPin,
    "answer-on-first-contact": NeedsAJobIdFirst,
    "second-answer-in-the-same-session": NeedsANewJobId,
    "orchestrator-challenge-under-its-own-claim": DeclaresToTheRepresentedParty,
    "later-participant-added-by-the-own-context": FixesTheParticipantsAtTheStart,
    "refusal-selects-no-other-path": FallsBackToTheArchive,
    "key-claim-with-parameters": KeyClaimWithoutParameters,
    "new-challenge-after-an-unanswered-one": ExpiredStaysOpen,
    "unparsed-bytes-leave-the-challenge-open": ConsumesOnUnparsedBytes,
    "unauthenticated-other-pin-does-not-refuse-the-session": ComparesThePinFirst,
    "module-version-with-a-leading-zero": AnyDottedDigits,
    "module-version-with-three-parts": AnyDottedDigits,
    "late-other-pin-does-not-refuse-the-session": ComparesThePinFirst,
    "new-session-after-a-refused-one": RefusesEverySession,
    "unreadable-linkage-allows-a-new-challenge": without(
        "linkage-readable", "linkage-authoritative"),
    "declaration-adds-no-second-record": without("record-new"),
    "own-pin-changed-and-changed-back": DropsItsRecordsAtAPinChange,
}


class Corpus(unittest.TestCase):
    def test_generated_file_is_current(self):
        done = subprocess.run([sys.executable, str(GENERATOR), "--check"],
                              capture_output=True, text=True, check=False)
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)

    def test_every_step_has_the_written_outcome(self):
        for name, vector in VECTORS.items():
            with self.subTest(name):
                outcomes = P.run(DATA["fixture"], vector)
                self.assertEqual([step["want"] for step in vector["steps"]],
                                 [observed(outcome) for outcome in outcomes])
                self.assertEqual(vector["expected"], outcomes[-1].verdict)

    def test_each_rejection_catches_its_own_witness(self):
        rejected = {name for name, vector in VECTORS.items() if vector["expected"] == "reject"}
        self.assertEqual(rejected, set(WITNESSES) | set(REFUSED_AGAIN_LATER))
        self.assertFalse(set(WITNESSES) & set(REFUSED_AGAIN_LATER))
        for name, witness in WITNESSES.items():
            with self.subTest(name):
                self.assertEqual("accept", last_outcome(name, witness).verdict)
        for name, (witness, later) in REFUSED_AGAIN_LATER.items():
            with self.subTest(name):
                self.assertEqual(later, last_outcome(name, witness).check)

    def test_accepting_and_path_steps_catch_their_witness(self):
        for name, witness in STEP_WITNESSES.items():
            with self.subTest(name):
                vector = VECTORS[name]
                outcomes = P.run(DATA["fixture"], vector, witness)
                self.assertNotEqual([step["want"] for step in vector["steps"]],
                                    [observed(outcome) for outcome in outcomes])

    def test_an_orchestrator_is_answered_the_same_way_on_first_contact(self):
        """CPA-3: the own context names the orchestrator; the jobId may still be unknown."""
        for name in ("orchestrator-challenge-under-its-own-claim",
                     "orchestrator-challenge-when-the-context-names-only-the-buyer"):
            with self.subTest(name):
                steps = [{**step, "jobId": None} if step["op"] == "answer" else step
                         for step in VECTORS[name]["steps"]]
                self.assertNotEqual(VECTORS[name]["steps"], steps)
                self.assertEqual([step["want"] for step in steps],
                                 [observed(outcome) for outcome
                                  in P.run(DATA["fixture"], {"steps": steps})])

    def test_every_rule_that_refuses_has_a_vector(self):
        rules = {step["want"]["rule"] for vector in VECTORS.values()
                 for step in vector["steps"] if "rule" in step["want"]}
        self.assertEqual({"JID-3", "SN-2", "CPA-2", "CPA-3", "CPA-4", "CPA-5", "CPA-6",
                          "CPA-7", "CPA-8", "CPA-9", "CPA-10"}, rules)


class Ledger(unittest.TestCase):
    def test_a_refused_declaration_consumes_only_an_open_challenge(self):
        consumed = {
            "second-attempt-after-a-failed-one": 1,
            "one-millisecond-late": 1,
            "unknown-member": 1,
            "other-release-commit": 1,
            "nonce-never-issued": 0,
            "nonce-in-uppercase": 0,
            "not-an-object": 0,
            "module-stated-twice": 0,
            "nonce-issued-for-a-bundle-presentation": 0,
            "declaration-of-another-session": 0,
        }
        for name, count in consumed.items():
            with self.subTest(name):
                party = P.Party(DATA["fixture"]["parties"]["buyer"], DATA["fixture"]["linkages"])
                for step in VECTORS[name]["steps"]:
                    P.apply_step(party, step)
                self.assertEqual(count, sum(challenge["consumed"]
                                            for challenge in party.challenges.values()))
                self.assertEqual([], party.records)

    def buyer_after(self, name, linkages=None):
        party = P.Party(DATA["fixture"]["parties"]["buyer"],
                        DATA["fixture"]["linkages"] if linkages is None else linkages)
        for step in VECTORS[name]["steps"]:
            if step["at"] == "buyer":
                P.apply_step(party, step)
        return party

    def test_authenticated_bytes_are_kept_as_evidence_only(self):
        """CPA-6: also when CPA-7 or CPA-8 fails, never for an unauthenticated message."""
        for name, kept, records in (
                ("both-directions-admitted", 1, 1), ("other-release-commit", 1, 0),
                ("declaration-adds-no-second-record", 1, 1),
                ("signed-with-another-key", 0, 0), ("one-millisecond-late", 0, 0)):
            with self.subTest(name):
                party = self.buyer_after(name)
                received = [step["received"].encode("utf-8") for step in VECTORS[name]["steps"]
                            if step["at"] == "buyer" and step["op"] == "receive"]
                self.assertEqual(received[:kept], party.evidence)
                self.assertEqual(records, len(party.records))

    def linkage_reads(self, change):
        """Send a changed declaration and then the right one under one challenge.

        Returns the check that refused the first, and the reads after each of the two.
        """
        reads = []

        class Linkages(dict):
            def __getitem__(self, claim):
                reads.append(claim)
                return super().__getitem__(claim)

        issued, received, _ = VECTORS["cci-xm-claim-admitted-through-its-linkage"]["steps"]
        party = P.Party(DATA["fixture"]["parties"]["buyer"],
                        Linkages(DATA["fixture"]["linkages"]))
        P.apply_step(party, issued)
        declared = json.loads(received["received"])
        changed = {**declared, **change,
                   "signature": {**declared["signature"], **change.get("signature", {})}}
        first = P.apply_step(party, {**received, "received": json.dumps(changed)})
        after_the_first = len(reads)
        P.apply_step(party, received)
        return first.check, after_the_first, len(reads)

    def test_linkage_is_read_only_after_the_checks_that_need_no_lookup(self):
        """CPA-4..CPA-6: nonce, closed and bound record, then SIG-6, algorithm and length."""
        def zeros(length):
            return base64.urlsafe_b64encode(bytes(length)).decode("ascii").rstrip("=")

        for change, check in (
            ({"sessionNonce": "00" * 16}, "nonce-issued"),
            ({"note": "open"}, "closed-members"),
            ({"release": "main"}, "spelling"),
            ({"jobId": "01J00000000000000000000002"}, "bound-jobId"),
            ({"signature": {"signer": "key:00"}}, "signer-is-participant"),
            ({"signature": {"value": zeros(64) + "=="}}, "signature-encoding"),
            ({"signature": {"value": zeros(1)}}, "signature-length"),
            ({"signature": {"value": zeros(63)}}, "signature-length"),
            ({"signature": {"value": zeros(65)}}, "signature-length"),
            ({"signature": {"algorithm": "ecdsa-secp256k1"}}, "signature-algorithm"),
            ({"signature": {"algorithm": "sr1-aggregate"}}, "signature-algorithm"),
        ):
            with self.subTest(change=change):
                self.assertEqual((check, 0), self.linkage_reads(change)[:2])

    def test_a_challenge_allows_one_linkage_read_without_a_valid_signature(self):
        """What the checks before the read leave open: whoever knows the challenge can
        cause its one read with 64 arbitrary bytes. The attempt consumes the nonce."""
        zero_bytes = {"signature": {"value": "A" * 86}}
        self.assertEqual(("signature", 1, 1), self.linkage_reads(zero_bytes))
        self.assertEqual((None, 1, 1), self.linkage_reads({}))

    def test_record_holds_the_own_pin_and_no_received_object(self):
        party = self.buyer_after("both-directions-admitted")
        self.assertEqual([{
            "jobId": "01J00000000000000000000001",
            "participant": DATA["fixture"]["parties"]["seller"]["claim"],
            "release": DATA["fixture"]["parties"]["buyer"]["release"]["commit"],
            "moduleVersions": DATA["fixture"]["parties"]["buyer"]["moduleVersions"],
        }], party.records)


class ExistingConsumers(unittest.TestCase):
    """The consumers of rule 3 take the record, never the declaration."""

    JOB = "01J00000000000000000000001"
    NOW = 1800000000000

    def setUp(self):
        self.key = Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(b"dacs-cpa-consumer-test").digest())
        public = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        self.seller = f"key:{public}"
        configuration = {
            "claim": "key:" + "11" * 32,
            "release": {"tag": "fixture", "tagObject": "f" * 40,
                        "commit": R.AUTHORITATIVE_RELEASE_PIN},
            "moduleVersions": R.AUTHORITATIVE_MODULE_VERSIONS,
        }
        self.buyer = P.Party(configuration, {})
        nonce = "ab" * 16
        self.buyer.issue(self.JOB, self.seller, nonce, self.NOW, self.NOW, [self.seller])
        self.declaration = {
            "profileDeclarationVersion": "1", "jobId": self.JOB, "participant": self.seller,
            "verifier": self.buyer.claim, "release": R.AUTHORITATIVE_RELEASE_PIN,
            "moduleVersions": dict(R.AUTHORITATIVE_MODULE_VERSIONS), "sessionNonce": nonce,
        }
        value = base64.urlsafe_b64encode(self.key.sign(P.signed_bytes(self.declaration)))
        self.declaration["signature"] = {
            "algorithm": "ed25519", "signer": self.seller,
            "value": value.decode("ascii").rstrip("="),
        }

    def context_from_record(self):
        """The role comes from the verifier's own context, not from the declaration."""
        outcome = self.buyer.receive(self.JOB, self.seller,
                                     json.dumps(self.declaration).encode(), self.NOW)
        self.assertEqual("accept", outcome.verdict)
        record, = self.buyer.records
        return R.trusted_current_context([R.trusted_role_authority(
            record["jobId"], "seller", record["participant"],
            profile={"releasePin": record["release"],
                     "moduleVersions": record["moduleVersions"]})])

    def test_dacs5_admission_takes_the_record_and_refuses_the_declaration(self):
        self.assertTrue(R.admits_current_profile(self.JOB, "seller", self.context_from_record()))
        wrapped = R.trusted_current_context([self.declaration])
        as_profile = R.trusted_current_context([R.trusted_role_authority(
            self.JOB, "seller", self.seller, profile=self.declaration)])
        for name, context in (("bare", self.declaration), ("role map", wrapped),
                              ("profile", as_profile), ("text", json.dumps(self.declaration))):
            with self.subTest(name):
                self.assertFalse(R.admits_current_profile(self.JOB, "seller", context))

    def test_the_other_profile_evaluators_refuse_the_declaration(self):
        """Each evaluator gets its own valid context as control, then the declaration."""
        def job_id(context):
            job_ids.admit_authenticated_profile(
                {"sessionId": self.JOB, "peerIdentity": self.seller}, context)

        def handler(context):
            case = {"jobId": self.JOB, "peerIdentity": self.seller}
            if not ap2.admits_current_profile(case, context):
                raise ValueError("refused")

        def revocation(context):
            if not rsc.profile_admission_valid(
                    context, {"sellerPrimaryClaim": self.seller}, self.JOB):
                raise ValueError("refused")

        own_context = (
            (job_id, R.trusted_profile_context(self.JOB, self.seller)),
            (handler, ap2.trusted_profile_context(
                session_id=self.JOB, expected_peer_identity=self.seller)),
            (revocation, {
                "sessionId": self.JOB, "role": "seller", "participantIdentity": self.seller,
                "authenticated": True,
                "profile": {"releasePin": rsc.AUTHORITATIVE_RELEASE_PIN,
                            "moduleVersions": rsc.AUTHORITATIVE_MODULE_VERSIONS}}),
            (channel.AuthenticatedProfileAuthority, channel.trusted_profile_admission(self.JOB)),
        )
        for admit, context in own_context:
            with self.subTest(admit.__name__):
                admit(context)
                with self.assertRaises((ValueError, channel.ProfileAdmissionError)):
                    admit(self.declaration)

    def test_later_checks_still_apply_after_admission(self):
        context = self.context_from_record()
        address = R.logical_address(self.JOB, "seller", trusted_contexts=context)
        self.assertIsInstance(address, str)
        for job_id, role in ((self.JOB.lower(), "seller"), (self.JOB, "buyer")):
            with self.subTest(job_id=job_id, role=role):
                with self.assertRaises(ValueError):
                    R.logical_address(job_id, role, trusted_contexts=context)

    def test_a_declaration_is_no_conformance_evidence(self):
        """CPA-10 and rule 5: it is no manifest and no test run behind a claim."""
        manifest = json.loads((ROOT / "conformance" / "implementation-manifests"
                               / "verifier-indexer.json").read_text(encoding="utf-8"))
        self.assertEqual([], validate_implementation_manifests.validate_manifest(manifest))
        as_evidence = copy.deepcopy(manifest)
        as_evidence["testRuns"] = [{**self.declaration, "id": run["id"]}
                                   for run in manifest["testRuns"]]
        for name, data in (("manifest", self.declaration), ("evidence", as_evidence)):
            with self.subTest(name):
                self.assertTrue(validate_implementation_manifests.validate_manifest(data))


class NormativeText(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.core = (ROOT / "spec" / "CORE.md").read_text(encoding="utf-8")
        start = cls.core.index("**Profile declaration (rules CPA-1..CPA-10).**")
        end = cls.core.index("The unreleased coordinated corrective candidate is", start)
        cls.rules = cls.core[start:end]

    def test_record_type_matches_the_evaluator(self):
        body = self.rules.split("```")[1].split("declaration_hash")[0]
        members = re.findall(r"^  (\w+): ", body, re.MULTILINE)
        self.assertEqual(P.MEMBERS, set(members))
        self.assertEqual(len(members), len(set(members)))
        self.assertEqual(list(P.MODULES), re.findall(r"(core|dacs\d): string", body))
        self.assertIn(f'"{P.DOMAIN}" || declaration_hash', self.rules)

    def test_fixture_pin_is_a_test_value_that_profile_does_not_admit(self):
        """PROFILE.md alone names the pin for live operation; the vectors name none."""
        profile = (ROOT / "spec" / "PROFILE.md").read_text(encoding="utf-8")
        self.assertIn("`PROFILE.md` states which pin is admissible for live operation", self.rules)
        self.assertIn("are test values", DATA["fixture"]["pinNote"])
        for party in DATA["fixture"]["parties"].values():
            for value in party["release"].values():
                self.assertNotIn(value, profile)

    def test_evidence_is_kept_before_the_comparison(self):
        """CPA-4 stops at the first failure, so the rule stands in CPA-6, not in CPA-8."""
        kept = self.rules.index("the verifier SHOULD keep its received bytes")
        self.assertLess(self.rules.index("**(CPA-6) "), kept)
        self.assertLess(kept, self.rules.index("**(CPA-7) "))

    def test_cf2_sorts_parameters_by_key(self):
        self.assertEqual("key:ab?a=2&a-b=1", P.cf2("KEY:ab?a-b=1&a=2"))

    def test_domain_is_registered_once_with_its_section(self):
        self.assertEqual(1, self.core.count(
            f'| Corrective-profile declaration | "{P.DOMAIN}" | §11.1.2 |'))

    def test_each_rule_is_defined_once_and_only_here(self):
        for number in range(1, 11):
            with self.subTest(number):
                self.assertEqual(1, self.rules.count(f"**(CPA-{number}) "))
                for path in (ROOT / "spec").glob("*.md"):
                    if path.name != "CORE.md":
                        self.assertNotIn(f"(CPA-{number})", path.read_text(encoding="utf-8"))

    def test_rule_3_keeps_its_ban_and_the_nonce_section_covers_the_record(self):
        rule_3 = next(line for line in self.core.splitlines()
                      if line.startswith("3. Before producing, signing, resolving"))
        for sentence in (
            "The admission authority MUST come from verifier- or orchestrator-owned trusted "
            "context outside caller-controlled artifact and phase input",
            "A caller-supplied profile object or opaque reference label has no authority",
            "A `ProfileDeclaration` is such caller input too",
            "it MUST refuse the session before protocol action",
        ):
            with self.subTest(sentence[:40]):
                self.assertIn(sentence, rule_3)
        nonce_section = self.core.split("### B.8 Session nonce")[1].split("## C. Composed")[0]
        self.assertIn("the *presentation* is the `ProfileDeclaration`", nonce_section)

    def test_witness_fixture_is_not_changed_by_a_run(self):
        before = copy.deepcopy(DATA["fixture"])
        for vector in VECTORS.values():
            P.run(DATA["fixture"], vector)
        self.assertEqual(before, DATA["fixture"])


if __name__ == "__main__":
    unittest.main()
