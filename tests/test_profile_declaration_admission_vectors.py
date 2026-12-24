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


class AnyKnownKey(P.Party):
    """Uses whatever key it can find for a claim, without a control proof."""
    def _control_key(self, claim):
        return super()._control_key(claim) or self.linkages.get(P.cf3(claim))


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
        return super()._records_for(job_id, claim) or [{}]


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
    "challenge-with-a-lowercase-jobid": without("jobid-grammar"),
    "answer-to-a-challenge-for-another-participant": without("own-claim"),
    "answer-to-a-challenge-for-another-session": without("expected-session"),
    "answer-to-a-challenge-of-another-verifier": without("expected-verifier"),
    "nonce-never-issued": AnyNonce,
    "declaration-used-twice": without("nonce-unconsumed"),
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
    "cci-xm-claim-without-a-linkage": without("control-key", "signature"),
    "cci-xm-claim-linked-to-another-key": without("signature"),
    "other-release-commit": without("release-equal"),
    "other-module-version": without("modules-equal"),
    "annotated-tag-object": TagObjectAsRelease,
    "older-pin-that-the-verifier-also-implements": AnyImplementedPin,
    "right-pin-under-the-same-challenge": without("nonce-unconsumed", "session-not-refused"),
    "right-pin-under-a-second-open-challenge": without("session-not-refused"),
    "new-challenge-after-another-pin": without("session-not-refused"),
    "refusal-selects-no-other-path": IssuedChallengeIsEnough,
    "declaration-is-not-context": IssuedChallengeIsEnough,
    "other-claim-of-the-same-key": AnyRecordOfTheSession,
    "party-that-passed-the-declaration-on": AnyRecordOfTheSession,
    "reverse-direction-without-a-record": IssuedChallengeIsEnough,
    "one-of-two-others-without-a-record": AnyRecordOfTheSession,
    "record-of-another-session": AnyRecordOfTheParticipant,
    "two-records-for-one-participant": without("record-unique"),
}

# These records also differ from the verifier's pin, or lack the nonce, so a
# later check refuses them as well. The first check is still the named one.
REFUSED_AGAIN_LATER = {
    "nonce-missing": (AnyNonce, "closed-members"),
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
    "refusal-selects-no-other-path": FallsBackToTheArchive,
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

    def test_record_holds_the_own_pin_and_no_received_object(self):
        party = P.Party(DATA["fixture"]["parties"]["buyer"], DATA["fixture"]["linkages"])
        for step in VECTORS["both-directions-admitted"]["steps"]:
            if step["at"] == "buyer":
                P.apply_step(party, step)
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
        self.buyer.issue(self.JOB, self.seller, nonce, self.NOW)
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
