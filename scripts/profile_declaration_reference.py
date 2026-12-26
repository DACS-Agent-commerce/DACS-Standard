#!/usr/bin/env python3
"""Reference evaluator for the CORE §11.1.2 profile declaration (CPA-1..CPA-10).

``Party`` models one participant, or the orchestrator that acts for it: its
configured pin, its challenge ledger (§B.8 SN-1..SN-4) and its own admission
records. Every refusal names the rule and the check that refused, so a vector
can prove that it reached its own gate and none before it.

The model takes the nonce, the clock reading and the SR-1 linkage as inputs; a
deployment gets them from its random source, its trusted clock and SR-1. Only
Ed25519 is implemented. Every other algorithm refuses here, before any linkage is
read, which does not narrow the algorithms that ``ComponentSignature`` registers.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
import jcs  # noqa: E402
import raw_json_profile  # noqa: E402


DOMAIN = "dacs-profile-declaration:v1:"
PURPOSE = "profile-declaration"
MODULES = ("core", "dacs1", "dacs2", "dacs3", "dacs4", "dacs5")
MEMBERS = {
    "profileDeclarationVersion", "jobId", "participant", "verifier", "release",
    "moduleVersions", "sessionNonce", "signature",
}
SIGNATURE_MEMBERS = {"algorithm", "signer", "value"}
ALGORITHMS = {"ed25519", "ecdsa-secp256k1", "sr1-aggregate"}
SIGNATURE_LENGTHS = {"ed25519": 64}  # the algorithms implemented here, decoded length in bytes

JOB_ID = re.compile(r"[0-7][0-9A-HJKMNP-TV-Z]{25}")
COMMIT = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
NONCE = re.compile(r"[0-9a-f]{32,}")
KEY_CLAIM = re.compile(r"key:((?:[0-9a-f]{2})+)")


@dataclass(frozen=True)
class Outcome:
    """The verdict of one step, with the refusing rule and check if any."""

    verdict: str
    rule: str | None = None
    check: str | None = None
    declaration: dict | None = None


class Refusal(Exception):
    def __init__(self, rule: str, check: str):
        super().__init__(f"{rule}: {check}")
        self.rule = rule
        self.check = check


def cf2(claim: str) -> str:
    """CF-2 byte form for the claims used here: scheme, NFC, parameters sorted by key."""
    scheme, _, rest = claim.partition(":")
    identifier, mark, parameters = rest.partition("?")
    if mark:
        parameters = "&".join(sorted(parameters.split("&"),
                                     key=lambda item: item.partition("=")[0]))
    return unicodedata.normalize("NFC", f"{scheme.lower()}:{identifier}{mark}{parameters}")


def cf3(claim: str) -> str:
    """CF-3 identity: canonical scheme and identifier, without parameters."""
    return cf2(claim).partition("?")[0]


def signed_bytes(document: dict, domain: str = DOMAIN) -> bytes:
    unsigned = {name: value for name, value in document.items() if name != "signature"}
    canonical = jcs.canonicalize(unsigned).encode("utf-8")
    return (domain + hashlib.sha256(canonical).hexdigest()).encode("utf-8")


def decode_signature(value: object) -> bytes | None:
    """SIG-6: only the unpadded Base64URL spelling that re-encodes exactly."""
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        return None
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error):
        return None
    encoded = base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=")
    return decoded if encoded == value else None


class Party:
    def __init__(self, configuration: dict, linkages: dict):
        self.claim = cf2(configuration["claim"])
        self.configuration = configuration
        self.linkages = linkages
        self.challenges: dict[str, dict] = {}
        self.records: list[dict] = []
        self.evidence: list[bytes] = []
        self.refused: set = set()
        self.history: set[str] = set()  # JID-2: every jobId that this party knows

    # -- hooks that a wrong-implementation witness replaces -----------------

    def _require(self, rule: str, check: str, holds: bool) -> None:
        if not holds:
            raise Refusal(rule, check)

    def _parse(self, raw: bytes) -> object:
        try:
            return raw_json_profile.loads(raw)
        except raw_json_profile.RawJsonProfileError:
            raise Refusal("CPA-4", "raw-json") from None

    def _challenge(self, nonce: object, job_id: str, participant: str) -> dict | None:
        return self.challenges.get(nonce) if isinstance(nonce, str) else None

    def _consume(self, challenge: dict) -> None:
        challenge["consumed"] = True

    def _pin(self) -> dict:
        """CPA-7: the own configured pin, with a release tag resolved to its commit."""
        return {
            "release": self.configuration["release"]["commit"],
            "moduleVersions": dict(self.configuration["moduleVersions"]),
        }

    def _pin_for(self, document: dict) -> dict:
        return self._pin()

    def _control_key(self, claim: str) -> str | None:
        """CPA-6: only ``key:`` and an SR-1 linked ``cci-xm:`` have a usable key."""
        named = KEY_CLAIM.fullmatch(cf3(claim))
        if named:
            return named.group(1)
        if cf3(claim).startswith("cci-xm:") and cf3(claim) in self.linkages:
            return self._linked_key(self.linkages[cf3(claim)])
        return None

    def _linked_key(self, linkage: dict) -> str:
        """CPA-6: finalized SR-1 state, not revoked, and not from an index alone."""
        self._require("CPA-6", "linkage-readable", linkage["read"] != "unavailable")
        self._require("CPA-6", "linkage-authoritative", linkage["read"] == "substrate")
        self._require("CPA-6", "linkage-finalized", linkage["state"] == "finalized")
        self._require("CPA-6", "linkage-not-revoked", not linkage["revoked"])
        return linkage["key"]

    def _is_version(self, value: str) -> bool:
        """CPA-5: two ASCII decimal integers without leading zeros, joined by one dot."""
        return bool(VERSION.fullmatch(value))

    def _decode(self, value: object) -> bytes | None:
        return decode_signature(value)

    def _records_for(self, job_id: str, claim: str) -> list[dict]:
        return [record for record in self.records
                if record["jobId"] == job_id and cf3(record["participant"]) == cf3(claim)]

    def _open_challenges(self, job_id: str, participant: str, now: int) -> list[dict]:
        """CPA-2: open until the nonce is consumed or the recorded expiry has passed."""
        return [challenge for challenge in self.challenges.values()
                if challenge["purpose"] == PURPOSE and challenge["jobId"] == job_id
                and cf3(challenge["participant"]) == cf3(participant)
                and not challenge["consumed"] and now <= challenge["expiresAt"]]

    def _refuse(self, job_id: str, participant: str) -> None:
        """CPA-9: the whole session, for every participant, without an expiry."""
        self.refused.add(job_id)

    def _is_refused(self, job_id: str, *participants: str) -> bool:
        return job_id in self.refused

    def _is_own_claim(self, claim: str) -> bool:
        """CPA-3: the CF-2 bytes, parameters included, not only the CF-3 identity."""
        return claim == self.claim

    # -- the verifier -------------------------------------------------------

    def issue(self, job_id: str, participant: str, nonce: str, now: int, expires_at: int,
              expected: list[str], purpose: str = PURPOSE) -> Outcome:
        """CPA-2: write the issuance record of one new challenge.

        ``expected`` holds the participants that the own context of this party
        expects in the session, whoever asked for the challenge.
        """
        self._require("JID-3", "jobid-grammar", bool(JOB_ID.fullmatch(job_id)))
        self._require("SN-2", "nonce-form", bool(NONCE.fullmatch(nonce)))
        self._require("SN-2", "nonce-new", nonce not in self.challenges)
        self._require("CPA-2", "expiry-not-past", expires_at >= now)
        self._require("CPA-2", "different-parties", cf3(participant) != cf3(self.claim))
        self._require("CPA-2", "expected-participant",
                      cf3(participant) in {cf3(claim) for claim in expected})
        self._require("CPA-9", "session-not-refused",
                      not self._is_refused(job_id, participant))
        if purpose == PURPOSE:
            self._require("CPA-2", "no-open-challenge",
                          not self._open_challenges(job_id, participant, now))
            self._require("CPA-2", "no-record", not self._records_for(job_id, participant))
        self.challenges[nonce] = {
            "purpose": purpose, "jobId": job_id, "participant": cf2(participant),
            "verifier": self.claim, "expiresAt": expires_at, "consumed": False,
        }
        self.history.add(job_id)
        return Outcome("accept")

    def _open(self, challenge: dict | None, job_id: str, participant: str,
              purpose: str) -> None:
        self._require("CPA-4", "nonce-issued", challenge is not None)
        self._require("CPA-2", "nonce-purpose", challenge["purpose"] == purpose)
        self._require("CPA-4", "nonce-session", challenge["jobId"] == job_id)
        self._require("CPA-4", "nonce-participant",
                      cf3(challenge["participant"]) == cf3(participant))
        self._require("CPA-4", "nonce-unconsumed", not challenge["consumed"])
        self._consume(challenge)
        self._require("CPA-9", "session-not-refused",
                      not self._is_refused(job_id, participant))

    def present(self, job_id: str, participant: str, nonce: str) -> Outcome:
        """The nonce step of a bundle presentation (§6.3.2), for CPA-2 only."""
        self._open(self._challenge(nonce, job_id, participant), job_id, participant,
                   "bundle-presentation")
        return Outcome("accept")

    def receive(self, job_id: str, participant: str, raw: bytes, now: int) -> Outcome:
        """CPA-4..CPA-9 for one message received in the given session.

        ``job_id`` and ``participant`` come from the own context of this party.
        """
        document = self._parse(raw)
        self._require("CPA-4", "json-object", isinstance(document, dict))
        challenge = self._challenge(document.get("sessionNonce"), job_id, participant)
        self._open(challenge, job_id, participant, PURPOSE)
        self._require("CPA-4", "not-late", now <= challenge["expiresAt"])
        self._closed(document)
        for member in ("jobId", "participant", "verifier"):
            self._require("CPA-6", f"bound-{member}", document[member] == challenge[member])
        self._signed(document)
        self.evidence.append(raw)
        self._compared(document, job_id, participant)
        self._require("CPA-8", "record-new", not self._records_for(job_id, participant))
        self.records.append({
            "jobId": job_id, "participant": challenge["participant"], **self._pin(),
        })
        return Outcome("accept")

    def _closed(self, document: dict) -> None:
        modules = document.get("moduleVersions")
        signature = document.get("signature")
        self._require("CPA-5", "closed-members", (
            set(document) == MEMBERS
            and isinstance(modules, dict) and set(modules) == set(MODULES)
            and isinstance(signature, dict) and set(signature) == SIGNATURE_MEMBERS
        ))
        strings = [value for name, value in document.items()
                   if name not in ("moduleVersions", "signature")]
        strings += [*modules.values(), *signature.values()]
        self._require("CPA-5", "spelling", (
            all(isinstance(value, str) for value in strings)
            and document["profileDeclarationVersion"] == "1"
            and bool(JOB_ID.fullmatch(document["jobId"]))
            and bool(COMMIT.fullmatch(document["release"]))
            and all(self._is_version(value) for value in modules.values())
            and signature["algorithm"] in ALGORITHMS
        ))

    def _signed(self, document: dict) -> None:
        """CPA-6: every check that needs no lookup comes before the linkage read."""
        signature = document["signature"]
        algorithm = signature["algorithm"]
        self._require("CPA-6", "signer-is-participant",
                      signature["signer"] == document["participant"])
        value = self._decode(signature["value"])
        self._require("CPA-6", "signature-encoding", value is not None)
        self._require("CPA-6", "signature-algorithm", algorithm in SIGNATURE_LENGTHS)
        self._require("CPA-6", "signature-length",
                      len(value) == SIGNATURE_LENGTHS.get(algorithm, len(value)))
        key = self._control_key(document["participant"])
        self._require("CPA-6", "control-key", key is not None)
        self._require("CPA-6", "signature",
                      algorithm == "ed25519"
                      and self._verifies(key, value, signed_bytes(document)))

    @staticmethod
    def _verifies(key: str | None, value: bytes, message: bytes) -> bool:
        if key is None:
            return False
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(value, message)
        except (InvalidSignature, ValueError):
            return False
        return True

    def _compared(self, document: dict, job_id: str, participant: str) -> None:
        pin = self._pin_for(document)
        try:
            self._require("CPA-7", "release-equal", document["release"] == pin["release"])
            self._require("CPA-7", "modules-equal",
                          document["moduleVersions"] == pin["moduleVersions"])
        except Refusal:
            self._refuse(job_id, participant)
            raise

    def orchestrator_record(self, job_id: str, participant: str,
                            pin: dict | None = None) -> Outcome:
        """The way that rule 3 already had: a record from the own orchestrator."""
        self.history.add(job_id)
        self.records.append({
            "jobId": job_id, "participant": cf2(participant), **(pin or self._pin()),
        })
        return Outcome("accept")

    def orchestrator_refusal(self, job_id: str, participant: str) -> Outcome:
        """CPA-9: the own orchestrator refused the session, so this party does too."""
        self.history.add(job_id)
        self._refuse(job_id, participant)
        return Outcome("accept")

    def configure(self, release: dict, module_versions: dict) -> Outcome:
        """The operator of this party changes its own configured pin."""
        self.configuration = {**self.configuration, "release": release,
                              "moduleVersions": module_versions}
        return Outcome("accept")

    def act(self, job_id: str, others: list[str]) -> Outcome:
        """Rule 3 with CPA-8..CPA-10: one own usable record per other participant."""
        self._require("CPA-9", "session-not-refused", not self._is_refused(job_id, *others))
        for claim in others:
            matches = self._records_for(job_id, claim)
            self._require("CPA-10", "record-exists", len(matches) > 0)
            self._require("CPA-8", "record-unique", len(matches) == 1)
            self._require("CPA-8", "record-pin-current", all(
                matches[0][member] == value for member, value in self._pin().items()))
        return Outcome("accept")

    def next_path(self, job_id: str, participant: str) -> str:
        """CPA-9: what the outcome alone selects; a refusal selects nothing."""
        try:
            self.act(job_id, [participant])
        except Refusal:
            return "none"
        return "live"

    # -- the declaring participant ------------------------------------------

    def answer(self, challenge: dict, job_id: str | None, verifier: str) -> Outcome:
        """CPA-3: the unsigned declaration, only for a session that this party intends.

        ``job_id`` is None on first contact, when this party intends a session with
        ``verifier`` and learns its ``jobId`` from the challenge.
        """
        self._require("CPA-3", "jobid-grammar", bool(JOB_ID.fullmatch(challenge["jobId"])))
        self._require("CPA-3", "jobid-not-refused",
                      not self._is_refused(challenge["jobId"], challenge["verifier"]))
        self._require("CPA-3", "nonce-form", bool(NONCE.fullmatch(challenge["sessionNonce"])))
        self._require("CPA-3", "claim-form", all(
            challenge[member] == cf2(challenge[member]) for member in ("participant", "verifier")))
        self._require("CPA-3", "own-claim", self._is_own_claim(challenge["participant"]))
        self._require("CPA-2", "different-parties",
                      cf3(challenge["verifier"]) != cf3(self.claim))
        self._require("CPA-3", "intended-session", job_id in (None, challenge["jobId"]))
        self._require("CPA-3", "jobid-new",
                      job_id is not None or challenge["jobId"] not in self.history)
        self._require("CPA-3", "intended-verifier",
                      cf3(challenge["verifier"]) == cf3(verifier))
        self.history.add(challenge["jobId"])
        return Outcome("accept", declaration={
            "profileDeclarationVersion": "1",
            "jobId": challenge["jobId"],
            "participant": challenge["participant"],
            "verifier": challenge["verifier"],
            **self._answer_pin(challenge),
            "sessionNonce": challenge["sessionNonce"],
        })

    def _answer_pin(self, challenge: dict) -> dict:
        return self._pin()


def apply_step(party: Party, step: dict) -> Outcome:
    operations = {
        "issue": lambda: party.issue(step["jobId"], step["participant"], step["nonce"],
                                     step["now"], step["expiresAt"], step["expected"],
                                     step.get("purpose", PURPOSE)),
        "present": lambda: party.present(step["jobId"], step["participant"], step["nonce"]),
        "receive": lambda: party.receive(step["jobId"], step["participant"],
                                         step["received"].encode("utf-8"), step["now"]),
        "orchestrator-record": lambda: party.orchestrator_record(
            step["jobId"], step["participant"], step.get("pin")),
        "orchestrator-refusal": lambda: party.orchestrator_refusal(
            step["jobId"], step["participant"]),
        "configure": lambda: party.configure(step["release"], step["moduleVersions"]),
        "act": lambda: party.act(step["jobId"], step["others"]),
        "answer": lambda: party.answer(step["challenge"], step["jobId"], step["verifier"]),
        "next-path": lambda: Outcome(party.next_path(step["jobId"], step["participant"])),
    }
    try:
        return operations[step["op"]]()
    except Refusal as refusal:
        return Outcome("reject", refusal.rule, refusal.check)


def run(fixture: dict, vector: dict, party_class: type[Party] = Party) -> list[Outcome]:
    """Run every step of one vector, each at the party that it names."""
    parties: dict[str, Party] = {}
    outcomes = []
    for step in vector["steps"]:
        name = step["at"]
        if name not in parties:
            parties[name] = party_class(fixture["parties"][name], fixture["linkages"])
        outcomes.append(apply_step(parties[name], step))
    return outcomes
