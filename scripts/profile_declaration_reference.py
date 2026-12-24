#!/usr/bin/env python3
"""Reference evaluator for the CORE §11.1.2 profile declaration (CPA-1..CPA-10).

``Party`` models one participant, or the orchestrator that acts for it: its
configured pin, its challenge ledger (§B.8 SN-1..SN-4) and its own admission
records. Every refusal names the rule and the check that refused, so a vector
can prove that it reached its own gate and none before it.

The model takes the nonce, the clock reading and the SR-1 linkage as inputs; a
deployment gets them from its random source, its trusted clock and SR-1. Only
Ed25519 is implemented. Every other algorithm refuses here, which does not
narrow the algorithms that ``ComponentSignature`` registers.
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

JOB_ID = re.compile(r"[0-7][0-9A-HJKMNP-TV-Z]{25}")
COMMIT = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
NONCE = re.compile(r"[0-9a-f]{32,}")
KEY_CLAIM = re.compile(r"key:([0-9a-f]{64})")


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
    """CF-2 byte form for the claims used here: scheme, NFC, sorted parameters."""
    scheme, _, rest = claim.partition(":")
    identifier, mark, parameters = rest.partition("?")
    if mark:
        parameters = "&".join(sorted(parameters.split("&")))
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
        self.refused: set[tuple[str, str]] = set()

    # -- hooks that a wrong-implementation witness replaces -----------------

    def _require(self, rule: str, check: str, holds: bool) -> None:
        if not holds:
            raise Refusal(rule, check)

    def _parse(self, raw: bytes) -> object:
        try:
            return raw_json_profile.loads(raw)
        except raw_json_profile.RawJsonProfileError:
            raise Refusal("CPA-5", "raw-json") from None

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
        named = KEY_CLAIM.fullmatch(cf2(claim))
        if named:
            return named.group(1)
        if cf2(claim).startswith("cci-xm:"):
            return self.linkages.get(cf3(claim))
        return None

    def _decode(self, value: object) -> bytes | None:
        return decode_signature(value)

    def _records_for(self, job_id: str, claim: str) -> list[dict]:
        return [record for record in self.records
                if record["jobId"] == job_id and cf3(record["participant"]) == cf3(claim)]

    # -- the verifier -------------------------------------------------------

    def issue(self, job_id: str, participant: str, nonce: str, expires_at: int,
              purpose: str = PURPOSE) -> Outcome:
        """CPA-2: write the issuance record of one new challenge."""
        self._require("JID-3", "jobid-grammar", bool(JOB_ID.fullmatch(job_id)))
        self._require("SN-2", "nonce-form", bool(NONCE.fullmatch(nonce)))
        self._require("SN-2", "nonce-new", nonce not in self.challenges)
        self._require("CPA-2", "different-parties", cf3(participant) != cf3(self.claim))
        self._require("CPA-9", "session-not-refused",
                      (job_id, cf3(participant)) not in self.refused)
        self.challenges[nonce] = {
            "purpose": purpose, "jobId": job_id, "participant": cf2(participant),
            "verifier": self.claim, "expiresAt": expires_at, "consumed": False,
        }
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
                      (job_id, cf3(participant)) not in self.refused)

    def present(self, job_id: str, participant: str, nonce: str) -> Outcome:
        """The nonce step of a bundle presentation (§6.3.2), for CPA-2 only."""
        self._open(self._challenge(nonce, job_id, participant), job_id, participant,
                   "bundle-presentation")
        return Outcome("accept")

    def receive(self, job_id: str, participant: str, raw: bytes, now: int) -> Outcome:
        """CPA-4..CPA-9 for one declaration received in the given session."""
        document = self._parse(raw)
        nonce = document.get("sessionNonce") if isinstance(document, dict) else None
        challenge = self._challenge(nonce, job_id, participant)
        self._open(challenge, job_id, participant, PURPOSE)
        self._require("CPA-4", "not-late", now <= challenge["expiresAt"])
        self._closed(document)
        for member in ("jobId", "participant", "verifier"):
            self._require("CPA-6", f"bound-{member}", document[member] == challenge[member])
        self._signed(document)
        self._compared(document, job_id, participant)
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
            and all(VERSION.fullmatch(value) for value in modules.values())
            and signature["algorithm"] in ALGORITHMS
        ))

    def _signed(self, document: dict) -> None:
        signature = document["signature"]
        self._require("CPA-6", "signer-is-participant",
                      signature["signer"] == document["participant"])
        key = self._control_key(document["participant"])
        self._require("CPA-6", "control-key", key is not None)
        value = self._decode(signature["value"])
        self._require("CPA-6", "signature-encoding", value is not None)
        self._require("CPA-6", "signature",
                      signature["algorithm"] == "ed25519"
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
            self.refused.add((job_id, cf3(participant)))
            raise

    def orchestrator_record(self, job_id: str, participant: str) -> Outcome:
        """The way that rule 3 already had: a record from the own orchestrator."""
        self.records.append({
            "jobId": job_id, "participant": cf2(participant), **self._pin(),
        })
        return Outcome("accept")

    def act(self, job_id: str, others: list[str]) -> Outcome:
        """Rule 3 with CPA-8 and CPA-10: one own record per other participant."""
        for claim in others:
            matches = self._records_for(job_id, claim)
            self._require("CPA-10", "record-exists", len(matches) > 0)
            self._require("CPA-8", "record-unique", len(matches) == 1)
        return Outcome("accept")

    def next_path(self, job_id: str, participant: str) -> str:
        """CPA-9: what the outcome alone selects; a refusal selects nothing."""
        try:
            self.act(job_id, [participant])
        except Refusal:
            return "none"
        return "live"

    # -- the declaring participant ------------------------------------------

    def answer(self, challenge: dict, job_id: str, verifier: str) -> Outcome:
        """CPA-3: the unsigned declaration for a challenge this party expects."""
        self._require("CPA-3", "own-claim", challenge["participant"] == self.claim)
        self._require("CPA-3", "expected-session", challenge["jobId"] == job_id)
        self._require("CPA-3", "expected-verifier",
                      cf3(challenge["verifier"]) == cf3(verifier))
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
                                     step["expiresAt"], step.get("purpose", PURPOSE)),
        "present": lambda: party.present(step["jobId"], step["participant"], step["nonce"]),
        "receive": lambda: party.receive(step["jobId"], step["participant"],
                                         step["received"].encode("utf-8"), step["now"]),
        "orchestrator-record": lambda: party.orchestrator_record(
            step["jobId"], step["participant"]),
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
