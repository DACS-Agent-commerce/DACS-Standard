# DACS-3: Negotiate — Negotiate

*Normative module of DACS v0.1. Read the [Primer](../PRIMER.md) first; shared types, signatures, canonical form, the session model, and substrate requirements live in [CORE](CORE.md). Section numbers are retained from the unified specification; per the §→document map in [CORE](CORE.md), cross-references of the form §6–§10 point to sibling module documents, and §A / §12–§14 to the companion references (Demos mapping, threat model, glossary, conformance plan). The [conformance vectors](../conformance/) exercise this module's rules.*

## Chapter 8 — DACS-3: Negotiate

**Stage:** Negotiate (3rd of 5). **Status:** Draft — **DACS-3 v0.6** (on the common DACS v0.1 baseline; v0.6 adds CA-10 so pay-bearing commitments obey the governed DACS-4 legacy-agreement activation checkpoint before selecting an agreement type, and adds SAC-1..SAC-12, the structurally distinct complete sealed-envelope phases, context-bound signed bidder record, reproducible `SealedSelectionReceipt`, and `SealedSelectionAgreementDocument`; only an authenticated current finalized complete record-set view can select, and the current profile supports only the fully specified lowest/highest-price rules; v0.6 also replaces the pre-v0.6 channel-message wire under the CORE §11.1.2 pre-v1 corrective boundary: the current message is the discriminated `CanonicalChannelMessage` with the exclusive `canonicalChannelMessageVersion: "1"` discriminator, the version-1 signature envelope, and the byte-exact CH-8 signed-byte framing `"dacs-canonical-channel-message:v1:" || ASCII(lowercase-hex sha256(JCS(unsigned_message)))`, while the historical Demos wire is demoted to an archival-only, explicitly selected `legacy-import` arm that a current reader MUST refuse on `current-read`; under the same boundary, v0.6 makes a breaking pre-v1 correction to the meaning of `body` and `maxTurns` in `negotiate-rfq`: it closes the turn bodies, says what counts as a turn, and ties acceptance and the Agreement exchange to them (RFQ-5..RFQ-15, §8.4.2); this candidate is bound to the exact coordinated profile tuple in `PROFILE.md` (CORE v0.3, DACS-1 v0.8, DACS-2 v0.6, DACS-3 v0.6, DACS-4 v0.8, DACS-5 v0.7) and does not claim ordinary cross-minor compatibility with a pre-v0.6 channel-message profile; as a further **breaking pre-v1 correction** under the same boundary, v0.6 makes the `agreementRef` of the `negotiate-fixed-price` and `negotiate-rfq` outputs optional under CA-4; v0.5 binds a `pay-alternative` Listing to exactly one complete `terms.rail` selection, validates payee-bound payout coverage against the DACS-4 APR effective pipeline, and signs any cross-job replacement through `priorPaymentDispositionRef`; v0.4 removes the commitment-timestamp circularity, makes the commitment signature explicit, and requires a finalized commitment before irreversible Settle effects; v0.3 adds the optional `feeSchedule` cost-disclosure on agreement artifacts §8.5.3, the optional `AgreementParty.encryptionKey` binding for `encrypt-to-buyer` private delivery, DACS-4 §9.6.1, sealed-envelope procurement role binding / SE-8 and same-bidder commit authority / SE-9, the minor-safe `PayeeBoundAgreementDocument` plus `commit-payee-bound-agreement` phase for DACS-4 §9.5.1 PB-1, and metered-pricing quantity carriage `terms.meteredQuantity` with the MTR-1..5 recompute + unrecognized-pricing-kind fail-closed rules §8.5.2). **Depends on:** SR-2 (required for public commitments), SR-4 (required for genuinely private negotiation patterns), and a registered authenticated candidate-set binding for complete sealed-envelope selection; references DACS-1 listings and DACS-2 verified bundles. **Used by:** DACS-4 (pricing + rail input to settlement), DACS-5 (agreement reference in session bundle).

### 8.1 Abstract

DACS-3 specifies how parties arrive at agreed terms and bind themselves cryptographically to the outcome. It defines:

- A **negotiation channel model** — abstract requirements for a private coordination surface keyed to participant identities. RFQ contents remain private; sealed bids publish only commitments before the reveal deadline and intentionally publish signed openings afterward for auditable selection. Realised in v0.1 by SR-4; substrates without SR-4 host only negotiate-fixed-price.
- A **closed set of negotiation patterns** as phase types: negotiate-fixed-price (acceptance), negotiate-rfq (bounded offer/counter), historical sealed-envelope demand / procurement, and the structurally distinct complete sealed-envelope demand / procurement profile — each with a uniform input/output contract.
- Five **agreement artifact schemas** — the two frozen historical types, two structurally distinct identity-bound types, and the independent selection-bound `SealedSelectionAgreementDocument`, each carrying final terms, deliverable reference, deadlines, and all-party signatures.
- Five corresponding **agreement commitment phases** — anchor the agreement hash on the public chain, producing the binding artifact every downstream stage references.

RFQ negotiation contents stay between participants. Sealed-auction bids remain confidential until reveal, after which their signed openings and the selection proof are deliberately public so independent readers can reproduce the outcome.

### 8.2 Motivation

Negotiation is where commerce most consistently breaks open standards. Identity, payment, and discovery can run publicly with little privacy cost to their *contents* (the durable identities they bind do stay visible at the audit layer — an accepted accountability-over-privacy tradeoff, §12.1). Pricing, term-sheet drafts, sealed bids, and RFQ counters cannot: they involve MNPI, competitive pricing, or discussions that harm participants if exposed. A public RFQ telegraphs market information institutional desks pay to keep private; sealed-bid procurement cannot run on a public mempool; regulated pre-trade negotiation is bound by MNPI rules public visibility violates.

DACS-3 separates two historically-fused concerns:

- **Negotiation content** lives in a private channel whose membership is bound to the same identities that hold value on chain (so in-channel signatures equal public-chain signatures). RFQ content remains private unless disclosed; sealed-auction openings are the explicit exception and become public only in the reveal phase.
- **Commitment** lives on chain: a single hash of the final agreement is anchored, so anyone can verify a binding agreement exists between the named parties at a known time without reading its contents.

This separation is what makes institutional/regulated flows possible on a public-permissionless substrate, and most distinguishes DACS from standards (AP2, x402, ERC-8004, W3C VC, zkTLS) that assume public negotiation or none. Not every transaction needs it: a fixed-price micropayment has nothing to negotiate — "acceptance is the negotiation" via negotiate-fixed-price (SR-2 only, any substrate). The substrate-locked patterns (rfq, sealed-envelope) are opt-in per listing.

### 8.3 Negotiation channel model

A negotiation channel is a coordination surface with the following properties.

#### 8.3.1 Required properties

(CH-1) **Identity-keyed membership.** The channel’s member set is a list of ClaimReferences, **fixed for the channel's lifetime in v0.1**. Each member’s primary claim MUST appear in their verified DACS-1 bundle. The member set is established by the §8.3.2 binding-proof flow before negotiation begins and MUST NOT change mid-channel. Dynamic membership (mid-negotiation add/remove governed by an admission policy) is reserved for a future version: the `membership-change` message type and an `admissionPolicy` schema are deliberately **not** defined in v0.1, and `membership-change` is correspondingly absent from the v0.1 `ChannelMessage.type` set.

(CH-2) **Confidentiality.** Non-members MUST NOT be able to read channel contents. The public chain sees only commitments and agreement hashes for fixed-price/RFQ operation. Sealed-envelope is the explicit exception: it exposes only the bid hash before the commit deadline, then publishes the signed `{bid, salt}` opening during the reveal window as required by §8.4.3/§8.4.4. A raw RFQ offer/counter or any sealed bid before its reveal MUST NOT be published.

(CH-3) **Authenticity.** Every message in the channel MUST be signed by its author’s primary key (the key associated with the author’s primary claim). Verifiers MUST be able to validate signatures using the same keys used in DACS-2 verification.

(CH-4) **Liveness.** The channel MUST deliver messages to all members within a bounded delay. Members MUST be able to detect channel-level failure (partition, censorship by the channel operator) and abort.

(CH-5) **Termination.** The channel MUST produce a terminal state. Terminal states are: (a) a signed AgreementArtifact; (b) an abort signed by any party; (c) timeout. The terminal state is referenced by the listing's agreement commitment phase (if agreement) or recorded as a failed Negotiate stage (otherwise).

(CH-6) **Per-session channelId uniqueness.** The substrate MUST derive a per-session-unique `channelId`, and an orchestrator MUST reject a session that reuses a `channelId` from a prior session. Without this the cross-session offer-replay defence (§8.3.3 envelope `channelId` + monotonic `sequence`) is vacuous — a reused `channelId` would let a session-A offer verify in session B. The threat and replay analysis are detailed in §8.12.

#### 8.3.2 SR-4 realisation

On Demos, L2PS (Layer-2 Privacy Subnets) is the SR-4 implementation. Channel sessions are subnets; messages stay between subnet members; the public chain stores only commitment hashes and the final agreement hash (as Storage Programs).

For v0.1, subnet membership MUST be bindable to the participants’ CCI primary claims, so that channel-message signatures verify against the same key that holds value on-chain and the agreement commitment anchor’s parties match the channel members. Until CCI-keyed membership ships, implementations MAY use a binding-proof step: each participant signs an "L2PS subnet X membership = CCI Y" attestation with their CCI primary key, anchored as a Storage Program before negotiation begins.

Other substrates MAY implement SR-4 via TEE-based confidential channels, zk-based privacy circuits, or permissioned-overlay networks bound to public-chain identity, provided they satisfy CH-1 through CH-16. DACS-3 does not standardise the SR-4 transport, routing, or confidentiality envelope — those remain substrate choices — but it does standardise the signed DACS message carried inside that transport.

#### 8.3.3 Message envelope (substrate-independent)

The current DACS-3 message is structurally distinct from the historical Demos
message described below. `ChannelMessage` without qualification in current
DACS-3 prose means `CanonicalChannelMessage`:

```
type CanonicalChannelMessage = {
  canonicalChannelMessageVersion: "1" // exclusive current-message discriminator
  channelId: string                    // substrate-derived; opaque to DACS-3; MUST be unique per session (CH-6)
  sequence: number                     // positive integer; monotonic per channel, starts at 1
  sender: ClaimReference               // author's canonical primary claim
  sentAt: number                       // non-negative integer unix ms
  type: "offer" | "counter" | "accept" | "reject"
       | "sealed-envelope-commit" | "sealed-envelope-reveal"
       | "abort"
  body: unknown                        // type-specific; see §8.4 for normative pattern bodies (negotiate-rfq: §8.4.2 RFQ-6)
  refs?: { repliesTo?: number }        // repliesTo, when present, is a positive integer
  signature: ChannelMessageSignature
}

type ChannelMessageSignature = {
  signatureVersion: "1"
  signer: ClaimReference
  algorithm: "ed25519" | "ecdsa-secp256k1" | "sr1-aggregate"
  value: string                        // CORE §B.7 SIG-6 unpadded Base64URL
}
```

An optional member is either absent or has the declared value type. In
particular, an explicitly present `refs: null` is malformed; it is not
equivalent to an absent `refs` member.

(CH-7) **Current type and signature authority.** A current producer MUST emit
`canonicalChannelMessageVersion: "1"` and the version-1 signature envelope
above. `signature.signer` and `sender` MUST each be in CF-2 canonical byte form
and MUST identify the same party under CORE §B.1/CF-3,
and the declared algorithm MUST match the authenticated primary key resolved
for that claim. Before cryptographic verification, the reader MUST require
`sender`'s CF-3 canonical identity to occur exactly once in the fixed CH-1
member set and obtain the member's primary claim, key, and key type from the
authenticated DACS-1/DACS-2 membership binding. Member-set uniqueness and
lookup MUST use the CF-3 `(canonical Scheme, canonical Identifier)` pair;
parameter-only variants MUST NOT create distinct members or select a different
key. The authenticated membership binding is verifier-owned authority and MUST
be capability-separated from the message and its caller-supplied session
context. A reader MUST NOT accept a member list or claim-to-key binding merely
because it accompanies the message, and MUST NOT derive authority solely from
the self-declared `sender` or `signature.signer`, even when a claim spelling
embeds key bytes. A valid signature by a non-member or against a different key
is `fail`; unavailable authenticated membership or key resolution is
`indeterminate`. Unknown message versions, signature versions, or algorithms
are malformed; an algorithm/key mismatch is a proven authentication failure.
Transport-level routing and framing fields MAY exist outside the signed message
but MUST NOT be inserted into, removed from, or mutate it in transit.

(CH-8) **Current signed bytes.** Let `unsigned_message` be the complete received
message with only its top-level `signature` member omitted, retaining the
current discriminator and every unknown member as required by SIG-5. The exact
recipe is:

```
message_hash := lowercase_hex(sha256(UTF8(JCS(unsigned_message))))
signed_bytes := UTF8("dacs-canonical-channel-message:v1:") || ASCII(message_hash)
```

The producer and verifier MUST apply CORE §B.7, including SIG-2 independent
reconstruction and SIG-6 canonical unpadded Base64URL decoding before
algorithm-specific verification. Raw digest bytes, the historical domain, a
hex signature value, standard Base64, and padded Base64URL are not alternate
current encodings.

(CH-9) **Explicit operation and single structural dispatch; no fallback.** A
reader exposes two distinct operations selected by trusted caller policy before
it parses message-controlled bytes: `current-read` and `legacy-import`. The
operation selector is not a message member and MUST NOT be inferred from the
presence, absence, or shape of `signature` or any other received member. Each
operation selects exactly one arm before cryptographic verification:

1. `current-read` requires `canonicalChannelMessageVersion`; its presence
   selects the current arm even when its value or `signature` shape is invalid.
   Its absence is malformed on this operation. The selected arm MUST NOT fall
   back to historical parsing after any structural error or signature failure.
2. `legacy-import` requires the discriminator to be absent, `signature` to be a
   bare 128-character lowercase-hex string, and all remaining historical
   required members to be present. A discriminator, current signature envelope,
   or malformed legacy shape rejects on this operation without trying
   `current-read`.
3. Every partial mixture selects neither valid artifact and is malformed. In
   particular, discriminator plus bare hex, no discriminator plus a current
   signature envelope, an unknown discriminator, and a missing signature all
   reject. A reader MUST NOT try the other arm, a second value decoder, another
   domain, or another digest framing for the same object. The same valid legacy
   bytes therefore reject on `current-read` and can pass only through an
   explicitly invoked `legacy-import` operation.

The historical read/import-only wire is frozen as:

```
type LegacyDemosChannelMessage = {
  channelId: string
  sequence: number
  sender: ClaimReference
  sentAt: number
  type: "offer" | "counter" | "accept" | "reject"
       | "sealed-envelope-commit" | "sealed-envelope-reveal" | "abort"
  body: unknown
  refs?: { repliesTo?: number }
  signature: string                    // exactly 128 lowercase hex characters
}

legacy_message_hash_bytes := sha256(UTF8(JCS(legacy_message_without_signature)))
signed_bytes := UTF8("dacs-channelmsg:v1:") || legacy_message_hash_bytes
```

(CH-10) **Historical import boundary.** A conforming reader MAY expose this
historical arm only as an explicitly selected, read/import-only compatibility
path. It MUST verify the exact bare-hex signature over the frozen raw 32-byte
digest recipe before returning authenticated historical semantics. New
producers MUST NOT emit it. Decoding and re-encoding its signature bytes does
not create a current signature: current publication requires a new
`CanonicalChannelMessage`, a fresh author signature over CH-8, and a new
artifact/reference wherever the serialized message is committed. Legacy
message bytes and signature bytes MUST remain unchanged when retained for
audit.

Both operations require a verifier-owned replay/session/terminal capability
that is separate from the received message, caller-presented context, and CH-1
membership authority. A trusted live-state issuer MUST reserve and retain every
used `channelId` across issuer reconstruction and restarts for the applicable
replay horizon; it MUST NOT recreate or seed sequence or terminal state from
the message or request context. After the selected arm's shape, binding,
membership, algorithm, and signature checks succeed, consumption MUST compare
and advance the monotonic sequence and terminal status atomically. Arbitrary
increases remain valid; an authenticated `abort` closes the state, while an
`accept` message alone is not a signed AgreementArtifact and does not close it.
Agreement and timeout closure are separate trusted lifecycle events and MUST
NOT be inferred from an untrusted message body.

The historical importer MUST use a distinct historical audit cursor with no
live negotiation or publication authority. Explicit trusted audit setup MAY initialize that cursor from separately authenticated history, but the
legacy candidate and its adjacent context cannot initialize it. A proven
algorithm-metadata mismatch, binding contradiction, terminated state, reuse,
or replay is `fail` even when key bytes are unavailable; matching authenticated
algorithm metadata with unavailable key bytes remains `indeterminate`.
Malformed structure or encoding is `error`. Both arms retain their exact
signature validation and frozen signed bytes/domains. The frozen legacy corpus
and the generated current/mixed-wire corpus are identified in §14.3.

#### 8.3.4 Channel failure detection and abort

A member MUST treat the channel as failed when any of the following holds:

- a message they sent is not acknowledged by a quorum of members within the channel’s liveness bound;
- a member they expect to respond does not respond within a per-pattern timeout;
- they observe contradictory views of the channel state from different sources (channel-operator forking).

On detected failure, the member MAY send an abort message (best-effort), abandon the channel, and record the failure in the session record (DACS-5) with classification counterparty or substrate as appropriate. An abort terminates the channel and the Negotiate phase. The abort message’s signed envelope MAY be anchored via SR-2 as an audit artifact. The phase returns PhaseHandlerResult with ok: false and an error class.

**Acknowledgement in a channel with two members.** In a channel with two
members, the quorum for a message is the other member; for a larger channel,
the quorum is not defined further here. Either a reply under item 1 or a
`ChannelReceipt` under item 2 suffices for delivery.

- (CH-11) **Duration.** Each pattern using a two-member channel MUST specify
  a positive acknowledgement duration or require both members to agree on one
  before opening. They MUST authenticate that agreement in the same way as the
  rest of the session. They MUST NOT open the channel without a duration.
  This duration is the liveness bound for the first failure condition above.
- (CH-12) **Deadline.** The sender MUST measure that duration on a monotonic
  clock from first submission of the message to the channel. Resubmission
  never resets the timer. The sender MUST count an otherwise valid
  acknowledgement if and only if verification finishes at or before the deadline.
  A late acknowledgement never reverses a timeout. Acknowledgement stops only
  this timer. Any response timeout, including RFQ-4, runs independently.
- (CH-13) **Restart.** After a restart the sender MUST account for at least
  the elapsed time since first submission, including downtime, even if the
  monotonic clock starts anew. If the sender cannot establish that the deadline
  is still open, it MUST treat it as passed.

```
type ChannelReceipt = {
  channelReceiptVersion: "1"           // exclusive receipt discriminator
  channelId: string                    // channelId of the received message
  sequence: number                     // positive CF-5 safe integer; that message's sequence
  messageHash: string                  // 64 lowercase hex; that message's CH-8 message_hash
  receiver: ClaimReference             // acknowledging member's primary claim
  signature: ChannelMessageSignature   // the §8.3.3 envelope
}

receipt_hash := lowercase_hex(sha256(UTF8(JCS(receipt_without_signature))))
signed_bytes := UTF8("dacs-channel-receipt:v1:") || ASCII(receipt_hash)
```

1. (CH-14) **Reply.** A reply is a later message in the channel whose `sender` is the
   other member and whose `refs.repliesTo` equals the `sequence` of the
   acknowledged message. It acknowledges that message only if its first
   `current-read` (§8.3.3) accepts it by the CH-12 deadline, even when the
   pattern gives it no other effect. Any other first result, including
   `indeterminate`, exhausts that reply's chance to acknowledge. A later read
   may accept the envelope but MUST NOT acknowledge the message. A separate
   receipt can still acknowledge it by the same deadline.
2. **Receipt.** A member MAY send a receipt for any message it received, an
   `abort` included; a receipt does not reopen a closed channel. It is a separate
   closed object, not a channel message: it uses no sequence number and needs no
   receipt itself. Except for an `abort`, a member SHOULD send a receipt in time
   for verification by the CH-12 deadline unless it expects the sender to
   verify an acknowledging reply by that deadline.
3. (CH-15) **Receipt checks.** The member who waits MUST NOT count a receipt as an
   acknowledgement unless all of the following hold:
   - the receipt has exactly the members above, each well-formed, with
     `channelReceiptVersion: "1"` and both claims in CF-2 canonical byte form;
   - `channelId`, `sequence`, and `messageHash` equal those of the message this
     member sent, taken from its own record;
   - `receiver` and `signature.signer` each identify the other member under CF-3;
   - the signature verifies over `signed_bytes` with the algorithm and key
     from that member's authenticated CH-7 binding at channel opening.

   Using a different receipt key requires a new channel. DACS-1 revocation
   rules and CH-7 verification of channel messages remain unchanged.
4. **Results.** The order of §8.3.3 applies. A malformed receipt is `error`. A
   proven contradiction, an algorithm mismatch included, is `fail` even without
   key bytes; so is an invalid signature. Otherwise an unavailable membership
   binding or key is `indeterminate`. Each of these leaves the message
   unacknowledged, as a missing receipt does, and none proves who is at fault.
5. **Scope.** An acknowledgement covers only the message it names. A later
   sequence number does not prove receipt of an earlier message, because
   sequence numbers may skip (§8.3.3).
6. (CH-16) **Meaning.** A reply states that the member received a message with
   that `sequence`. A member needing proof of the exact unsigned CH-8 content, for
   example a sealed bid commitment, MUST require a receipt matching `messageHash`.
   A validly signed receipt from the other member with the same
   `channelId` and `sequence` but another `messageHash` is no acknowledgement. It
   triggers the third failure condition above but does not establish operator
   fault. A receipt is not an acceptance, a response under the per-pattern
   timeout or RFQ-4, an agreement signature, or evidence of time.
7. **Channel operator.** A delivery notice from the channel operator alone is
   not an acknowledgement, because the operator is not a member of the quorum.

**Example.** A sender constructs a message at 0 s, submits it at 2 s and
resends it at 8 s. With a 10 s duration, verification at 11 s or 12 s counts.
Verification at 13 s is late.

### 8.4 Negotiation patterns

The closed v0.x set at this revision. Each is a DACS-3 phase type with a phase-handler contract.

#### 8.4.1 negotiate-fixed-price

Acceptance of the listing’s posted terms. No private channel required.

```
type NegotiateFixedPriceInput = {
  jobId: string
  listingHash: string                  // pinned listing's content hash
  listingRef: { listingId: string; version: number }
  buyerBundle: IdentityBundle          // post-Vet
  sellerBundle: IdentityBundle         // post-Vet
  buyerVetRef: AttestationRef          // from DACS-2
  sellerVetRef: AttestationRef         // from DACS-2
  sessionContext: SessionContext
}
type NegotiateFixedPriceOutput = PhaseHandlerResult & {
  contextDelta?: {   // present only on ok:true; a failed phase returns a bare PhaseHandlerResult (no agreement)
    "negotiate-fixed-price": {
      agreementHash: string
      agreementRef?: AttestationRef    // only for a separate agreement anchor (CA-4, §8.6)
    }
  }
}
```

**Procedure.** The orchestrator (or buyer agent, depending on actor) MUST:

1. construct the AgreementArtifact selected by the listing's commitment phase with derivedFromPattern: "fixed-price", copying terms directly from the listing’s pricing, acceptedRails (using the buyer’s selected rail; `terms.rail` is omitted for a zero-pay pipeline per §8.5.2 rule 3), deliverable, and deadline (computed as now + listing.terms.deadlineSecAfterCommit), and including the required payout bindings when the selected artifact is payee-bound;
2. collect buyer signature;
3. collect seller co-signature;
4. return agreementHash, and agreementRef only as CA-4 (§8.6) states.

**Seller-side auto-accept (optional)**

A listing MAY declare terms.acceptanceModel: "auto-accept", in which case the seller pre-issues a **template acceptance commitment** alongside the listing rather than a per-session signature. The mechanism:

- The seller publishes, at listing-anchor time, a separate AutoAcceptCommitment record: { listingRef, listingContentHash, acceptanceModel: "auto-accept", validUntil, sellerSignature } where sellerSignature is the seller’s signature over the domain-separated payload "dacs-auto-accept-commitment:v1:" || sha256(canonical(commitment)). This commits the seller to auto-accepting any buyer signature against the listed terms within validUntil.
- At orchestrator time, the orchestrator: (1) **verifies** the AutoAcceptCommitment is anchored, unrevoked, and still valid (see *Two-phase validity* below); (2) **constructs** the per-session AgreementArtifact selected by the listing's commitment phase with `derivedFromPattern: "fixed-price"`; (3) **computes** the agreement hash; (4) **constructs an auto-accept seller signature** — an Ed25519 signature by the seller’s primary key over `"dacs-auto-accept-instance:v1:" || agreementHash || autoAcceptCommitmentHash`.

  *Two-phase validity (step 1).* `validUntil` is checked twice because the per-session `committedAt` does not exist until the commitment is finalized, so it cannot gate the signature pre-anchor: **provisionally** against the current clock at signing time (an already-expired commitment MUST NOT produce an instance signature), then **authoritatively** re-checking `committedAt ≤ validUntil` against the commitment's finalized CORE §5.1 receipt timestamp at the agreement commitment phase, per the §8.5.2 ordering note.

  *Instance signature (step 4).* This signature is **NOT pre-issued** — it MUST be produced live by the seller’s keyholder or by an authorised auto-signer the seller has explicitly delegated to. The pre-issued AutoAcceptCommitment authorises the auto-signer to produce instance signatures within its scope.

Listings using auto-accept MUST publish the AutoAcceptCommitment alongside the listing, and the buyer’s orchestrator MUST verify the commitment before relying on auto-accept. A pre-issued per-instance signature (signing a placeholder agreement hash) MUST NOT be used; the per-instance signature binds to a specific agreement hash. Sellers operating auto-accept MUST hold the auto-signing key in a system that produces live instance signatures on demand (HSM, TEE, hot wallet with rate-limiting).

**Substrate:** SR-2 only.

#### 8.4.2 negotiate-rfq

Bounded multi-turn offer-and-counter exchange in a private channel.
The CH-11 acknowledgement duration is `timeoutSec` seconds for each message.

```
type NegotiateRfqInput = {
  jobId: string
  listingHash: string
  listingRef: { listingId: string; version: number }
  buyerBundle: IdentityBundle
  sellerBundle: IdentityBundle
  buyerVetRef: AttestationRef
  sellerVetRef: AttestationRef
  parameters: {
    maxTurns: number                   // hard cap; default 6; MUST be >= 2; counted under RFQ-8
    timeoutSec: number                 // per-turn timeout
    channelSubnet?: string             // SR-4 channel id; substrate-specific
    rfqInitiator?: "buyer" | "seller"  // who sends the first offer; default "buyer"
  }
  sessionContext: SessionContext
}
type NegotiateRfqOutput = PhaseHandlerResult & {
  contextDelta?: {   // present only on ok:true; a failed phase (reject / maxTurns / timeout) returns a bare PhaseHandlerResult
    "negotiate-rfq": {
      agreementHash: string
      agreementRef?: AttestationRef    // only for a separate agreement anchor (CA-4, §8.6)
      turnCount: number                // the RFQ-8 count
      channelTranscriptRef?: AttestationRef  // optional; member-only-decryptable
    }
  }
}
```

**Procedure.** The orchestrator (driving the buyer-side flow) MUST:

1. establish an SR-4 channel between buyerBundle.presentedBy and sellerBundle.presentedBy;
2. send an initial offer — buyer (or seller, per the negotiate-rfq `rfqInitiator` phase parameter; default `buyer`) sends a turn of type offer with proposed terms;
3. iterate — each side MAY respond with counter, accept, reject, or abort. Apply messages in RFQ-5 order. Proceed on an accept that counts under RFQ-9. Terminate on reject or exhaustion of `maxTurns` under RFQ-8 (counterparty class), abort (§8.3.4), or expiry of `timeoutSec` without a response (counterparty or substrate class);
4. construct the AgreementArtifact selected by the listing's commitment phase with `derivedFromPattern: "rfq"` and the agreed terms, including the required payout bindings when payee-bound, then check, sign and send it under RFQ-12..RFQ-15;
5. collect co-signatures from all parties;
6. set agreementHash in the output, and agreementRef only as CA-4 (§8.6) states;
7. optionally, if all parties consent, anchor the encrypted transcript via SR-2 with a channelTranscriptRef. Consent MUST be explicit; default is no transcript anchoring.

**Conformance.**

- (RFQ-1) maxTurns MUST be ≥ 2.
- (RFQ-2) Each turn MUST conform to the channel message envelope. An answer to a turn — a `counter`, an `accept`, or a `reject` or `abort` where it answers a turn — MUST set `refs.repliesTo` to that turn's `sequence`. An opening message answers nothing. For a `counter`, the answered turn is the most recent authenticated `offer` or `counter` in the RFQ-5 order, even if that turn gave no terms, when the other member sent it; when the most recent one is the sender's own, the `counter` revises that turn and answers none. Without a matching `refs.repliesTo`, a `counter` gives no terms and counts as a turn (RFQ-8), and an `accept` does not count (RFQ-9). A `reject` or `abort` still ends the negotiation (RFQ-11).
- (RFQ-3) Final terms MUST conform to the listing’s pricing band — counters proposing terms outside the band MUST be rejected client-side; signed agreements with out-of-band terms MUST be rejected by the declared agreement commitment phase.
- (RFQ-4) Implementations MUST enforce the turn timeout; missed-timeout abandonment MUST be treated as channel failure.

**Turn bodies.** `negotiate-rfq` uses five message types. Their `body` has one of these forms:

```
type RfqProposalBody = {               // type "offer" or "counter"
  rfqBodyVersion: "1"
  price: PriceTerm                     // complete price of the negotiated deal (RFQ-7)
  meteredQuantity?: { quantity: string; unit: string }  // present iff the pinned Listing prices `metered`
}
type RfqAcceptBody = {                 // type "accept"
  rfqBodyVersion: "1"
  acceptedSequence: number             // positive integer; sequence of the accepted offer or counter
}
type RfqRejectBody = {                 // type "reject"
  rfqBodyVersion: "1"
  reason: "price" | "quantity" | "listing-terms" | "unspecified"
}
type RfqAbortBody = {                  // type "abort"
  rfqBodyVersion: "1"
  reason: "withdrawn" | "timeout" | "channel-failure" | "invalid-message" | "unspecified"
}
```

These bodies negotiate price and quantity only. The other terms that the Agreement requires come from the pinned Listing as in §8.4.1 step 1. Optional Agreement members keep their own rules in §8.5.

- (RFQ-5) **Message order and checks.** The channel MUST give both members the same sequence order of authenticated messages for this negotiation, including their own sends. It MUST put concurrent sends one after the other. Each member MUST apply RFQ-5 through RFQ-11 only to the settled prefix of that order, in order. A prefix is settled when no further message can precede one in it. Sending an `accept` alone therefore fixes nothing for its sender. The substrate decides how to establish the order. Sequence numbers may skip. A gap alone proves nothing.

  If an authenticated message belongs before one already applied, or a member observes contradictory views of that order, the third condition of §8.3.4 holds. The channel has failed. A member detecting this MUST discard any terms fixed under that order. It MUST NOT sign an Agreement from that state. After a member has recorded closure under RFQ-15, such a message or view no longer changes the result for that member. For that member, §8.3.4 then no longer ends this negotiation.

  An `offer` or `counter` gives terms only when it passes the §8.3.3 envelope check, the body check of RFQ-6, and the price check of RFQ-7. Each member MUST apply them in that order. The body check belongs to `negotiate-rfq`: it changes no envelope result, no historical import, and no other pattern. Before the member that `rfqInitiator` names has sent an authenticated `offer`, no `counter` gives terms, and no `offer` by the other member does. That opening `offer` opens the negotiation even if it gave no terms itself.
- (RFQ-6) **Closed bodies.** Each body MUST match its type above exactly. A missing, unknown, or wrongly typed member at any depth makes the body invalid. For `offer` and `counter` only, `meteredQuantity` MUST be present if and only if the pinned Listing is `metered`. `price` is a DACS-4 `PriceTerm` with a positive CD-1 `amount`; `quantity` has the MTR-4 form.
- (RFQ-7) **Complete price.** A receiver MUST read `price` as the complete price of the negotiated deal, as it would stand in `terms.price`. It is never a difference to an earlier turn, a percentage, or a unit price. Together with `meteredQuantity`, it MUST pass §8.5.2 checks 1 and 2 as Agreement terms would. For a metered total, `price.unit` MUST be absent. The unit belongs in `meteredQuantity.unit`.
- (RFQ-8) **Failed turns and the count.** An authenticated `offer` or `counter` that fails RFQ-5 gives no terms that can be accepted. Its sequence number stays used. The receiver MAY answer it with `counter`, `reject`, or `abort`.

  Until the terms are fixed, every authenticated message counts as one turn toward `maxTurns`, except `reject`, `abort`, and the `accept` that counts. A failed turn, any other `accept`, and a message of a type that this pattern does not use therefore count. The last allowed `offer` or `counter` can still be accepted. One more turn ends the negotiation as `maxTurns` reached. `turnCount` is this count.
- (RFQ-9) **Accept that counts.** An `accept` counts only when its body is valid and all of these hold:
  - `acceptedSequence` is the sequence of the most recent authenticated `offer` or `counter` in the channel, even if that turn gave no terms;
  - the other member sent that turn;
  - that turn gave terms;
  - `refs.repliesTo` equals `acceptedSequence` (RFQ-2).

  An `accept` that does not count settles nothing. It is a turn under RFQ-8.
- (RFQ-10) **Fixed terms.** The first `accept` that counts in the RFQ-5 order fixes the terms. This protection applies only while that order holds. A later `offer`, `counter`, `accept`, or `reject` MUST NOT change them or end the negotiation. The `accept` is not a signed Agreement and commits nobody. Either member MAY still send `abort` until it records closure under RFQ-15.
- (RFQ-11) **End.** An authenticated `reject` ends the negotiation if the terms are not yet fixed. A member MUST apply an authenticated `abort` in RFQ-5 order even when it crosses another message. It ends the negotiation for that member before RFQ-15 closure, even after an `accept` that counts. After closure it has no effect. An invalid body prevents neither end. The member MUST then record the reason as `unspecified`. The reason is the sender's own statement. It proves nothing and does not decide `errorClass`, fault, or the DACS-5 outcome.

**Agreement exchange.**

- (RFQ-12) **Outside the numbered messages.** The Agreement and its signatures are not channel messages. They use no sequence number, no message type, and no turn. The connection that carries them MUST authenticate the same members and keep the contents from everyone else, at least as well as CH-1 to CH-3 require of the channel. No signature is needed around the Agreement, because the §8.5.1 signatures authenticate it.

  The orchestrator (driving the buyer-side flow) constructs the Agreement. It MUST sign first and send the complete Agreement with its signature. The other side MUST check it under RFQ-13 and verify that signature before it signs the same bytes. It answers with the complete Agreement carrying both signatures. `timeoutSec` applies to the wait for the first signed Agreement after the `accept` that counts, and to the wait for the answer. A miss of either has the same consequence as a missed turn (RFQ-4). Framing and transport stay with the deployment, as §8.3.2 leaves them for the channel.
- (RFQ-13) **Check before signing.** Before it signs, each side MUST check on its own copy of the Agreement that:
  - the checks that §8.5.2 puts before check 1 pass, checks 1 to 4 and 7 to 10 pass, and checks 5 and 6 pass provisionally against the current clock;
  - `terms.price` and `terms.meteredQuantity` equal those of the accepted turn by full canonical value, or are absent where that turn has none;
  - both parties, `jobId`, and `listingRef` are those of this session;
  - it agrees to every other member that neither the accepted turn nor the pinned Listing fixes. Examples are `terms.rail` where several are accepted, `terms.deadline`, `additionalTerms`, and the optional disclosures.

  It MUST NOT sign otherwise.
- (RFQ-14) **Channel link.** If `derivedFromChannel` is present, it MUST be a non-null object of its §8.5 type. Its `subnet` MUST equal the session's SR-4 `channelId` exactly. Its `lastMessageHash` MUST be the CH-8 `message_hash` of the `accept` that counted.
- (RFQ-15) **Co-signature.** Each side MUST verify a received signature over the unsigned bytes that it checked itself under RFQ-13. The complete Agreement carries exactly one signature of each side. A returned Agreement with other unsigned bytes is another Agreement, not a co-signature. A party that has signed an Agreement for a `jobId` MUST NOT sign another one for that `jobId`. It MAY send the same one again. A party that has not signed decides anew under RFQ-13. If the sides do not agree on the same unsigned bytes after one of them has signed, no Agreement for that `jobId` can complete: the negotiation ends without one, by `abort`, by `timeoutSec`, or under DACS-5 ST-3 or ST-9, and a new attempt needs a new `jobId` (DACS-5 §10.3.1).

  Each member MUST record the trusted agreement closure of §8.3.3 when it has verified and durably saved the complete Agreement. This requires both signatures over the bytes it checked under RFQ-13. The second signer MUST do so before sending its answer. The first signer does so on receipt of a valid answer, provided it completes verification and storage before its RFQ-12 timeout. Neither member can close after its negotiation has ended. A repeat of the same Agreement changes no state or timeout. A late answer cannot reopen the negotiation.

  If the answer is lost or crosses an `abort`, or the other member has failed the channel, one member can have closed while the other has not. Neither signatures nor local closure permit payment without the finalized commitment required by CA-1. DACS-5 ST-3 governs withdrawal from the session.

**Example.** The Listing has `bandCenter` 9.99 USDC and 10 percent on each side, so the band is 8.99 to 10.99. The buyer offers `{ rfqBodyVersion: "1", price: { amount: "8.99", currency: "USDC" } }` as sequence 1. The seller counters with 10.99 as sequence 2. The buyer's `accept` with `acceptedSequence: 2` counts. With `acceptedSequence: 1` it would not, because the counter replaced the offer.

> **Note (non-normative).** A channel can work without a sequencer. Only one member at a time may send an `offer`, `counter`, `accept` or `reject`. It counts its own message once the other member's acknowledgement or reply shows that it arrived. This covers turns only. An `abort` can cross any of them and another `abort`. The substrate still has to give each one place in the order, the same for both members.

> **Note (non-normative).** A reader that skipped an unknown body member would agree to something other than what the sender wrote. The reasons are closed lists because free text could reveal a party's limit. Failed turns and unused message types still count, so nobody can stretch a negotiation with them. A badly formed `reject` or `abort` still ends it, so nobody is kept in a negotiation by a formatting error.

**Substrate:** SR-2 + SR-4.

#### 8.4.3 negotiate-sealed-envelope / negotiate-sealed-envelope-procurement

Sealed-bid procurement: all bidders submit hash-committed bids before a deadline; bids are revealed after the deadline; winner is selected per the listing’s selection criterion.

> **Historical profile.** These phase kinds retain their released SE-1..SE-9 semantics for audit and already pinned sessions, but they do not authenticate candidate-set completeness. A DACS-3 v0.6 implementation starting a new sealed-envelope session MUST use the §8.4.4 complete phase kind and selection-bound commitment instead. It MUST NOT advertise an SE-only run as omission-resistant or SAC-verified.

```
type NegotiateSealedEnvelopeInput = {
  jobId: string
  listingHash: string
  listingRef: { listingId: string; version: number }
  buyerBundles: IdentityBundle[]       // all bidders' bundles; field name predates the demand/procurement mode split
  sellerBundle: IdentityBundle         // listing publisher
  buyerVetRefs: AttestationRef[]
  sellerVetRef: AttestationRef
  parameters: NegotiateSealedEnvelopeParameters
  sessionContext: SessionContext
}
type NegotiateSealedEnvelopeParameters =
  | {                                  // negotiate-sealed-envelope (demand/default)
    commitDeadline: number             // unix ms; MUST be > now
    revealWindow: number               // seconds after commitDeadline; MUST be >= 60
    selectionRule: "lowest-price" | "highest-price" | "first-acceptable" | "rule-ref:<contentHash>:<uri>"
    auctionMode?: "demand"             // optional no-op marker; absent and "demand" have identical semantics (SE-8)
    channelSubnet?: string
  }
  | {                                  // negotiate-sealed-envelope-procurement
    commitDeadline: number
    revealWindow: number
    selectionRule: "lowest-price" | "highest-price" | "first-acceptable" | "rule-ref:<contentHash>:<uri>"
    auctionMode: "procurement"         // explicit procurement marker; valid only on the procurement phase kind (SE-8)
    channelSubnet?: string
  }
type NegotiateSealedEnvelopeOutput = PhaseHandlerResult & {
  contextDelta?: {   // present only on ok:true; a failed phase (no winning bid) returns a bare PhaseHandlerResult
    "negotiate-sealed-envelope"?: {
      agreementHash: string
      agreementRef: AttestationRef
      winningBidderClaim: ClaimReference
      revealedBidRefs: AttestationRef[]
      losingBidderClaims: ClaimReference[]
    }
    "negotiate-sealed-envelope-procurement"?: {
      agreementHash: string
      agreementRef: AttestationRef
      winningBidderClaim: ClaimReference
      revealedBidRefs: AttestationRef[]
      losingBidderClaims: ClaimReference[]
    }
  }
}
```

Exactly one contextDelta key is present on success, and it MUST equal the phase kind that ran. The two keys carry the same payload shape; the split keeps session-state consumers keyed by pipeline phase kind from reading a procurement result as a demand-phase result.

**Procedure.** The orchestrator MUST:

1. **Channels** — establish SR-4 channels between the seller and each bidder.
   Each pair uses the authenticated agreement under CH-11 to set the
   acknowledgement duration before opening. This step also applies to §8.4.4.
2. **Bidder commit phase** (before commitDeadline) — each bidder constructs a bid and a fresh salt (per SE-7) and computes:

   `bidHash = sha256("dacs-sealed-bid:v1:" || sha256(canonical_JCS(bid)) || salt)`

   expressed as a **lowercase hex string** (the same convention as every other DACS hash, so the SE-5 lexicographic tie-break is deterministic). The bid is hashed to a fixed 32-byte digest before concatenation so the bid/salt boundary is unambiguous, and the leading domain tag separates this commitment from any other sha256 usage. `commitTimestamp` is part of the commit *message* envelope and is NOT in the bidHash preimage (only `canonical_JCS(bid)` + salt are hashed). Each bidder sends a `sealed-envelope-commit` message `{bidHash, bidderClaim, commitTimestamp}`, where:
   - the message’s `bidderClaim` MUST equal the channel-envelope sender (the authenticated signer, CH-3); a commit whose `bidderClaim` ≠ sender MUST be excluded — bidder identity is the authenticated signer, not a free-text body field;
   - `commitTimestamp` is informational only and MUST NOT be used for any deadline gate, ordering, or tie-break (the SR-2 anchor timestamp is authoritative per SE-2/SE-5);
   - the commit message’s bidHash MUST also be anchored via SR-2.
3. **commitDeadline and same-bidder authority** — no further commits are accepted; the orchestrator records the set of received commits. Before matching reveals, it MUST resolve one authoritative commit per authenticated `bidderClaim` under SE-9. Later same-bidder commits are inert; they do not give the bidder a choice of commitments at reveal time.
4. **Bidder reveal phase** (within revealWindow) — each bidder sends a `sealed-envelope-reveal` message `{bid, salt}` opening its SE-9-authoritative bidHash; the orchestrator verifies `sha256("dacs-sealed-bid:v1:" || sha256(canonical_JCS(bid)) || salt) == bidHash` (mismatches, including a reveal that opens only a non-authoritative same-bidder commit, cause exclusion). **Each bidder MUST anchor its own reveal record via SR-2 before revealWindow expiry** (the bidder, not the orchestrator, so an honest bidder retains objective proof of its write); the anchored reveal record MUST contain the openable `{bid, salt}` (verifiable against the authoritative committed bidHash). The intended selection input is anchored, in-window reveals rather than the orchestrator's channel inbox, but this historical profile does not authenticate that discovery returned every such record. It provides integrity and an excluded bidder's challenge evidence, not non-omission; §8.4.4 supplies the complete-set gate.
5. **Selection** operates over the resolved anchored reveal records available under this historical profile, in order:
   - **Exclusions first** — the orchestrator MUST first exclude (i) any bid whose `price.currency` ≠ the listing-declared currency and (ii) any bid with non-positive `price.amount` (§9.3).
   - **Reserve** — then, if the auction PricingSpec declares `reservePrice` (whose `currency` MUST equal the listing-declared currency — a mismatched-currency reserve is a non-conformant listing), exclude bids failing the reserve: for `highest-price` and for `first-acceptable`/`rule-ref` the reserve is a price **floor** (`amount < reservePrice` excluded); for `lowest-price` it is a **ceiling** (`amount > reservePrice` excluded). The comparison uses CD-1-canonical full-precision decimals and a bid whose `amount == reservePrice` is **admitted** (the bound is inclusive). If the candidate set is empty after these exclusions, the phase fails with no winning bid (bare PhaseHandlerResult → `negotiate-failed`, errorClass per step 6).
   - **Selection rule** — the orchestrator applies the phase-step `parameters.selectionRule`, which is content-hash-bound into the listing pipeline per §6.3.4 and is the authoritative selection rule; the auction PricingSpec's own `selectionRule` MUST equal it (a listing whose two values disagree is non-conformant).
   - **Tie-break ladder** — ties resolved by earliest SR-2 anchor timestamp of each bidder's SE-9-authoritative commit (the same objective, substrate-determined timestamp SE-2 uses for the deadline gate — *not* the self-reported `commitTimestamp` field); any remaining ties (authoritative commits anchored in the same block / with equal anchor timestamps) resolved by ascending lexicographic order of the lowercase-hex `bidHash` string (per step 2).
6. **No winning bid / agreement construction** — if the selection rule yields no winner (an empty candidate set — all bids excluded for currency/non-positive/reserve, or all bidders failed to reveal per SE-4 — or a `first-acceptable`/`rule-ref` rule that no bid satisfies), the phase fails with no winning bid (bare PhaseHandlerResult; errorClass `counterparty` when the emptiness is bidder-caused, `permanent` for a structural listing defect; → `negotiate-failed`). Otherwise construct the AgreementArtifact selected by the listing's commitment phase from the winning bid, including the required payout bindings when payee-bound, with `derivedFromPattern: "sealed-envelope"` and roles assigned by the pinned sealed-envelope phase kind (SE-8): for demand (`negotiate-sealed-envelope`), the winning bidder is the agreement `buyer` and the listing publisher is the `seller`; for procurement (`negotiate-sealed-envelope-procurement` with `"procurement"` `auctionMode`), the listing publisher is the agreement `buyer` and the winning bidder is the `seller`. In both modes, `bid.price` is the amount payable by the agreement `buyer` to the agreement `seller`; the money direction is defined by the agreement roles, never by which party ran the auction. Then collect the agreement `buyer` and agreement `seller` co-signatures — equivalently, the listing publisher and winning bidder after SE-8 role assignment. Losing bidders are listed as bidder-non-winning parties and their signatures are not required.
7. **Anchor** the agreement via SR-2 (each reveal record was already anchored by its own bidder in step 4).

**Sealed bid body schema**

The body of a sealed-envelope-reveal message (the revealed `bid`, and therefore the value committed to in step 2) MUST conform to:
```
type SealedBid = {
  price: PriceTerm                     // the bid amount and currency
  deliverable?: DeliverableRef         // what the bidder undertakes to deliver
  terms?: Record<string, unknown>      // additional pattern- or listing-specific terms
}
```
The `bid` over which `bidHash` is computed in step (2) is exactly this `SealedBid` object in its RFC 8785 JCS canonical form. All bids in a single session MUST be denominated in the listing-declared currency; a revealed bid whose `price.currency` does not match MUST be excluded from selection.

**Selection rules and the rule-ref binding requirement**
`parameters.selectionRule` is one of `"lowest-price"`, `"highest-price"`, `"first-acceptable"` (per listing-defined acceptance criteria), or `"rule-ref:<contentHash>:<uri>"`:

- **lowest-price / highest-price** — the orchestrator MUST order revealed bids by `bid.price.amount` (compared as a decimal, full precision) ascending or descending respectively. This comparison is well-defined only because every candidate bid is in the listing-declared currency (mismatched-currency bids are already excluded above), so `amount` values are directly comparable and a cross-currency comparison can never occur.
- **first-acceptable** — the orchestrator MUST evaluate revealed bids in ascending order of the SR-2 anchor timestamp of each bidder's SE-9-authoritative commit (the same objective clock as SE-2/SE-5, not the self-reported `commitTimestamp` field) against the listing-declared acceptance predicate, and select the first that satisfies it. The acceptance predicate MUST be deterministic given the bid set and MUST be fixed before bids open — content-hash-bound into the listing (the same anti-swap discipline as rule-ref), so it cannot be changed after bids are seen; a non-deterministic or post-bid-mutable predicate MUST NOT be used.
- **rule-ref** — the rule MUST be anchored as a Storage Program (or fetched from an HTTPS URI and content-hash-bound). The URI is purely informational; the `<contentHash>` in the selection-rule string is the authoritative binding. Orchestrators MUST fetch the rule at `<uri>` (or the substrate anchor), compute sha256 of the canonical form, and verify it matches `<contentHash>`. Mismatch MUST exclude the rule and fail the selection step with `errorClass: permanent`. This prevents a seller from changing the selection algorithm after bids have been submitted by changing the content served at `<uri>`.

**Conformance.**

- (SE-1) commitDeadline MUST be at least 60 seconds in the future at session start. This is a new-session gate enforced before any commit, payment, or terminal effect: `signed commitDeadline >= trusted sessionStartedAt + 60_000` ms. `sessionStartedAt` is the verifier- or orchestrator-owned authenticated session start time retained in the trusted context — never a listing evaluation time, a producer timestamp, or any caller-supplied clock. Missing or malformed `commitDeadline` or session start time refuses the session. Both `negotiate-sealed-envelope` (demand) and `negotiate-sealed-envelope-procurement` (procurement) are gated identically. The comparison is time-invariant (both operands are fixed at session start), so a session already past its authenticated commitment is never re-gated.
- (SE-2) Every bidder commit MUST be anchored before commitDeadline; commits whose anchor timestamp is after commitDeadline MUST be excluded.
- (SE-3) Every revealed bid MUST be anchored via SR-2 before revealWindow expiry; reveals whose anchor timestamp is after revealWindow expiry MUST be excluded. This mirrors SE-2: the substrate anchor timestamp — not a channel message's self-reported sentAt or the orchestrator's wall clock — is the authoritative clock that decides whether a reveal occurred in-window.
- (SE-4) Bidders failing reveal MUST be excluded from selection and MAY be marked with a failure-to-reveal reputation event (DACS-5).
- (SE-5) The selection rule MUST be deterministic; ties MUST resolve consistently. The tie-break MUST use the objective SR-2 anchor timestamp of each bidder's SE-9-authoritative commit (the same clock as SE-2), MUST NOT use the self-reported commitTimestamp field, and MUST resolve same-anchor-timestamp ties by ascending lexicographic order of the lowercase-hex bidHash string (step 2).
- (SE-6) rule-ref selection rules MUST be content-hash-bound and the rule content MUST itself be deterministic given the bid set.
- (SE-7) **Bid-commitment salt.** The `salt` used in the bidHash commitment MUST be generated from a cryptographically-secure random source with at least 256 bits (32 bytes) of entropy, MUST NOT be reused across bids or sessions, and MUST be carried on the wire as a base64url string so the bytes hashed are unambiguous to both committer and verifier; the commitment input is the raw decoded salt bytes. This closes the pre-reveal brute-force leak created by anchoring bidHash publicly (§8.12) for low-entropy structured bids, and aligns the sealed-envelope salt with the HTLC-1 salt discipline.
- (SE-8) **Sealed-envelope role assignment.** The sealed-envelope mode is read from the pinned listing's phase kind. `negotiate-sealed-envelope` is the demand phase: absent `auctionMode` and present `"demand"` have identical demand semantics. `negotiate-sealed-envelope-procurement` is the procurement phase and MUST carry `auctionMode: "procurement"`. A present-but-unresolvable or malformed `auctionMode`, or a missing `auctionMode` on the procurement phase, MUST cause the declared agreement commitment phase to reject the agreement with a recorded `unresolvable-auctionMode` reason; it MUST NOT be coerced to demand. For demand, the winning bidder MUST be the agreement `buyer` and the listing publisher MUST be the `seller`; for procurement, the listing publisher MUST be the agreement `buyer` and the winning bidder MUST be the `seller`. `bid.price` is always the amount payable by the agreement `buyer` to the agreement `seller`. This keeps procurement minor-safe under CORE §11.1.2: valid procurement listings use a new phase kind that older readers reject during listing validation; no valid procurement listing is encoded as an optional discriminator on the legacy demand phase.
- (SE-9) **Same-bidder commit authority.** For each authenticated `bidderClaim`, the orchestrator MUST consider every structurally valid commit whose SR-2 anchor is in-window under SE-2. It MUST collapse records sharing the exact tuple `bidderClaim, anchorTimestamp, bidHash` and order the remainder by the ascending tuple `anchorTimestamp, bidHash`. The first commit in that total order is the bidder's sole authoritative commit. Every later same-bidder commit is inert and MUST NOT be matched to a reveal or enter selection. A reveal that opens a non-authoritative commit but not the authoritative commit MUST exclude that bidder as a bidHash mismatch. `commitTimestamp` MUST NOT affect authority. If an otherwise candidate same-bidder commit has an unresolvable SR-2 anchor timestamp, authority for that bidder is `indeterminate` until it resolves; the orchestrator MUST NOT silently select another commit for that bidder. Exact duplicates do not create a second choice.

**Substrate:** SR-2 + SR-4.

#### 8.4.4 Complete sealed-envelope profile (SAC-1..SAC-12)

The §8.4.3 phases prove the integrity and timeliness of every record that a reader finds, but their historical wire shape does not prove that the reader found every record. They remain valid under their released semantics and MUST NOT be described as candidate-set-complete. A new listing that requires omission-resistant winner selection uses the structurally distinct `negotiate-sealed-envelope-complete` or `negotiate-sealed-envelope-procurement-complete` phase followed by `commit-selection-bound-agreement`. An older reader rejects those unknown phase kinds before acting under CORE §11.1.2.

The complete phases use the §8.4.3 deadlines, bid body, reserve, price comparison, salt, and demand/procurement role rules except where this section strengthens them. Their parameters are:

```
type CandidateSetBindingRef = {
  bindingId: string                         // stable identifier in the substrate binding registry
  bindingVersion: string                    // canonical positive decimal
  definitionRef: AttestationRef             // exact immutable binding definition and content hash
}

type NegotiateCompleteSealedEnvelopeParameters =
  | {
    commitDeadline: number
    revealWindow: number
    selectionRule: "lowest-price" | "highest-price"
    candidateSetBinding: CandidateSetBindingRef
    auctionMode?: "demand"
    channelSubnet?: string
  }
  | {
    commitDeadline: number
    revealWindow: number
    selectionRule: "lowest-price" | "highest-price"
    candidateSetBinding: CandidateSetBindingRef
    auctionMode: "procurement"
    channelSubnet?: string
  }
```

The complete phases use the §8.4.3 input fields with `parameters: NegotiateCompleteSealedEnvelopeParameters`. On success exactly one context key matching the executing complete phase is returned, with this payload:

```
type NegotiateCompleteSealedEnvelopeResult = {
  agreementHash: string
  agreementRef: AttestationRef
  selectionReceiptRef: AttestationRef
  winningBidderClaim: ClaimReference
  revealedBidRefs: AttestationRef[]
  losingBidderClaims: ClaimReference[]
}
```

The overall output is `PhaseHandlerResult` plus either `contextDelta["negotiate-sealed-envelope-complete"]` or `contextDelta["negotiate-sealed-envelope-procurement-complete"]` carrying that result. A failed or indeterminate selection returns a bare failed `PhaseHandlerResult` and no agreement, receipt-as-success, or partial context delta.

`revealedBidRefs` is the canonical receipt order of every authenticated reveal record, including deterministically excluded reveals; it is not only the eligible or winning subset. `losingBidderClaims` is the ascending canonical-ClaimReference list of every bidder with an authenticated non-winning decision. The two arrays are projections of the verified receipt and MUST NOT be supplied by the channel inbox.

`CandidateSetBindingRef.definitionRef` resolves through SR-2 to the exact registered substrate policy that verifies complete enumeration at a current finalized state. The policy MUST define the record-address prefix query, evidence authentication, finality and maximum-lag rule, canonical native ordering, writer admission, per-job record/byte resource ceilings, same-logical-address conflict handling, independent-observer threshold where applicable, and fork/reorg reconciliation. Exceeding a declared ceiling fails the phase; it never authorizes selection over a truncated prefix. A self-signed orchestrator index, catalog response, ordinary RPC result, or unqualified `not found` policy cannot be registered. The listing signature fixes the reference before any bidder commits.

Each bidder anchors its own signed record, not merely an untyped reveal payload:

```
type SealedBidCommitmentContext = {
  jobId: string
  listingRef: { listingId: string; version: number; contentHash: string }
  phaseIndex: number
  bidderClaim: ClaimReference                // CF-2 canonical byte form
  channelId: string                          // the bidder's own seller↔bidder channel (CH-6)
  bid: SealedBid                             // exact SealedBid, JCS-canonicalized
}

type SealedAuctionRecord = {
  sealedAuctionRecordVersion: "1"
  recordKind: "commit" | "reveal"
  jobId: string
  listingRef: { listingId: string; version: number; contentHash: string }
  phaseIndex: number
  bidderClaim: ClaimReference
  channelId: string                          // the bidder's own seller↔bidder channel (CH-6)
  bidHash: string                            // lowercase 64-hex; the SAC-11 context-bound commitment
  commitRef?: AttestationRef                 // REQUIRED for reveal; forbidden for commit
  bid?: SealedBid                            // REQUIRED for reveal; forbidden for commit
  salt?: string                              // REQUIRED for reveal; forbidden for commit; unpadded Base64URL, >=32 decoded bytes
  createdAt: number                          // signed construction metadata; never deadline/order authority
  signature: {
    algorithm: "ed25519" | "ecdsa-secp256k1" | "sr1-aggregate"
    signer: ClaimReference                   // MUST equal bidderClaim
    value: string                            // dacs-sealed-auction-record:v1:
  }
}

type SealedCandidateSetEntry = {
  recordRef: AttestationRef
  anchorReceipt: AnchorReceipt
  orderKey: string                           // binding-defined canonical native order key
}

type CandidateSetCompletenessEvidence = {
  substrate: string
  finalizedState: {
    id: string
    height?: string
    timestamp: number
  }
  recordSetHash: string                      // sha256(JCS(entries))
  recordCount: string                        // canonical unsigned decimal
  proof: { kind: string; value: string }     // interpreted only by the pinned binding definition
}

type SealedRecordDecision = {
  recordContentHash: string
  disposition: "admitted-commit" | "admitted-reveal" | "duplicate" | "excluded"
  reason?: "malformed-record" | "wrong-session" | "bad-signature" | "wrong-address"
         | "wrong-channel" | "unfinalized" | "late-commit" | "late-reveal" | "early-reveal"
         | "non-authoritative-commit" | "duplicate-reveal" | "bid-hash-mismatch"
}

type SealedBidDecision = {
  bidderClaim: ClaimReference
  authoritativeCommitRef?: AttestationRef
  revealRef?: AttestationRef
  bidContentHash?: string
  price?: PriceTerm
  disposition: "eligible" | "excluded"
  reason?: "no-authoritative-commit" | "no-valid-reveal" | "currency-mismatch"
         | "non-positive-price" | "reserve-price"
}

type SealedSelectionReceipt = {
  sealedSelectionReceiptVersion: "1"
  jobId: string
  listingRef: { listingId: string; version: number; contentHash: string }
  phaseIndex: number
  phaseKind: "negotiate-sealed-envelope-complete"
           | "negotiate-sealed-envelope-procurement-complete"
  candidateSetBinding: CandidateSetBindingRef
  collectionPrefix: string                   // dacs3:auction:{jobId}, with CF-4 encoding
  selectionRule: "lowest-price" | "highest-price"
  entries: SealedCandidateSetEntry[]         // complete canonical set, sorted by (orderKey, contentHash)
  completenessEvidence: CandidateSetCompletenessEvidence
  recordDecisions: SealedRecordDecision[]    // exactly one, same order, for every entries member
  bidDecisions: SealedBidDecision[]          // exactly one per canonical bidder identity, sorted by ClaimReference bytes
  winner?: {
    bidderClaim: ClaimReference
    authoritativeCommitRef: AttestationRef
    revealRef: AttestationRef
    bidContentHash: string
    price: PriceTerm
    commitAnchorTimestamp: number
    bidHash: string
  }
  createdAt: number                          // signed metadata; never set/finality/order authority
  signature: {
    algorithm: "ed25519" | "ecdsa-secp256k1" | "sr1-aggregate"
    signer: ClaimReference                   // authenticated session orchestrator
    value: string                            // dacs-sealed-selection-receipt:v1:
  }
}
```

The canonical record logical addresses are:

- commit: `dacs3:auction:{jobId}:commit:{bidderClaim}:{bidHash}`;
- reveal: `dacs3:auction:{jobId}:reveal:{bidderClaim}:{bidHash}`.
- selection receipt: `dacs3:selection:{jobId}:{phaseIndex}`.

`bidderClaim` is first canonicalized under CF-2 and CF-4-encoded. `jobId` and `bidHash` use their canonical grammars. `channelId` is the exact opaque, substrate-derived per-session identifier supplied by the authenticated CH-6 assignment; it MUST NOT be normalized, reinterpreted, or locally regenerated. The collection prefix is `dacs3:auction:{jobId}`. Each `SealedAuctionRecord` follows CORE §B.2 with `signature` omitted and is signed over `"dacs-sealed-auction-record:v1:" || recordContentHash`. A reveal's `commitRef` MUST resolve the exact signed commit record it opens. A binding MUST prevent two different canonical record contents from becoming authoritative at one logical address; conflicting finalized writes/views are `indeterminate` unless the binding supplies one authenticated canonical outcome under its registered fork/conflict rule.

The complete-profile `bidHash` is the SAC-11 context-bound commitment, not the historical §8.4.3 `dacs-sealed-bid:v1:` preimage. Its exact canonical framing is:

```
bidHash := lowercase_hex(sha256(
    UTF8("dacs-sealed-bid-context:v1:") ||
    sha256(canonical_JCS(SealedBidCommitmentContext)) ||
    salt_bytes
))
```

`SealedBidCommitmentContext` binds the exact `jobId`, complete `listingRef` (including `contentHash`), `phaseIndex`, CF-2-canonical `bidderClaim`, the bidder's own `channelId`, and the exact `SealedBid`. `salt_bytes` is the raw decoded unpadded Base64URL `salt` string (SE-7, at least 32 decoded bytes); the fixed 32-byte inner digest makes the context/salt boundary unambiguous. The record carries `jobId`, `listingRef`, `phaseIndex`, `bidderClaim`, and `channelId` on both kinds, plus `bid` and `salt` on reveal, so a replayer recomputes `bidHash` standalone from record bytes without channel-inbox or ambient state.

The authenticated session orchestrator anchors exactly one immutable `SealedSelectionReceipt` at the derived selection-receipt address. Its SR-2 receipt MUST bind that logical address, exact content hash, writer, transaction, nonce where applicable, and finalized state. A conflicting second receipt for the same `(jobId, phaseIndex)` rejects selection; first-seen discovery order does not choose between conflicts.

The complete-profile procedure is the §8.4.3 procedure with these mandatory replacements after channel establishment:

1. bidders sign and anchor the typed commit and reveal records above at their derived logical addresses;
2. after `revealDeadline := commitDeadline + revealWindow*1000`, the selector resolves the pinned candidate-set binding and obtains the complete prefix result at a current finalized state whose consensus timestamp is at least `revealDeadline`;
3. it resolves and verifies every returned record and receipt, derives every record and bid decision, and computes the winner using only the built-in price rule and SE-5 tie-break;
4. it signs and anchors the exact `SealedSelectionReceipt`; and
5. the listing publisher and winner resolve and independently recompute that receipt before co-signing the `SealedSelectionAgreementDocument` in §8.5.

**Complete-profile conformance.** These requirements are evaluated before an agreement signature is accepted:

- (SAC-1) **Structural capability gate.** A DACS-3 v0.6 implementation starting a new sealed-envelope session MUST use exactly one complete sealed phase and immediately follow it with `commit-selection-bound-agreement`. The phase MUST carry exactly one closed `CandidateSetBindingRef`. The historical sealed phases and agreement types remain audit-readable and may finish an already pinned session under their old meaning, but MUST NOT start a new v0.6-profile session or be upgraded by inference, an optional field, or local policy.
- (SAC-2) **Typed bidder authority.** Every considered record MUST have the exact closed shape for its `recordKind`, exact job/listing/phase tuple, canonical bidder claim, `channelId`, and derived logical address, a canonical content hash, a valid bidder signature under `"dacs-sealed-auction-record:v1:"`, and a verified finalized SR-2 receipt. The record's `bidderClaim` and `signature.signer` MUST identify the same canonical party. The verifier-owned authenticated per-session channel assignment MUST bind the record's exact `channelId` to that bidder and establish an exact fixed CH-1 member set containing only the listing publisher and bidder. The pinned binding's authenticated writer-admission rule MUST authorize the receipt's canonical native `writer` for that canonical `bidderClaim`; native writer identifiers are not ClaimReferences and literal string equality is not implied. Transaction submitter, Storage Program owner, channel sender hints, and `createdAt` do not replace the record signature, channel assignment, writer-admission proof, or receipt. A malformed shape, wrong session/address/hash/channel, invalid signature, contradictory receipt, or other authenticated-invalid record rejects the whole selection; unavailable signature/key/channel/receipt authority makes it `indeterminate`. Neither case is an exclusion that can improve another bidder's rank. Only a fully authenticated record may then receive a deterministic eligibility exclusion such as late anchor, non-authoritative commit, duplicate reveal, early reveal, bid-hash mismatch, currency, positivity, or reserve.
- (SAC-3) **Authenticated complete current set.** The exact binding definition MUST resolve at `definitionRef`, match `bindingId`/`bindingVersion`, and pass its authenticated governance, writer-admission, resource, conflict, and finality rules. Its proof MUST bind the collection prefix, exact ordered `(recordRef, receipt, orderKey)` set through `recordSetHash`, `recordCount`, and one exact finalized state that is current under the definition's maximum-lag and fork policy. Missing, stale, partially enumerated, conflicting, self-asserted, unsupported, over-ceiling, or silently truncated evidence cannot select: an authenticated policy contradiction is `rejected`; unavailable/unorderable authority is `indeterminate`. A valid proof for an older finalized state is not current merely because it is signed.
- (SAC-4) **Canonical enumeration and replay.** `entries` MUST contain every record in the binding result exactly once and be sorted by ascending binding-defined `orderKey`, then `recordRef.contentHash`. Every receipt MUST bind the entry's exact logical/native address, content hash, transaction, writer, nonce where applicable, and finalized state. `recordSetHash := sha256(JCS(entries))`; `recordCount` is the decimal array length. A replayer MUST resolve the same bytes and reproduce the same set from the retained proof. Omission, duplication, substitution, attacker ordering, or an unused returned record invalidates the receipt.
- (SAC-5) **Deterministic candidate derivation.** The evaluator MUST apply SE-2, SE-3, SE-7, and SE-9 to the complete set, then the currency, positivity, and inclusive reserve filters in §8.4.3. A commit whose SR-2 anchor timestamp is after `commitDeadline` is `late-commit`; a reveal whose anchor timestamp is after `revealDeadline` is `late-reveal`; a reveal whose anchor timestamp is before `commitDeadline` is `early-reveal` and is not eligible. Only the SR-2 anchor timestamp/finality decides window membership — the reveal window does not open early merely because every bidder has committed, and a local close signal, orchestrator wall clock, or channel inbox state MUST NOT move the boundary. For one authoritative commit, exact duplicate reveals collapse; remaining otherwise-valid matching reveals are ordered by `(anchor timestamp, orderKey, recordContentHash)`, the first is authoritative, and later matches are recorded `duplicate-reveal`. A reveal opening only a non-authoritative commit is recorded `bid-hash-mismatch`. `recordDecisions` contains exactly one decision per entry in entry order; `bidDecisions` contains exactly one per canonical bidder identity in ascending canonical bytes. Every exclusion reason is derived from authenticated record bytes and receipts. If any fact needed to decide authority or eligibility is unavailable, the whole selection is `indeterminate`; the evaluator MUST NOT discard that bidder and continue.
- (SAC-6) **Closed deterministic rule profile.** The complete profile supports only `lowest-price` and `highest-price`, using CD-1 full-precision comparison followed by SE-5's `(commit anchor timestamp, bidHash)` ladder. `first-acceptable`, `rule-ref:*`, an unknown rule, caller-supplied predicate, clock, randomness, network result, or implementation-dependent numeric operation is unsupported and MUST fail before any rule fetch or execution. A future deterministic VM requires a new structurally distinguishable phase type with exact input/output encoding, numeric semantics, resource ceiling, error mapping, and no ambient I/O.
- (SAC-7) **Receipt reproduction and authority.** The receipt MUST have the closed shape above, copy the signed listing tuple/phase/binding/rule exactly, and carry the authenticated session orchestrator's valid signature over `"dacs-sealed-selection-receipt:v1:" || receiptContentHash`, with only `signature` omitted for the hash. A consumer MUST independently re-run SAC-2..SAC-6; the signed `recordDecisions`, `bidDecisions`, and `winner` are assertions to compare with recomputation, not trusted inputs. A no-winner receipt is valid only when the recomputed eligible set is empty; it produces a failed phase and no agreement.
- (SAC-8) **Agreement binding.** A successful receipt MUST be finalized and independently resolvable through an exact `AttestationRef`. `SealedSelectionAgreementDocument.selectionReceiptRef` MUST reference those exact canonical receipt bytes. Agreement validation resolves the receipt, verifies SAC-2..SAC-7, requires its exact job/listing/phase tuple, and recomputes that its winner supplies the agreement price, deliverable, and winning party. A missing, stale, substituted, no-winner, or non-reproducible receipt blocks commitment and every Settle effect.
- (SAC-9) **Role and payout closure.** Demand-complete assigns the winner as agreement buyer and publisher as seller; procurement-complete assigns publisher as agreement buyer and winner as seller. The selection-bound agreement always uses `PayeeBoundAgreementTerms`: `payoutBindings` is empty for a zero-pay pipeline and otherwise exactly covers every effective concrete payment under §8.5/PB/APR. Non-winning bidders are informational parties only and do not sign the agreement or authorize settlement.
- (SAC-10) **Disposition and precedence.** A deterministic malformed/mismatched record, proof, receipt, rule, or agreement is `rejected`; unavailable or unorderable binding, key, finality, resolution, or fork evidence is `indeterminate`; only complete successful recomputation is `verified`. Both `rejected` and `indeterminate` fail the phase before agreement commitment. No discovery result, channel inbox, locally cached candidate list, producer timestamp, or party signature can turn an incomplete set into `verified`.
- (SAC-11) **Context-bound sealed commitment.** The complete-profile `bidHash` is the lowercase-hex `sha256("dacs-sealed-bid-context:v1:" || sha256(canonical_JCS(SealedBidCommitmentContext)) || salt_bytes)` where `SealedBidCommitmentContext` binds the exact `jobId`, complete `listingRef` (including `contentHash`), `phaseIndex`, CF-2-canonical `bidderClaim`, the bidder's own `channelId`, and the exact `SealedBid`, and `salt_bytes` is the raw decoded unpadded Base64URL `salt` (SE-7, at least 32 bytes). The fixed 32-byte inner digest makes the context/salt boundary unambiguous, mirroring the historical preimage. The record MUST carry every context member (`jobId`, `listingRef`, `phaseIndex`, `bidderClaim`, `channelId`, and on reveal `bid` and `salt`) so a replayer recomputes `bidHash` standalone. A reveal MUST repeat the referenced authoritative commit's `jobId`, `listingRef`, `phaseIndex`, `bidderClaim`, and `channelId`; the exact bid and decoded salt complete that commit's context for recomputation. A commitment or opening copied under another bidder, channel, job, listing, or phase recomputes to a different `bidHash` and is recorded `bid-hash-mismatch`, never an authoritative open.
- (SAC-12) **Commitment-domain dispatch and fail-closed boundary.** The complete profile uses only the `dacs-sealed-bid-context:v1:` commitment domain. The historical §8.4.3 `dacs-sealed-bid:v1:` preimage, its released bytes, and its audit semantics are frozen and MUST NOT be recomputed or accepted for a complete-profile record; the two domains are not interchangeable and MUST NOT be mixed within one selection. A reader MUST dispatch on the record/profile it is reading and fail closed on an unknown or mismatched commitment domain, digest framing, or `sealedAuctionRecordVersion`, with no fallback to the other formula or a second value decoder. An unknown/legacy reader that cannot recognize the complete-profile record or its commitment domain MUST reject the record before action under CORE §11.1.2.

**Substrate:** SR-2 + SR-4 + a registered candidate-set binding satisfying SAC-3/SAC-4. A substrate without that binding MUST refuse both complete phase kinds with a clear capability-missing result; it MUST NOT fall back to §8.4.3 while claiming completeness.

### 8.5 Agreement artifacts

The canonical output of any negotiation pattern is an `AgreementArtifact`. The
signed Listing's commitment phase selects exactly one artifact type. The
existing `AgreementDocument` and `PayeeBoundAgreementDocument` retain their
frozen meanings. The additive identity-bound pair applies CORE IBH-1..IBH-6;
its payee variant also applies every existing PB/APR obligation. The independent
`SealedSelectionAgreementDocument` applies SAC-8 and every PB/APR obligation,
but does not acquire identity-binding fields or companions. These five types and
their signing domains are mutually exclusive. The proposed identity-bound types
begin at their own version `"1"`; this section does not allocate a DACS-3 stage
minor number for them.

```
type AgreementTerms = {
  deliverable: DeliverableRef        // DACS-4 reference
  price: PriceTerm                   // DACS-4 reference
  // Present iff the pinned listing prices `metered`. First-class in terms so JCS places it
  // under every signature and the agreement hash. Quantity is `"0"` or `[1-9][0-9]*` (MTR-4).
  meteredQuantity?: { quantity: string; unit: string }
  rail?: PaymentRailRef              // present iff the pipeline has a concrete pay-* or pay-alternative phase; APR selection uses complete canonical bytes
  deadline: number                   // unix ms; settle-by deadline
  priceAnchor?: PriceAnchor          // optional informational audit record
  feeSchedule?: FeeSchedule          // optional disclosure-only fee structure (§8.5.3)
  additionalTerms?: Record<string, unknown>
}

type PayeeBoundAgreementTerms = {
  deliverable: DeliverableRef
  price: PriceTerm
  // Same metered carriage and canonical quantity contract as AgreementTerms (MTR-1..4).
  meteredQuantity?: { quantity: string; unit: string }
  rail?: PaymentRailRef
  deadline: number
  priceAnchor?: PriceAnchor
  feeSchedule?: FeeSchedule
  payoutBindings: PayoutBinding[]    // REQUIRED; exactly one entry for every concrete payment in the effective pipeline
  priorPaymentDispositionRef?: AttestationRef // present only when this fresh-job APR selection is an explicit replacement of a prior signed selection
  additionalTerms?: Record<string, unknown>
}

type AgreementDocument = {
  agreementVersion: "1"
  jobId: string
  listingRef: {
    listingId: string
    version: number
    contentHash: string              // pinned listing content hash
  }
  parties: AgreementParty[]
  terms: AgreementTerms
  derivedFromPattern: "fixed-price" | "rfq" | "sealed-envelope"
  derivedFromChannel?: {
    subnet: string
    lastMessageHash: string
  }
  generatedAt: number
  signatures: AgreementSignature[]
}

type PayeeBoundAgreementDocument = {
  payeeBoundAgreementVersion: "1"
  jobId: string
  listingRef: {
    listingId: string
    version: number
    contentHash: string              // pinned listing content hash
  }
  parties: AgreementParty[]
  terms: PayeeBoundAgreementTerms
  derivedFromPattern: "fixed-price" | "rfq" | "sealed-envelope"
  derivedFromChannel?: {
    subnet: string
    lastMessageHash: string
  }
  generatedAt: number
  signatures: AgreementSignature[]
}

type SealedSelectionAgreementDocument = {
  sealedSelectionAgreementVersion: "1"
  jobId: string
  listingRef: {
    listingId: string
    version: number
    contentHash: string
  }
  parties: AgreementParty[]
  terms: PayeeBoundAgreementTerms
  derivedFromPattern: "sealed-envelope"
  selectionReceiptRef: AttestationRef       // exact finalized SealedSelectionReceipt required by SAC-8
  derivedFromChannel?: {
    subnet: string
    lastMessageHash: string
  }
  generatedAt: number
  signatures: AgreementSignature[]
}

type IdentityBoundAgreementDocument = {
  identityBoundAgreementVersion: "1"
  jobId: string
  listingRef: {
    listingId: string
    version: number
    contentHash: string
  }
  parties: IdentityBoundAgreementParty[]
  terms: AgreementTerms
  derivedFromPattern: "fixed-price" | "rfq" | "sealed-envelope"
  derivedFromChannel?: {
    subnet: string
    lastMessageHash: string
  }
  generatedAt: number
  signatures: AgreementSignature[]
}

type IdentityBoundPayeeAgreementDocument = {
  identityBoundPayeeAgreementVersion: "1"
  jobId: string
  listingRef: {
    listingId: string
    version: number
    contentHash: string
  }
  parties: IdentityBoundAgreementParty[]
  terms: PayeeBoundAgreementTerms
  derivedFromPattern: "fixed-price" | "rfq" | "sealed-envelope"
  derivedFromChannel?: {
    subnet: string
    lastMessageHash: string
  }
  generatedAt: number
  signatures: AgreementSignature[]
}

type AgreementArtifact = AgreementDocument | PayeeBoundAgreementDocument
  | IdentityBoundAgreementDocument | IdentityBoundPayeeAgreementDocument
  | SealedSelectionAgreementDocument

type IdentityBoundAgreementArtifact = IdentityBoundAgreementDocument
  | IdentityBoundPayeeAgreementDocument

type AgreementParty = {

  role: "buyer" | "seller" | "bidder-non-winning"

  bundleHash: string                   // sha256 of the party's post-Vet IdentityBundle

  primaryClaim: ClaimReference         // pulled from bundle.presentedBy

  vetRecordRef: AttestationRef         // DACS-2 composite verification record

  encryptionKey?: string               // optional party encryption public key; declares which key the producer seals an encrypt-to-buyer deliverable to (DACS-4 §9.6.1). DV-3 checks the recipient identity and ciphertext commitment, not the envelope key or decryptability. Distinct from the signing key.

}

type IdentityBoundAgreementParty = {

  role: "buyer" | "seller" | "bidder-non-winning"

  bundleHash: IdentityBundleHash       // exact bare-lowercase IBH-1 digest of the complete post-Vet IdentityBundle with only presentation omitted for hashing

  primaryClaim: ClaimReference

  vetRecordRef: AttestationRef

  encryptionKey?: string

}

type PayoutBinding = {

  railId: string                       // with phaseIndex, the §9.5.1/PC-2 phase-anchor key

  phaseIndex: number                   // one entry per phase invocation, so PIPE-5 repeats carry distinct destinations deterministically

  payeeAddress: string                 // the rail-specific destination the payee binds by co-signing

}

// Optional: competitive context for best-execution audit.

type CompetitiveContext = {

  pattern: "rfq" | "sealed-envelope"

  receivedQuotes: Array<{

    fromParty: ClaimReference

    quoteHash: string                  // hash of the losing quote contents

    quoteRef?: AttestationRef

  }>

}

// AgreementArtifact.terms.additionalTerms MAY include "competitiveContext: CompetitiveContext".

// Optional: SR-3-attested reference price snapshot included in the agreement for audit purposes.
// Both parties sign the AgreementArtifact (including priceAnchor when present), so the snapshot
// becomes part of the agreement's content hash and cannot be altered after commitment.
//
// priceAnchor does NOT constrain terms.price — the agreed price may differ from the snapshot
// (e.g. due to negotiation, markup, or discount). Its purpose is to provide an auditable,
// consensus-backed reference point for price-discovery analysis and dispute context.

type PriceAnchor = {

  // The asset whose price is being snapshotted (e.g. "BTC", "ETH", "SOL").
  asset: string

  // The currency in which the price is expressed (e.g. "USD", "USDC").
  quoteCurrency: string

  // The price at snapshot time, in CD-1 canonical decimal form.
  price: string

  // The SR-3 DAHR attestation that produced this price snapshot.
  // attestationRef.anchor points to the on-chain commitment of the fetch;
  // attestationRef.contentHash is sha256 of the raw response body bytes.
  attestationRef: AttestationRef

  // The unix ms timestamp at which the SR-3 fetch was performed.
  // SHOULD match the timestamp in the DAHR on-chain commitment record.
  observedAt: number

  // The URL template used to fetch the price (e.g. exchange API endpoint).
  // Included so consumers can independently verify the data source.
  sourceUrl: string

}

type AgreementSignature = {

  party: ClaimReference

  algorithm: "ed25519" | "ecdsa-secp256k1" | "sr1-aggregate"

  value: string                        // unpadded Base64URL (CORE §B.7 SIG-6) over the artifact's domain-separated agreement hash

}
```

An artifact MUST carry exactly one supported discriminator from
`agreementVersion`, `payeeBoundAgreementVersion`,
`identityBoundAgreementVersion`, `identityBoundPayeeAgreementVersion`, and
`sealedSelectionAgreementVersion`. Multiple, missing, non-string, or unknown
discriminator values are invalid before signature or terms interpretation. A
reader MUST NOT strip or
rename a discriminator and retry under another schema.

`AgreementDocument` and `PayeeBoundAgreementDocument` retain their existing
`AgreementParty.bundleHash` string contract and validity under both historical
commitment-record types. Commitment kind is not artifact era. In particular, a
previously valid signed prefixed party hash remains valid when its agreement is
authenticated by either a `CommitmentRecord` or a
`FinalityCommitmentRecord`. A consumer MUST verify those original bytes and
MUST NOT normalise or re-sign them to satisfy the identity-bound profile.

Every `IdentityBoundAgreementParty.bundleHash` MUST satisfy CORE IBH-1/IBH-2.
Before requesting or accepting the first agreement signature, the producer
MUST validate the authenticated companion proofs under IBH-4/IBH-5. The
commitment handler and downstream consumers repeat that verification. The
non-payee identity-bound type preserves the legacy non-payee destination
meaning; it does not acquire PB-1..PB-3 by implication.

`SealedSelectionAgreementDocument` uses the unchanged `AgreementParty` shape,
not `IdentityBoundAgreementParty`. Its commitment input and output carry the
selection receipt required by SAC-8 and carry no identity-binding companion or
decision. No combined selection-and-identity agreement artifact is defined.

An accepted identity proof does not complete agreement admission. Before any
signature or commitment, the producer and consumer still validate the complete
signed Listing, mandatory negotiation-to-commit ordering, exact five-way
artifact/domain/phase dispatch, agreement/listing/job joins, authenticated
session roster, effective payment pipeline, and every payee/APR obligation
applicable below. These checks form one pre-action gate; none can be bypassed by
an IBH `verified` result.

`AgreementDocument` and `IdentityBoundAgreementDocument` MUST NOT carry
`terms.payoutBindings`, `terms.priorPaymentDispositionRef`, or
`selectionReceiptRef`. `PayeeBoundAgreementDocument` and
`IdentityBoundPayeeAgreementDocument` MUST NOT carry `selectionReceiptRef`.
All three payout-bearing types — `PayeeBoundAgreementDocument`,
`IdentityBoundPayeeAgreementDocument`, and `SealedSelectionAgreementDocument`
— require `terms.payoutBindings` and apply the same exact effective-pipeline
coverage.
For an ordinary listing that effective pipeline is the signed pipeline
unchanged; for `pay-alternative`, APR-4 places the selected concrete handler at
the projection phase's original index. Each entry's `railId` MUST equal that
concrete phase's `parameters.rail`; `phaseIndex` is its bare-integer pipeline
index. The `(railId, phaseIndex)` key MUST be unique. On every payout-bearing type,
`priorPaymentDispositionRef` remains action-bearing and MUST satisfy APR-6
before commitment or authorization. `IdentityBoundPayeeAgreementDocument`
inherits every PB payout, rail, tier, no-downgrade, and APR replacement rule;
identity binding cannot replace any of them.
`SealedSelectionAgreementDocument` additionally MUST carry the exact top-level
`selectionReceiptRef` required by SAC-8. These rules place every payment
destination, replacement claim, and complete selection result under every party
signature and the agreement hash while preserving the earlier artifact meanings.

#### 8.5.1 Canonical serialisation and signature

Each artifact follows the §B.2 canonical-form template, omitting the `signatures` field. Each `AgreementSignature.value` is computed over the payload selected by the required version discriminator:

| Artifact | Signed bytes |
| --- | --- |
| `AgreementDocument` | `"dacs-agreement:v1:" || agreement_hash` |
| `PayeeBoundAgreementDocument` | `"dacs-payee-bound-agreement:v1:" || agreement_hash` |
| `SealedSelectionAgreementDocument` | `"dacs-sealed-selection-agreement:v1:" || agreement_hash` |
| `IdentityBoundAgreementDocument` | `"dacs-identity-bound-agreement:v1:" || agreement_hash` |
| `IdentityBoundPayeeAgreementDocument` | `"dacs-identity-bound-payee-agreement:v1:" || agreement_hash` |

Every DACS-3 signature-envelope `value`, including channel-message, agreement,
commitment, and transcript signatures, MUST use CORE §B.7 SIG-6.

A verifier MUST select the artifact schema and signing domain before
interpreting `terms`. It MUST enforce the exclusive five-discriminator rule
above and MUST NOT strip an unknown discriminator or retry verification as
another artifact type. A signature valid under one agreement domain MUST fail
under all four other domains.

**Decimal amounts (CD-1).** Every `PriceTerm.amount` is in minimal-digit canonical decimal form per **rule CD-1 (CORE §B.2)** — producers canonicalise before the agreement hash, verifiers before the §8.5.2 price-band and price-equality comparisons.

**Verification & required signers.** Verifiers MUST recompute the canonical form, agreement hash, and domain-separated payload, and for each required party, resolve the primary claim’s key (per DACS-2 verification) and verify the signature. Required signers by pattern:

| Pattern | Required signers |
| --- | --- |
| negotiate-fixed-price | buyer + seller (the seller signature may be an auto-accept instance signature per §8.4.1) |
| negotiate-rfq | buyer + seller |
| negotiate-sealed-envelope / negotiate-sealed-envelope-procurement | agreement buyer + agreement seller after SE-8 role assignment (equivalently, listing publisher + winning bidder; non-winning bidders’ signatures are not required) |
| negotiate-sealed-envelope-complete / negotiate-sealed-envelope-procurement-complete | agreement buyer + agreement seller after SAC-9 role assignment (equivalently, listing publisher + receipt-proven winner; non-winning bidders’ signatures are not required) |

**`priceAnchor` canonical-form note.** `priceAnchor` is optional and **non-normative for agreement validity** — informational only. When present:

- it is included in the JCS canonical form (the same as any other field in `terms`) and is therefore covered by both parties’ signatures, and its `priceAnchor.price` MUST be in CD-1 canonical decimal form;
- **tolerance** — a verifier that does not understand `priceAnchor` MUST NOT reject the agreement on that basis, and its absence MUST NOT cause rejection;
- **audit use (conditional)** — when a consumer *does* use `priceAnchor` for audit, it MUST resolve `priceAnchor.attestationRef` to a valid SR-3 attestation and confirm `attestationRef.contentHash` equals sha256 of the raw response body.

#### 8.5.2 Listing conformance validation

A verifier MUST validate the agreement against its referenced listing — checked in order:

Before check 1, the verifier MUST validate the complete signed Listing under
§6.3.4 and PS-1..PS-3: exactly one recognized negotiation phase and exactly one
of the five agreement commitment phases MUST occur, with the commitment
immediately following negotiation. Omission, duplication, reversed order, an
unknown phase, or a negotiation kind inconsistent with `derivedFromPattern`
rejects before agreement signatures or commitment. The input `jobId`,
agreement `jobId`, authenticated `SessionContext.jobId`, Listing reference, and
commitment reference MUST all join exactly. The authenticated session roster
MUST match the agreement buyer/seller roles and primary claims; sealed-envelope
agreements additionally retain every allowed `bidder-non-winning` party without
inventing a `SessionParty` role. An identity-bound historical sealed path carries
one identity companion per such party; the complete selection path remains
companion-free.

1. **Currency** — `terms.price.currency` MUST equal the listing pricing currency (negotiable pricing → `bandCenter.currency`; fixed pricing → the listed price currency; metered pricing → `unitPrice.currency`). A band or equality comparison across differing currencies MUST be rejected **before any amount comparison**.
2. **Price within band** — first, if the pinned listing's `PricingSpec.kind` is not one this reader recognizes, the selected agreement commitment phase MUST reject with a recorded `unrecognized-pricing-kind` reason (rule MTR-5) and MUST NOT accept an agreement whose price it validated against no recognized pricing model — the fail-closed instance for the pricing union, the same discipline as check 8's `unresolvable-auctionMode`. Otherwise `terms.price` MUST satisfy the recognized kind:
   - *Negotiable pricing* — before comparing amounts, `terms.price.unit` and `bandCenter.unit` MUST either both be absent or both be present and match exactly. The amount MUST fall within the band declared by the negotiable variant's `minPct` / `maxPct` (non-negative percentages) around `bandCenter`. The admissible band is the **inclusive** interval [`bandCenter.amount × (100 − minPct) / 100`, `bandCenter.amount × (100 + maxPct) / 100`]. Each computed bound MUST be **rounded half-up to the number of fractional digits of `bandCenter.amount` in its CD-1 canonical form** (CORE §B.2) — NOT to any "currency precision", which is undefined at listing time (settlement precision is tied to `rail.asset.decimals`, not the listing currency) — then canonicalised per CD-1. `terms.price.amount`, compared as a full-precision CD-1 decimal, MUST be ≥ the lower bound and ≤ the upper bound (boundaries inclusive). A verifier MUST reject the listing if the computed lower bound is ≤ 0.
   - *fixed-price over negotiable pricing* — if `derivedFromPattern == "fixed-price"`, `terms.price` MUST instead equal `bandCenter` exactly per CD-1, not merely lie within the band (see PS-3).
   - *Fixed pricing* — equal to the listed price.
   - *Metered pricing* — `terms.meteredQuantity` MUST be present, `terms.meteredQuantity.unit` MUST equal the metered variant's `unit`, and `terms.price` MUST equal `max(minTotal ?? 0, unitPrice.amount × quantity)` in CD-1 canonical form, where `quantity = terms.meteredQuantity.quantity` (rules MTR-1..4). If `terms.meteredQuantity` is absent or its `unit` mismatches, the selected agreement commitment phase MUST reject.
3. **Rail** — `terms.rail` MUST be present if and only if the listing pipeline contains a concrete `PaymentPhaseType` or `pay-alternative` phase (PIPE-1, §9.5). For an ordinary concrete phase it MUST appear in `listing.acceptedRails` under the existing complete-reference comparison. For `pay-alternative`, it MUST full-canonical-value match exactly one signed `parameters.alternatives` member under APR-3; matching only `railId`, `railVersion`, or array position is insufficient. For a zero-pay (intake-only / settled-out-of-band) pipeline, `terms.rail` MUST be absent.
4. **Deliverable** — `terms.deliverable` MUST conform to the listing’s `offering.deliverable`: `terms.deliverable.deliverableType` MUST equal the listing `offering.deliverable` kind; `terms.deliverable.hash` MUST equal the canonical `DeliverableRef.hash` of the listing’s `offering.deliverable` (per §9.3); `terms.deliverable.schemaUrl` MUST equal the listing `offering.deliverable.schemaUrl` (both absent, or both present and equal).
5. **Deadline** — `terms.deadline` MUST be ≤ `committedAt + listing.terms.deadlineSecAfterCommit`. For a new `FinalityCommitmentRecord`, `committedAt` is the consensus timestamp in its finalized CORE §5.1 `AnchorReceipt` (§8.6); for a legacy `CommitmentRecord`, it is the signed legacy field after CA-8 cross-checks it against authenticated historical anchor time. This is the same objective, substrate-determined clock SE-2 uses — NOT the finality record's signed `createdAt` or the agreement's self-reported `generatedAt`, either of which a party could backdate to widen the settle window.
6. **Not expired** — the listing's `validity.notAfter` (if set) MUST be ≥ `committedAt`; the listing MUST NOT have expired between read and its agreement commitment phase (the §6.3.4 step-3 read-time check governs discovery; this re-check governs commit, closing the read-to-commit interval).
7. **Pattern** — `derivedFromPattern` MUST match the listing's pipeline-declared negotiation phase after mapping phase kind to agreement pattern: `negotiate-fixed-price` → `"fixed-price"`, `negotiate-rfq` → `"rfq"`, and all four historical/complete sealed-envelope phase kinds → `"sealed-envelope"`.
8. **Sealed-envelope role direction** — for `derivedFromPattern == "sealed-envelope"`, the agreement party roles and `terms.price` direction MUST match the pinned listing's sealed-envelope phase kind per SE-8 or SAC-9. If `auctionMode` is required but missing, or present but unresolvable/malformed, validation MUST reject with a recorded `unresolvable-auctionMode` reason. If the roles are inverted relative to the pinned mode, validation MUST reject before Settle. A complete phase additionally MUST resolve and reproduce `selectionReceiptRef` under SAC-8; a historical phase MUST NOT be relabelled complete by attaching that field.
9. **Artifact/commit-phase match** — apply this exact matrix before signature,
   terms, or identity-proof interpretation:

   | Signed Listing phase | Required artifact |
   | --- | --- |
   | `commit-agreement` | `AgreementDocument` |
   | `commit-payee-bound-agreement` | `PayeeBoundAgreementDocument` |
   | `commit-identity-bound-agreement` | `IdentityBoundAgreementDocument` |
   | `commit-identity-bound-payee-agreement` | `IdentityBoundPayeeAgreementDocument` |
   | `commit-selection-bound-agreement` | `SealedSelectionAgreementDocument` |

   Every off-diagonal pairing MUST be rejected. The two identity artifacts
   apply IBH; the selection artifact applies SAC-8 and no IBH companion. All
   three payout-bearing artifacts must also satisfy the exact effective-pipeline
   payout coverage in §8.5 and APR-5.
   Missing, duplicate, wrong-rail/index, or extra entries reject before Settle.
10. **Claimed replacement** — `terms.priorPaymentDispositionRef` MUST be absent unless this is a fresh-job replacement under a `pay-alternative` Listing. When present, the commitment handler MUST complete APR-6 disposition resolution, signature/writer/finality verification, exact prior Agreement/selection/index binding, exact `replacementJobId` equality with this Agreement's `jobId`, and closed-state proof checks before accepting the new Agreement. An unavailable otherwise-consistent disposition is `indeterminate`; an open, malformed, mismatched, reused-for-another-job, or disproven disposition rejects and permits zero replacement-rail authorization calls.

Checks 5 and 6 are the two `committedAt`-relative checks — see the ordering note below. Agreements failing any check MUST be rejected by the declared agreement commitment phase.

For a `pay-alternative` listing, checks 3 and 9 MUST recompute APR-3/APR-4 from the verified signed Listing, the Agreement bytes being verified, and the authenticated session-start rail definition; check 10 applies whenever a replacement is claimed. A caller-supplied projected phase, cached handler name, or unsigned prior-payment state is not agreement authority. The projection, payout, and replacement checks run before either Agreement signature is accepted and before the commitment handler can produce a commitment record.

**Metered pricing (MTR-1..5).** The `metered` `PricingSpec` variant (DACS-4) prices per unit of measured usage; its total is fixed only once the quantity is known, so it is computed into `terms.price` at commit and validated by check 2's metered arm.

- **(MTR-1)** `unitPrice.currency` defines the metered listing's pricing currency; `terms.price.currency` MUST equal it (check 1).
- **(MTR-2)** if `minTotal` is present, `minTotal.currency` MUST equal `unitPrice.currency`.
- **(MTR-3)** `unit` MUST be a non-empty label.
- **(MTR-4)** for a metered listing, `terms.price` MUST equal `max(minTotal ?? 0, unitPrice.amount × quantity)` in CD-1 canonical form, where `quantity = terms.meteredQuantity.quantity` is a **non-negative integer** count of whole `unit`s. The quantity string MUST use the canonical unsigned-decimal form `"0"` or `[1-9][0-9]*`; a sign, leading zero, decimal point, or exponent MUST be rejected. Where the raw job measurement is not a whole number of units, `quantity` MUST be rounded **up** (ceil) to the next whole unit, so two implementations derive the same quantity from the same job. `unitPrice.amount × quantity` is exact (a CD-1 decimal times a non-negative integer; no rounding in the product). To avoid an agreement that passes its commitment phase but cannot settle because its exact total exceeds a selected rail's asset precision (§9.13), a metered listing SHOULD express `unitPrice.amount` and `minTotal.amount` (when present) at a precision supported by every rail in `acceptedRails`. MTR-4 binds `terms.price` to the *declared* quantity; the binding of the declared quantity to the *actual* job is the buyer's computation co-signed by the seller — a co-signed assertion, dispute-visible via the deliverable, **not** a measurement-correctness proof.
- **(MTR-5)** a transacting reader MUST reject an agreement at its commitment phase when the pinned listing carries an unrecognized `PricingSpec.kind`, with a recorded `unrecognized-pricing-kind` reason (check 2). A pre-metered reader already refuses `kind: "metered"` at the DACS-1 §6.3.4 schema-conformance step because `PricingSpec` is a closed discriminated union. MTR-5 independently prevents an agreement commitment phase from treating an unrecognized kind as a vacuous pass and supplies the executable fail-closed guard for later pricing-kind additions. Together, the listing gate and commit gate ensure that a reader refuses a kind it cannot price rather than accepting an amount it validated against nothing (§11.1.2).

**Ordering of the `committedAt`-relative checks.** For a newly produced `FinalityCommitmentRecord`, checks 5 and 6 reference the consensus timestamp in its finalized SR-2 receipt (§8.6), which only exists *after* the signed record is submitted. The checks therefore run in two phases:

- **Pre-anchor (§8.6 step 3).** The value-independent checks — currency, price-band, rail, deliverable, pattern, sealed-envelope role direction, and artifact/commit-phase match — gate here. Check 10 (claimed replacement) also gates here where applicable. The orchestrator also runs a *provisional* check of the deadline and `notAfter` against the current clock.
- **Post-finality (authoritative).** Once the finality commitment is finalized, the orchestrator MUST derive `committedAt` from `AnchorReceipt.blockRef.timestamp` and re-evaluate checks 5 and 6. Any consumer/verifier reading that type MUST likewise derive and check the value from the verified receipt; it MUST NOT accept a party- or orchestrator-supplied timestamp as `committedAt`. Historical legacy records follow the CA-8 legacy arm instead.

A finality commitment whose receipt-derived `committedAt`, or a legacy commitment whose CA-8-verified signed `committedAt`, violates either check is invalid.

> **Note (non-normative).** The new type's separation of signed `createdAt` from receipt-derived `committedAt` removes the former circularity without mutating the frozen legacy type. The §6.3.4 read-time check still governs discovery.

#### 8.5.3 Fee disclosure (`feeSchedule`)

An `AgreementArtifact` MAY carry a `terms.feeSchedule` — an optional, signed pre-commit disclosure of the fee structure, for regulated-context cost transparency. It is **disclosure-only**: both parties sign it with the agreement, but it does **not** alter `terms.price` and a consumer **MUST NOT** gate settlement on it. It is the non-repudiable record that fees were disclosed before commit.

```
type FeeSchedule = {
  priceBasis: "inclusive" | "exclusive"     // REQUIRED when feeSchedule present: is terms.price all-in, or are fees added on top?
  items: FeeItem[]
  oneOffTotal: PriceTerm                     // sum of the non-recurring items; currency MUST equal terms.price.currency
  recurringTotal?: PriceTerm                 // sum of recurring items' per-period amounts; present iff any item carries recurrence
  minimumTermSeconds?: number                // subscription minimum commitment (disclosure)
  earlyTerminationFee?: FeeItem              // disclosure shape only; fee-bearing-cancellation semantics are governed by §10.3.1, not here
  disclosureNote?: string                    // optional free-text / regulatory-basis citation
}
type FeeItem = {
  kind: "network" | "platform" | "processing" | "spread" | "subscription" | "other"
  collector: ClaimReference | "substrate"    // who collects this fee; "substrate" for a network (validator) fee
  label?: string
  fixed?: PriceTerm                           // exactly one of { fixed, rateBps }
  rateBps?: number                            // basis points of terms.price.amount; resolved to an amount per DACS-4 §9.7.2
  toleranceBps?: number                       // network-fee reconciliation tolerance (§9.7.2); meaningful only for kind == "network"; absent ⇒ reconcile exactly
  recurrence?: {                              // present iff this is an ongoing/recurring fee — disclosure only, never a charge trigger
    period: "daily" | "weekly" | "monthly" | "quarterly" | "annual" | { everySeconds: number }
    count?: number                            // fixed number of charges; omit for open-ended
    until?: number                            // unix ms end bound (alternative to count)
  }
}
```

Normative:
- (FS-1) When `feeSchedule` is present, `priceBasis` is REQUIRED, and `oneOffTotal.currency` MUST equal `terms.price.currency`.
- (FS-2) Each `FeeItem` MUST carry **exactly one** of `fixed` / `rateBps`.
- (FS-3) `feeSchedule` is disclosure-only: it MUST NOT alter `terms.price`, and a consumer MUST NOT gate settlement on it. Whether the disclosed fees reconcile against actual settlement is an **informational** check defined in DACS-4 §9.7.2.
- (FS-4) A `recurrence` block **discloses a committed ongoing cost** — it MUST NOT be read as a charge trigger and MUST NOT appear in any settlement-gating path. Recurring *settlement* is out of scope here (modelled as a sequence of correlated sessions; see the streaming/subscription roadmap item).
- (FS-5) `earlyTerminationFee` is a disclosure shape only; the semantics of a fee-bearing cancellation are governed by the §10.3.1 cancellation rules, not by this field.

### 8.6 Agreement commitment phases

The five DACS-3 agreement commitment phases share the commitment-record shape
below, but their input schemas and context-delta keys are distinct. The two
identity-bound inputs carry authenticated companion artifacts without changing
`SessionContext`, `AgreementParty`, or the other phase inputs. The independent
selection-bound input and output carry only the SAC-8 receipt reference and do
not carry identity companions.

```
type CommitAgreementInput = {
  jobId: string
  agreement: AgreementDocument
  listingRef: { listingId: string; version: number; contentHash: string }
  sessionContext: SessionContext
}
type CommitAgreementOutput = PhaseHandlerResult & {
  contextDelta: {
    "commit-agreement": {
      agreementHash: string
      anchorTxRef: TxRef
      anchorReceipt: AnchorReceipt
      committedAt: number
    }
  }
}

type CommitPayeeBoundAgreementInput = {
  jobId: string
  agreement: PayeeBoundAgreementDocument
  listingRef: { listingId: string; version: number; contentHash: string }
  sessionContext: SessionContext
}
type CommitPayeeBoundAgreementOutput = PhaseHandlerResult & {
  contextDelta: {
    "commit-payee-bound-agreement": {
      agreementHash: string
      anchorTxRef: TxRef
      anchorReceipt: AnchorReceipt
      committedAt: number
    }
  }
}

type CommitSelectionBoundAgreementInput = {
  jobId: string
  agreement: SealedSelectionAgreementDocument
  listingRef: { listingId: string; version: number; contentHash: string }
  sessionContext: SessionContext
}
type CommitSelectionBoundAgreementOutput = PhaseHandlerResult & {
  contextDelta: {
    "commit-selection-bound-agreement": {
      agreementHash: string
      selectionReceiptRef: AttestationRef
      anchorTxRef: TxRef
      anchorReceipt: AnchorReceipt
      committedAt: number
    }
  }
}

type IdentityBoundAgreementCompanion = {
  identityBundle: IdentityBundle
  compositeRecord: CompositeVerificationRecord
}

type CommitIdentityBoundAgreementInput = {
  jobId: string
  agreement: IdentityBoundAgreementDocument
  listingRef: { listingId: string; version: number; contentHash: string }
  sessionContext: SessionContext
  identityBindingCompanions: IdentityBoundAgreementCompanion[]
}
type CommitIdentityBoundAgreementOutput = PhaseHandlerResult & {
  contextDelta: {
    "commit-identity-bound-agreement": {
      agreementHash: string
      anchorTxRef: TxRef
      anchorReceipt: AnchorReceipt
      committedAt: number
      identityBindingDecision: "verified"
      identityBindingCompanions: IdentityBoundAgreementCompanion[]
    }
  }
}

type CommitIdentityBoundPayeeAgreementInput = {
  jobId: string
  agreement: IdentityBoundPayeeAgreementDocument
  listingRef: { listingId: string; version: number; contentHash: string }
  sessionContext: SessionContext
  identityBindingCompanions: IdentityBoundAgreementCompanion[]
}
type CommitIdentityBoundPayeeAgreementOutput = PhaseHandlerResult & {
  contextDelta: {
    "commit-identity-bound-payee-agreement": {
      agreementHash: string
      anchorTxRef: TxRef
      anchorReceipt: AnchorReceipt
      committedAt: number
      identityBindingDecision: "verified"
      identityBindingCompanions: IdentityBoundAgreementCompanion[]
    }
  }
}
```

**Procedure.** The applicable commitment handler MUST:

1. resolve and verify the complete exact signed Listing; require PS-1..PS-3's
   sole recognized negotiation immediately followed by the sole agreement
   commitment; require the five-way phase/artifact matrix in §8.5.2; and reject
   every unknown phase or missing, dual, or relabelled discriminator before
   signature or terms interpretation;
2. select the matching agreement domain, compute `agreementHash =
   sha256(canonical_JCS(agreement))` with signatures omitted, and verify every
   required agreement signature;
3. for either identity-bound phase, require one companion for every agreement
   party and no extras, then run CORE IBH-1..IBH-5. Each expected nonce and the
   exact accepted bundle bytes/result come from the verifier's authenticated
   retained admission for this `jobId` and presenter, not from a candidate
   field; this is reverification of an already consumed challenge, not a new
   nonce acceptance. Roles come from the verified agreement and signed Listing.
   The handler ignores caller role labels and requires a unique companion/CVR
   join. `rejected` returns `ok: false` with no anchor;
   `indeterminate` returns `ok: false`, `errorClass: "substrate"`, and an
   identity-binding reason without changing it to invalid. Neither result may
   solicit a signature, commit, pay, or release value. Existing phases skip
   this step and retain their prior validity rules;
4. require the input, agreement, authenticated session, Listing, and later
   commitment to join on exact `jobId` and references; verify the retained
   session buyer/seller role, primary-claim, and bundle-digest roster; then
   validate the agreement against the listing per §8.5.2, including the
   authenticated effective payment pipeline, exact payout coverage on all three
   payout-bearing types, any signed APR disposition, and SAC-8 receipt
   reproduction on the selection-bound type. The **value checks**
   (currency / band / rail / deliverable / pattern) gate **here**; the two
   **`committedAt`-relative checks** (deadline, `notAfter`) are re-evaluated
   against the finalized receipt timestamp after step 7. Any validation failure
   MUST cause the phase to fail with class `permanent`;
5. construct a `FinalityCommitmentRecord`. The earlier `CommitmentRecord` remains a read-only legacy artifact so historical sessions stay verifiable:

```
// Legacy artifact produced by DACS-3 v0.1-v0.3. New producers MUST NOT emit it.
type CommitmentRecord = {
  dacsVersion: "1"
  jobId: string
  agreementHash: string
  listingRef: { listingId: string; version: number; contentHash: string }
  parties: ClaimReference[]          // primary claims of signing parties
  pattern: "fixed-price" | "rfq" | "sealed-envelope"
  committedAt: number                // legacy signed field; validated against the historical anchor
}

// Additive new artifact introduced by DACS-3 v0.4.
type FinalityCommitmentRecord = {
  finalityCommitmentVersion: "1"     // structural discriminator; mutually exclusive with dacsVersion
  jobId: string
  agreementHash: string
  listingRef: { listingId: string; version: number; contentHash: string }
  parties: ClaimReference[]          // primary claims of signing parties
  pattern: "fixed-price" | "rfq" | "sealed-envelope"
  createdAt: number                  // unix ms; record-construction time, inside the signed scope
  signature: {
    algorithm: "ed25519" | "ecdsa-secp256k1" | "sr1-aggregate"
    signer: ClaimReference            // authenticated session orchestrator
    value: string                     // unpadded Base64URL, CORE §B.7 SIG-6
  }
}

type AgreementCommitmentRecord = CommitmentRecord | FinalityCommitmentRecord
```

6. set `createdAt`, sign the new record over the domain-separated payload `"dacs-finality-commitment:v1:" || sha256(canonical_JCS(finalityCommitmentRecord_without_signature))`, and submit it via SR-2 at logical address `dacs3:commit:{jobId}`;
7. wait for and verify a CORE §5.1 `finalized` `AnchorReceipt` binding that logical address, the native address, record content hash, transaction, writer, and nonce; derive `committedAt` exclusively from `anchorReceipt.blockRef.timestamp`; then run the authoritative §8.5.2 checks 5 and 6. If the binding's finality profile declares inclusion final, one receipt MAY establish `included` and `finalized`;
8. return `agreementHash`, `anchorTxRef`, `anchorReceipt`, and receipt-derived `committedAt` under the executing phase's context-delta key. An identity-bound output additionally returns the verified companions and `identityBindingDecision: "verified"`; a consumer MUST reverify them and MUST NOT trust that label. The selection-bound output instead returns its exact `selectionReceiptRef` and no identity fields. A handler MUST NOT return `ok: true` when finality or any required proof remains pending.

**Conformance.**

- (CA-1) The orchestrator MUST NOT advance to any DACS-4 payment, value release, or irreversible delivery until the listing's declared agreement commitment phase returns `ok: true` with a verified `finalized` `anchorReceipt`. Signatures alone permit commitment submission, not irreversible effects.
- (CA-2) Commitment records MUST be anchored on the public chain (not in a private channel).
- (CA-3) Once either commitment-record type is anchored, its canonical record content is immutable for that `jobId`. A re-commitment that changes that content—including an attempt to replace a legacy record with a finality record or vice versa—MUST be rejected. This does not prohibit CORE §5.1 replacement of the **carrying native transaction** when the replacement carries byte-identical canonical record content at the same logical address and the replacement receipt is independently verified.
- (CA-4) The agreement artifact itself MAY be anchored separately (publicly or privately). For institutional flows, the agreement artifact is typically NOT anchored on the public chain — only its hash is. Parties retain the agreement artifact off-chain (or encrypted-anchored). For `negotiate-fixed-price` and `negotiate-rfq`:
  - The phase itself anchors nothing for the agreement. The commitment of §8.6 step 6, written by the following commitment phase, is the only agreement record that negotiation and commitment have to put on the chain.
  - Negotiation succeeds when the negotiation handler returns `ok: true`. On success, the output MUST carry the `agreementHash` of the signed agreement (§8.6 step 2) in the lowercase-hex form of CORE §B.7.
  - It MAY also carry `agreementRef`, naming any one separate anchor, but only when the orchestrator has verified that the agreement is Anchored there (CORE §B.2: `included` or stronger). The reference's `contentHash` MUST equal `agreementHash`, so an anchor whose content does not resolve to that hash under DACS-2 §7.5.2, such as ciphertext, is not named.
  - DACS-5 §10.4.3 requires `agreementRef` in the bundle after a successful commitment. A completed bundle needs the referenced agreement finalized and independently resolvable (CORE §5.1 SR2-9).

  **Example.** The handler returns `ok: true` with only `agreementHash` under `contextDelta["negotiate-fixed-price"]`. After commitment succeeds, the producer anchors the signed agreement separately. It puts the resulting `agreementRef` in the bundle with `contentHash` equal to the original `agreementHash`.

  > **Note (non-normative).** A future rule for encrypted agreements would need to define who may decrypt and how to verify both the stored ciphertext and the recovered signed agreement.

- (CA-5) A commitment handler MUST enforce the exact five-way phase/artifact
  matrix before signature or listing-term interpretation. It MUST reject every
  off-diagonal pair and MUST NOT coerce an artifact by dropping or renaming a
  discriminator, `terms.payoutBindings`, `selectionReceiptRef`, or
  identity-binding data.
- (CA-6) **Commitment authority.** The authenticated session orchestrator is the protocol authority for the commitment phase. For a `FinalityCommitmentRecord`, a consumer MUST verify its embedded signature under `"dacs-finality-commitment:v1:"` against that orchestrator's primary claim. For a legacy `CommitmentRecord`, it MUST verify the historical external/carried signature under `"dacs-commitment:v1:"`. The SR-2 transaction submitter, deployer, owner, and native address MUST NOT establish agreement authority or a buyer/seller role.
- (CA-7) **Agreement binding.** A consumer MUST verify the agreement's required party signatures, recompute `agreementHash`, and match it to the applicable `AgreementCommitmentRecord`. It MUST select identity or selection binding from the authenticated Listing phase and agreement type, never from the commitment-record kind. Either old agreement type retains its historical validity under either commitment record. Either identity-bound type additionally requires CORE IBH-1..IBH-6; the independent selection-bound type instead requires SAC-8 and no identity companion. When CA-4 is used, the separate agreement anchor's deployer, owner, and native address MUST NOT affect acceptance.
- (CA-8) **Timestamp separation.** `FinalityCommitmentRecord.createdAt` is signed construction metadata. Its authoritative `committedAt` is not a record field: it is the consensus timestamp of the verified finalized receipt. A consumer MUST reject a finality-commitment flow that substitutes `createdAt`, `observedAt`, an RPC response time, or an indexer timestamp for `committedAt`. When consuming a legacy `CommitmentRecord`, a new reader MUST verify that its signed `committedAt` equals the authenticated historical anchor timestamp; mismatch is rejected.
- (CA-9) **Minor-safe type distinction.** A producer conforming to DACS-3 v0.4 or later MUST emit `FinalityCommitmentRecord`, never the legacy type. A reader MUST select the commitment-record type before signature or timestamp interpretation: exactly one of `dacsVersion: "1"` or `finalityCommitmentVersion: "1"` MUST be present. Both, neither, or an unsupported discriminator MUST be rejected. Independently, it MUST select exactly one of the five agreement discriminators and require the matching commitment phase before interpreting terms. A reader MUST NOT coerce types by dropping `committedAt`, `createdAt`, `signature`, payout/selection bindings, identity companions, or a discriminator. Readers that do not implement a new type safely reject it as unsupported under CORE §11.1.2.
- (CA-10) **Legacy-agreement activation gate.** For a Listing whose effective
  pipeline contains a DACS-4 `PaymentPhaseType`, the commitment handler MUST
  resolve the DACS-4 §9.5.1 `LegacyAgreementActivationCheckpoint` under LAA-1
  before selecting an agreement artifact. At or after activation it MUST reject
  `commit-agreement` and require a payee-bound commitment —
  `commit-payee-bound-agreement` or the stronger
  `commit-identity-bound-payee-agreement`; authenticated pre-activation absence
  permits the historical phase only before activation. Unavailable, conflicting,
  pruned, reorged or otherwise indeterminate checkpoint authority MUST NOT
  authorize a legacy pay-bearing commitment. A commitment `pass` carries zero
  payment side effects: it selects and anchors an agreement, and the later
  DACS-4 payment re-runs LAA-1..LAA-7 against the payment effect before any
  irreversible settlement. If that exact commitment finalizes strictly before
  activation, it still carries zero post-checkpoint payment authority by
  itself. LAA-3 MAY later return `transition-only` only when the actual
  `PaymentPhaseInput` was also projected into the distinct role-bound DACS-4
  `LegacyPaymentReservation` (buyer and seller, plus the authenticated session
  orchestrator iff distinct) and that reservation's
  verified finalized receipt is strictly before activation. The commitment and
  reservation create no authority to substitute, expand, reprice, repeat, or
  add payment. A legacy commitment or reservation first finalized at or after
  activation is rejected. Payee-bound commitment remains available without
  using uncertainty to fall back to the legacy path. A zero-pay pipeline is outside LAA and
  may retain `commit-agreement`.

**Identity-bound outer-type inventory.** The stronger contract changes only
where a distinct type or phase makes the action-bearing meaning visible:

| Existing carrier | Disposition and selection boundary |
| --- | --- |
| `AgreementParty` and `CompositeVerificationRecord` | unchanged; the new nested `IdentityBoundAgreementParty` and phase-specific companion validation carry IBH |
| `CommitmentRecord` and `FinalityCommitmentRecord` | unchanged; `agreementHash` is generic and commitment kind never selects artifact era |
| `AttestationRef` and terminal `agreementRef` | unchanged; after fetch, the signed Listing phase requires exact discriminator, hash, domain, and signatures |
| `SessionContext`, `SessionParty`, and `BundleParty` | unchanged; identity-bound phase consumers apply conditional checks without changing old records |
| `PaymentPhaseInput` | unchanged; DACS-4 defines a distinct identity-bound input contract for the new path |
| `AttestationBundle`, `FaultAttestationBundle`, and `EvidenceBoundFaultAttestationBundle` | unchanged; their signed `phaseSummary` plus the signed Listing selects terminal identity-bound verification |
| `BundleBinding` | unchanged; it authenticates the fetched outer bundle and does not classify the referenced agreement |

An outer signature or type label cannot upgrade a fetched agreement. Every
consumer must finish the post-fetch dispatch before commitment, payment,
terminal admission, or reputation counting.

> **Note (non-normative).** The orchestrator is accountable for causing the commitment phase to anchor successfully. It need not be the raw substrate key recorded as a StorageProgram deployer or owner. A buyer- or seller-submitted transaction therefore does not change which parties authored the agreement; their agreement signatures and the committed hash establish that fact.

### 8.7 Channel transcript and disclosure

Negotiation channels produce a transcript: the ordered sequence of signed messages between participants. The transcript is private to channel members. When a transcript is anchored (see disclosure policies below), its signature is computed over the domain-separated payload "dacs-transcript:v1:" || sha256(canonical_JCS(transcript_without_signatures)) per §B.7.

```
type ChannelTranscript = {
  transcriptVersion: "1"
  channelId: string
  members: ClaimReference[]
  messages: CanonicalChannelMessage[]
  generatedAt: number
  signatures: TranscriptSignature[]
}
```

**Default disclosure: none.** By default, the transcript is not anchored on the public chain. Only the agreement hash (via the applicable agreement commitment phase) is public. The DACS-1 listing’s terms.transcriptDisclosurePolicy controls this per-listing:

- "none" (default) — transcripts stay in the channel; no anchoring required.
- "encrypted-anchored-recommended" — orchestrators SHOULD anchor transcripts encrypted to channel members; not required.
- "encrypted-anchored-required" — orchestrators MUST anchor encrypted transcripts; absence of transcript anchor MUST fail the phase. Recommended for sessions whose counterparty is a regulated entity that may be subject to subpoena.

If all channel members consent, the transcript MAY be encrypted to the member set and anchored via SR-2. The AgreementArtifact.derivedFromChannel.lastMessageHash provides a verifiable hook from the public agreement to the (private) transcript; for an RFQ, RFQ-14 says which message it names. A future DACS standard (proposed DACS-X dispute) MAY require selective transcript disclosure under signed party agreement or arbitrator order. v0.1 does not specify dispute resolution; parties intending to support dispute SHOULD anchor encrypted transcripts at agreement time so disclosure is technically possible later.

### 8.8 Pattern selection by listing

A DACS-1 listing’s pipeline declares which negotiation pattern is used. Each PhaseStep of kind negotiate-* specifies the pattern and its parameters.

**Validation.**

- (PS-1) A pipeline MUST contain exactly one negotiate-* phase.
- (PS-2) A pipeline MUST contain exactly one agreement commitment phase — one
  of `commit-agreement`, `commit-payee-bound-agreement`,
  `commit-identity-bound-agreement`, or
  `commit-identity-bound-payee-agreement`, or
  `commit-selection-bound-agreement` — immediately following the negotiate-*
  phase. A complete sealed phase MUST use `commit-selection-bound-agreement`;
  that commitment phase MUST NOT follow fixed-price, RFQ, or a historical
  sealed phase. Neither identity-bound phase may pair with a complete sealed
  phase because no combined selection-and-identity artifact is defined.
- (PS-3) The listing’s pricing model MUST be compatible with the chosen pattern: negotiate-fixed-price MUST be fixed, negotiable (in which case fixed-price uses the band’s centre), or metered (the rate is fixed and units are measured, so the total is deterministic and acceptance is the negotiation); negotiate-rfq MUST be negotiable or metered; all historical and complete sealed-envelope phase kinds MUST be auction. A metered listing MUST therefore use negotiate-fixed-price or negotiate-rfq.

**Fallback to fixed-price.** A listing offering negotiate-rfq MAY declare fixedPriceFallback: true in the pipeline step. When true, a buyer that does not wish to negotiate MAY signal acceptance of the listed centre-price via negotiate-fixed-price. The orchestrator selects which pattern runs based on buyer signal. The fallback path produces the artifact selected by the listing's agreement commitment phase with derivedFromPattern: "fixed-price".

**Multi-quote RFQ (deferred to v0.2).** The v0.1 negotiate-rfq phase is bilateral (one buyer, one seller). Real institutional RFQ is often one-to-many — a buyer queries N liquidity providers, collects quotes, picks one. v0.1 does not support multi-quote RFQ directly; the closest pattern is negotiate-sealed-envelope with selectionRule: first-acceptable or lowest-price. A first-class negotiate-multi-quote phase is anticipated for v0.2.

### 8.9 Conformance summary

| Role | Requirements |
| --- | --- |
| Channel implementation | CH-1 through CH-16; current message/signature wire; strict historical import; failure detection |
| negotiate-fixed-price | §8.4.1 procedure; signature collection; output per CA-4 |
| negotiate-rfq | §8.4.2 procedure; RFQ-1 through RFQ-15; closed turn bodies; one turn count; accept bound to the most recent turn; checks before signing; one signed Agreement per `jobId`; channel turn timeouts; output per CA-4 |
| negotiate-sealed-envelope / negotiate-sealed-envelope-procurement | §8.4.3 procedure; SE-1 through SE-9; deterministic selection; rule-ref content-hash binding; mode-bound role assignment; same-bidder commit authority |
| complete sealed-envelope phases | §8.4.4 SAC-1 through SAC-12; authenticated current complete set; typed context-bound bidder records; built-in deterministic price selection; reproducible selection receipt; selection-bound agreement |
| all five agreement commitment phases | CA-1 through CA-10; exact five-way dispatch; artifact-specific signature; identity proof only on the two identity-bound phases; SAC-8 only on the selection-bound phase; finalized receipt; timestamp separation; minor-safe type distinction; legacy-agreement activation gate for pay-bearing pipelines; conformance validation |
| Listing publisher | PS-1 through PS-3 |
| Substrate without SR-4 | MUST support negotiate-fixed-price; MUST refuse RFQ and every sealed-envelope phase with a clear substrate-capability-missing error |
| Substrate without a SAC-3 candidate-set binding | MUST refuse both complete sealed-envelope phases; MUST NOT fall back to a historical sealed phase while claiming completeness |

### 8.10 Rationale

**Three patterns vs more/fewer/open.** Three is the smallest set covering the demonstrated surface: fixed-price (micropayments, SaaS), RFQ (institutional bilateral), sealed-envelope (sealed-bid procurement). Open registries lose conformance testability; more patterns (english/dutch auction, multi-round delta-RFQ) are deferred to v2.

**Closed pattern set vs open.** A closed set lets every conforming orchestrator handle every conforming listing; an open set lets listings declare unsupported patterns — fragmentation by design.

**Common agreement terms across patterns.** Settle and Verify consume agreements regardless of how negotiated, so all five agreement artifact types use the same pattern-agnostic term families; pattern-specific data lives in `additionalTerms` / optional fields. Each payout-bearing artifact makes the action-bearing destination contract structurally rejectable by readers that do not support it, while each identity-bound artifact does the same for IBH and the independent selection artifact does the same for SAC-8.

**Transcript private by default vs anchored-encrypted.** Default-anchoring transcripts is expensive and adoption-hostile (operators won't anchor negotiation history, even encrypted). Default-private with opt-in anchoring matches institutional practice; regulated flows opt in.

**Agreement commitment as a separate phase.** A separate phase makes the on-chain commitment visible in the pipeline, lets the orchestrator validate signature/conformance before binding, and gives Settle/Verify a clear hook; implicit commitment hides the binding moment and complicates recovery. Distinct legacy and payee-bound phase kinds also give older listing readers a structural refusal point.

**SR-4 abstract, not a fixed realisation.** Substrates may realise it via private subnets (Demos), TEEs, permissioned channels, or zk-confidential channels; DACS-3 specifies the abstract capability and per-pattern requirements, not a winner.

**Sealed-envelope: commit before public opening.** The on-chain commit hash prevents back-dating/repudiation and keeps the bid confidential before the deadline. The later signed public opening makes timeliness, candidate completeness, and winner reproduction independently auditable. This profile prioritizes verifiable fair selection over post-award secrecy of losing bids; a future zero-knowledge selection profile would require a distinct proof system and phase type.

### 8.11 Backwards compatibility

**Legacy agreement activation.** DACS-3 v0.6 does not change the signed
`AgreementDocument` or `PayeeBoundAgreementDocument` shapes. CA-10 consumes the
distinct DACS-4 governed checkpoint before selecting the already-distinct
commitment phase for a pay-bearing session. A pre-CA-10 producer can still
verify and display historical legacy agreements, but it does not enforce the
current activation profile and MUST NOT claim that conformance. Zero-pay
pipelines retain the old agreement option because no runtime payout destination
is introduced.

**Commitment records.** DACS-3 v0.4 adds `FinalityCommitmentRecord` as a distinct artifact type; it does not mutate the v0.1-v0.3 `CommitmentRecord`. New producers emit only the finality type. New readers retain the legacy validation arm for historical audit, including the `"dacs-commitment:v1:"` signature and the cross-check between its signed `committedAt` and authenticated historical anchor time. Legacy readers encounter `finalityCommitmentVersion` instead of `dacsVersion` and reject the unsupported type before acting, as required by CA-9 and CORE §11.1.2.

**Negotiation output.** In DACS-3 v0.6 the `agreementRef` of a `negotiate-fixed-price` or `negotiate-rfq` output is optional under CA-4, so a reader that required it has to accept its absence. A producer that anchors the agreement separately and returns a matching `agreementRef` stays conformant within the same corrective profile.

**Complete sealed-envelope selection.** DACS-3 v0.6 does not retrofit completeness into the historical `negotiate-sealed-envelope` phase or either earlier agreement type. It adds two negotiation phase kinds, one agreement type, one commitment phase, typed bidder records, and a selection receipt. An older reader rejects the unknown phase/type before action. Historical auctions remain reproducible only to the extent of the records their released semantics supplied and MUST NOT be relabelled SAC-complete. New publishers requiring omission resistance use the complete profile; this is additive new-type refusal, not an optional action-bearing field.

**Identity-bound agreement types.** The two earlier agreement types retain
their existing bytes, domains, field meanings, and validity under both
commitment-record forms. A prefixed historical hash is neither upgraded nor
re-signed. The two new discriminators and signed Listing phases are the only
entry to CORE IBH-1..IBH-6. An older reader refuses those phases and artifacts
as unsupported; a current reader refuses an old artifact when the caller or
signed Listing explicitly requires the stronger contract.

**Channel acknowledgement.** `ChannelReceipt` (§8.3.4) is a new artifact type;
`CanonicalChannelMessage`, its `type` set, and its signature domain are
unchanged. A timely reply under CH-14 suffices for delivery. Proof of exact
content requires a receipt under CH-16. A reader that does not know the type
refuses it as unsupported and leaves the message unacknowledged by it.

**RFQ turn bodies.** DACS-3 v0.6 defines the `negotiate-rfq` message bodies, which had no form before. This is a breaking pre-v1 correction under CORE §11.1.2, inside the boundary that already replaces the channel-message wire. The signed envelope, its domain, and the type set are unchanged, so every reader of the v0.6 CH-7/CH-8 channel-message wire still verifies these messages. An implementation has to write the RFQ-6 forms, because a turn without one gives no terms. It also counts turns under RFQ-8 and exchanges the Agreement under RFQ-12. DACS-5 SPA-2 resolves a message by its envelope and does not apply the body check.

**Institutional RFQ workflows.** A negotiate-rfq run maps to existing bilateral RFQ as a Bloomberg-chat RFQ maps to a Symphony RFQ: same semantic shape, different transport (the SR-4 channel). Existing desks wrap their negotiation logic as a DACS-3 phase without changing it.

**Sealed-bid government procurement.** negotiate-sealed-envelope-procurement covers FAR Part 14's commit-then-reveal with cryptographic commitment (vs physical envelopes); the selection-rule abstraction (lowest-price / first-acceptable / rule-ref) covers FAR's "lowest responsive responsible bidder" and "best value". EU/UK equivalents map similarly.

**Off-chain negotiation systems.** An existing RFQ system / procurement portal / B2B negotiation tool MAY serve as the SR-4 channel provided it satisfies CH-1..CH-16. Its transport remains private to that system, but current DACS messages carried through it use the CH-7/CH-8 wire; the public-chain binding and agreement shape are the other DACS-3 additions.

**ERC-8183 escrow.** A DACS-3 agreement whose `terms.rail` is an EVM rail MAY reference an ERC-8183 escrow as the settlement vehicle; the DACS-4 rail definition carries the contract address.

**Future patterns.** New patterns (auctions, multi-round delta-RFQ) are added via the DACS-3 version process — registering the phase-handler contract, parameters, and substrate requirements.

### 8.12 Security considerations

**Channel-operator censorship.** *Threat:* the SR-4 channel operator drops messages, preventing a party from responding within the timeout. *Mitigation:* CH-4 mandates liveness detection. Members observing missed deliveries (no acknowledgement from a quorum) MUST treat the channel as failed. On Demos, Private Negotiation provides per-message acknowledgements; equivalent SR-4 implementations on other substrates SHOULD do the same. In a channel with two members, §8.3.4 defines what acknowledges a message; a delivery notice from the channel operator alone does not.

**Channel-operator forking.** *Threat:* the channel operator shows different views to different members, creating mutual misunderstanding. *Mitigation:* channel message envelopes carry monotonic sequence numbers and signatures; members SHOULD periodically exchange "current state" attestations and detect forks. SR-4 implementations are expected to provide a tamper-evident message log.

**Replay of offers across sessions.** *Threat:* an attacker captures a signed offer from session A and replays it in session B. *Mitigation:* the channel message envelope includes channelId and sequence (per-channel monotonic). This defence holds only if channelId is unique per session: **(CH-6) channelId MUST be unique per session** — the substrate MUST derive a per-session-unique channelId, and an orchestrator MUST reject a session that reuses a channelId from a prior session. (Without CH-6 the replay defence is vacuous: a reused channelId would let a session-A offer verify in session B.) Given CH-6, an offer replayed into a different channel fails signature verification because the channelId differs; replayed in the same channel it duplicates a sequence number and is rejected.

**Signature stripping or rebinding between channel and agreement.** *Threat:* an attacker takes a signature produced inside the channel and reuses it on a different agreement artifact. *Mitigation:* channel-message signatures are over the message envelope (including channelId); agreement-artifact signatures are over the artifact-specific domain and agreement hash (which includes jobId, listingRef, and all terms). The scopes are non-overlapping; neither a channel signature nor one agreement type's signature validates as the other agreement type.

**Sealed-envelope front-running.** *Threat:* a bidder learns competitors’ bids before reveal. *Mitigation:* *before reveal*, bids stay encrypted in the channel and only the bid hash is public; *at reveal*, openable `{bid, salt}` records are anchored publicly (§8.4.3 step 4 — intentional, so relay-suppression resistance and SE-3 timestamping work). The channel’s confidentiality ensures non-members cannot read pre-reveal bids; the cryptographic commitment ensures the bidder cannot change their bid after observing competitors at reveal time (the only residual move — delaying one's own reveal to read earlier ones — yields nothing actionable, since the delayer's bid is already committed). Operators SHOULD use SR-4 implementations with member-exclusive encryption.

**Sealed-envelope post-deadline submission.** *Threat:* a bidder submits a commit after commitDeadline, claiming clock skew. *Mitigation:* SE-2 mandates the commit’s public-chain anchor timestamp (objective, substrate-determined) be ≤ commitDeadline. Clock skew at the bidder is irrelevant; the chain decides the timestamp.

**Sealed-envelope same-bidder commit swapping.** *Threat:* one bidder anchors multiple in-window commitments and waits until reveal time to open whichever committed bid is then more favourable. Different implementations might also choose earliest, latest, or reject-all and derive different winners from the same anchored record set. *Mitigation:* SE-9 makes the earliest SR-2-anchored commit authoritative, uses ascending lowercase-hex `bidHash` as the same-anchor total-order limb, and makes every later same-bidder commit inert. A reveal opening only a later commit is excluded.

**Agreement-listing mismatch.** *Threat:* a signed agreement contains terms outside the listing’s pricing band or with an unaccepted rail. *Mitigation:* validation rules; the declared agreement commitment phase must reject. Both sides also SHOULD validate before signing; for an RFQ, RFQ-13 requires it.

**Fresh legacy agreement after payout-binding activation.** *Threat:* an
orchestrator selects `commit-agreement` for a new pay-bearing session so the
later payment can use a runtime destination, then backdates `generatedAt`.
*Mitigation:* CA-10 resolves the fixed-address steward checkpoint and requires
the payee-bound artifact/phase at or after its authenticated activation order;
producer dates and an unavailable checkpoint do not authorize the legacy path.

**Unrecognized pricing kind vacuous-pass.** *Threat:* a listing carries a `PricingSpec.kind` a reader does not implement (a newer kind, or a malformed one); the reader skips the price check it has no arm for and accepts an agreement whose `terms.price` was validated against nothing, letting an arbitrary amount settle. *Mitigation:* DACS-1 schema conformance rejects a value outside the reader's closed `PricingSpec` union, and MTR-5 independently requires commit-agreement to reject an unrecognized pricing kind with a recorded `unrecognized-pricing-kind` reason before any settle. A pre-metered reader therefore refuses `metered` at listing validation; a reader implementing MTR-5 also fails closed at the transaction gate for later unknown kinds. The metered arithmetic threat (a total that does not match `unitPrice × quantity`) is caught by MTR-4's recompute.

**Multi-party signing race.** *Threat:* one party signs an agreement; before the other co-signs, the first party publicly commits and locks the other in. *Mitigation:* every agreement commitment phase requires all required signatures present. A unilaterally-signed agreement fails CA. A future minor version MAY add pending-co-signature semantics for asynchronous flows; v0.1 requires synchronous signature collection.

**Public-chain timing analysis.** *Threat:* the pattern of commitment timestamps on the public chain reveals negotiation patterns. *Mitigation:* this is a fundamental property of any commit-on-chain protocol. Parties concerned with timing leak SHOULD use SR-4 channels with timing-padded delivery, anchor commitments at random intervals within a window, or settle through privacy-preserving rails. DACS-3 does not standardise timing obfuscation.

**Identity substitution between Vet and agreement signature.** *Threat:* a party’s bundle is verified in DACS-2 but they sign the agreement with a different key. *Mitigation:* AgreementSignature.party references the primary claim from the bundle. The signature key MUST be the one bound to that claim. Mismatches cause the agreement commitment phase to fail.

**Channel-membership exfiltration.** *Threat:* the channel operator (or a compromised member) leaks the negotiation transcript publicly. *Mitigation:* DACS-3 cannot prevent this technically — once a member sees the transcript, they can leak it. Listings handling sensitive flows SHOULD restrict membership to known counterparties; the leak risk reduces to counterparty-trust risk, which DACS-2 verification helps quantify.

**Late-revealing bidder denial-of-service.** *Threat:* in sealed-envelope, a bidder commits and then deliberately fails to reveal, hoping to disrupt the auction. *Mitigation:* SE-4 excludes non-revealing bidders from selection and marks them with a reputation event. Repeated failures damage their DACS-5 reputation. Listings MAY require a stake from bidders (escrowed at commit, returned on reveal) to make denial-of-service costly; v0.1 does not standardise stake.

**Orchestrator / publisher reveal manipulation.** *Threat:* each sealed-envelope channel has the exact fixed pairwise membership `{listing publisher, bidder}`. The publisher can read those SR-4 contents. A neutral orchestrator coordinates the session but is not a channel member and cannot read them; it selects from the public bidder-owned SR-2 anchors after the reveal deadline. When the publisher also acts as orchestrator, that party has both channel visibility and selection control and could try to suppress an honest low bid from the candidate list. Public reveal anchors also become visible to every observer as they arrive, although a bidder that sees an earlier reveal cannot change its already committed bid. The `bidHash` commitment prevents changing a bid but does not itself prove complete discovery. *Mitigation:* bidder-owned signed anchors prevent the orchestrator from suppressing the write. For the complete profile, SAC-3/SAC-4 additionally authenticate a current finalized complete prefix result, SAC-5 accounts for every returned record, SAC-6 removes unspecified rule execution, and SAC-7/SAC-8 bind reproducible selection into the co-signed agreement. Omission becomes detectable rather than merely challengeable by an excluded bidder. *Residual:* separating the publisher and orchestrator reduces combined channel-visibility and selection control but does not hide public reveals during the reveal window. Sensitive listings SHOULD use a commit-to-all-then-reveal-to-all discipline. A simultaneous-reveal cryptographic scheme remains a roadmap candidate. The historical §8.4.3 profile lacks SAC completeness and MUST disclose that limitation.

**RFQ session-initiation flooding.** *Threat:* a malicious counterparty repeatedly opens RFQ sessions and sends valueless `counter` turns up to `maxTurns`, forcing the victim's orchestrator to establish an SR-4 channel and process and sign turns at near-zero cost to the attacker. *Mitigation:* RFQ-1..RFQ-8 and `timeoutSec` bound a single session's turn count and per-turn wait, but v0.1 does not standardise a cap on the rate of session initiations per counterparty. Orchestrators SHOULD enforce a per-counterparty session-initiation rate limit (analogous to the per-session ERC-8004 write rate limit of §10.11) and MAY require a DACS-2 verification floor before admitting an RFQ initiator. This is a partial defence: the asymmetry between the attacker's initiation cost and the victim's per-session processing cost is not removed by v0.1.

**Sealed-envelope commit-spam.** *Threat:* SE-2 requires every bidder commit to be anchored via SR-2, and SE-1/SE-2 impose no stake and no bidder-eligibility check; an attacker floods an open auction with junk commits, each forcing an SR-2 anchor, inflating the seller's anchoring cost and the §10.4.2 extended-pointer bundle size. *Mitigation:* the optional bidder-stake mechanism noted above (escrowed at commit) makes commit-spam costly, and listings MAY restrict the bidder set or require a DACS-2 verification floor at commit; sellers SHOULD rate-limit commit anchoring per counterparty. This is a partial defence because v0.1 does not standardise stake or a bidder-eligibility check; an open, stakeless auction remains exposed to anchoring-cost amplification.
