# DACS-2: Vet — Vet

*Normative module of DACS v0.1. Read the [Primer](../PRIMER.md) first; shared types, signatures, canonical form, the session model, and substrate requirements live in [CORE](CORE.md). Section numbers are retained from the unified specification; per the §→document map in [CORE](CORE.md), cross-references of the form §6–§10 point to sibling module documents, and §A / §12–§14 to the companion references (Demos mapping, threat model, glossary, conformance plan). The [conformance vectors](../conformance/) exercise this module's rules.*

## Chapter 7 — DACS-2: Vet

**Stage:** Vet (2nd of 5). **Status:** Draft — **DACS-2 v0.6** on the common DACS v0.1 baseline. v0.6 is an affected document in the declared CORE §11.1.2 **breaking pre-v1 corrective candidate**: existing Vet execution now requires authenticated current-profile invocation, aggregation, time, signer, result-set, registry, and receipt authority and rejects unsigned or caller-projected substitutes. The correction preserves the signed `VerifyResult` and `CompositeVerificationRecord` shapes and their domains, but the v0.6 label alone does not establish interoperability with pre-correction v0.6 execution behavior or conformance evidence. The existing unreleased v0.6 candidate also enforces exact `presentedBy` control independently of selector/member qualification, requalifies load-bearing result-backed presenter control or status at trusted current time, and requires a production `verifierIdentity` to prove control of the exact independently expected identity. A reusable `VerifyResult` v1 remains eligible for VP-C1..VP-C3 qualification after current-profile admission; it does not itself assert a producing profile. v0.6 also makes recipe-family ownership, exact numeric version selection, authenticated definition matching, and no-older-live fallback executable while leaving CORE registry-bootstrap activation to a future profile, and evaluates presence-only `ClaimRequirement` members against the exact signed `IdentityBundle` under PCR-1..PCR-6 while excluding them from `VerifyResult` evidence. v0.6 also registers the `demos-gcr-web2` method for platform accounts linked to a Demos account (§7.3.11). v0.6 also registers the method-native `acdc-vlei` method (§7.3.12), an additive registry entry that isn't usable until its open recipe pins are set. v0.5 makes `parserRules` conditional on the selected method's declared evaluation mode and rejects parser/method confusion before invocation; v0.4 registers the persistent Demos `demos-gcr-domain` method and permits distinct recipe families for one claim scheme; v0.3 adds complete `ClaimRequirement` qualification before §7.7.1 decision classification and binds Vet progression and terminal verification to the CORE §5.1 SR-2 lifecycle; v0.2 pins that a `VerifyResult` establishes **existence/validity, never control** — §7.3.2 area; and the `lei` **registration-status → decision** mapping, §7.4.1. **Depends on:** SR-2 (required), SR-3 (required for consensus-backed-proxy and evm-rpc methods); composes with W3C VC, TLSNotary, zkTLS / Reclaim. **Used by:** DACS-1 (claim verification), DACS-3 (pre-negotiation gate), DACS-5 (audit references).

### 7.1 Abstract

DACS-2 specifies how a party's claimed credentials are verified against authoritative sources during the Vet stage. It defines:

- A **verification method registry** — a closed set (`verifiable-credential`, `tlsnotary`, `zktls`, `consensus-backed-proxy`, `oauth-attested`, `evm-rpc`, `domain-tls-control`, `self-signed`, `demos-gcr-domain`, `demos-gcr-web2`, `acdc-vlei`), each with input/output shape, trust model, and substrate requirements.
- A **recipe registry** — a versioned, anchored lookup binding a DACS-1 claim scheme (`lei`, `finra-crd`, `domain`, …) to the method and parsing rules used to verify it.
- A **uniform VerifyResult** — the method-agnostic, anchored record the rest of the stack consumes (decision, attestation reference, extracted data).
- A **composite verification record** — the anchored artifact Vet produces, aggregating freshness checks, supplementary signals, and deal-specific claims; referenced by DACS-5.
- A **vet-credentials phase** — the phase the orchestrator invokes over the counterparty's bundle and the listing's requirement, emitting the composite record.

Vet does three jobs and produces one output (the composite verification record) that the rest of the transaction — and a future auditor, regulator, or arbitrator — references.

### 7.2 Motivation

The Vet stage answers two questions before progressing past vet-credentials:

- *Is the counterparty's bundle valid right now?* Claims assembled months ago may have lapsed registrations, updated sanctions lists, or expired certifications.
- *Is it sufficient for this specific deal?* The listing may require deal-specific claims the bundle was never pre-attested for.

A one-shot check at session start fails for three reasons:

- **Freshness** — existing standards attest at issuance; Vet must re-check against current authority state and produce a current attestation superseding the stale one.
- **Supplementary signals** — reputation, completion history, dispute rates, and prior ratings inform the decision without being formal credentials.
- **Deal-specific claims** — some claims exist only for this transaction (insurance binding, project clearance) and aren't reused.

Two further design failures DACS-2 avoids:

- Treating each method as its own protocol. The uniform `VerifyResult` is the lingua franca — methods produce it, the stack consumes it.
- Forcing one method onto all credentials. Public-registry credentials fit consensus-backed proxy/SR-3; private-data fit TLSNotary/zkTLS; cooperative-issuer fit W3C VC. The recipe registry routes each scheme; the stack stays method-agnostic.

### 7.3 Verification methods (v0.6 closed registry)

The v0.6 method set is closed. New methods are added in subsequent versions of DACS-2 by the governance process in chapter 11.

#### 7.3.1 Common contract

Every method MUST:

- **(CM-1)** accept inputs as specified in its sub-section;
- **(CM-2)** anchor its attestation via SR-2 at an address derived from the session id, claim scheme, and identifier:

  `dacs2:{jobId}:{scheme}:{identifier}:v{recipeVersion}`

  (or substrate-equivalent) — `{identifier}` is a CF-4 variable segment and MUST be percent-encoded before assembly (CORE §B.1). Recipe versions remain unique and monotonic across the scheme, including when the scheme has multiple families, so two families cannot collide at this address;
- **(CM-3)** produce a VerifyResult conforming to §7.5;
- **(CM-4)** classify its outcome as exactly one of `pass`, `fail`, `indeterminate`, or `error` per the semantics in §7.5.1;
- **(CM-5)** set `VerifyResult.method` to its own kind.

#### 7.3.2 verifiable-credential

```
type VCMethodInput = {
  recipe: Recipe
  identifier: string                   // claim identifier (must match VC subject)
  presentation: VerifiablePresentation
  issuerAllowList?: ClaimReference[]
}
```

**Procedure.** The verifier runs these steps:

1. **Parse** the presentation.
2. **Verify the VC signature** against the issuer key (resolved per the VC method).
3. **Issuer allow-list** — if `issuerAllowList` is set, MUST reject if the VC issuer is not in the list.
4. **Validity** — verify the VC has not expired and is not revoked (via status list, if present).
5. **Subject match** — verify the VC’s subject identifier matches the claim’s identifier canonically.
6. **Holder-binding proof** — verify the VerifiablePresentation's holder-binding proof: the presentation MUST be signed by the key controlling the credential subject (the holder), over a challenge that includes the bundle's session nonce (see *Session-nonce binding* below). MUST reject if the holder proof is absent or does not verify.
7. **Anchor** the VC (or its hash, if the VC is private) via SR-2.
8. **Extract** structured data per `recipe.parserRules`.
9. **Return** a VerifyResult (see *Outcome* below).

*Session-nonce binding.* The challenge nonce is, per the §6.3.2 disjunction, the SIWD message `Nonce` for a `siwd`-presented bundle, else the top-level `bundleToVet.sessionNonce` (a SIWD-presented bundle does NOT populate the top-level field, so a VC claim inside one binds to the SIWD Nonce); its provenance is CORE §B.8 (SN-1..4) — the verifier generates it, so the same party runs this binding check. This is the same session nonce the presentation check validated (Vet runs before DACS-3, so the bundle nonce is the comparison target). Without it, a verified VC captured from one party could be replayed by a non-holder, or re-presented across sessions — verifying the VC's issuer signature alone proves the credential is genuine, not that the presenter holds it.

*Outcome.* `pass` if all steps succeed; `fail` on signature/expiry/revocation/holder-binding failures; `error` on parser failures (a verifier-side failure to consume the presentation — never `fail`; consistent with PSP-2 and the §7.5.1 decision semantics, so it is retryable per VP-R1 rather than treated as a terminal authority answer); a parseable-but-inconclusive presentation is `indeterminate`.

**Trust model:** issuer; W3C VC spec; key resolution method (e.g. did:web). **Substrate:** SR-2.

#### 7.3.3 tlsnotary

```
type TLSNotaryMethodInput = {
  recipe: Recipe
  identifier: string
  proof: TLSNotaryProof                // MPC-derived TLS session commitment + notary signature
  sessionTemplate?: string
}
```

**Procedure.** Validates the TLSNotary proof per the TLSNotary specification (current PSE rebuild); verifies the notary signature against a known notary public key registry; if sessionTemplate is set, verifies the proof targets that endpoint and protocol; anchors the proof commitment via SR-2; applies parser rules to any disclosed segments; returns VerifyResult per outcome. **Trust model:** TLS PKI; notary honesty; MPC computational assumptions. **Substrate:** SR-2.

*Stored-proof check (`cci-tlsn` only).* This check applies only when the requirement is on a registered `cci-tlsn:H` claim. (1) The proof commitment for this claim, which the procedure anchors via SR-2, is `H`. (2) Vet resolves `H` to the stored web2 entry whose proof hash is `H`, and the supplied `proof` MUST equal the proof stored with that entry; MUST reject (`fail`) if `H` resolves to no stored entry or the proofs differ. The two proofs are compared as JSON values by type-preserving structural equality: objects are equal when they have the same member names (exact code points, no normalization) with equal values, in any member order; arrays are equal element by element in order; strings are equal when their code points are equal; `true`, `false` and `null` equal only themselves; numbers are equal when the decimal values written in their JSON text are mathematically equal (exact decimal comparison, no binary floating-point rounding), so `1`, `1.0` and `1e0` are equal and `1.00000000000000001` and `1` are not, and a number never equals a boolean, string or null. Either proof, stored or supplied, that has a duplicate member name in any object fails the check (`fail`). This comparison does not define how `H` is derived from a proof and does not depend on it. How the node derives `H` is outside this check. (3) When `recipe.parserRules.dataMap` declares a `subject` entry (PSP-3), the value it resolves to MUST equal the stored entry's `userId`, compared as JSON strings only: exact equality after NFC. A non-string on either side, a value that resolves to nothing, or a mismatch fails the check (`fail`); it never yields `pass` and adds no new outcome. Numeric ids (for example GitHub and Telegram account ids) are not yet supported by this check and fail closed until a later change defines them; implementations MUST NOT convert numbers to text here. (4) When no `subject` entry is declared, the check adds nothing beyond (1) and (2). The check applies to no other scheme and adds no session binding, signature, signature domain or nonce use. A failure of this check is `fail`; other outcomes follow the procedure above unchanged. Part (2) does not depend on the parser rules, so its `fail` stands over whatever an executed parser gives. Part (3) applies only when the parser rules would otherwise give `pass`; when they give `fail`, `error` or `indeterminate`, that outcome stands. When PRA-5 requires `error` before the parser is invoked, that `error` stands and this check is not evaluated.

#### 7.3.4 zktls

```
type ZKTLSMethodInput = {
  recipe: Recipe
  identifier: string
  provider: "reclaim" | "pluto" | string
  programId: string
  proof: ZKTLSProof
}
```

**Procedure.** Loads the verifier circuit for provider:programId; verifies the zk proof per the circuit’s verification algorithm; verifies any public inputs match expected values; anchors the proof + public-input hash via SR-2; applies parser rules to public-input disclosed data; returns VerifyResult per outcome. **Trust model:** zk soundness; provider’s circuit correctness; TLS PKI; proxy honesty (provider-dependent). **Substrate:** SR-2.

#### 7.3.5 consensus-backed-proxy

```
type ConsensusProxyMethodInput = {
  recipe: Recipe
  identifier: string
  endpoint: {
    method: "GET" | "POST"
    urlTemplate: string                // e.g. "https://api.gleif.org/api/v1/lei-records/{identifier}"
    headers?: Record<string, string>
    body?: string
  }
}
```

**Procedure.** Renders the URL by substituting {identifier} and other recipe parameters into urlTemplate; submits the fetch specification to the substrate’s SR-3 primitive (on Demos: dahr.startProxy({url, method, options})); the substrate returns the response body inline plus chain-anchored commitment hashes (responseHash, responseHeadersHash) via a one-tx web2Request. Anchors the commitment record via SR-2; applies parser rules to the response body; if recipe.negativeMatch is true (OFAC pattern): decision = "pass" when the parser finds no match, "fail" when a match is found; otherwise pass when the parser matches expected success criteria.

**Trust model in v0.1 — consensus-anchored hash commitment.** The substrate validator set collectively signs the on-chain transaction that asserts "we fetched URL X at time T and obtained a response with hash H." The full response body is **not** independently signed by the validator set in v0.1; the chain-level guarantee is "this hash came from this URL at this time," not "this body content is validator-attested." Verifiers consuming the body MUST verify the body’s hash matches the on-chain commitment.

**Trust caveats v0.1 implementations MUST surface to consumers.**

- (a) A validator-set majority that colludes can sign a commitment to a forged response; the body the consumer reads will hash to the committed value, so consumers cannot detect this from the commitment alone.
- (b) A single validator fetching the response and the rest signing the resulting hash is operationally indistinguishable from a full-fanout fetch under current SR-3 specs; recipes used for high-stakes verification SHOULD set multi-method alternatives (see §7.12).
- (c) The TLS connection between substrate validators and the authority is the trust floor for response authenticity at fetch time; an attacker who can MITM the authority’s TLS endpoint can cause all validators to commit to forged content.

A declared alternative under caveat (b) only makes another method available; declaring it alone does not exclude consensus-backed-proxy (§7.12). A listing avoids relying on SR-3 for a claim by selecting a substrate-independent method with `ClaimRequirement.parameters.verificationMethod` (§7.12).

**v0.2 strengthening (planned).** A future minor version is expected to specify a "validator-body-signed" mode in which each validator independently signs the response body bytes and the aggregate signature is anchored. When this mode ships, recipes for high-stakes schemes (lei, finra-crd, ofac-clear, sam-uei) SHOULD migrate to require it. v0.1 recipes that already declare alternatives are forward-compatible.

**Substrate:** SR-3 (proxy attestation primitive); SR-2 (anchoring).

**Note on the cci-tlsn claim.** A `cci-tlsn:<proof-hash>` claim names a TLSNotary proof whose commitment Demos stores on a web2 identity entry with proof type `tlsn` (DACS-1 §6.3.1). Holding the claim is not itself a verification: when a requirement calls for TLSNotary evidence, Vet verifies the TLSNotary proof the presenter supplies with the `tlsnotary` method (§7.3.3), whether or not the proof is registered as a cci-tlsn claim in the counterparty’s bundle. For a requirement on a registered `cci-tlsn:H`, the TLSNotary proof the presenter supplies MUST be the proof stored with the registered web2 entry whose proof hash is `H` (Vet resolves `H` to that stored entry and compares the supplied proof with the stored one); a valid proof that is not that stored proof MUST NOT satisfy the requirement.

#### 7.3.6 oauth-attested

```
type OAuthAttestedMethodInput = {
  recipe: Recipe
  identifier: string
  provider: string                     // e.g. "google", "github"
  scopes: string[]
  maxTokenAgeSec: number               // recipe-required
  attestation: OAuthAttestationEnvelope
}
```

**Procedure.** The verifier runs these steps:

1. **Validate** the attestation envelope’s signature.
2. **Identifier match** — verify the attestation references an OAuth flow that resolved to the claimed identifier (e.g. the `sub` claim from a Google ID token matches).
3. **Scopes** — verify the granted scopes include those required by the recipe.
4. **Session binding** — verify the attestation is bound to this session: the attestation challenge/nonce MUST include the bundle's session nonce (the §6.3.2 disjunction, as defined under *Session-nonce binding* in §7.3.2), and the verifier MUST reject an envelope whose nonce does not match it. This is the same anti-replay requirement as the §7.3.2 holder-binding rule — a captured envelope cannot be replayed by a non-holder or across sessions within `maxTokenAgeSec`. If the attestation service cannot carry a nonce, the recipe MUST document the residual replay risk.
5. **Anchor** the attestation via SR-2.
6. **Return** a VerifyResult.

**Trust model:** OAuth provider; attestation service honesty; TLS PKI. **Substrate:** SR-2 (SR-3 if the attestation service is the substrate’s API Verification primitive).

#### 7.3.7 evm-rpc

```
type EVMRPCMethodInput = {
  recipe: Recipe
  identifier: string
  chainId: number
  contract: string                     // 0x address
  method: string                       // contract method name or selector
  args?: unknown[]                     // ABI-encoded arguments
}
```

**Procedure.** Submits a proxy-attested EVM call via SR-3 (typically wrapped as a JSON-RPC fetch); substrate validator set executes the call and signs the result; anchors the signed result via SR-2; decodes the return value per recipe parser rules; compares the decoded value to the claim’s identifier (e.g., owner address of an ERC-8004 token); returns VerifyResult. **Trust model:** substrate consensus; EVM chain finality. **Substrate:** SR-3; SR-2.

#### 7.3.8 domain-tls-control

```
type DomainTLSControlMethodInput = {
  recipe: Recipe
  identifier: string                   // the domain
  challengeType: "http-01" | "dns-01" | "tls-alpn-01"
  challenge: Challenge
  response: ChallengeResponse
}
```

**Procedure.** Validates the challenge/response per the ACME-style challenge specification; confirms response was retrievable from the claimed domain at the time of the challenge; anchors the challenge/response transcript via SR-2; returns VerifyResult (pass on valid response, fail on invalid, indeterminate on retrieval failure). **Trust model:** DNS / TLS PKI; ACME challenge integrity. **Substrate:** SR-2.

#### 7.3.9 self-signed

```
type SelfSignedMethodInput = {
  recipe: Recipe
  identifier: string                   // hex public key
  signature: string                    // signature over the claim assertion
  assertion: string                    // canonical bytes signed
}
```

**Procedure.** Validates the signature against the key in identifier; anchors the signed assertion via SR-2; returns VerifyResult with pass on valid signature, fail on invalid. This method provides minimal trust — it proves possession of the key, nothing more. Recipes targeting authority-issued schemes MUST NOT use self-signed. **Trust model:** cryptographic signature. **Substrate:** SR-2.

#### 7.3.10 demos-gcr-domain

```
type DemosGCRDomainMethodInput = {
  recipe: Recipe
  identifier: string                   // canonical DCR-1 A-label hostname
  metadata: DemosGCRDomainMetadata     // DACS-1 §6.3.1 DCR-6 provenance
}
```

This method verifies a persistent domain-to-Demos-account binding already recorded by Demos consensus. It MUST NOT fetch, or treat a prior fetch of, `/.well-known/demos-cci.txt` as fresh session proof.

- **(DGCR-1) Authenticated resolution.** Resolve `metadata.sourceTransaction` through the Demos binding and authenticate the carrying transaction, its finalized block, and the GCR `web2.domain` record. An Indexer response is discovery data only. If the authenticated record or finality evidence is temporarily unavailable or cannot be resolved, return `indeterminate`; do not convert absence or transport failure to `fail`.
- **(DGCR-2) Exact record match.** Require native context `web2.domain`; the DCR-1 canonical hostname; the 64-character lower-case hexadecimal Ed25519 account; exact `proofUrl`; source transaction hash and block number; and inclusion time to match the authenticated record. The account MUST be the authenticated writer/account bound by the carrying GCR transition. A passing VerifyResult MUST copy those authenticated values, and only those values, to `data.demosGcrDomain`; DACS-1 control checks consume that result data rather than trusting the bundle's metadata copy. A resolved mismatch returns `fail`; malformed input returns `error`.
- **(DGCR-3) Consensus validation profile.** Authenticate that the carrying GCR transition was accepted under the Demos domain-proof rule: the node fetched the exact URL `https://<host>/.well-known/demos-cci.txt`, required a body of the exact form `demos:dw2p:ed25519:<128-lowercase-hex-signature>`, and verified the decoded Ed25519 signature with `account` over the UTF-8 bytes of `dacs-domain:v1:<host>:<account>` before recording `web2.domain`. The fetched body is not persisted in the GCR and the DACS verifier MUST NOT re-fetch it. A binding that cannot authenticate that this validation profile governed the state transition returns `indeterminate`; a resolved transition that proves a different host, account, URL, or validation profile returns `fail`.
- **(DGCR-4) Persistent evidence time.** Set `verifiedAt` to the authenticated GCR inclusion timestamp (`metadata.recordedAt`), not query time; set `fetchedAt` to query time. `validUntil`, when emitted, MUST NOT exceed `verifiedAt + recipe.defaultMaxAgeSec * 1000`. Re-reading an old GCR record cannot refresh its effective window.
- **(DGCR-5) Control boundary.** A passing result establishes that the persistent record bound the host to the Demos account at inclusion. DACS-1 DCR-7 separately requires the bundle presentation to verify under that same account before the domain is treated as controlled. This method alone does not prove who is presenting it.
- **(DGCR-6) Proof-family separation.** The result method MUST be `demos-gcr-domain`. It does not satisfy a `domain-tls-control` requirement and MUST NOT be relabelled as fresh ACME-style control. Conversely, a `domain-tls-control` result does not authenticate a Demos GCR record.

On successful checks the method anchors the VerifyResult under CM-2 and returns `pass`. **Trust model:** Demos validator consensus and Ed25519; the historical TLS fetch is preserved as provenance, not re-performed. **Substrate:** Demos SR-2 resolution/finality.

#### 7.3.11 demos-gcr-web2

```
type DemosGCRWeb2MethodInput = {
  recipe: Recipe
  identifier: string                   // "<platform>:<username>" in DACS-1 WCR-1 form
  metadata: DemosGCRWeb2Metadata       // DACS-1 §6.3.1 WCR-2 provenance
}

type DemosGCRWeb2Data = DemosGCRWeb2Metadata & {   // VerifyResult.data.demosGcrWeb2
  checkedThrough: { blockNumber: number; timestamp: number }
}
// VerifyResult.data also has platform and userId as top-level members (DGWR-2).
```

This method verifies that Demos recorded a link between a platform account and a Demos account. The platforms are `twitter`, `github`, `discord` and `telegram`. The method is method-native under PRA-1 (§7.4.1).

A **link transaction** is a Demos identity transaction that links a platform account to a Demos account, its **linked account**. A **removal transaction** takes away a link of the account that sends it. Either one is **confirmed** when finalized Demos blocks carry it and commit the result `confirmed` for it. The link transactions **of an account** are those with that linked account, and its removal transactions are those it sent. The **inclusion block** is the block that carries the link transaction.

The **closing block** at a given time is the first finalized block after the inclusion block, in ledger order, whose timestamp is later than that time. The **checkpoint** at that time is the newest block whose results are committed in a block before the closing block.

A verifier MUST treat the checkpoint as unknown unless it has authenticated the finality and timestamp of every block after the inclusion block, without a gap, up to and including the closing block. Under DGWR-8 these blocks start after `checkedThrough`, because the stored result covers the earlier ones. A view without them is incomplete or lags. The newest finalized block that a verifier has received does not show that its view is complete.

> **Note (non-normative).** A verifier fixes the time first and waits for a closing block if needed. Finalized blocks do not change, and the first later block in ledger order stays the first. So one time gives one checkpoint in every complete view, whatever the order of block timestamps.

> **Note (non-normative).** A finalized block dated ahead of the reader's time holds the checkpoint behind it until that time reaches the block's timestamp. Even a confirmed removal can go unseen at verification and at every use in that interval. The removal counts once its result is committed before the closing block. The Demos binding states no enforced bound on how far ahead a timestamp can be. A live recipe needs such a bound or accepts this delay.

A transaction **names a user number** when it carries a non-negative safe integer or a decimal string without leading zeros. Both are compared as the decimal string. A missing value, `null` or an empty string names none. Every other value is a user number in another form.

A verifier MUST check for malformed input first and then apply DGWR-1 to DGWR-4 in order. The first outcome that is not a match is the decision.

- **(DGWR-1) Authenticated resolution.** The verifier MUST resolve `metadata.sourceTransaction` through the Demos binding. It MUST authenticate the transaction, its committed result, the finality of its block and the timestamp of that block. A list of links from a node or an Indexer is discovery data only. Evidence that is unavailable, unresolved or not finalized MUST give `indeterminate`, never `fail`.
- **(DGWR-2) Exact match.** The source transaction MUST be a confirmed link transaction. Its linked account MUST also be its sender. Whatever its kind, if it carries a bot attestation, the attestation MUST name that same account. Every value in `identifier` and `metadata` MUST equal its authenticated source in the table below. A resolved difference in an account or a value, another kind of transaction or a result other than `confirmed` MUST give `fail`. Malformed `identifier` or `metadata` MUST give `error`. A confirmed link transaction whose username has no claim form (DACS-1 WCR-1), or whose user number is in another form, MUST give `error` before any value is compared.

  A passing result MUST copy the authenticated values and `checkedThrough`, and nothing else, to `data.demosGcrWeb2`. It MUST also write `platform` and `userId` as top-level members of `data`, equal to the members of `data.demosGcrWeb2`. These three members are the only ones allowed at the top level of `data`. A consumer MUST count the result as `error` if a member is missing, a fourth member is present or either copy differs.
- **(DGWR-3) Acceptance rule.** The verifier MUST authenticate which acceptance rule the network enforced for the link transaction at the inclusion block. That rule follows from the kind of transaction, the block number and the network's authenticated rule schedule. It MUST be a rule listed below for the platform. An unlisted, unknown or unauthenticated rule MUST give `indeterminate`. When no authenticated rule schedule is available, every link MUST give `indeterminate`.
- **(DGWR-4) Later state.** The verifier MUST read every block from the inclusion block to the checkpoint at `fetchedAt`. It MUST ignore every transaction in a later block. An unknown checkpoint, or one before the inclusion block, MUST give `indeterminate`. A block counts as read only if its transactions, their results and the rules in force are authenticated. Those rules MUST make the account's confirmed link and removal transactions a complete record of changes to its links.

  A removal or replacement in an unread block is unclear. If a read block contains a confirmed later transaction of the account that removes or replaces the link, the verifier MUST return `fail`. This holds even if another block is unread. Otherwise an unclear transaction or an unread block MUST give `indeterminate`. "Later" means later in ledger order, also within one block. `checkedThrough` MUST state the number and timestamp of the checkpoint.
- **(DGWR-5) Evidence time.** `verifiedAt` MUST be the authenticated inclusion time. `fetchedAt` MUST be the query time, fixed before the DGWR-4 read, and MUST NOT precede `verifiedAt`. `validUntil`, when emitted, MUST NOT precede `verifiedAt` or exceed `verifiedAt + recipe.defaultMaxAgeSec * 1000`. Reading the same source transaction again MUST NOT move `verifiedAt`. `ClaimRequirement.maxAge` counts from `verifiedAt`. `defaultMaxAgeSec` is the outer limit, and it is the limit that applies when a consumer sets no `maxAge`. Both limits cover the age of the link transaction, not of the evidence in it. This method authenticates no time at which a bot signed its attestation or a notarized response was made. A new link that carries an old attestation or response therefore passes with its new inclusion time.
- **(DGWR-6) Meaning of a pass.** A pass proves that the network's own check linked the platform account to this Demos account at `verifiedAt`. It also proves that no removal or replacement was confirmed up to `checkedThrough`. It speaks only about the links of the named Demos account. Whether another Demos account links the same platform account is outside this result. It does not prove that the person is trustworthy or who holds the username today. It is never control (DACS-1 WCR-4).
- **(DGWR-7) Separate families.** The result method MUST be `demos-gcr-web2`. This result MUST NOT satisfy a requirement for `tlsnotary` or `oauth-attested`. A result of either method MUST NOT satisfy a requirement for `demos-gcr-web2`.
- **(DGWR-8) Every use of a pass.** This rule applies in addition to VP-C1..VP-C3 (§7.6.1), each time a consumer lets a pass count for a bundle. If the presenter condition of DACS-1 WCR-3 does not hold, the pass MUST count as `fail`. Otherwise the consumer MUST resolve and authenticate the result's `sourceTransaction` itself, under DGWR-1. That transaction shows whether the link is notarized, which the removal table needs and the stored result does not say. The consumer MUST then read the blocks after `checkedThrough` up to the checkpoint at the time of use, under DGWR-4. A removal there can name another username and no user number. To settle that name, the consumer MUST also obtain the second link and every block from it through the removal, even those up to `checkedThrough`. Without that evidence the removal is unclear. A `fail` or `indeterminate` of these steps MUST replace the pass for this use. A checkpoint before `checkedThrough` counts as unknown. The time of use is the current time, fixed before this read. When the decision goes into a composite record, the producer MUST set `record.generatedAt` to that time. A non-authorizing reconstruction (§7.7.1) uses `record.generatedAt` as the time of use, so it reads up to the same checkpoint. The stored result and its `verifiedAt` do not change.

**Authenticated sources (DGWR-2).**

| Value | Authenticated source |
| --- | --- |
| `platform` | the platform the link transaction names |
| `username` | the username in the link transaction, byte for byte; `identifier` carries its WCR-1 form |
| `userId` | the user number that the link transaction names, as the decimal string |
| `account` | the Ed25519 key of the linked account, never taken from the sender alone. DGWR-4 reads the later state of this same account. |
| `proofDigest` | SHA-256 over the RFC 8785 form of the proof value in the signed body of the link transaction, as lowercase hex. A proof carried as a string is hashed as that JSON string and not parsed. |
| `sourceTransaction` | the transaction hash and the number of the inclusion block |
| `recordedAt` | the authenticated timestamp of the inclusion block in Unix milliseconds |

**Requirement parameters (DGWR-2).** A verified `ClaimRequirement` can name `platform`, `userId` or both in `parameters`, as strings in the form of the metadata. `parameters_match` (§7.7.1) compares them with the top-level copies in the result. For a verified member, `scheme_specific_match` (DACS-1 §6.3.3) first resolves `verifiedBy` and makes the same comparison on that result. For a presence-only member, `platform` matches only an equal top-level `platform` in the signed `BundleClaim.metadata`, without resolving `verifiedBy` (DACS-1 PCR-2 and PCR-3). A requirement that names only the method accepts a link of any of the four platforms.

**Accepted rules (DGWR-3).** In each row, "the account" is the linked account, which is also the sender (DGWR-2).

| Rule | Platforms | What the network checked |
| --- | --- | --- |
| Platform post | `twitter`, `github`, `discord` | More than two thirds of the block committee confirmed the post. Its author on the platform has this username and user number. The post carries the account's signature over a text that names the platform, the username and the account. |
| Notarized response | `twitter`, `github`, `discord` | Every validating node verified a notarized TLS response of the platform against the network's notary keys. The response shows this username and user number. The notarized request names the platform and the account. |
| Bot attestation | `telegram` | Every validating node verified an attestation signed by a bot key that the network lists. It names this username, this user number and the account. |

A link that the network imported at genesis has no link transaction, so this method cannot give `pass` for it.

**Rule schedule (DGWR-3).** The rule schedule lists, for each kind of transaction and each platform, the rule in force and the block from which it applies, with the notary or bot keys that the rule uses. It also states the last block up to which it is complete. The verifier MUST authenticate it from the network's own records. A statement in a recipe, by the presenter or by a node is not enough:

- **Launch.** The first entries come from the deployed genesis of that network. The verifier authenticates it against the genesis hash, which has to cover the activations and the keys. A template with placeholders is not a schedule.
- **Later changes.** Each later change of a rule or a key set needs its own authenticated record, which names the block from which it applies. A software release alone is not such a record.

**Availability.** This revision names no authenticated schedule for a deployed network. The first version of the recipe `(cci-web2, demos-gcr-web2)` MUST therefore be `disabled` (§7.4.5). The steward MUST NOT publish a version as `live` before an authenticated schedule exists for its network.

**`error` and `indeterminate`.** They answer two questions, in this order. `preflight_qualification` (§7.7.1) asks whether the recipe may be used. While the selected version is `disabled`, the answer is `error`, with or without an explicit `recipeVersion`, and no result of the method counts. DGWR-3 asks which rule applied, once the method runs under a usable recipe. Without an authenticated schedule that covers the inclusion block, the answer there is `indeterminate`. A later block that the schedule does not cover counts as unread (DGWR-4).

**Removal and replacement (DGWR-4).** Only transactions for the same platform count, and the first matching row applies. A username matches only byte for byte, and a missing or `null` username names none. The effect of a removal follows from the removal rule in force at its block. "Unclear" means that the transaction alone does not settle the effect on this link.

A link is notarized when a notarized link transaction made it. Some removals apply only to notarized links. If this link is not notarized, such a removal is "unclear" where the table says "removed".

| Confirmed later transaction of the account | Effect on the link |
| --- | --- |
| Removal with a user number in another form | unclear |
| Removal that names this user number, with this username or none | removed |
| Removal that names this username and no user number | removed |
| Removal that names either this user number or this username, but a different value for the other | unclear |
| Removal that names another user number | none |
| Removal that names another username and no user number, when that name is settled as below | none |
| Any other removal | unclear |
| Link transaction that another account sent | unclear |
| Link transaction that names this user number | replaced |
| Link transaction that names no user number or has one in another form | unclear |
| Any other transaction | none |

Another username is settled only by a second link of the same account that still stood at the removal. The verifier MUST have established all three of these points:

- The account has a confirmed link transaction, sent by itself and earlier than the removal, that names that username and another user number.
- The removal is of a kind that applies to that second link.
- Every block from the second link's block through the removal's block was read. No position in ledger order strictly between the two transactions holds a confirmed removal of the account for the platform.

A link that was removed and made again passes only with its new source transaction and its new inclusion time.

**Example.** The data of a passing result:

```json
{
  "platform": "github",
  "userId": "1234567",
  "demosGcrWeb2": {
    "platform": "github",
    "username": "Example-User",
    "userId": "1234567",
    "account": "<64 lowercase hex>",
    "proofDigest": "<64 lowercase hex>",
    "sourceTransaction": { "txHash": "<64 lowercase hex>", "blockNumber": 1200 },
    "recordedAt": 1780000000000,
    "checkedThrough": { "blockNumber": 1950, "timestamp": 1780007500000 }
  }
}
```

> **Note (non-normative).** Three methods deal with platform accounts, and they prove different things. `demos-gcr-web2` reads what the network checked and recorded earlier. `tlsnotary` checks a TLSNotary proof that the presenter supplies for a `cci-tlsn` claim (§7.3.3). `oauth-attested` needs the person to sign in at the platform for a `platform:<provider>` claim (§7.3.6).

> **Note (non-normative).** A platform can give a username to another person, while the user number stays with the platform account. A consumer that looks at the platform today should compare `userId`. The recipe's outer limit is 12 months because the link has no expiry of its own and a forgotten link should stop counting. An account that was linked longer ago than a consumer's `maxAge` has to be linked again. That new link can carry the same bot attestation or notarized response as the old one (DGWR-5). For `telegram`, a recent `verifiedAt` therefore does not show that the bot confirmed the account recently. Consumers are advised to set `maxAge` and to show the date of the check (`verifiedAt`).

On successful checks the method anchors the VerifyResult under CM-2 and returns `pass`. **Trust model:** Demos validator consensus, plus the platform, notary or bot that the acceptance rule names. **Substrate:** Demos SR-2 resolution/finality.

#### 7.3.12 acdc-vlei

```
type ACDCVLEIMethodInput = {
  recipe: Recipe
  identifier: string                   // the claim's canonical LEI
  credentials: {
    legalEntity: string                // Legal Entity vLEI credential, as received
    issuer: string                     // Qualified vLEI Issuer credential, as received
  }
}

type VLEIHolderBinding = {
  holderBindingVersion: "1"
  claim: ClaimReference                // the `lei` claim whose control is decided
  holder: string                       // `holder` from the passing result
  bundleHash: string                   // §6.3.2 bundle_hash of the presented bundle
  sessionNonce: string                 // the nonce of this bundle presentation (§6.3.2)
  signatures: { keyIndex: number; value: string }[]   // omitted from the hash
}
```

This method checks a vLEI (verifiable Legal Entity Identifier). GLEIF's Root identifier delegates its External Delegated identifier. That one delegates the identifier of each Qualified vLEI Issuer and issues that issuer's credential [G1 5.5, 6.2; G4 6.5]. The qualified issuer issues the Legal Entity credential [G3 6.1]. The recipe's `protocol` pin names the exact ACDC, KERI and CESR versions that apply. Marks such as [G1 5.5] name a document and section in the source list below; every rule without a mark is set by DACS.

- **(AVL-1) Pins.** A pin comes only from the signed recipe (§7.4.1), never from a caller, a presenter or a credential. Each text pin is a non-empty string; `maxStateAgeSec` and each limit is a positive JSON safe integer. If a pin is absent, `null` or outside these bounds, the check, a requirement that selects this method (AVL-14) and a control decision (AVL-16) MUST each give `error` before a source is read. Such a recipe MUST be `disabled`.
- **(AVL-2) Limits.** The presenter answers for what it supplies: a credential that isn't JSON under CF-5, or exceeds `maxBytes` or `maxJsonDepth`, is `fail`. A key history or registry with more than `maxEvents` events is `error`; each is counted on its own. Every event that the verifier's own reading (AVL-10) returns for a key history or registry counts, also one returned as another version of an event. Events that only the presenter supplies are left out before counting. The chain is exactly the two credentials in the input, and the method follows no other link.
- **(AVL-3) Identifiers.** The verifier MUST recompute the identifier of both credentials, of each of their blocks given in full, and of both schemas. A mismatch is `fail`. An identifier is a Blake3-256 digest [G2 2 item 4]. It covers the most compact form, in which each block is replaced by its own identifier [A Self-addressing Identifier (SAID) Fields].
- **(AVL-4) Schemas and blocks.** The Legal Entity credential's `s` MUST equal `legalEntitySchema`, and the issuer credential's `s` MUST equal `issuerSchema`. A different schema, or a credential that doesn't validate against its schema, is `fail`. The presenter MUST give `a` of both credentials and `e` of the Legal Entity credential in full. A compact form may leave them out [G2 3], but here a missing block is `fail`. `s` and `r` may be given in full or as identifiers. For the pin comparison and the schema validation, the verifier MUST replace an expanded `s`, in a working copy, with its `$id` as verified under AVL-3.
- **(AVL-5) Key histories.** The verifier MUST verify the key histories of `rootDelegator`, of `rootIssuer` and of each credential's issuer from their first event. The issuer credential's issuer MUST be delegated by `rootDelegator`, and the Legal Entity credential's issuer by `rootIssuer`. A history that doesn't verify is `fail`. Each event follows the one before it by number and digest, and a rotation uses keys that were committed to before [K Tetrad bindings]. An event counts only with all of these [K Validation]:
  - valid signatures of distinct controller keys that reach the signing threshold in force, which MUST be positive;
  - valid signatures of distinct witnesses that reach the threshold the event itself states [K Backer threshold field];
  - for an inception or rotation of a delegated identifier, its seal in the delegator's verified history [K Delegated event validation].

  Events backed by a ledger registrar in place of witnesses [G1 6.3] can't be checked under this rule and are `indeterminate`.

  This rule checks the thresholds that the events state, not the framework's minimum numbers of signers [G1 6.2] and witnesses [G1 6.3.1] for a Qualified vLEI Issuer. Those minimums are left to GLEIF's own qualification and delegation of the issuer.
- **(AVL-6) Two versions.** Two different verified events at one position of a key history MUST NOT yield `pass` until they're reconciled [K Duplicity]. They're reconciled only when one is a recovery that the pinned protocol lets replace the other [K Superseding Recovery]; the history then continues from the recovery. Otherwise, or if the verifier can't tell, the result is `indeterminate`. The verifier's own reading can also return key events that aren't in the history it lists. Such an event is ignored only when the verifier knows that it doesn't count; in every other case the result is `indeterminate`. The verifier knows it only when one of these holds:
  - a recovery in the listed history replaced the event;
  - the event is well-formed, and at its place it fails AVL-5 for a reason that lies in the event itself or in what its controller supplied. Examples are a wrong digest, keys that weren't committed to before, and too few valid controller signatures. What others add can be missing from the reading, so too few valid witness signatures or a missing seal of the delegator is no such reason. The event's place is known when it's a first event, or when the event whose digest it names is in the listed history, or was returned and replaced by such a recovery.

  So a malformed event, a verified event after the last listed one, and an event whose earlier event is missing are all `indeterminate`. The same holds for an event that lacks only its delegator's seal, enough valid witness signatures, or both, unless a listed recovery replaced it.
- **(AVL-7) Issuance.** The registry of a credential is the one its `ri` names. A registry event counts only with its seal in the issuer's verified key history [A Transaction event logs (TELs) as ACDC state registries]. An event has a seal when the digest it states or its recomputed digest is sealed. If the two differ, the registry doesn't verify, unless every one of them that is sealed also belongs to an event returned unchanged. An event without a seal is ignored, also a malformed one, unless a sealed event follows it, directly or through others. So a withdrawal whose seal isn't in the issuer's history as read isn't noticed. Nor is a sealed event that the reading doesn't return, unless a counting event follows it: how a seal shows which registry it belongs to is still open (see the note below). The remaining events, listed or returned as another version and in whatever order, MUST follow each other by number and digest. A registry that doesn't verify, or has no counting issuance of the credential, is `fail`.
- **(AVL-8) Chain.** The Legal Entity credential's `e.qvi.n` MUST equal the issuer credential's `d`, and its `i` MUST equal the issuer credential's `a.i` [G3 9.1; A Edge Section]. The issuer credential's `i` MUST equal `rootIssuer`. A mismatch is `fail`.
- **(AVL-9) Withdrawal.** The verifier MUST check both credentials for withdrawal. A withdrawn credential is `fail` at once, whichever of the two it is. The framework makes two statements, and they're compatible. A credential doesn't verify once one above it is revoked [G4 9 item 3]. A validator treats Legal Entity credentials as invalid once a grace period has ended, 90 days after that revocation [G3 6.7 item 6]. The first bars verification; the second sets the latest date. Neither obliges a validator to accept the credential in between, so this rule applies no grace period.
- **(AVL-10) State.** The verifier MUST read key histories and registries itself; state supplied only by the presenter doesn't count as read. State is `indeterminate` when it can't be read, when its read time is later than the check, or when it was read more than `maxStateAgeSec` before the check.
- **(AVL-11) LEI.** The Legal Entity credential's `a.LEI`, the LEI of its holder [G3 9.1], MUST equal `identifier` character by character, with no case folding or trimming. A mismatch is `fail`.
- **(AVL-12) Precedence.** An outcome under AVL-1 or AVL-2 ends the check. Every other rule MUST be evaluated as far as its own inputs are there. A rule that depends on state under AVL-6 or AVL-10 is itself `indeterminate`. Otherwise a `fail` MUST stand over an `indeterminate`.
- **(AVL-13) Result.** A `pass` MUST set `data.acdcVlei` to the verified `holder` (`a.i` of the Legal Entity credential), `credential`, `registry`, `issuer`, `issuerCredential`, `issuerRegistry` and `stateReadAt`. `stateReadAt` is the earliest time, in unix ms, at which a history or registry used by the check was read. `validUntil`, when emitted, MUST be between `verifiedAt` and `verifiedAt + recipe.defaultMaxAgeSec * 1000`.
- **(AVL-14) Selection.** The result method MUST be `acdc-vlei`. The result counts only for a requirement whose `parameters.verificationMethod` is `acdc-vlei`. For any other requirement it isn't a candidate under CRQ-2 or DACS-1 §6.3.3, and its recipe isn't resolved. A `lei` requirement that names no method therefore keeps the register look-up. A register look-up doesn't satisfy a requirement that names `acdc-vlei`.
- **(AVL-15) Holder binding.** The holder signs `"dacs-vlei-holder-binding:v1:" || binding_hash`, where `binding_hash` follows §B.2 with `signatures` omitted. The verifier MUST accept the binding only when all of these hold:
  - it passes CF-5, `maxBytes` and `maxJsonDepth`, and has the exact closed shape above. Each `keyIndex` is a non-negative integer, and each `value` is an Ed25519 signature in SIG-6 form;
  - `claim` is CF-3-equal to the claim whose control is decided, which is `presentedBy` or another claim of the bundle used as controlled. `holder` equals `data.acdcVlei.holder`;
  - `bundleHash` equals the recomputed hash of the presented bundle;
  - `sessionNonce` equals the nonce admitted for exactly this bundle presentation, taken from its SN-4 admission. The check doesn't consume a nonce again. A nonce of another presentation is refused, also within one session;
  - valid signatures of distinct current keys of the holder, each at position `keyIndex` of its key list, reach the holder's signing threshold. The holder's history is read and verified under AVL-2, AVL-5, AVL-6 and AVL-10. If the holder's identifier is delegated, so is its delegator's history, and that delegator MUST NOT itself be delegated.
- **(AVL-16) Use and control.** A `pass` alone is existence only. Each use of a `pass`, for control or for a requirement, needs a state reading that is at most `maxStateAgeSec` old at that moment. The check's own reading counts while it's young enough. A new reading repeats AVL-2, AVL-5 to AVL-7, AVL-9 and AVL-10 for the credentials named in the result, and only a reading without a finding counts. Without such a reading the `pass` gives no control and doesn't count for the requirement, and the verifier runs the method again. The claim is controlled under DACS-1 §6.3.2 step (6) only when the result is also passing and fresh and a binding under AVL-15 was accepted for this presentation. A missing or rejected binding doesn't change the result.

**Carriage.** The presenter sends the binding beside the bundle, for `bundleToVet` or `verifierIdentity`; it isn't a member of the bundle, the result or the composite record. The verifier MUST keep the accepted binding, the holder's history and the state reading it used with the admitted presentation, as long as SN-4 requires. A later reader repeats the decision at its original time from what was kept, so a later key rotation doesn't undo it. If something it needs is missing, the decision is `indeterminate`.

**Age.** `defaultMaxAgeSec` is the outer limit of a result's age and applies when the consumer sets nothing (§7.6.1). `ClaimRequirement.maxAge` only tightens it, for the requirement that sets it (VP-C3). A withdrawal is noticed only at the next reading of the state.

**What a pass proves.** The legal entity with this LEI held a valid vLEI when the state was read. With an accepted binding, its holder also took part in this session. It doesn't prove that the entity is trustworthy [G3 9.1], or which person acted.

**Sources.** Read on 24 December 2026:

| Mark | Document | Version |
| --- | --- | --- |
| G1 | GLEIF vLEI Ecosystem Governance Framework v4.0, Technical Requirements Part 1: KERI Infrastructure | 1.4, 2026-03-25 |
| G2 | same, Technical Requirements Part 2: vLEI Credentials | 1.2, 2026-03-25 |
| G3 | same, Legal Entity vLEI Credential Framework | 1.5, 2026-03-25 |
| G4 | same, Qualified vLEI Issuer Identifier Governance Framework and vLEI Credential Framework | 1.6, 2026-03-25 |
| A | [Authentic Chained Data Containers](https://trustoverip.github.io/kswg-acdc-specification/), Trust over IP | 1.1 |
| K | [Key Event Receipt Infrastructure](https://trustoverip.github.io/kswg-keri-specification/), Trust over IP | 1.1 |
| S | [GLEIF-IT/vLEI-schema](https://github.com/GLEIF-IT/vLEI-schema), commit `97850396f504bf8c4e19a42af3290e4b2618f50e` | schemas 1.0.0 |

> **Note (non-normative).** Unconfirmed, and therefore open:
>
> - `protocol`: which ACDC, KERI and CESR versions the published credentials follow. G2 1.1 names no version. The upgrade windows of 12 and 18 months in G2 1.2 don't tell a verifier which version a given credential follows. A calls the registry field `rd` where S requires `ri`.
> - `rootIssuer`: the value of GLEIF's External Delegated identifier in production. No primary source has confirmed one.
> - `maxStateAgeSec`: a maximum age of withdrawal state. No primary source names one.
> - `limits`: `maxEvents` is a proposal. The history sizes of real issuers should be measured before it's frozen.
> - How the identifier in `ri` is derived.
> - How a seal in an issuer's key history shows which registry its event belongs to. A digest alone doesn't say so, and a form of seal that does isn't confirmed from A or K. Once the pinned protocol settles it, a seal of this registry whose event the reading doesn't return is meant to give `indeterminate`, because that reading can't show that the credential still stands. A seal that belongs elsewhere changes nothing.
> - The form of an LEI, because ISO 17442 wasn't available.
>
> S labels both `a.i` and `a.LEI` "LE Issuer AID"; reading `a.i` as the holder follows A Edge Section.

> **Note (non-normative).** The binding follows the challenge pattern of G1 6.10; its domain and the bundle hash are DACS's own. It's a separate document because `bundle_hash` covers `verifiedBy.contentHash`: a result can't contain the hash of a bundle that refers to it. A verifier notices only what its sources show; G1 3 recommends watchers for that. Credentials for persons in a role aren't covered.

**Trust model:** GLEIF's pinned identifiers; the qualified issuer; the sources the verifier reads for key histories and registries. **Substrate:** SR-2.

### 7.4 Recipe registry

A recipe binds a DACS-1 claim scheme to one verification-method family plus method-applicable evaluation rules and defaults. A scheme MAY have multiple recipe families when the methods prove materially different properties; the family identity is `(scheme, defaultMethod.kind)`.

#### 7.4.1 Recipe schema

```
type Recipe = {

  recipeVersion: number                       // positive JSON safe integer; unique and monotonic per scheme; starts at 1

  scheme: string

  defaultMethod: VerificationMethod

  alternatives?: VerificationMethod[]

  defaultMaxAgeSec: number                    // when a verifiedBy reference becomes stale

  parserRules?: ParserSpec                    // presence and execution governed by PRA-1..PRA-5

  negativeMatch?: boolean                     // true => presence in source means fail

  retryClass: "transient" | "permanent"

  retryOnIndeterminate?: boolean              // default false; see §7.6.1 VP-R4

  retryBudget?: number                        // recipe-defined retry budget for transient error; default 3 (see §7.6.1 VP-R1)

  backoff?: { strategy: "exponential" | "fixed"; baseMs?: number }  // default exponential (see §7.6.1 VP-R1)

  availability: RecipeAvailability            // operational status (see §7.4.5)

  governance: {

    proposedBy: ClaimReference

    acceptedAt: number

    supersedes?: number

    anchoring: "in-code" | "single-signer" | "multisig"   // progressive-anchoring phase (PA-1/PA-2/PA-3); see §7.4.4

    emergency?: {                              // present iff this is an emergency revision; see §7.4.4

      isEmergency: true

      failureObservation: string               // URL of authority change / observed response-format diff

    }

    deprecated?: boolean                       // true => MUST NOT start new sessions for required claims; see §7.4.4

    deprecationReason?: string                 // required when deprecated is true

  }

  signature: RecipeSignature                  // steward's signature (see §7.4.4)

}

type RecipeAvailability =

  | "live"            // authority endpoint reachable, attestation path runs end-to-end

  | "operator_gated"  // requires per-operator credential, key, or whitelisting

  | "closed_data"     // authority data not publicly accessible (e.g., paid feed, internal source)

  | "bilateral"       // requires per-relationship agreement between parties

  | "mocked"          // attestation path stubbed; not a production verification

  | "disabled"        // recipe present but the steward has marked it not-for-use

  | "failed"          // recipe's underlying authority is currently broken or unreachable

type VerificationMethod =

  | { kind: "verifiable-credential"; issuerAllowList?: ClaimReference[]; schemaUrl?: string }

  | { kind: "tlsnotary"; endpoint: string; sessionTemplate?: string }

  | { kind: "zktls"; provider: "reclaim" | "pluto" | string; programId: string }

  | { kind: "consensus-backed-proxy"; endpoint: { method: "GET" | "POST"; urlTemplate: string; headers?: Record<string, string>; body?: string } }

  | { kind: "oauth-attested"; provider: string; scopes: string[]; maxTokenAgeSec: number }

  | { kind: "evm-rpc"; chainId: number; contract: string; method: string; args?: unknown[] }

  | { kind: "domain-tls-control"; challengeType: "http-01" | "dns-01" | "tls-alpn-01" }

  | { kind: "self-signed" }

  | { kind: "demos-gcr-domain" }

  | { kind: "demos-gcr-web2" }

  | { kind: "acdc-vlei"; protocol: string | null; rootIssuer: string | null; rootDelegator: string | null; legalEntitySchema: string; issuerSchema: string; maxStateAgeSec: number | null; limits: { maxBytes: number; maxJsonDepth: number; maxEvents: number } }  // null = unset pin (AVL-1)

type IndeterminatePredicate =

  | { jsonPath: string } | { selector: string } | { xPath: string } | { matcher: string }

type ParserSpec =

  | { format: "json"; successJsonPath: string; indeterminateOn?: IndeterminatePredicate[]; dataMap?: Record<string, string> }

  | { format: "html"; successSelector: string; indeterminateOn?: IndeterminatePredicate[]; dataMap?: Record<string, string> }

  | { format: "xml"; successXPath: string; indeterminateOn?: IndeterminatePredicate[]; dataMap?: Record<string, string> }

  | { format: "raw"; matcher: string; indeterminateOn?: IndeterminatePredicate[] }
```

**Parser applicability (normative).** `ParserSpec` consumes structured or raw
content disclosed by a verification method. It is not a generic second verdict
layer and MUST NOT be applied to a method whose own authenticated procedure
already produces the decision and output data.

- **(PRA-1) Closed method classification.** In DACS-2 v0.5 the
  parser-consuming methods are `verifiable-credential`, `tlsnotary`, `zktls`,
  `consensus-backed-proxy`, and `evm-rpc`. The method-native methods are
  `oauth-attested`, `domain-tls-control`, `self-signed`, and
  `demos-gcr-domain`. DACS-2 v0.6 adds the method-native `acdc-vlei` (§7.3.12).
  A later method registration MUST declare exactly one of
  these evaluation modes as part of that method's normative definition. The
  v0.6 method `demos-gcr-web2` is method-native (§7.3.11).
- **(PRA-2) Recipe-shape validity and compatibility.** If `defaultMethod` or
  any member of `alternatives` is parser-consuming, `parserRules` is REQUIRED
  and MUST be a valid `ParserSpec`; `null` is not absence and is not a valid
  `ParserSpec`. The single `parserRules` member is shared unchanged by every
  parser-consuming method declared by the recipe. A recipe author MUST ensure
  that each such method discloses authenticated content compatible with that
  same parser format, match predicate, and `dataMap`; the registry steward MUST
  reject a combination that requires method-specific parser interpretation or
  rewriting. Methods that require different ParserSpecs MUST be published in
  distinct recipe families. A verifier MUST NOT select, synthesize, or rewrite
  a ParserSpec based on the selected method. A recipe author producing a
  native-only recipe MUST omit `parserRules`, and the registry steward MUST NOT
  activate a newly submitted native-only recipe that carries it. For
  read/replay compatibility, however,
  a verifier that encounters a signed native-only recipe carrying
  `parserRules` MUST ignore that member regardless of its value and MUST NOT
  reject the recipe solely because the member is present. This is a reader
  compatibility rule, not permission for current producers to emit the field.
- **(PRA-3) Selected-method execution.** The verifier first selects the exact
  method from `defaultMethod` or `alternatives`. It applies `parserRules` only
  when that selected method is parser-consuming. In a mixed recipe, selecting
  a method-native alternative MUST skip parser execution even though the
  recipe necessarily carries `parserRules` for its parser-consuming member.
- **(PRA-4) Method-native authority.** A method-native path derives its
  `decision` and any `VerifyResult.data` only from that method's authenticated
  procedure and inputs. Parser output, an inert matcher, or a parser-produced
  value MUST NOT override, supplement, or relabel the method-native result.
- **(PRA-5) Fail before invocation.** A recipe that violates PRA-1 or the
  applicable PRA-2 production/shape rule is invalid and MUST NOT be activated
  by the registry steward. A verifier that encounters a missing or invalid
  required ParserSpec or an unclassified method MUST return `error` before
  invoking the method, fetching an authority, anchoring an attestation, or
  producing any external side effect. A native-only recipe carrying
  `parserRules` follows PRA-2's read rule and PRA-3/PRA-4: the member is inert
  and never becomes a verifier input.

**Existence/validity, never control (normative).** A DACS-2 `VerifyResult` establishes that the identifier is **real and currently valid at its authority** — it does **not**, and a `decision: "pass"` MUST NOT be read to, establish that the presenter *controls* the identifier. Control is a **DACS-1** property (DACS-1 §6.3.2 step (6)): proven by the bundle presentation signature (`key:`), the anchored address-key linkage (`cci-xm:`), or a credential **holder-binding** proof (§7.3.2, §7.3.12 AVL-15) for VC/vLEI claims. A bare-registry method (`consensus-backed-proxy`, e.g. `lei` at GLEIF) resolves a *public* identifier with no key-binding, so it can only ever establish existence — never control — whatever it resolves and wherever the result is stored.

**ParserSpec semantics (normative).** When PRA-3 selects a parser-consuming method, the verifier applies the recipe's ParserSpec to that method's authenticated disclosed content to produce a decision and an optional extracted-data map:

- (PSP-1) **successJsonPath / successSelector / successXPath / matcher** is the *match predicate*. For `json`, it is a JSONPath that MUST select at least one node for a match; for `html`, a CSS selector that MUST select at least one element; for `xml`, an XPath that MUST select at least one node; for `raw`, `matcher` is a regular expression (RE2 syntax, no backreferences) that MUST find at least one match in the body.
- (PSP-2) **Decision mapping.** Schemes have a *match polarity*: for a **positive-match** scheme (e.g. `lei`) a match means the claim holds; for a **negative-match** scheme (e.g. `ofac-clear`, where a match means "listed") the recipe’s `negativeMatch: true` flag inverts the outcome. The `indeterminateOn` predicates, when present, are evaluated against the parsed body BEFORE the match predicate; if any matches, the decision is `indeterminate` and the match predicate is not applied. Otherwise:

  | Body parses? | Match predicate | positive-match scheme | negative-match scheme |
  | --- | --- | --- | --- |
  | yes | matches | `pass` | `fail` (match = "listed") |
  | yes | no match | `fail` | `pass` |
  | no — malformed JSON/HTML/XML, parser exception | — | `error` (verifier-side failure to obtain a decision, never `fail`) | `error` |
  | authority signals "no conclusive answer" (a pending/partial-record marker listed in `indeterminateOn`) | — | `indeterminate` | `indeterminate` |

  Each predicate uses the expression kind appropriate to the declared `format` (`jsonPath` for `json`, `selector` for `html`, `xPath` for `xml`, `matcher` for `raw`).
- (PSP-3) **dataMap** maps output field names to JSONPath/selector/XPath expressions evaluated against the same body; each resolved value is recorded in the VerifyResult’s extracted data for audit. A `dataMap` expression that resolves to nothing is recorded as null and MUST NOT by itself change the decision, except that a declared `subject` entry that resolves to nothing fails the §7.3.3 stored-proof check when the parser rules would otherwise give `pass`.
- (PSP-4) Parser evaluation MUST be deterministic and MUST NOT execute scripts, fetch sub-resources, or follow redirects embedded in the body.
- (PSP-5) **Negative-match completeness floor.** For a negative-match scheme whose decision rests on the *absence* of the identifier in a full-list download (e.g. `ofac-clear` over SDN.XML), the verifier MUST confirm the response is **complete** before returning the negative (`pass` = "not listed") outcome. It MUST check the received response against a completeness signal — the authority's declared record-count / list-size field, a documented end-of-list sentinel, or the HTTP `Content-Length` matching the received byte count — and MUST NOT return `pass` on a response that is truncated, partial, or whose completeness cannot be confirmed (→ `indeterminate`). *Why:* a truncated-but-parseable SDN download in which the searched entity merely fell outside the received bytes would otherwise clear a sanctioned party; absence MUST be trusted only over a provably-complete response. PSP-5 applies to any `negativeMatch: true` recipe whose match predicate is "identifier not found in a downloaded list".

*Worked example (`lei`, positive-match, GLEIF JSON-API):*

```
recipe.parserRules = {
  format: "json",
  // PRIMARY signal is registration.status, NOT entity.status. Match selects iff the
  // registration is current (ISSUED); the data array is filtered by the nested status.
  successJsonPath: "$.data[?(@.attributes.registration.status=='ISSUED')]",
  // Real-but-not-current registrations are inconclusive, not false (do-not-collapse):
  indeterminateOn: [
    { jsonPath: "$.data[?(@.attributes.registration.status=='LAPSED' || @.attributes.registration.status=='RETIRED' || @.attributes.registration.status=='PENDING_TRANSFER' || @.attributes.registration.status=='PENDING_ARCHIVAL')]" }
  ],
  dataMap: {
    legalName:          "$.data[0].attributes.entity.legalName.name",  // NFC-normalized; this IS the resolvedEntity
    registrationStatus: "$.data[0].attributes.registration.status",    // PRIMARY for the verdict
    entityStatus:       "$.data[0].attributes.entity.status",          // diagnostic only — MUST NOT override registration.status
    jurisdiction:       "$.data[0].attributes.entity.jurisdiction"
  }
}
// registration.status == ISSUED                                  -> decision = pass
// registration.status in {LAPSED, RETIRED, PENDING_TRANSFER,
//   PENDING_ARCHIVAL} (indeterminateOn, eval'd before the match)  -> decision = indeterminate
// registration.status in {ANNULLED, DUPLICATE, MERGED, CANCELLED},
//   or no `data` record (404)                                     -> decision = fail
// non-404 transport / 5xx / `errors[]` body (not valid JSON, or
//   a reachable-but-error authority response)                     -> decision = error
// (extracted legalName/status/jurisdiction recorded in the VerifyResult — these are public GLEIF registry fields, exempt from §7.5 public-anchor minimisation; a privacy-sensitive recipe MUST instead reduce private fields to predicate outcomes)
```

**`lei` status → decision mapping (normative).** The `lei` recipe decides on GLEIF **`registration.status`** — the authority's lifecycle field — **not** `entity.status` (which is diagnostic and MUST NOT override it). The §7.5.1 decision values map as:

| `registration.status` | decision | rationale |
|---|---|---|
| `ISSUED` | `pass` | validly issued **and current** |
| `LAPSED`, `RETIRED`, `PENDING_TRANSFER`, `PENDING_ARCHIVAL` | `indeterminate` | a real, validly-issued registration that is **not current** — inconclusive, not false (do-not-collapse; the same discipline as an unresolvable signer → `indeterminate`) |
| `ANNULLED`, `DUPLICATE`, `MERGED`, `CANCELLED` | `fail` | the identifier is invalid or superseded — the claim is false |
| no `data` record (404) | `fail` | not found |
| reachable-but-error (non-404 / 5xx / `errors[]` body) | `error` | undecidable; retryable per VP-R1 |

A consumer requiring a *current* LEI applies its own risk policy to `indeterminate` (DACS-3 retry-vs-proceed-vs-block); the recipe MUST NOT pre-collapse it to `fail`. **`RETIRED → indeterminate` is a steward decision:** a wound-down entity *was* validly registered, so it reads as "validly-issued, not-current" rather than a false claim — `fail` is the documented alternate under a strict "valid-today" reading. `resolvedEntity` is the NFC-normalized `entity.legalName.name` (the `dataMap.legalName` above). The mapping was source-grounded against **LEI-CDF 3.1** and confirmed by independent implementations converging on the ISSUED / LAPSED / RETIRED rows.

#### 7.4.2 v0.6 recipe registry contents

The registry contains one or more recipe families per scheme registered in chapter 6. Each recipe is anchored via SR-2 at a steward-controlled address. Implementations MUST resolve recipes from the canonical addresses listed in the recipe-registry index document (`dacs2:registry:v0.1` until the steward publishes its signed successor). Default methods per family:

| Scheme | Default method | Notes |
| --- | --- | --- |
| key | self-signed | Lowest trust; session continuity only |
| did | verifiable-credential (DID-bound) or self-signed (key-bound) | Per DID method |
| erc8004 | evm-rpc | Reads token owner |
| lei | consensus-backed-proxy against api.gleif.org/api/v1/lei-records/{identifier} | JSON parser; GLEIF JSON-API |
| lei | acdc-vlei | vLEI credential chain; a separate family (RA-6), never an alternative of the register look-up; only for a requirement that names it (AVL-14); not usable until the steward sets the open pins (AVL-1) |
| finra-crd | consensus-backed-proxy against api.brokercheck.finra.org/search/individual/{identifier} | JSON; FINRA BrokerCheck JSON API (not the HTML site) |
| sam-uei | consensus-backed-proxy against api.sam.gov/entity-information/v3/entities?ueiSAM={identifier} | JSON; SAM.gov Entity API |
| ofac-clear | consensus-backed-proxy against sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML | XML; full SDN List download; negativeMatch: true; parser searches for {identifier} entity |
| fedramp | consensus-backed-proxy against marketplace.fedramp.gov/api/v1/products/{identifier} | JSON; FedRAMP Marketplace API |
| naics | consensus-backed-proxy against api.census.gov/data/2017/cbp?get=NAICS2017&NAICS2017={identifier} | JSON; US Census API for NAICS validation |
| cmmc | verifiable-credential preferred; consensus-backed-proxy fallback against cmmcab.org public registry endpoint | CMMC AB publishes both VC issuance and a registry |
| domain | domain-tls-control | Fresh ACME-style challenge |
| domain | demos-gcr-domain | Persistent Demos `web2.domain` GCR binding; does not imply fresh control |
| cci-web2 | demos-gcr-web2 | Link of a `twitter`, `github`, `discord` or `telegram` account to a Demos account; `defaultMaxAgeSec` is 31536000 (12 months). It is the outer limit and applies when a consumer sets none; `ClaimRequirement.maxAge` sets a shorter one. The first version is `disabled` until an authenticated rule schedule exists (§7.3.11) |
| platform:<provider> | oauth-attested | Provider-specific |
| stripe-connect | oauth-attested (provider="stripe") | Stripe-specific scopes |

*Recipe values (`lei`, `acdc-vlei`):*

```
defaultMethod: {
  kind: "acdc-vlei",
  protocol: null,          // open: exact ACDC, KERI and CESR versions
  rootIssuer: null,        // open: GLEIF's External Delegated identifier, which issues the
                           // qualified issuers' credentials (G1 5.5); not the Root identifier
  // GLEIF's Root identifier, published in G1 5.1; it delegates rootIssuer:
  rootDelegator: "EDP1vHcw_wc4M__Fj53-cJaBnZZASd-aMTaSyWEQ-PC2",
  // $id values in GLEIF-IT/vLEI-schema, schema version 1.0.0,
  // commit 97850396f504bf8c4e19a42af3290e4b2618f50e:
  legalEntitySchema: "ENPXp1vQzRF6JwIuS-mp2U8Uf1MoADoP_GqQ62VsDZWY",
  issuerSchema: "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao",
  maxStateAgeSec: null,    // open: no source names a maximum age
  // proposed by DACS; maxEvents also refuses an issuer with a longer history or registry:
  limits: { maxBytes: 1048576, maxJsonDepth: 16, maxEvents: 1000 }
}
defaultMaxAgeSec: 31536000 // outer limit, set by DACS: the published schema has no end date
availability: "disabled"   // until every pin is set (AVL-1)
```

**Authority API stability.** The endpoints above are the canonical structured-data endpoints offered by each authority as of v0.1 publication. Authority APIs change; recipes MUST be re-anchored when endpoint URLs or response formats change materially. See §7.4.4 for the recipe-track governance that makes this operational.

#### 7.4.3 Recipe authoring and resolution

A conforming recipe author MUST:

- (RA-1) sign the recipe with the registry steward’s signing key over the domain-separated payload "dacs-recipe:v1:" || recipe_hash per §B.7;
- (RA-2) anchor the recipe via SR-2 at the canonical address;
- (RA-3) specify `recipeVersion` as a positive JSON safe integer that is unique
  and monotonically increasing per scheme, including across distinct families;
- (RA-4) specify supersedes when replacing a prior recipe in the same family;
- (RA-5) provide at least one alternative method only if the scheme’s underlying authority supports multiple equivalent attestation paths; when more than one declared path is parser-consuming, all of them MUST satisfy PRA-2's single shared-ParserSpec contract.
- (RA-6) ensure that no two active families for one scheme claim the same method kind as either default or alternative. Materially different proof properties (including persistent versus fresh domain control) MUST be separate families, never alternatives.

A verifier MUST resolve a recipe by:

1. reading the authenticated recipe-registry snapshot identified by the
   existing numeric `SessionContext.recipeRegistryVersion`; this revision does
   not obtain that action-bearing snapshot through CORE registry-bootstrap v1;
2. deriving the exact recipe family required by the listing or authenticated
   evidence. Its identity is `(scheme, defaultMethod.kind)`. A listing selects
   the method with `ClaimRequirement.parameters.verificationMethod`, while Demos
   GCR metadata selects `demos-gcr-domain` for `domain` or `demos-gcr-web2` for
   `cci-web2` only when no method was required. For `lei`, `acdc-vlei` is derived
   only when the listing names it (AVL-14);
3. derive NFC comparison keys without changing index or definition bytes, then
   match entries whose `id` is the claim scheme. If the requirement carries a
   `recipeVersion`, select the one entry with that exact numeric version without
   coercion. Otherwise classify hash-matching definitions by their exact family
   and select its unique greatest numeric version. An unavailable or
   unclassifiable candidate that could be that greatest family member returns
   `error` and cannot authorize fallback;
4. treat the selected entry's locator plus content hash as an authenticated
   SR2-10 content reference. Fetch the recipe and independently verify its
   content hash, `dacs-recipe:v1:` signature, availability, governance, and
   RA-1..RA-6. Its NFC-derived `scheme`, exact `defaultMethod.kind`, and numeric
   `recipeVersion` MUST equal the selected entry and family. Apply availability
   only after this unique selection. For an implicit pin the selected recipe
   MUST be `live`; any other availability returns `error`, and the verifier MUST
   NOT scan backward to an older live version. An explicit pin remains subject
   to RAV-1 through RAV-4, including the required `error` for `mocked`,
   `disabled`, or `failed`; and
5. retaining the selected numeric registry version as the registry snapshot pin
   in both
   `VetCredentialsInput.recipeRegistryVersion` and
   `VetCredentialsInput.sessionContext.recipeRegistryVersion`, require
   byte-for-byte numeric equality before live aggregation, and carry that value
   into the signed `AttestationBundle` or `FaultAttestationBundle` for the
   existing bundle-authenticated replay contract. This numeric field does not
   activate CORE registry-bootstrap historical evaluation and MUST NOT be
   represented as descriptor-authenticated replay. A `SessionRecord` MAY retain
   the pin operationally, but because it is off-chain, mutable, and unsigned
   (§10.3.2), it is not replay authority.

A consumer of an existing VerifyResult selects its recipe by the exact triple `(scheme, method, recipeVersion)`. It MUST reject an ambiguous or missing family and MUST NOT silently substitute a different method. For `domain`, a requirement whose `parameters.verificationMethod` is `domain-tls-control` is therefore not satisfied by `demos-gcr-domain`, and vice versa. For `lei`, AVL-14 applies.

This mirrors the rail-side `railVersion` pin (§9.3) and is the mechanism that protects an in-flight session from a steward shipping a recipe revision mid-session.

#### 7.4.4 Recipe-track lifecycle and current steward

**Recipes are operational artifacts on a different lifecycle than the DACS-2 standard itself.** Authority API endpoints change, response formats evolve, sanctions lists update, OAuth provider scopes shift. Treating every recipe revision as a DACS-2 minor version would force the standard onto an impractical release cadence. v0.1 separates the two tracks:

- **DACS-2 standard releases** (this chapter) version on a multi-year cadence. They define the method registry, the VerifyResult shape, the recipe schema, the aggregation algorithm, the phase contract.
- **DACS-2 recipe releases** (the recipe registry) allocate versions per scheme on whatever cadence the underlying authority demands. A scheme's family revisions share that monotonic sequence; recipe revisions ship under the steward’s signing key and do not block on DACS-2 standard releases.

**Current steward (v0.1).** The DACS-2 recipe registry is currently maintained by **KyneSys Labs** as the v0.1 steward. This is a single-signer arrangement (phase PA-2 per the progressive-anchoring scheme below). Wider governance — working-group constitution, multi-signature schemes, sub-authority delegation by domain (sanctions lists, financial regulation, etc.) — is open work for v0.2+ and depends on the eventual constitution of a multi-party body. v0.1 implementations and consumers reason about the registry under single-steward semantics: one signing key, one anchoring authority, full transparency about both.

**Emergency recipe updates.** When an authority endpoint becomes unavailable or returns materially-incompatible data, the steward MAY publish an emergency recipe revision. Emergency revisions MUST: be signed normally; include an emergency: true field in the governance block; cite the failure observation (URL of authority change announcement, observed response format diff). Emergency revisions take effect at next session start; in-flight sessions continue against pinned recipeVersion.

**Recipe deprecation.** A recipe MAY be marked deprecated by publishing a new revision with deprecated: true and a deprecationReason. Verifiers MUST NOT initiate new sessions using deprecated recipes for required claims; in-flight sessions continue. A deprecated recipe with no replacement leaves the scheme un-verifiable; this is a v0.2 strengthening target for any scheme that hits this condition.

**Progressive anchoring phases.** Recipe anchoring proceeds through three phases, recorded in the recipe's `governance.anchoring` field (§7.4.1):

| Phase | `anchoring` value | What it means |
| --- | --- | --- |
| (PA-1) Bootstrap | `in-code` | Implementations MAY ship recipes as in-code constants or static configuration. Recipes in this phase MUST be marked `anchoring: "in-code"` and MUST NOT be presented as canonically anchored. |
| (PA-2) Single-steward | `single-signer` | The steward (currently KyneSys Labs) anchors recipes at the canonical address under a single signature, marked `anchoring: "single-signer"` and disclosing the steward’s identity. **This is the current operating phase for v0.1.** |
| (PA-3) Constituted | `multisig` | If and when a multi-party governance body is constituted, recipes anchor under that body’s multi-signature scheme. |

PA-1 uses its disclosed signed in-code snapshot. PA-2 retains the existing
numeric `recipeRegistryVersion` behavior in this revision; it is not assigned
to a CORE registry-bootstrap descriptor sequence and cannot activate
descriptor-authenticated production or replay. Registry-bootstrap v1 remains a
standalone capability pending the future coordinated profile and distinct
versioned action-bearing contracts identified in CORE §5.1. PA-3 requires a
distinct governance-policy bootstrap type.

**Append-only re-anchoring.** Re-anchoring is append-only: prior single-signer recipeVersions MUST remain anchored, immutable, and independently re-verifiable under the steward key and content hash recorded during the single-signer phase (PA-2). The constituted body re-anchors prior recipes only as NEW recipeVersions under its multi-signature scheme; it MUST NOT mutate the signer or content hash of an already-published recipeVersion. This preserves the monotonic recipe-version pinning that §7.12 and §12.4 depend on: a VerifyResult pinned to a recipeVersion during PA-2 MUST continue to validate against the anchoring phase and signing key in force at pin time, not the current registry state.

**Phase disclosure.** (GOV-2) Implementations MUST clearly disclose which phase they operate in. (GOV-3) Consumers reading a VerifyResult MUST verify the recipe’s anchoring phase against their own trust requirements, evaluating each pinned recipeVersion against the phase recorded at the time it was anchored. GOV-3 is satisfiable from the data the protocol exposes: the consumer already resolves the recipe to verify a VerifyResult (§7.4.3), and the resolved Recipe carries `governance.anchoring` (`in-code` / `single-signer` / `multisig`, §7.4.1) — that field is the machine-readable anchoring phase GOV-3 checks.

#### 7.4.5 Recipe availability (normative)

Every Recipe MUST declare an availability value. The value names the recipe’s current operational status — what a verifier should actually expect when it tries to run this attestation path. The values are deliberately discrete and disjoint so consumers can compose them programmatically without flattening operational reality into a single boolean.

| Value | Meaning |
| --- | --- |
| live | Authority endpoint reachable today; the attestation path runs end-to-end against a public or near-public source. The normal operating state for a recipe consumers expect to "just work". |
| operator_gated | Recipe technically functions but requires per-operator setup before it can run: API credentials, IP whitelisting, paid subscription, registered relationship with the authority. Consumers can’t rely on it working without operator-side configuration. |
| closed_data | Authority data not publicly accessible — paid feed, proprietary database, regulator-only API. Recipe shape is defined for forward compatibility but the path cannot run from an open verifier. |
| bilateral | Recipe runs only between parties with a pre-existing bilateral agreement (custom trust anchor, shared secret, contracted attestation service). The shape exists so DACS-2 can describe such verifications uniformly; the recipe doesn’t function for general open-network use. |
| mocked | Attestation path is stubbed for development, testing, or honest-scope visibility. MUST NOT be presented as a production verification path. Implementations MUST surface this state to consumers (e.g., via the "dahr-stub:" prefix marker on attestations). |
| disabled | Recipe exists but the steward has marked it not-for-use, typically because a successor recipe exists or the underlying scheme is being retired. Verifiers MUST NOT initiate new sessions using disabled recipes; in-flight sessions continue. |
| failed | Recipe’s underlying authority is currently broken (endpoint down, response format changed in a way the parser cannot consume, certificate expired). Operationally indistinguishable from "live but unreachable" until the steward publishes an emergency revision or marks the recipe disabled. |

**Consumer obligations.** Verifiers MUST inspect availability before running the recipe.

- (RAV-1) A verifier MUST NOT silently treat operator_gated, closed_data, bilateral, mocked, disabled, or failed as live.
- (RAV-2) A verifier presented with a VerifyResult produced under a non-live availability MUST surface the availability value to the verifier’s consumer; a UI flattening seven states into "verified" / "not verified" without disclosing availability is non-conformant.
- (RAV-3) Aggregation under §7.7.1 treats VerifyResults from disabled, failed, or **mocked** recipes as decision = "error" regardless of the underlying authority response (the recipe is non-operational or a stub; any output is unreliable). In particular a `mocked` recipe MUST NOT satisfy a required claim — its `pass` is a test fixture, not a verification. (`operator_gated` / `closed_data` / `bilateral` differ: they can run validly once the relevant operator-side configuration is in place, so they are not forced to `error`.)
- (RAV-4) The availability of an alternative method does not override the availability of the default; consumers selecting an alternative MUST honour that alternative’s own availability.

**Steward obligations.** The current steward (§7.4.4 and §11.1.1) MUST keep availability values current.

- (RAV-5) Discovery that an authority endpoint has gone down requires either an emergency revision (§7.4.4) or a recipe revision setting availability to failed within a reasonable window.
- (RAV-6) Transitions from live → failed and failed → live are themselves recipe revisions and MUST be signed and anchored normally.
- (RAV-7) Availability is per-recipe-version, not per-scheme; a v3 recipe MAY be live while a v2 recipe is disabled for the same scheme.
**Why this is normative, not informative.** Earlier drafts carried this distinction in the front-matter production-mapping legend as informative iconography (🟢 / 🟡 / 🔵). That framing flattened distinct operational states (live, operator-gated, closed-data, mocked, etc.) into a single "wired" status and pushed disambiguation onto every implementer’s UI surface. Promoting availability to a normative field on the recipe itself moves the disambiguation into the protocol layer, where verifiers can reason about it programmatically and consumers can rely on conformant disclosure. This change was proposed by PATH-OS Labs (third-party reviewer; §11.3) and accepted into v0.1.

### 7.5 VerifyResult

The uniform record every method produces.

```
type VerifyResult = {

  resultVersion: "1"

  scheme: string                              // DACS-1 claim scheme

  identifier: string                          // canonical identifier verified

  recipeVersion: number

  method: VerificationMethod["kind"]

  decision: "pass" | "fail" | "indeterminate" | "error"

  reason: string                              // brief

  attestation: AttestationRef

  data?: Record<string, unknown>              // authenticated method-native output or ParserSpec extraction

  fetchedAt: number                           // unix ms when the authority was queried

  verifiedAt: number                          // unix ms when the result was finalised

  validUntil?: number

  signature: VerifyResultSignature

}

type AttestationRef = {

  anchor: { kind: "storage-program" | "ipfs" | "https"; locator: string }

  contentHash: string

  signer?: ClaimReference                     // for VC: issuer; for proxy: substrate validator-set claim (see below)

}
```

The VerifyResult follows the §B.2 canonical-form template, omitting the `signature` field; the signature is computed over:
signed_bytes := "dacs-verifyresult:v1:" || verifyresult_hash

`VerifyResultSignature.value`, `RecipeSignature.value`, and every DACS-2
`ComponentSignature.value` MUST use the unpadded Base64URL encoding and strict
verification rules in CORE §B.7 (SIG-6).

**Validator-set claim references.** When AttestationRef.signer designates the producer of a consensus-backed-proxy or evm-rpc attestation, the ClaimReference MUST use the substrate-validator-set scheme: substrate-validator-set:<substrateId>:<epochOrSetId>.

- <substrateId> is a registered substrate identifier (v0.1 registry: "demos-mainnet", "demos-testnet"; future substrates added by the registry steward).
- <epochOrSetId> identifies the specific validator set that signed the attestation. Demos uses epoch numbers; substrates using rotating sets use whatever identifier the substrate exposes.
- Consumers MUST resolve the validator-set reference to the substrate’s published validator-set roster for that epoch and verify the attestation signature against the aggregate of those validators’ keys per the substrate’s consensus protocol.
- Substrates whose validator-set rosters are not publicly resolvable MUST NOT be used as the signer of a VerifyResult intended for cross-substrate consumption.

**Public-anchor data minimisation (normative).** A VerifyResult is anchored at a publicly-derivable address (§7.3.1 CM-2) in cleartext, so its `data` field is world-readable. The rules:

- `data` in a publicly-anchored VerifyResult MUST carry **only predicate outcomes** — the booleans / derived facts the recipe's match needs (e.g. `{ overEighteen: true }`, `{ sanctioned: false }`, `{ kycTier: "enhanced" }`).
- `data` in a publicly-anchored VerifyResult MUST NOT carry raw extracted **private** personal or financial fields (date of birth, account balance, document/government-ID numbers) or any value a privacy-preserving method was used specifically to avoid disclosing. Carrying the raw fields is only permissible under the encrypted-to-parties anchoring mode that is roadmap work (§12.1).
- A recipe whose `parserRules`, when present, would extract such sensitive raw fields MUST reduce them to predicate outcomes before they enter an unencrypted anchored `data`.
- Fields that are **already public at the authority** — e.g. a public registry's published company name / jurisdiction, such as GLEIF LEI data — are NOT subject to this minimisation, since anchoring already-public registry data leaks nothing.

> **Note (non-normative).** This is load-bearing for privacy-preserving methods: a `tlsnotary` or `zktls` recipe exists precisely to prove a fact without revealing the underlying value, and copying that value into a cleartext public anchor would defeat the method. The exposure of `scheme`, `identifier`, and `decision` themselves is accepted by design per §12.1.

#### 7.5.1 Decision values and semantics

The four decision values are not interchangeable. Each has distinct semantics that govern retry behaviour, aggregation, and consumer interpretation:

- **pass** — verification ran cleanly and the authority confirmed the claim. The claim is verified.
- **fail** — verification ran cleanly and the authority’s response conclusively contradicts the claim (authority returned "no record found", returned a record that contradicts the asserted identifier, or returned an explicit denial). The claim is verified-false. fail is the authority’s decision; the verifier ran to completion.
- **indeterminate** — verification ran cleanly and the authority’s response was parseable but neither confirms nor contradicts the claim. Examples: authority returned a partial-match record; authority returned a status code that signals "result pending"; authority returned a record whose fields are insufficient to make the comparison the recipe requires. The authority gave its answer; the answer just wasn’t conclusive. indeterminate is the authority’s decision being non-binary.
- **error** — verification could not complete. Transport failure, SR-3 fetch timeout, malformed authority response that the parser cannot consume at all, parser exception, unexpected authority API change. The verifier never received a decision. error is the verifier’s failure to obtain an authority decision, not the authority’s decision to be ambiguous.

**Retry semantics.** (a) error MUST be handled per the recipe's retryClass (§7.6.1): the verifier MAY retry within the VP-R1 budget only when retryClass is `transient`; VP-R3 forbids in-session retry for `permanent`. (b) indeterminate MUST NOT be retried unless the recipe explicitly marks the method as retry-on-indeterminate (rare; reserved for authorities whose "pending" responses become conclusive on re-fetch). The authority’s indeterminate answer is the answer; re-asking does not change it. (c) pass and fail are terminal; no retry.

**Aggregation semantics.** A required claim with overall result error or indeterminate after retry budget exhaustion MUST cause vet-credentials to fail the phase. Consumers MUST NOT treat any of indeterminate, error, or fail as pass under any circumstances. Aggregation logic (§7.7.1) distinguishes the three non-pass outcomes in its failure reasons so downstream consumers (dispute, audit, debugging) can determine whether verification reached the authority at all.

**Why distinguish indeterminate from error.** Both produce non-pass outcomes, but the diagnostic value differs significantly. error means "we should try again or change verification path." indeterminate means "the authority answered, and the answer is not yes or no — escalate to a different authority or accept the ambiguity." Collapsing them loses information that consumers need.

#### 7.5.2 Attestation resolution algorithm

A consumer of a VerifyResult MUST validate the attestation by:

1. fetching the anchor at AttestationRef.anchor.locator;
2. checking integrity against AttestationRef.contentHash by the same procedure that produced it at anchor time (contentHash is the sha256 of the anchored content's canonical form, per the Content-hash definition):
   - for attestations that are canonical-JSON DACS documents — parsing the fetched content, recomputing the RFC 8785 canonical form, and comparing sha256(canonical_form) to AttestationRef.contentHash;
   - for raw-byte attestations (e.g. a consensus-backed-proxy response body per §7.3.5, a tlsnotary proof, or an oauth-attested envelope) — hashing the fetched bytes and comparing sha256(bytes) to AttestationRef.contentHash;
   - mismatch MUST cause rejection in either case;
3. for methods with signer, validating the attestation signature against the signer’s known key (mismatch MUST cause rejection);
4. optionally parsing the attestation to independently re-derive the structured data (for high-stakes verifications).

### 7.6 Verification procedure

The verifier MUST execute each claim verification by:

1. resolving the recipe, validating its PRA-1/PRA-2 parser applicability, and pinning recipeVersion to the session record;
2. rendering method inputs by substituting the claim’s identifier into the method’s template;
3. invoking the method (calling the appropriate substrate primitive for SR-3 methods, or external service);
4. receiving the attestation (raw bytes or a reference if too large for inline transport);
5. anchoring the attestation via SR-2 at the derived address;
6. when the selected method is parser-consuming under PRA-1, applying the required `recipe.parserRules` to the method's authenticated disclosed content and extracting structured data into `VerifyResult.data`; when the selected method is method-native, skipping parser execution and accepting only the decision/data produced by that method's normative procedure (PRA-3/PRA-4);
7. applying parameters — checking the listing’s ClaimRequirement.parameters against authenticated method-native or parser-extracted data (failure to match MUST set decision = "fail");
8. signing and emitting the VerifyResult.

#### 7.6.1 Retry and caching semantics

**Retry policy.** The verifier retries only its own *transient* failures; an authority's substantive answer is final.

- (VP-R1) On `decision = "error"` with `recipe.retryClass == "transient"`, the verifier MAY retry up to a recipe-defined retry budget (default: 3 attempts, exponential backoff).
- (VP-R2) A retry MUST produce a new attestation; reusing the prior attestation is not a retry.
- (VP-R3) On `recipe.retryClass == "permanent"`, the verifier MUST NOT retry within the same session; the failure is final for that session.
- (VP-R4) On `decision = "indeterminate"`, the verifier MUST NOT retry unless `recipe.retryOnIndeterminate` is explicitly true (default false). The authority’s indeterminate answer is itself the answer; re-asking does not change it. The `retryOnIndeterminate` flag is reserved for authorities whose "pending" or "queued" responses become conclusive on re-fetch.
**Reuse / caching.** (VP-C1) A VerifyResult for `(scheme, identifier, recipeVersion)` is cache-eligible while it is still fresh:

    now ≤ VerifyResult.validUntil ?? (verifiedAt + defaultMaxAgeSec × 1000)

`validUntil` governs when present; `defaultMaxAgeSec` (read from the recipe at *that* `recipeVersion`) is the fallback only when `validUntil` is absent. This is the SAME `validUntil ?? default` window the §6.3.2 freshness gate uses (the `min` with `BundleClaim.expiresAt` in §6.3.2 is the bundle-presentation clamp, which has no analogue at reuse time), so the reuse and freshness rules agree. Cache eligibility is not aggregation applicability: every reused result still passes CRQ-1 through CRQ-4 under the consuming requirement.

A cross-session `pass` MAY participate only after the consuming family, version, age, and parameter checks qualify its authenticated data. A cross-session non-pass (`fail`, `error`, or `indeterminate`) MAY be reused only when authenticated cache provenance establishes CORE-canonical equality between the complete originating `ClaimRequirement.parameters` predicate and the consuming predicate. `VerifyResult` v1 does not carry that provenance, so the artifact alone is insufficient. Without proven exact predicate equality, the verifier MUST execute the recipe again under the consuming predicate and use the new result; if no current result can be obtained, aggregation returns `error` and MUST NOT act on the cached non-pass. This new-session execution is not a same-session retry under VP-R1 through VP-R4.

- (VP-C2) Reuse MUST update the consuming session’s record to reference the cached VerifyResult.
- (VP-C3) Reuse MUST NOT bypass the consuming requirement's exact method family, recipe version, parameter predicate, or listing-declared `ClaimRequirement.maxAge` (the listing can demand fresher than the cache window). VP-C1 establishes only cache eligibility; §7.7.1 establishes applicability. Every use of a `demos-gcr-web2` pass additionally requires DGWR-8 (§7.3.11).

### 7.7 Composite verification record

The document the vet-credentials phase produces.

```
type CompositeVerificationRecord = {
  recordVersion: "1"
  jobId: string                               // DACS-5 session id
  evaluatedParty: ClaimReference              // counterparty's primary identity claim
  bundleHash: string                          // sha256 of the IdentityBundle this Vet ran against
  requirementHash: string                     // sha256 of the exact BundleRequirement evaluated; not proof of its authorship/provenance
  freshness: VerifyResultRef[]                // re-verifications of pre-attested claims
  supplementary: SupplementarySignal[]
  dealSpecific: VerifyResultRef[]
  overallDecision: "pass" | "fail" | "indeterminate" | "error"
  warnings?: VerificationWarning[]            // advisory only; MUST NOT affect overallDecision (WN-1)
  generatedAt: number
  signature: ComponentSignature               // signed by the verifier
}
type VerifyResultRef = {
  anchor: { kind: "storage-program" | "ipfs" | "https"; locator: string }
  contentHash: string
  recipeVersion: number
}
type SupplementarySignal = {
  source: "dacs-5" | "cci-nomis" | "cci-ethos" | "cci-humanpassport" | "external" | string
  signalType: string                          // e.g. "completion-rate", "dispute-rate", "rating-avg"
  value: number | string
  observedAt: number
  attestation?: AttestationRef                // required for "external" sources
}
type VerificationWarning = {
  claimRef: ClaimReference                     // the claim (canonical scheme+identifier) that produced the warning
  code: WarningCode                            // enumerated; see below
  retryable: boolean                           // whether the condition is expected to be transient
  suggestedRetryAfterMs?: number               // advisory per-authority hint; does NOT override recipe-level backoff/retryBudget (WN-4)
}
type WarningCode =
  | "AUTHORITY_UNAVAILABLE"                     // 5xx, timeout, connection failure (maps to a VP-R1 transient error)
  | "AUTHORITY_RATE_LIMITED"                    // 429 or equivalent (VP-R1 transient)
  | "DNS_RESOLUTION_FAILED"                     // transient DNS failure (VP-R1 transient)
  | "TLS_HANDSHAKE_FAILED"                      // transient TLS/certificate issue (VP-R1 transient)
  | "RESPONSE_MALFORMED"                        // unexpected response format (VP-R1 transient, or permanent per recipe retryClass)
  | "RETRY_EXHAUSTED"                           // all VP-R1 retry attempts spent (terminal)
```

**Presence evidence is the signed bundle, not a verification artifact.** Under DACS-1 PCR-6, the producer evaluates every `verificationRequired = false` member directly against the exact `IdentityBundle` supplied as `bundleToVet`. It MUST NOT call a verification recipe, create a `VerifyResult`, or add a `VerifyResultRef` to `freshness` or `dealSpecific` solely to represent that member. A reference needed by a separate `verificationRequired = true` member remains valid evidence for that verified member; it does not turn the presence decision into a verification decision. A genuinely passing-and-fresh pre-attested reference on the claim may still count independently under the ordinary DACS-1 verified-claim and tier rules.

The wire shape of `CompositeVerificationRecord` is unchanged. Its existing `bundleHash` is the binding: a strict consumer replays aggregation with the original signed `IdentityBundle` as companion input, recomputes its DACS-1 bundle hash, and requires exact equality with `record.bundleHash`. The consumer likewise recomputes the RFC 8785 hash of the exact `BundleRequirement` and requires equality with `record.requirementHash`. If the exact bundle is unavailable, the record MUST NOT be accepted as proof that a presence-only member passed; the reliance decision is `indeterminate` until the bundle is available. An invalid bundle presentation, hash mismatch, malformed claim/reference, invalid composite signature, or aggregation mismatch MUST cause rejection.

The current session challenge binds that `IdentityBundle` presentation and the
outer Vet invocation admission; it does not add current `jobId`, nonce, session,
attempt or verifier fields to an individual `VerifyResult`.  In particular, a
cache-eligible VP-C1 result remains reusable across sessions and is qualified by
its authenticated family/version, signed predicates and times under VP-C3 and
CRQ-1..CRQ-4.  Verifier role, VerifyResult evidence authority, composite signer,
phase orchestrator and anchor writer are separate authority concepts; a
consumer MUST validate each from its applicable trusted context and MUST NOT
collapse one into another. These roles may be held by the same actor; independent
authorization does not require different identities.

**Identity-bound agreement companion use.** The stronger DACS-3 agreement
phases reuse the authenticated companion-input convention above; they do not
change this record's wire shape or general validity. For those phases only, the
consumer receives the exact signed IdentityBundle and resolved record as
companions, verifies them under §§7.7/7.7.1, and applies CORE IBH-4/IBH-5 against
the authenticated admission retained by the Identify/Vet verifier. Admission
consumes that presentation's distinct challenge once; commitment, payment, and
terminal consumers reverify the exact retained accepted bytes and result rather
than newly accepting the consumed nonce. The record's `bundleHash` is compared
with the independently recomputed digest at that selected boundary. No field,
claimed role, digest, success boolean, or producer-carried copy of retained
state in a companion can replace presentation, nonce issuance/retention,
reference, hash, signature, or aggregation verification. If the retained
authenticated admission is unavailable, reliance is `indeterminate` and
non-authorizing even though the signed wire artifacts remain independently
verifiable.

**Verification warnings (rules WN-1..WN-6).** The optional `warnings` array surfaces transient/retryable verification conditions encountered while producing the record — without changing the verification decision. Warnings are strictly advisory and orthogonal to the §7.7.1 aggregation:

- (WN-1) the presence of one or more warnings MUST NOT change `overallDecision`;
- (WN-2) warnings MUST NOT be used to convert a `pass` into a `fail` or vice versa;
- (WN-3) warnings MUST be preserved in the record even when `overallDecision` is `pass` (they document conditions a consumer may act on operationally, e.g. an authority that was rate-limited but answered on retry);
- (WN-4) `suggestedRetryAfterMs` is an advisory per-authority hint and does NOT override the recipe-level `backoff` (§7.4.1) or `retryBudget` (§7.6.1 VP-R1) — the recipe remains the governing retry policy and the warning only adds per-authority context;
- (WN-5) consumers SHOULD surface warnings to human operators when `overallDecision` is `indeterminate` (the warnings often explain *why* the answer was inconclusive);
- (WN-6) implementations MAY add implementation-specific `code` values but SHOULD prefer the enumerated v0.1 codes when applicable, and a consumer encountering an unknown code MUST treat it conservatively (as advisory, never as grounds to elevate or downgrade the decision — consistent with WN-1/WN-2).

The codes align with the §7.6.1 retry taxonomy: the five transient codes correspond to a VP-R1 retryable `error`, and `RETRY_EXHAUSTED` records that the VP-R1 budget was spent.

CCI-native reputation signals (cci-nomis, cci-ethos, cci-humanpassport) are first-class supplementary signal sources: they are read from the counterparty’s CCI without needing a separate attestation, because the underlying CCI context’s GCR routine has already validated them.

#### 7.7.1 Aggregation algorithm

A verifier MUST compute `overallDecision` per the following algorithm. A member's classifier is selected by `verificationRequired`: presence-only members are evaluated against the signed bundle under PCR-1..PCR-3, while verified members use the existing `VerifyResult` path under PCR-4. Mixed `required` and `oneOf` collections therefore compose the two modes without synthesising evidence. Independently of those member classifiers, the exact claim resolved from `presentedBy` MUST pass the DACS-1 step (6) control gate. Without `primaryClaimSelector`, the exact presenter additionally MUST be verified-and-fresh or use the exact-key signature exception; with a selector, exact verified-or-explicit-presence authorization applies instead. The selector does not switch the independent control gate on or off. The algorithm distinguishes four cases for each member: passing, indeterminate (authority or required replay input unavailable), errored (malformed input or verifier failure), and failing/absent. Precedence among non-pass outcomes is failures > errors > indeterminates so that the strongest evidence dominates aggregation.

```
aggregate(record, recordRef, requirement, authority, recipeRegistryResolver):

  if authority.kind == "production":

    vetInput := authority.vetInput

    authenticatedSessionStart := authority.authenticatedSessionStart

    if authenticatedSessionStart is not the orchestrator-owned active `SessionContext` for record.jobId:

      return "error", ["authenticated session-start authority missing or mismatched"]

    if vetInput is missing or vetInput.jobId != record.jobId or vetInput.sessionContext is missing or vetInput.sessionContext.jobId != record.jobId:

      return "error", ["authenticated production context missing or mismatched"]

    if vetInput.sessionContext is not the authenticatedSessionStart context passed by the orchestrator:

      return "error", ["production session context is not authoritative"]

    if vetInput.recipeRegistryVersion != vetInput.sessionContext.recipeRegistryVersion:

      return "error", ["production recipe-registry pins disagree"]

    # The requirement is phase input, not an independently supplied aggregation argument.

    requirement := vetInput.requirement

    registryVersion := vetInput.sessionContext.recipeRegistryVersion

    exactBundle := vetInput.bundleToVet

  else if authority.kind == "replay":

    verifiedBundle := authority.bundle

    if verifiedBundle is not an `AttestationBundle` or `FaultAttestationBundle` whose canonical hash and required §10.4.1 signatures have been verified:

      return "error", ["authenticated replay bundle missing or invalid"]

    if verifiedBundle.jobId != record.jobId:

      return "error", ["replay bundle job mismatched"]

    if recordRef is missing or verifiedBundle.vetRecords does not contain recordRef:

      return "error", ["replay bundle does not bind this record"]

    if dereferencing recordRef does not yield record with a matching content hash and valid §7.7.2 signature:

      return "error", ["replay record reference invalid"]

    if sha256(CORE-canonical(requirement)) != record.requirementHash:

      return "error", ["replay claim requirement does not match record"]

    registryVersion := verifiedBundle.recipeRegistryVersion

    exactBundle := authority.resolvedIdentityBundle

  else:

    # In particular, the off-chain unsigned SessionRecord (§10.3.2) is not authority.

    return "error", ["aggregation authority missing or invalid"]

  # Strict bundle/requirement binding and presence-only evidence preflight
  # (PCR-1, PCR-3, PCR-6). Production uses vetInput.bundleToVet; replay must
  # independently resolve the same signed IdentityBundle bytes.

  if sha256(CORE-canonical(requirement)) != record.requirementHash: return REJECT_RECORD

  requiredMembers := requirement.required

  oneOfGroups := requirement.oneOf if present, otherwise []

  if requiredMembers is not an array OR oneOfGroups is not an array:

    return "error", ["malformed claim requirement collections"]

  if any group in oneOfGroups is not a non-empty array:

    return "error", ["malformed empty or non-array oneOf group"]

  claimRequirements := requiredMembers ++ flatten(oneOfGroups)

  if any cr in claimRequirements is not an object OR
     cr.verificationRequired is not exactly the JSON boolean true or false:

    return "error", ["invalid verificationRequired mode"]

  if any cr.scheme is not a known canonical ClaimReference scheme OR
     cr.parameters is present and is not an object:

    return "error", ["invalid claim requirement scheme or parameters"]

  if any presence-only member carries maxAge or recipeVersion:

    return "error", ["invalid presence-only requirement"]

  # Registry authentication is aggregation-scoped, not conditional on bundle
  # or verified-member availability. CRQ-1 therefore precedes every reliance
  # disposition that could otherwise mask an invalid session-pinned snapshot.

  registry := recipeRegistryResolver.resolve_authenticated(registryVersion)

  if registry is unavailable or invalid:

    return "error", ["session-pinned recipe registry unavailable or invalid"]

  if exactBundle unavailable: return "indeterminate", ["exact bundle unavailable"]

  if exactBundle presentation invalid: return REJECT_RECORD

  if sha256(dacs1_bundle_canonical_form(exactBundle)) != record.bundleHash: return REJECT_RECORD

  if any BundleClaim.verifiedBy is present but not a well-formed VerifyResultRef:

    return "error", ["malformed verification reference"]

  # Every CVR VerifyResultRef must be attributable to at least one verified
  # member. Presence-only members add no references and never invoke a recipe.

  if any record result reference is attributable only to presence-only members: return REJECT_RECORD

  verifiedMembers := [cr for cr in claimRequirements
                      if cr.verificationRequired == true]

  # Resolve every decision-bearing family/version and any required rerun before
  # classifying any member. A registry error therefore cannot fall through to
  # "constraints not satisfied" or be masked by a separately failing member.

  qualificationContexts := {}

  for cr in verifiedMembers:

    context := preflight_qualification(record, cr, registry, exactBundle)

    if context is error:

      return "error", [context.reason]

    qualificationContexts[cr] := context

  # Verified-member helpers below use this authenticated aggregation-scoped
  # registry and the requirement-scoped, preflighted result views.

  failures := []

  errors := []

  indeterminates := []

  # Every required member must pass in its selected mode.

  for cr in requiredMembers:

    outcome := classify_member(record, exactBundle, cr)

    if outcome == "fail": failures.append("required failing or absent: " + cr.scheme)

    else if outcome == "error": errors.append("required errored: " + cr.scheme)

    else if outcome == "indeterminate": indeterminates.append("required indeterminate: " + cr.scheme)

  # oneOf groups must each contain at least one passing

  for group in oneOfGroups:

    outcomes := [classify_member(record, exactBundle, cr) for cr in group]

    if not any(outcome == "pass" for outcome in outcomes):

      # A oneOf group is satisfied iff ≥1 member passes (OR within the group).
      # When none pass, classify the group by whether it could STILL be satisfied.
      # Precedence WITHIN a oneOf group is error > indeterminate > fail — deliberately
      # the OPPOSITE of the required-claim/global precedence (fail > error > indeterminate):
      # in an OR group an applicable retryable error or pending indeterminate alternative
      # means the group is NOT yet conclusively unsatisfiable, so it MUST NOT be reported
      # as a hard fail. A result outside the member's pinned version or age bound is not
      # current evidence for that member and does not participate. Only when every member
      # hard-fails or lacks a qualified current result is the group a conclusive fail.

      if any(outcome == "error" for outcome in outcomes):

        errors.append("oneOf group: at least one claim errored")

      else if any(outcome == "indeterminate" for outcome in outcomes):

        indeterminates.append("oneOf group: at least one claim indeterminate")

      else:

        failures.append("oneOf group: no claim satisfied")

  # The composite decision covers the complete BundleRequirement, not only its

  # member sets. Apply DACS-1 MA-3/PCR-5 control to the exact presentedBy claim

  # for every Vet decision, independently of selector and member qualification.

  presentedControlled := exact_presented_controlled(record, exactBundle)

  presentedVerified := exact_presented_verified(record, exactBundle)

  exactKeyException := exact_presented_key_signature_controlled(exactBundle)

  if requirement.primaryClaimSelector is absent AND
     (NOT presentedControlled OR
      NOT (presentedVerified OR exactKeyException)):

    failures.append("presentedBy is uncontrolled")

  # A selector additionally applies MA-2 and the verified-or-explicit-presence

  # authorization arm. Keep its combined failure reason for selector-bearing inputs.

  if requirement.primaryClaimSelector is set AND

     (NOT presentedControlled OR
      NOT exact_selector_authorized(record, exactBundle, requirement)):

    failures.append("primaryClaimSelector is mismatched, uncontrolled, or unauthorized")

  # Cross-accumulator precedence (across ALL required claims and oneOf groups): failures > errors > indeterminates.
  # This is fail-first because a single hard-failed REQUIRED claim dooms the whole requirement (AND), regardless of
  # any retryable oneOf group. (It is distinct from the within-a-oneOf-group precedence above, which is error-first.)

  if failures: return "fail", failures

  if errors: return "error", errors

  if indeterminates: return "indeterminate", indeterminates

  return "pass", []

classify_member(record, exactBundle, cr):

  if cr.verificationRequired == false:

    # Apply DACS-1 PCR-1..PCR-3 to exactBundle. A matching canonical, unexpired,

    # parameter-conforming claim passes. Missing/expired/mismatched is fail.

    # Malformed configuration or ref is error. issuedAt and the decision,

    # freshness, or availability of a well-shaped verifiedBy do not affect this outcome.

    return classify_presence(exactBundle, cr)

  # Apply the existing result resolution, recipe/version, identifier, decision,

  # freshness/maxAge, parameter, disabled/mock method, and retry classifiers.

  return classify_verified_member(record, cr)

exact_presented_claim(exactBundle):

  matches := every claim in exactBundle.claims whose canonical scheme and
             identifier (CF-3 identity) equal those of exactBundle.presentedBy

  distinctMatches := deduplicate matches by the CORE canonical bytes of the
                     complete BundleClaim value

  if count(distinctMatches) != 1: return absent

  return the sole value in distinctMatches

  # Canonically identical repetitions collapse. Canonical-distinct same-identity
  # claims are ambiguous regardless of order. After structural bundle/ref
  # validation, absence or ambiguity is a semantic fail in the accumulator;
  # malformed wire input retains its earlier error disposition.

exact_presented_controlled(record, exactBundle):

  presented := exact_presented_claim(exactBundle)

  if presented is absent: return false

  if canonical_scheme(presented.ref) == "key":

    # The exact CF-3-equal key itself must have a valid presentation signature.
    # Another included signer cannot lend it control. A well-shaped optional
    # verifiedBy does not defeat this signature proof.

    return exact_presented_key_signature_controlled(exactBundle)

  # Use only the applicable closed DACS-1 §6.3.2 step (6) mechanism for this
  # exact claim. A result-backed mechanism also requires exact_presented_verified;
  # an independent mechanism such as authenticated SR-1 address-key linkage,
  # where the selected profile permits it, retains its own proof obligations
  # without manufacturing a VerifyResult. A
  # bare existence/validity result is not control.

  controlMechanism := the applicable supported DACS-1 control mechanism for
                      presented under the selected profile

  if controlMechanism is absent OR its exact proof does not verify: return false

  if controlMechanism is result-backed:

    return exact_presented_verified(record, exactBundle)

  return true

exact_presented_verified(record, exactBundle):

  presented := exact_presented_claim(exactBundle)

  return presented is present AND presented.verifiedBy resolves through record's
         commitments to independently authenticated passing-and-fresh evidence
         under its own exact governing recipe window

exact_presented_key_signature_controlled(exactBundle):

  presented := exact_presented_claim(exactBundle)

  return presented is present AND canonical_scheme(presented.ref) == "key"
         AND exactBundle has a valid presentation signature whose signer is
             CF-3-equal to presented.ref

exact_selector_authorized(record, exactBundle, requirement):

  selector := requirement.primaryClaimSelector

  oneOfGroups := requirement.oneOf if present, otherwise []

  if selector is absent: return true

  if canonical_scheme(exactBundle.presentedBy) != selector: return false

  presented := exact_presented_claim(exactBundle)

  if presented is absent: return false

  if NOT exact_presented_controlled(record, exactBundle): return false

  # `verifiedSelector` is exact-claim evidence only. It passes only when the
  # record commits presented.verifiedBy and the independently resolved result
  # passes hash, signature, identifier, recipe/version, decision, and freshness
  # checks for `presented`; another same-scheme claim cannot supply it.

  verifiedSelector := exact_presented_verified(record, exactBundle)

  exactPresenceMembers := [cr for cr in requirement.required ++ flatten(oneOfGroups)
                           if cr.scheme == selector
                           and cr.verificationRequired == false
                           and classify_presence(exactBundle, cr,
                                                 exactClaimRef := presented.ref) == "pass"]

  presenceSelector := exactPresenceMembers is not empty

  if any required member has scheme == selector and verificationRequired == true:

    presenceSelector := false

  for group in oneOfGroups where any member has
      scheme == selector and verificationRequired == true:

    exactPresenceInGroup := any cr in group where cr.scheme == selector
                            and cr.verificationRequired == false
                            and classify_presence(exactBundle, cr,
                                                  exactClaimRef := presented.ref) == "pass"

    passingOtherScheme := any cr in group where cr.scheme != selector
                          and classify_member(record, exactBundle, cr) == "pass"

    if NOT (exactPresenceInGroup OR passingOtherScheme):

      presenceSelector := false

  return verifiedSelector OR presenceSelector

preflight_qualification(record, cr, registry, exactBundle):

  scopedResults := find_all_results(record, cr.scheme)

  if cr.parameters.verificationMethod != "acdc-vlei": remove every "acdc-vlei" result from scopedResults (AVL-14)

  selectedMethods := {cr.parameters.verificationMethod} when present, otherwise the distinct r.method values in scopedResults

  for selectedMethod in selectedMethods:

    if selectedMethod is missing or its exact `(cr.scheme, selectedMethod)` family cannot be resolved:

      return error("selected recipe family unavailable or invalid")

    expectedVersion := cr.recipeVersion when present, otherwise registry.latest_version(cr.scheme, selectedMethod)

    selectedRecipe := registry.resolve_exact(cr.scheme, selectedMethod, expectedVersion)

    if expectedVersion is missing or selectedRecipe cannot be resolved:

      return error("effective recipe version unavailable or invalid")

    if cr.recipeVersion is absent and selectedRecipe.availability != "live":

      # Do not fall back to an older live version: the latest exact-family entry
      # is the decision-bearing session pin.

      return error("implicit latest recipe version is not live")

    if cr.recipeVersion is present and selectedRecipe.availability in {"mocked", "disabled", "failed"}:

      return error("explicit recipe version is non-operational")

  for r in scopedResults:

    if r came from another session and r.decision != "pass":

      if authenticated cache provenance does not establish CORE-canonical equality of the complete originating and consuming cr.parameters predicates:

        replace r in scopedResults with a newly executed result from the selected recipe under the consuming predicate

        if no authenticated current result is obtained:

          return error("non-pass cache entry requires current-predicate execution")

        r := that newly executed result   # the step below applies to it, not to the replaced entry

    if r.method == "demos-gcr-web2" and r.decision == "pass":

      # Presenter condition and new read of the later blocks (§7.3.11 DGWR-8).
      # The signed result stays unchanged; only this aggregation uses the outcome.

      replace r in scopedResults with r carrying its DGWR-8 outcome for exactBundle as decision

  return {results: scopedResults, expectedVersionByMethod: the versions resolved above}

classify_verified_member(record, cr):

  same_scheme := qualificationContexts[cr].results   // authenticated, resolved freshness ++ dealSpecific results after VP-C1 reuse handling; supplementary signals NOT included

  if same_scheme is empty:

    return "fail"

  results := find_applicable_results(record, cr)

  if results is empty:

    return "fail"

  if any(r.decision == "pass" and parameters_match(r, cr) for r in results):

    return "pass"  // claim satisfied

  if any(r.decision == "pass" and not parameters_match(r, cr) for r in results):

    return "fail"

  if any(r.decision == "fail" for r in results):

    return "fail"

  if any(r.decision == "error" for r in results):

    return "error"

  // remaining results are "indeterminate"

  return "indeterminate"

find_qualified_pass(record, cr):

  return any(r.decision == "pass" and parameters_match(r, cr) for r in find_applicable_results(record, cr))

find_applicable(record, cr, decision):

  return any(r.decision == decision for r in find_applicable_results(record, cr))

find_applicable_results(record, cr):

  results := qualificationContexts[cr].results

  return [r for r in results if ALL applicable constraints hold]:

    1. selectedMethod := cr.parameters.verificationMethod when present, otherwise r.method; r.method MUST equal selectedMethod

    2. expectedVersion := qualificationContexts[cr].expectedVersionByMethod[selectedMethod]; r.recipeVersion MUST equal this already-resolved exact-family pin (§7.4.3)

    3. if cr.maxAge is present, record.generatedAt <= r.verifiedAt + cr.maxAge * 1000 (the additional listing-declared VP-C3 bound; seconds converted to milliseconds; it cannot widen the governing §6.3.2 / §7.6.1 freshness window)

parameters_match(r, cr):

  if cr.parameters is absent: return true

  require cr.parameters.verificationMethod, when present, to equal r.method

  return r.data contains every other own key in cr.parameters and each corresponding value is equal under CORE canonical JSON (§7.6 step 7); additional r.data keys do not disqualify the result
```

Aggregation time comes from authenticated history, not an unsigned evaluation
wrapper.  `record.generatedAt` MUST be an exact CORE-safe integer, MUST NOT be
later than the verifier-owned execution time or the authenticated record-receipt
time, and MUST NOT precede any participating result's signed `verifiedAt`.
Non-authorizing reconstruction evaluates CRQ freshness and `maxAge`, exact
`presentedBy` control, the no-selector verified-presenter-or-exact-key gate, and
any selector authorization at that signed `generatedAt`, preserving the
historical decision for audit. A historically uncontrolled or unverified
no-selector presenter, or an unauthorized selector, remains a semantic `fail`
in the final accumulator; current-time admission MUST NOT mask it as an earlier
authority error.

Production authorization additionally requires `generatedAt` to be no earlier
than the verifier-owned issue time of either consumed presentation challenge,
and requalifies every exact-owned participating result's governing freshness
window and `maxAge` at verifier-owned `trustedNow`. It also re-evaluates exact
`presentedBy` control under its applicable supported mechanism and requalifies
every exact result-backed dependency of that control. For a no-selector
non-key presenter, it separately requalifies the exact result that established
verified-presenter status. Each such result remains load-bearing even when it
is excluded from every verified member by method, recipe-version, or
member-`maxAge` predicates. Those member predicates do not become control or
presenter-status predicates: result use follows the exact claim's own §6.3.2
governing window, including the referenced recipe version's `defaultMaxAgeSec`
only when `validUntil` is omitted, and is current through the inclusive expiry
instant. If the same result also participates for a verified member, it MUST
satisfy both its independent presenter use and that member's qualification
predicates. An independent control mechanism such as authenticated SR-1
address-key linkage remains subject to its existing current proof obligations;
no `VerifyResult` or freshness window is invented for it. Exact `key:` signature
control has no result-freshness dependency, and a well-shaped optional stale or
failing `verifiedBy` does not defeat it.

For a selector that was authorized at `generatedAt`, production MUST re-evaluate
exact `presentedBy` control, requalify any result-backed dependency of that
control, and, when the historical authorization depended on the
verified-selector arm, requalify that exact verified-selector evidence at
`trustedNow`. An already-established historical presence-selector arm remains
historical and is not rerun at `trustedNow`; it still supplies no control, so a
non-key presenter continues to require its independent current control proof.
A result that is historical but no longer current requires a new verification
and re-signed/re-anchored record; the historical reconstruction alone MUST NOT
authorize progression.
An unsigned `evaluatedAt`, `presentedAt`, or similarly named wrapper field is
diagnostic metadata only and MUST NOT become either time authority.

(CRQ-1) Every committed `VerifyResult` first passes canonical-reference,
full-artifact-hash, signature, result-producer, source-attestation, order, and
uniqueness checks. Each committed result MUST be attributable to a verified
requirement member of its scheme. Semantic contribution is narrower: only a
result with an exact unexpired bundle owner `(scheme, identifier)` and a current
governing §6.3.2 / §7.6.1 window contributes. A fully authenticated same-scheme
result for another identity is inert before family/version, cache, precedence,
selector, and fault logic; it cannot satisfy or steer the member. A malformed
or unauthenticated foreign result still rejects the record, and a result
attributable only to presence-only or unverified members rejects the record.
Before either precedence ladder, every exact-owned current non-pass that a
verified member can consume MUST pass VP-C1 current-production or authenticated
equal-predicate cache provenance. `find_all_results` and
`find_applicable_results` operate only on `VerifyResult` objects whose
references, hashes, signatures, recipe authority, attestations, and governing
freshness windows have passed those checks. Before classification, the verifier MUST bind the composite record and registry pin to authenticated authority for the same `jobId`. During production the authority is the orchestrator-owned active `SessionContext` supplied at the CORE §B.5 phase-handler boundary, not a caller-deserialised assertion. The required `VetCredentialsInput.sessionContext` MUST be that context; `VetCredentialsInput.jobId` and `sessionContext.jobId` MUST equal `record.jobId`; and its separate `recipeRegistryVersion` MUST exactly equal `sessionContext.recipeRegistryVersion` before registry resolution. Production aggregation MUST use the exact `VetCredentialsInput.requirement` carried at that phase boundary; a separately supplied aggregation projection is not an input and cannot substitute for it. This execution binding fixes the bytes evaluated and later covered by `requirementHash`; it does not by itself authenticate who authored or accepted a complementary non-Listing requirement. A producer or ST-11 auditor MUST NOT treat the phase input, Composite signature, or `requirementHash` as proof of that requirement's cross-party provenance. During replay or later consumption the authority is a cryptographically verified, signed `AttestationBundle` or `FaultAttestationBundle`: its `jobId` MUST equal `record.jobId`, its `vetRecords` MUST contain the exact `AttestationRef` being aggregated, and that reference MUST dereference to the same hash- and signature-verified §7.7.2 record. The CORE-canonical hash of the `BundleRequirement` being aggregated MUST equal that signed record's `requirementHash`. Every projected result participating in aggregation MUST be obtained by dereferencing a `VerifyResultRef` committed by that record and validating its content hash and signature. The resolved set MUST correspond one-to-one with the complete ordered union of the record's `freshness` and `dealSpecific` references: no committed reference may be omitted, duplicated, or replaced, and no uncommitted result may be introduced. (`supplementary` contains `SupplementarySignal` values, not `VerifyResultRef` values, and remains outside this result-resolution set.) Caller-supplied requirements or result projections cannot substitute for authenticated bytes. Replay derives the existing numeric registry pin only from the verified bundle's `recipeRegistryVersion`; this is bundle-authenticated version selection, not CORE descriptor-authenticated historical replay. An unsigned `SessionRecord` MUST NOT supply replay authority. A standalone record, a missing or mismatched production input, a production pin mismatch, a missing/invalid/substituted replay bundle, record reference, requirement, or result projection, or a missing, invalid, or unresolvable registry snapshot fails aggregation closed as `error`. A consumer MUST NOT infer the registry version from the record, an unsigned session record, or current registry state. It also MUST NOT infer or attach a registry-bootstrap descriptor hash to this existing replay contract. The `ClaimRequirement.maxAge` predicate is an additional listing-declared bound and cannot widen that baseline window. A result-resolution failure retains its existing rejected or `indeterminate` disposition and MUST NOT be converted into an applicable result.

(CRQ-2) A verifier MUST derive one effective recipe family and expected version for every candidate result under a `ClaimRequirement`. The selected method is `cr.parameters.verificationMethod` when the listing selects one, otherwise `r.method` from the authenticated evidence. An `acdc-vlei` result is a candidate only when the listing selects that method (AVL-14). Under RA-6 it MUST resolve to exactly one owning family `(cr.scheme, Recipe.defaultMethod.kind)`; an alternative method retains that owning family rather than creating a separate family. If the listing selects a method, `r.method` MUST equal it. The expected version is the explicit numeric `cr.recipeVersion` when present, otherwise the unique greatest numeric version for that exact family in the authenticated registry snapshot selected by CRQ-1's production or replay authority. Entry lookup and scheme equality use derived NFC keys without changing authenticated bytes, and versions are never coerced. Every selected family and explicit or implicit version MUST resolve before any requirement is classified. Missing family metadata, an absent explicit version, an unavailable or unclassifiable possibly-latest family candidate, or an absent implicit latest version returns `error`; it MUST NOT become an empty applicable set or a counterparty `fail`. Eligibility is applied only after unique version selection. If the implicit latest entry is not `live`, aggregation returns `error` and MUST NOT fall back to an older live version. An explicit version is checked under RAV-1 through RAV-4. Once this preflight succeeds, the verifier applies method and exact-version equality plus age qualification before a result participates in decision classification. An omitted `ClaimRequirement.recipeVersion` therefore does not disable family-aware version qualification. A `pass` additionally satisfies its `ClaimRequirement` only when `parameters_match` is true; `verificationMethod` is matched against `r.method`, while every other required parameter is matched against authenticated `r.data`. A missing authenticated parameter value therefore makes that `pass` a constraint failure. An applicable current-session `error` or `indeterminate` retains its decision without requiring extracted data that the unsuccessful or inconclusive verification may not have produced; VP-C1 separately prevents an unbound cross-session non-pass from carrying a predicate-sensitive decision into this set. A result outside the selected method family, resolved effective recipe version, or age bound is not current evidence for that requirement and does not participate, regardless of its decision. `verificationRequired` remains the DACS-1 policy controlling whether verification is required; it does not create a field on `VerifyResult`.

For CRQ-2, a selected alternative method is not a new family. The verifier MUST derive its unique owning `(scheme, defaultMethod.kind)` family from authenticated Recipe definitions under RA-6, including each definition’s `alternatives`. It then performs numeric version selection within that owning family, preserving the selected method for `VerifyResult.method` matching. An explicit pin MUST also belong to that family and support that method. Missing or ambiguous ownership remains `error`; a caller-provided alias or latest hint cannot establish ownership.

(CRQ-3) Multiple requirements using the same scheme are evaluated independently. A passing result qualified for one requirement MUST NOT satisfy another requirement whose recipe-version, age, or parameter constraints it does not satisfy.

(CRQ-4) Required-claim and `oneOf` aggregation MUST use applicable results and qualified passes as defined above. Qualification does not change the decision of an applicable result. A `demos-gcr-web2` pass enters this set with its DGWR-8 outcome. If only non-applicable results exist after successful family/version preflight, aggregation reports the requirement or group as unsatisfied; this is not a reclassification of those excluded results. An unresolved family/version or non-live implicit latest fails that preflight as `error` before either precedence ladder runs. Within the applicable set, the existing four-value semantics and both precedence orders are unchanged.

Supplementary signals MUST NOT change overallDecision from pass to fail automatically; they are informational. A listing MAY declare in terms that specific signals are gating (e.g. minimum reputation score); when so declared, the gating check is treated as a deal-specific claim and runs through the same aggregation. Required-claim reasons are advisory diagnostics. Producers SHOULD distinguish absence, constraint mismatch, authoritative failure, indeterminate authority, and verifier error for operators, but exact reason strings are not part of conformance equality and consumers MUST NOT derive phase progression or fault attribution from them. Conformance compares the semantic decision; the phase wrapper applies VPC-4 independently.

A producer MUST set `record.overallDecision` to the algorithm's result. A strict consumer MUST independently run the same algorithm, dereference and content-hash-check every `VerifyResultRef` used by a verified member, and reject the record if the recomputed result differs from the signed `overallDecision`. An optional failing, stale, or unavailable `verifiedBy` on a presence-matched claim is not dereferenced for that member and cannot turn its presence pass into another decision. Conversely, a presence pass cannot satisfy a `verificationRequired = true` member, establish control, or elevate DACS-1 `identityTier`.

#### 7.7.2 Anchoring and signature

- **Anchor.** The composite record MUST be anchored via SR-2 at address `dacs2:composite:{jobId}:{evaluatedParty}` (or substrate equivalent). `{evaluatedParty}` is a ClaimReference and a CF-4 variable segment, so it MUST be percent-encoded before assembly (CORE §B.1).
- **Record.** The anchor reference is recorded in the DACS-5 session record.
- **Sign.** The composite record’s signature MUST be produced by the verifier (the party running Vet on the counterparty) over the domain-separated payload per §B.7:

signed_bytes := "dacs-composite:v1:" || composite_hash
In v0.1, the composite record carries a single verifier signature. Multi-party composition (e.g., two-sided independent Vet records cross-referenced into one) is deferred to v2.

The §7.8 VPC-3 return is authorized by an independently verified CORE §5.1
receipt, not by `recordRef` fields alone.  The consumer reconstructs the
canonical logical address above from `record.jobId` and the CF-2/CF-4
`record.evaluatedParty`, then validates the receipt's logical address, declared
logical-to-native mapping, native locator matching `recordRef.anchor`, content
hash, transaction, writer, evidence and lifecycle.  The receipt writer is the
expected anchor writer from execution context and need not be the composite
verifier.  Native and logical addresses MUST NOT be equated unless a binding
explicitly declares that mapping.  Production progression requires the VPC-3
`accepted`-or-later state; terminal replay/publication requires the independently
resolved `finalized` receipt specified by CORE §5.1 and DACS-5.  Receipt times
obey the `generatedAt` chronology above and do not alter the signed record.

#### 7.7.3 Production presentation admission

`bundleToVet` and `verifierIdentity` are separate identity presentations at
separate admission points.  Each MUST carry its own globally distinct CORE
§B.8 challenge, issuer-owned SN-4 ledger record, and admission capability.  The
expected verifier issues and checks the `bundleToVet` challenge. The
independently authenticated receiver of the verifier's presentation — the
receiving phase orchestrator required by CORE §B.8 — issues and checks
the `verifierIdentity` challenge.  Neither presenter chooses its challenge,
and a challenge issued for either presentation MUST NOT authorize the other,
even when both presentations share a `jobId`, attempt, phase, or co-resident
role.

Each matching challenge MUST be consumed independently, before later
presentation, requirement, result, composite-signature, or receipt processing
can fail.  A successful admission MAY yield an internal capability for nested
checks of that same exact accepted presentation.  Such a capability is bound
to the admitted presenter and presentation bytes: it MAY be reused to recheck
those bytes without consuming the ledger again, but MUST NOT authorize a
changed, re-signed, or different party's presentation.  The challenges,
ledger records, and capabilities remain verifier/orchestrator-owned execution
state and are not fields of either signed `IdentityBundle`.

The `verifierIdentity` presentation MUST prove control of the exact identity
independently selected by the authenticated invocation context, using an
already-supported DACS-1 presentation/control mechanism. Its `presentedBy`
MUST have the same CF-2 canonical bytes as that independently selected expected
identity. The single exact claim resolved from `presentedBy` MUST be CF-3-equal
to it under DACS-1 §6.3.2; that claim's advisory parameters, and those of a
per-claim presentation signature's `ref`, need not be byte-identical to
`presentedBy`. This per-invocation byte binding does not change CF-3 party
identity for ordinary matching, reputation, or replay defence. When the
expected identity is `key:`, that same CF-3 key itself MUST contribute a valid
bundle-presentation signature over the admitted bytes. A signature by another
included claim is only a co-signature and MUST NOT lend control to the expected
key. When an orchestrator is the delegated expected verifier, the same rule
applies to the orchestrator's exact independently selected identity: delegation
does not let a different cosigner substitute. Non-key verifier identities, if
supported by the selected profile, remain limited to the existing DACS-1
control and presentation mechanisms for their schemes; this rule does not
register a new scheme, proof method, or presentation kind.

### 7.8 The vet-credentials phase

```
type VetCredentialsInput = {
  jobId: string
  actor: "buyer" | "seller"
  bundleToVet: IdentityBundle
  requirement: BundleRequirement
  verifierIdentity: IdentityBundle
  sessionContext: SessionContext
  recipeRegistryVersion: number
  attempt: number
}
type VetCredentialsOutput = PhaseHandlerResult & {
  contextDelta: {
    "vet-credentials": {
      compositeRecord: AttestationRef
      overallDecision: "pass" | "fail" | "indeterminate" | "error"
    }
  }
}
```

The handler boundary also carries a verifier-owned `VetInvocationContext` as
execution state, outside both types above and every signed artifact.  It
authenticates the active `vet-pending` session and phase index, attempt,
`actor`/evaluated party and selected primary claim, recipe-registry pin,
the two distinct §7.7.3 CORE §B.8 challenges and mutable issuer ledgers,
`trustedNow`, expected verifier role and identity, phase orchestrator, anchor
writer, and the resolved record receipt/binding when produced.  The expected
verifier is selected explicitly from that context: it is the counterparty, or
the orchestrator acting on its behalf as CORE §B.8 permits.  It is never
selected from `verifierIdentity.presentedBy`.  The independently authenticated
expected identity MUST have the same CF-2 canonical bytes as
`verifierIdentity.presentedBy`, the composite signature signer and
`recordRef.signer`; CF-3-equal references with different advisory parameters
cannot substitute at these production bindings. The presentation MUST additionally prove exact
control as §7.7.3 requires, and the composite signature and receipt are then
verified normally. VerifyResult signer/evidence authority remains the
recipe/result authority and is resolved independently.  A caller-deserialised
context or nonce-ledger snapshot is not this boundary.

#### 7.8.1 Phase contract

The orchestrator MUST:

- (VPC-1) invoke vet-credentials after a successful Identify stage and before any Negotiate phase requiring a verified bundle;
- (VPC-2) invoke vet-credentials **once per party** — each party's bundle is vetted against the *counterparty's* requirements:
  - the buyer’s bundle against listing-side requirements on buyers, and
  - the seller’s bundle against buyer-side requirements on sellers —

  each invocation producing its own CompositeVerificationRecord (the input carries a single `bundleToVet` + `actor`), before Negotiate;
- (VPC-3) submit the composite record for anchoring and, before returning `ok: true`, obtain a verified CORE §5.1 receipt at `accepted` or later and return that receipt as `anchorReceipt`. The phase MAY therefore permit reversible progression into Negotiate on binding-defined durable admission. A submission or ordinary RPC/broadcast acknowledgement is insufficient. If the substrate binding exposes no verifiable durable `accepted` state, the handler MUST wait for `included` or `finalized`;
- (VPC-4) on `overallDecision != "pass"` (after permitted retries), MUST fail the phase with `errorClass` derived from the overall decision:

  | overall decision | `errorClass` (fault attribution) |
  | --- | --- |
  | `fail` | counterparty |
  | `indeterminate` / `error` | permanent |
  | *except* an `error`/`indeterminate` whose sole proximate cause is a presentation the counterparty supplied that the verifier could not parse in its declared format | counterparty (§7.8.2) |

- (VPC-5) when VPC-3 returns before `finalized`, retain a durable idempotent reconciliation keyed by the record's logical address and content hash. It MUST resume observation of the same transaction (or a binding-valid replacement), MUST NOT create a second logical record, and MUST surface an established `dropped`, `replaced`, `expired`, or `reorged` state—or an `indeterminate` observation disposition over the preserved state—rather than treating the record as final. After authenticated `dropped`, `expired`, or `reorged`, the handler MAY resubmit the **identical canonical record bytes** under the same logical address and content hash when the binding supports readmission; the new transaction/native binding MUST be published and verified through a new receipt. It MUST NOT resubmit merely because observation is `indeterminate`, and MUST follow a `replaced` receipt only by independently verifying the named replacement. Reconciliation never repeats credential verification or changes the composite decision. DACS-5 §10.4.3 forbids terminal bundle production until the composite record has a verified `finalized` receipt and is independently resolvable.

This affects fault attribution only; the overall decision is unchanged. By the point VPC-4 is evaluated the retry budget is already exhausted (`indeterminate` MUST NOT be retried at all per VP-R4; `error` is retried only while budget remains), so the *phase-overall* outcome is terminal: the `transient` class applies to in-flight retries, never to the phase-fail result. This matches the §7.8.2 cause table (`indeterminate`/`error` after retry-budget exhaustion → permanent).

#### 7.8.2 Error classification and idempotency

| Error class | Cause | Retry? |
| --- | --- | --- |
| transient | Substrate temporarily unavailable; authority HTTP 5xx | Yes (per VP-R1) |
| permanent | Bundle malformed/unparseable; or `indeterminate`/`error` after retry-budget exhaustion (per recipe.retryClass) | No |
| counterparty | Counterparty fails to present a required claim, OR a required claim returns `decision=fail` (the authority conclusively rejected the counterparty's claim) | No (Vet fails; counterparty marked at-fault) |
| substrate | SR-2 or SR-3 unavailable for sustained period | Pause session per DACS-5 |

**VPC-4 is the authoritative cause→class mapping; this table enumerates causes consistent with it, not an independent rule.**

- A required claim returning `decision=fail` maps to **counterparty** (per VPC-4: `"fail" → counterparty`) — it is the counterparty's claim that the authority rejected, so it is never `permanent`.
- `permanent` is reserved for self-caused or structural failures (a malformed/unparseable bundle on the verifier/local side) and for `indeterminate`/`error` outcomes that exhaust their retry budget for non-counterparty reasons.
- **However, when the error/indeterminate is solely caused by a presentation the COUNTERPARTY supplied that the verifier could not parse in its declared format — an observable provenance (counterparty-supplied bytes that fail to parse) — the class is `counterparty`, not `permanent`**: the counterparty malformed its own claim, mirroring `decision=fail → counterparty`. This notably covers a `oneOf` group classified `error`/`indeterminate` only because the counterparty malformed one alternative while another conclusively failed (a credential-less counterparty must not escape the counterparty fault by malforming an alternative).
- This carve-out affects **fault attribution only** — the overall decision and the within-a-oneOf-group decision precedence (error > indeterminate > fail, §7.7.1) are unchanged.
- Because the class is fully determined by the decision/cause, an orchestrator has no discretion to steer a self-caused `fail` away from the counterparty fault bucket, nor to steer a counterparty-malformed `error` into the self/`permanent` bucket (§10.5.1).

Re-running vet-credentials with the same inputs MUST produce the same composite-record content modulo the volatile fields refreshed against current state — `generatedAt`, each VerifyResult's `fetchedAt`/`verifiedAt`, and supplementary signals' `observedAt`/`value`. The orchestrator MUST NOT double-anchor; the reuse/no-change test is over the **stable** content (the freshness/deal-specific VerifyResultRefs + decisions, excluding those volatile timestamp/value fields), so an unchanged authority state reuses the existing anchor.

### 7.9 Conformance summary

| Role | Requirements |
| --- | --- |
| Method implementer | CM-1 through CM-5; AVL-1 through AVL-16 for `acdc-vlei` |
| Recipe author | RA-1 through RA-6; PRA-1 through PRA-5; PSP field semantics (§7.4.1) when declaring a ParserSpec |
| Recipe-availability consumer | RAV-1 through RAV-4 |
| Recipe steward (availability & governance) | RAV-5 through RAV-7; GOV-2; PA-1 through PA-3 |
| Verifier (orchestrator) | VP-R1 through VP-R4; VP-C1 through VP-C3; VPC-1 through VPC-5; PCR-1 through PCR-6; PRA-3 through PRA-5; PSP-1 through PSP-5; WN-1 through WN-4; independently expected `verifierIdentity` exact-control admission under §7.7.3 |
| VerifyResult consumer | §7.5.2 attestation resolution; recipe-version pinning; WN-5, WN-6; GOV-3 |
| Composite record reader | §7.7.1 mixed-mode aggregation; uniquely resolved exact `presentedBy` and universal control; no-selector exact verified-presenter or exact-key status; conditional selector authorization; current requalification of exact result-backed control/status dependencies; CRQ-1 through CRQ-4; exact bundle/requirement hash replay; signature validation; PCR-6 no-synthetic-result boundary |

### 7.10 Rationale

**Method-pluggable registry vs single method.** No single approach fits every credential (cooperative-issuer → W3C VC; private-data → zkTLS; public-registry → consensus-backed proxy). The registry routes by type; the stack consumes a uniform `VerifyResult`.

**Closed method set vs open.** An open registry makes conformance untestable (a verifier could declare an arbitrary method producing unvalidatable results). v0.6 registers eleven methods covering the established attestation patterns; new ones come via the steward's acceptance process, as in DACS-1.

**Recipe-family-per-scheme vs general-purpose protocol.** A general-purpose fetch endpoint would lose the structured parser rules, success-criterion semantics, and negative-match pattern recipes encode. Recipes are small, family-scoped within a scheme, and capture each authority's messy response format.

**Composite record vs per-claim records.** The stack references *one* Vet artifact, not N. The composite record composes, signs, and anchors once instead of forcing every consumer to walk a list.

**SR-3 dependency for consensus-backed-proxy.** Substrate-agnostic alternatives (single proxy / MPC TLSNotary) exist as separate registry methods but cost more per verification. For high-volume public-registry verification — the bulk of institutional Vet — consensus-backed proxy at chain rate is the right tool; the dependency is explicit and opt-in per recipe.

**Single-verifier signature on the composite record.** Each side runs Vet on the other and produces its own record; v0.1 carries one signature per record. Mutual-Vet multi-party composition is deferred.

**Reputation as supplementary signal, not a hard gate.** Reputation has no authoritative source; as a hard gate it would lock new sellers out of the market. It is surfaced to the verifier (and optional listing gating) but does not by default block engagement.

### 7.11 Backwards compatibility

**W3C Verifiable Credentials.** A recipe MAY declare `verifiable-credential` as its method; the verifier accepts a W3C VP per VC data model 2.0. Recipe authors SHOULD set `issuerAllowList` where only specific issuers are trusted (e.g. a `kyc-tier` recipe allow-listing specific KYC providers).

**TLSNotary.** A recipe MAY declare `tlsnotary`; the notary signature anchors as part of `AttestationRef`. Compatible with the PSE 2024 rebuild and later.

**zkTLS / Reclaim / Pluto.** A recipe MAY declare `zktls` and select a provider whose circuit / verification-program id determines the check. Compatible with Reclaim's production verifier contracts and equivalent providers shipping a circuit description.

**ERC-8004.** `erc8004`-scheme recipes use `evm-rpc` to read token ownership via proxy-attested call. DACS-2 results MAY additionally be published to ERC-8004 reputation/validation registries via DACS-5; DACS-2 itself does not write there.

**ACME / Let's Encrypt.** The `domain-tls-control` method follows ACME's challenge/response (RFC 8555); implementations MAY reuse existing ACME libraries.

### 7.12 Security considerations

**Method substitution.** *Threat:* a verifier uses a weaker method than the recipe declares. *Mitigation:* the VerifyResult.method field MUST be the method actually executed; consumers compare to the recipe’s defaultMethod and alternatives and reject results that used an unaccepted method. Recipes SHOULD list only equivalent alternatives.

**Recipe poisoning.** *Threat:* a compromised recipe registry returns incorrect parsing rules, causing every verification using that recipe to mis-classify outcomes. *Mitigation:* recipes are signed by the registry steward (currently KyneSys Labs, per §7.4.4); consumers MUST verify the signature. Recipe recipeVersion is monotonic and pinned per session; an attacker compromising the registry tomorrow does not retroactively change recipes used in already-pinned sessions. Steward-key compromise is the principal residual risk under the current PA-2 single-signer phase; multi-signature governance (PA-3) is the v0.2+ mitigation pathway.

**Replay of VerifyResult across sessions.** *Threat:* a verifier reuses a stale or predicate-specific VerifyResult from a different session or counterparty. *Mitigation:* the VerifyResult.identifier MUST match the claim under verification canonically; consumers verify the match. The composite record’s bundleHash and evaluatedParty bind the current aggregation to a specific bundle. VP-C1 cache eligibility does not imply CRQ applicability: a cached `pass` is requalified under the consuming method, version, age, and parameters; a cached non-pass requires authenticated exact originating-parameter equivalence or a new execution under the consuming predicate. Because `VerifyResult` v1 carries no originating predicate, the artifact alone cannot authorize cross-session non-pass reuse.

**TOCTOU: authority state changes between fetch and use.** *Threat:* a counterparty’s authority status changes between Vet and the actual transaction execution. *Mitigation:* listings handling time-sensitive flows SHOULD set ClaimRequirement.maxAge aggressively (e.g., 60 seconds for OFAC clearance on a real-money trade). Sessions with long latency between Vet and Settle SHOULD re-run Vet at Settle time for the most stake-sensitive claims.

**Substrate validator capture (SR-3).** *Threat:* a majority-corrupt substrate validator set forges responses, causing consensus-backed-proxy and evm-rpc methods to attest to false facts. *Mitigation:* the substrate’s consensus model is the trust floor; DACS-2 inherits whatever security properties the substrate provides. For credentials where this risk is unacceptable, recipes SHOULD declare **alternative methods** independent of the substrate validator set (the recipe `alternatives` mechanism, §7.4), such as tlsnotary or zktls. Declaring such an alternative makes a substrate-independent path available; it does not by itself exclude consensus-backed-proxy results. A listing that cannot accept SR-3 risk selects the independent method with `ClaimRequirement.parameters.verificationMethod`. Under CRQ-2 and §7.7.1 `find_applicable_results`, only results produced by that method then participate.

Alternatives are permitted same-claim **OR** methods, not corroboration. When the listing selects no method, any permitted method’s result can participate. One qualified pass then satisfies the requirement (§7.7.1 `classify_verified_member`), whatever its method. A result is qualified when CRQ-1 admits it (authenticated, owned by the exact unexpired bundle claim, inside its governing freshness window), passes the CRQ-2 method, exact-version and age checks, and satisfies `parameters_match` against authenticated `r.data`. Several alternatives neither require corroboration nor establish independent trust roots. When no different method is selected, a qualified consensus-backed-proxy pass can therefore satisfy the claim even if the recipe also lists tlsnotary.

Note the scope of what v0.1 composes: **cross-claim AND** — a listing requiring several distinct verified claims, all of which MUST pass — is already enforced (§6.3.3 `BundleRequirement.required`, "all MUST be satisfied"), and is how a real vet stacks GLEIF + OFAC + reputation. What v0.1 does **not** define is a single-claim multi-method-**AND** combinator (verifying the *same* claim by two methods that MUST both pass): §7.7.1 aggregation composes multiple VerifyResults for one claim but has no `requireAll` semantics, and no such flag is defined on the Recipe. Single-claim multi-method-AND is a roadmap item; in v0.1, a high-stakes listing combines cross-claim required-set AND with a selected substrate-independent method for each claim whose SR-3 risk it cannot accept.

**W3C VC issuer compromise.** *Threat:* the signing key of a VC issuer is compromised, causing all VCs signed by that issuer to be untrustworthy. *Mitigation:* recipes SHOULD set issuerAllowList and check issuer revocation registries (where available, e.g., W3C VC Status List 2021). Issuers SHOULD rotate keys regularly. Consumers of historical VerifyResults SHOULD check whether the issuer was known-compromised at the time of verification.

**TLSNotary notary collusion.** *Threat:* the notary colludes with the prover to attest to false TLS sessions. *Mitigation:* TLSNotary’s MPC ensures the notary cannot see plaintext but does require honesty about the commitment. Recipes using tlsnotary SHOULD specify a known-good notary public key in the recipe; multi-notary patterns are a future extension.

**zkTLS proxy compromise.** *Threat:* the zkTLS provider’s proxy attests to false TLS responses. *Mitigation:* recipes select specific providers and program IDs. Compromise of a provider’s proxy invalidates all results from that provider; consumers SHOULD treat results from a known-compromised provider as invalid retroactively.

**Supplementary signal poisoning.** *Threat:* false reputation data is injected (e.g. a Sybil network creating fake successful completions). *Mitigation:* DACS-5 specifies the reputation derivation; supplementary signals from DACS-5 inherit DACS-5’s anti-Sybil properties. Supplementary signals from external sources MUST carry an AttestationRef; consumers MAY decline to weigh signals from sources they do not trust.

**Identifier canonicalisation gaps.** *Threat:* the same logical identifier in two different forms produces two different VerifyResult lookups or two different reputation keys, allowing an attacker to substitute or to split/launder reputation. *Mitigation:* the canonical-form rules CF-1 (NFC, §B.2), CF-2 (ClaimReference canonical byte form), and CF-3 (canonical identity = canonical scheme + identifier, parameters excluded), plus any per-scheme identifier rule, are normative. Verifiers MUST canonicalise per CF-1/CF-2 before issuing a VerifyResult, and consumers MUST compare per the CF-3 identity before lookup, reputation keying, or the §7.3.2 replay check.

**Composite record forgery.** *Threat:* an attacker constructs a composite record with overallDecision = "pass" and false VerifyResultRefs. *Mitigation:* the composite record is signed by the verifier; consumers verify the signature. The `bundleHash` and `requirementHash` fields bind the record to the exact inputs evaluated; consumers verify these against the inputs they actually used. Those hashes do not authenticate who authored or accepted a complementary requirement, and MUST NOT be presented as the separate cross-party provenance needed by a recursive audit. Each VerifyResultRef MUST be dereferenced and content-hash-validated before the composite record is accepted.

**Synthetic presence verification or bundle substitution.** *Threat:* an attacker fabricates a passing `VerifyResult` for a presence-only requirement, or replays a passing composite record beside a different bundle whose claim is missing or expired. *Mitigation:* PCR-6 forbids presence-only result references and requires strict consumers to verify the composite signature, the exact signed bundle presentation, `bundleHash`, `requirementHash`, and the independently recomputed mixed-mode decision. The residual availability risk is explicit: without the exact bundle, reliance remains `indeterminate` rather than failing open.

**Indeterminate-decision exploitation.** *Threat:* an attacker arranges for a required claim’s verification to fail in a way that returns indeterminate rather than fail, hoping consumers treat the result as pass. *Mitigation:* indeterminate is not pass. The aggregation algorithm treats indeterminate in a required position as overall indeterminate, which MUST fail the phase.
