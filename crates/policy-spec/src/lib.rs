//! PolicySpec v1 — the canonical, deterministic middle layer (architecture §4.2).
//!
//! The spec is the audit boundary: synthesizer output and codegen input are both
//! `PolicySpec`, and the *only* way to reach code generation is through
//! [`PolicySpec::validate`], which returns the [`ValidatedSpec`] typestate. A spec
//! contains **no build outputs** — the artifact chain is acyclic.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use ozpb_domain::{domains, Hash32, LedgerSeq, NetworkId, Provenance};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use stellar_xdr::{
    Limits, ReadXdr, ScBytes, ScString, ScSymbol, ScVal, StringM, Validate, WriteXdr,
};

pub const SPEC_SCHEMA: &str = "policy-spec/v1";

/// The one generated-policy kind Phase 1 codegen implements: the scope+count signer-enforcing
/// template. The validator counts a rule's `PolicyRef::Generated` entry as its required
/// signer-enforcing policy, so the claimed kind must be the kind codegen actually mints —
/// codegen itself never reads it.
pub const GENERATED_POLICY_KIND: &str = "gen:scope+count";

/// On-chain limits of the pinned `stellar-accounts` release (enforced at validation).
pub const MAX_POLICIES_PER_RULE: usize = 5;
pub const MAX_SIGNERS_PER_RULE: usize = 15;
pub const MAX_NAME_BYTES: usize = 20;
/// Defensive off-chain bounds. These are intentionally below Soroban collection limits so
/// validation, canonical hashing, code generation, and review remain predictably bounded.
///
/// The per-item limits below bound single items, **not** their composition: a spec at several
/// maxima at once (a maximal-shape rule alone costs ≈166 KiB of canonical preimage) can exceed
/// [`ozpb_domain::MAX_CANONICAL_PREIMAGE_BYTES`] long before every count is at its cap. That
/// global budget is enforced during validation as `E_SPEC_LIMITS`, measured by the canonical
/// encoder itself, and is the authoritative whole-spec bound.
pub const MAX_RULES: usize = 32;
pub const MAX_CALLS_PER_RULE: usize = 32;
pub const MAX_ARGS_PER_CALL: usize = 32;
pub const MAX_EVIDENCE_RECORDINGS: usize = 256;
/// One exact value should stay reviewable and comfortably below the 4 MiB canonical-preimage
/// ceiling. The limit is over decoded XDR, not base64 text.
pub const MAX_SCVAL_XDR_BYTES: usize = 64 * 1024;
/// Per generated rule. Decimal byte-array rendering expands XDR by roughly 4–5x; keeping the
/// aggregate below 256 KiB leaves room under the builder's 2 MiB source limit.
pub const MAX_RULE_SCVAL_XDR_BYTES: usize = 256 * 1024;
pub const MAX_JUSTIFICATIONS_PER_CALL: usize = 256;
pub const MAX_EXTERNAL_KEY_BYTES: usize = 256;
const MAX_SHORT_METADATA_BYTES: usize = 256;

// ---------------------------------------------------------------------------------------
// Schema types. Every struct is a closed schema (`deny_unknown_fields`); every map is a
// BTreeMap (canonical hashing).
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySpec {
    /// Schema identifier. Named `schema` rather than `$schema`: the value is a plain
    /// identifier, not a JSON-Schema URI, and `$` is not a legal `Symbol` character, so the
    /// old name could not be encoded in a canonical preimage at all.
    pub schema: String,
    /// Rule name; ≤20 bytes, lowercase kebab (matches the contract's MAX_NAME_SIZE).
    pub name: String,
    pub network_id: NetworkId,
    /// Root hash of the registry snapshot whose entries this spec's decisions relied on.
    pub registry_snapshot: Hash32,
    pub smart_account: SmartAccountRecord,
    pub rules: Vec<RuleSpec>,
    pub evidence: Evidence,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmartAccountRecord {
    /// C-address (strkey) of the selected smart-account authorizer.
    pub address: String,
    pub observed_code_hash: Hash32,
    /// Human-readable registry resolution, e.g. "stellar-accounts@0.7.x (entry sha256:…)".
    pub registry_resolution: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub context: ContextSpec,
    /// Grant lifetime. `None` — a never-expiring grant — is not hidden state: it is visible
    /// in the hashed artifact exactly as broad as it is, and the synthesizer refuses to
    /// produce it without the explicit high-blast-radius acknowledgement in
    /// `UserDecisions::no_expiry_acknowledged`. What schema v1 does **not** carry is the
    /// acknowledgement itself: like every `UserDecisions` field, it is an input to
    /// synthesis, recorded in the synthesis rationale rather than in the spec. Persisting
    /// per-rule lifetime provenance is a v2 schema question, because adding a field moves
    /// every spec hash, including the ones sealed into published testnet evidence.
    pub valid_until: Option<ValidUntil>,
    pub authorization: AuthorizationSpec,
    /// Disjunction of COMPLETE argument tuples — never per-index allowlists.
    pub allowed_calls: Vec<AllowedCall>,
    pub policies: Vec<PolicyRef>,
    pub state: Vec<StateSpec>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextSpec {
    /// Phase 1 supports `CallContract` only; `Default` rules are never synthesized —
    /// minimum permission is structural.
    #[serde(rename = "type")]
    pub context_type: ContextType,
    /// C-address of the target contract.
    pub contract: String,
    pub target_code_hash: Option<TargetCodeHash>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextType {
    CallContract,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetCodeHash {
    pub hash: Hash32,
    pub role: TargetHashRole,
    pub observed_ledger: LedgerSeq,
    pub on_drift: DriftResponse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetHashRole {
    EvidenceOnly,
    AdapterRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftResponse {
    Warn,
    Refuse,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidUntil {
    pub ledger: LedgerSeq,
    /// Informational wall-clock approximation; never used for enforcement.
    pub approx_time: Option<String>,
}

/// The grant's signer predicate — REQUIRED on every rule (architecture §4.2/§4.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationSpec {
    pub kind: PredicateKind,
    /// Strict signer-set semantics: mandatory whenever the predicate names identities.
    pub strict_signer_set: bool,
    pub signers: Vec<SignerSpec>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PredicateKind {
    AnyOf,
    AllOf,
    Threshold {
        n: u32,
    },
    /// Explicitly dynamic: "one of the signers *currently managed by this rule*". Makes
    /// no claim that the original identities remain authoritative (Decision D1).
    AnyOfCurrentRuleSigners,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SignerSpec {
    Delegated {
        address: String,
    },
    External {
        verifier: String,
        verifier_code_hash: Hash32,
        key_hex: String,
    },
}

impl SignerSpec {
    /// The signer as the account stores it, expressed as an `ScVal`.
    ///
    /// This is the representation `__check_auth` matches against: `stellar-accounts` declares
    /// `Signer::Delegated(Address)` and `Signer::External(Address, Bytes)`, and a Soroban enum
    /// encodes as a vector led by its variant name. Building that, rather than a string derived
    /// from it, is the point — the previous encoding was `"external:" + strkey + ":" + hex`,
    /// whose injectivity depended on character-set validators living far from this function. Hash
    /// what the account compares, and the argument disappears.
    ///
    /// `verifier_code_hash` is deliberately absent: the account matches on `Signer`, which does
    /// not carry it. Including it here would hash something the on-chain comparison never sees.
    ///
    /// # Why the address is its strkey and not a parsed `ScVal::Address`
    ///
    /// `ScVal::Address` would be the exact on-chain type, and the first version of this used it.
    /// It made the function fallible, because parsing a strkey verifies its checksum — and not
    /// every input this helper hashes has passed [`PolicySpec::validate`]. Validation does
    /// refuse specs whose addresses fail a checksummed strkey parse, but this helper is also
    /// the evaluator's strict-set comparator over the **live** signer set from the evaluation
    /// context — exactly the unvalidated side of that comparison. A fallible hash over input
    /// the schema can carry is how the caller ends up comparing two `Result`s, which is
    /// precisely the fail-open this replaced: two `Err`s compare equal, so an unencodable
    /// signer set silently matched every other unencodable one.
    ///
    /// A strkey is a checksummed, canonical encoding of exactly one address, so carrying it as a
    /// string is injective with respect to the address it denotes — nothing is conflated. What the
    /// earlier encoding got wrong was not the strkey but the concatenation around it:
    /// `"external:" + strkey + ":" + hex` depended on no field containing the separator. Here the
    /// variant tag and each field occupy their own position in a vector, so there is no separator
    /// to reason about.
    pub fn to_stored_scval(&self) -> Result<ScVal, SpecError> {
        match self {
            SignerSpec::Delegated { address } => {
                scval_vec(vec![scval_symbol("Delegated")?, scval_string(address)?])
            }
            SignerSpec::External {
                verifier, key_hex, ..
            } => {
                let key = hex::decode(key_hex).map_err(|_| {
                    SpecError::Schema(format!("{key_hex:?} is not hex-encoded key material"))
                })?;
                let bytes: ScBytes = key.try_into().map_err(|_| {
                    SpecError::Schema("key material exceeds the XDR length limit".to_string())
                })?;
                scval_vec(vec![
                    scval_symbol("External")?,
                    scval_string(verifier)?,
                    ScVal::Bytes(bytes),
                ])
            }
        }
    }
}

fn scval_symbol(name: &str) -> Result<ScVal, SpecError> {
    let sym: ScSymbol = name
        .try_into()
        .map_err(|_| SpecError::Schema(format!("{name:?} is not a valid Symbol")))?;
    Ok(ScVal::Symbol(sym))
}

fn scval_string(value: &str) -> Result<ScVal, SpecError> {
    let inner: StringM = value.try_into().map_err(|_| {
        SpecError::Schema("address exceeds the XDR string length limit".to_string())
    })?;
    Ok(ScVal::String(ScString(inner)))
}

fn scval_vec(items: Vec<ScVal>) -> Result<ScVal, SpecError> {
    Ok(ScVal::Vec(Some(items.try_into().map_err(|_| {
        SpecError::Schema("signer vector exceeds the XDR length limit".to_string())
    })?)))
}

/// Canonical signer-set hash: the stored `Signer` values, sorted, under the signer-set domain.
///
/// Sorting is over the encoded `ScVal`s using the XDR crate's own ordering, which is the same
/// comparison `ScMap` uses to canonicalise its keys — so the set has one encoding regardless of
/// the order the signers were listed in, and that ordering is a published rule rather than one
/// invented here.
///
/// Like [`SignerSpec::to_stored_scval`], this is a hash over whatever the schema can carry, not
/// a validator: it accepts signer values [`PolicySpec::validate`] would refuse (including the
/// external signers Phase 1 rejects in specs), because the evaluator must be able to hash the
/// *live* signer set an account actually stores. Refusing signer strings is validation's job.
pub fn signer_set_hash(signers: &[SignerSpec]) -> Result<Hash32, SpecError> {
    let mut encoded = signers
        .iter()
        .map(SignerSpec::to_stored_scval)
        .collect::<Result<Vec<_>, _>>()?;
    encoded.sort();
    ozpb_domain::canonical_hash_of(domains::SIGNER_SET, scval_vec(encoded)?)
        .map_err(|e| SpecError::Schema(format!("hashing the signer set: {e}")))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedCall {
    #[serde(rename = "fn")]
    pub fn_name: String,
    /// Complete tuple: one constraint per argument, indexes 0..n-1, exact arg count.
    pub args: Vec<ArgConstraint>,
    /// Evidence mapping: which recorded invocation(s) justify this tuple.
    pub justified_by: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgConstraint {
    #[serde(rename = "i")]
    pub index: u32,
    #[serde(rename = "c")]
    pub constraint: Constraint,
    #[serde(rename = "prov")]
    pub provenance: Provenance,
}

/// Address reference: `SELF` resolves at runtime to the smart account (so generated wasm
/// is account-independent — §4.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AddressRef {
    /// The literal string "SELF".
    SelfAccount(SelfMarker),
    Address(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SelfMarker {
    #[serde(rename = "SELF")]
    Marker,
}

impl AddressRef {
    pub fn self_account() -> Self {
        AddressRef::SelfAccount(SelfMarker::Marker)
    }
    pub fn address(a: impl Into<String>) -> Self {
        AddressRef::Address(a.into())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Constraint {
    /// Deep exact equality with an address argument.
    EqAddress { value: AddressRef },
    /// Deep exact equality with an arbitrary ScVal (canonical XDR, base64).
    EqScval { xdr_base64: String },
    /// Exact i128 amount (decimal string).
    EqI128 { value: String },
    /// Upper bound (inclusive) — only reachable through explicit widening.
    LeI128 { max: String },
    /// Lower bound (inclusive) — only reachable through explicit widening.
    GeI128 { min: String },
    /// Both bounds, inclusive: `min <= x <= max`. The one constraint that closes a cap from
    /// below, so "spend up to X" can be stated as `0..=X` without inferring a floor from the
    /// type. Only reachable through explicit widening; validation refuses `min > max`.
    RangeI128 { min: String, max: String },
    /// Accept ANY value at this argument position — the maximal widening (e.g. W3's
    /// caller-chosen `deadline`). Only reachable through an explicit, high-blast-radius
    /// user decision or a target-bound adapter derivation — validation enforces both — and
    /// the report states the argument is unconstrained. Arity is still enforced (the
    /// argument must be present).
    AnyValue,
}

/// One list, two derivations: the `KINDS` vocabulary a capability registry declares and the
/// `kind_name` a checker reads off a value. Both come from the arms below, so a kind cannot
/// exist without appearing in the vocabulary, and cannot be spelled one way in a signed
/// snapshot and another when a spec is checked against it.
///
/// Written as a macro for the reason `ozpb_api_types::ErrorCode` is: the vocabulary used to be
/// a hand-written literal in `ozpb_registry::dev`, compared in a test against a second
/// hand-written literal. Two entries in it named things that are not kinds at all and two real
/// kinds were missing, and nothing failed — because both sides of the comparison were prose.
/// The `match` below is exhaustive, so a new variant is a compile error here and the vocabulary
/// grows with it instead of silently narrowing the check that reads it.
///
/// Order is the serialized order, kept sorted so an entry built from `KINDS` needs no sorting
/// step and a reader can diff it against the enum by eye; `kinds_are_sorted` holds it.
macro_rules! kind_vocabulary {
    ($enum:ident { $( $pattern:pat => $wire:literal, )+ }) => {
        impl $enum {
            /// Every kind this type can be, as a capability registry spells them. Sorted.
            pub const KINDS: &'static [&'static str] = &[$($wire),+];

            /// This value's kind, as `KINDS` spells it.
            pub fn kind_name(&self) -> &'static str {
                match self {
                    $( $pattern => $wire, )+
                }
            }
        }
    };
}

kind_vocabulary!(Constraint {
    Constraint::AnyValue => "any_value",
    Constraint::EqAddress { .. } => "eq_address",
    Constraint::EqI128 { .. } => "eq_i128",
    Constraint::EqScval { .. } => "eq_scval",
    Constraint::GeI128 { .. } => "ge_i128",
    Constraint::LeI128 { .. } => "le_i128",
    Constraint::RangeI128 { .. } => "range_i128",
});

// `PredicateKind` is declared above; the vocabulary sits here because a `macro_rules!` is only
// in scope after its definition.
kind_vocabulary!(PredicateKind {
    PredicateKind::AllOf => "all_of",
    PredicateKind::AnyOf => "any_of",
    PredicateKind::AnyOfCurrentRuleSigners => "any_of_current_rule_signers",
    PredicateKind::Threshold { .. } => "threshold",
});

impl Constraint {
    /// Bounds and wildcards are widenings by definition; exact equality is the observed
    /// minimum.
    pub fn is_widening(&self) -> bool {
        matches!(
            self,
            Constraint::LeI128 { .. }
                | Constraint::GeI128 { .. }
                | Constraint::RangeI128 { .. }
                | Constraint::AnyValue
        )
    }

    /// Whether a numeric bound refuses no `i128` at all: each end it states is the type's own
    /// limit, where the generated check leaves the comparison out and keeps only the type check.
    /// On an `i128` argument that is the grant `AnyValue` makes.
    pub fn spans_the_i128_domain(&self) -> bool {
        let is = |value: &str, limit: i128| value.parse::<i128>() == Ok(limit);
        match self {
            Constraint::LeI128 { max } => is(max, i128::MAX),
            Constraint::GeI128 { min } => is(min, i128::MIN),
            Constraint::RangeI128 { min, max } => is(min, i128::MIN) && is(max, i128::MAX),
            Constraint::EqAddress { .. }
            | Constraint::EqI128 { .. }
            | Constraint::EqScval { .. }
            | Constraint::AnyValue => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyRef {
    /// A pre-existing reviewed policy, resolved via the capability registry by exact
    /// reviewed wasm hash (never by claimed kind).
    Reviewed {
        kind: String,
        capability: Hash32,
        params: ReviewedParams,
    },
    /// A toolkit-generated policy, identified pre-build by its registered template family;
    /// its exact wasm hash exists only in the BuildManifest (acyclic chain, §4.2).
    Generated {
        kind: String,
        template_family: String,
        capability_schema: Hash32,
    },
}

/// Parameters for a reviewed upstream policy: one variant per policy this toolkit composes.
///
/// Closed on purpose. It was previously an open `BTreeMap<String, serde_json::Value>`, which had
/// two problems. A `serde_json::Value` has no counterpart in Stellar's value system at all, so it
/// could not appear in a canonical preimage. And an opaque parameter bag inside a hashed
/// attestation contradicts what this project claims everywhere else — that the person the
/// attestation is for can read exactly what will execute.
///
/// Closing it costs little: the capability registry already recognises a reviewed policy by its
/// exact wasm hash, so composing a new one already requires a change here. Adding a variant is
/// that change.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReviewedParams {
    /// OpenZeppelin's spending limit: an amount cap over a rolling window of ledgers.
    ///
    /// `limit` is a canonical decimal `i128` for the same reason every other amount in this
    /// schema is a string — the value exceeds what a JSON number carries exactly.
    SpendingLimit { limit: String, period_ledgers: u32 },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StateSpec {
    /// Per-installation call cap: missing state denies, initialised only by `install`, and never
    /// reset by inactivity, TTL expiry or archival (§4.4).
    ///
    /// Named per-installation rather than lifetime because `uninstall` removes the counter entry
    /// and a later `install` starts from zero. Both need only the smart account's authorization,
    /// which any account rule matching the policy's address grants — the owner's or another's —
    /// so the guarantee stated to a user is per installation, and the name has to say so.
    CallCountPerInstallation { max_calls: u32 },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// Recording references, sorted ascending by hash and deduplicated — enforced at
    /// validation, not merely produced by the synthesizer. `justified_by` references these
    /// entries by index, so the ordering is part of the document's meaning; the canonical
    /// order guarantees one recording set has one encoding and therefore one spec hash.
    pub recordings: Vec<RecordingRef>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordingRef {
    pub hash: Hash32,
    /// Acquisition trust as known to the process that synthesized this spec. In a
    /// *serialized* spec this is descriptive text, not an authenticated receipt: the JSON
    /// tool boundary downgrades bundle trust to `self_supplied` before synthesis and the
    /// build boundary refuses specs claiming anything stronger, so labels above
    /// `self_supplied` exist only in-process between recording and synthesis.
    pub trust: ozpb_domain::TrustLevel,
}

// ---------------------------------------------------------------------------------------
// Validation typestate
// ---------------------------------------------------------------------------------------

/// A validated PolicySpec. The only constructor is [`PolicySpec::validate`]; codegen and
/// the evaluator accept nothing else (parse, don't validate — §4.11).
#[derive(Clone, Debug, PartialEq)]
pub struct ValidatedSpec {
    spec: PolicySpec,
    hash: Hash32,
}

impl ValidatedSpec {
    pub fn spec(&self) -> &PolicySpec {
        &self.spec
    }

    /// Canonical spec hash (domain-separated; includes the canonicalization version).
    pub fn hash(&self) -> Hash32 {
        self.hash
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpecError {
    #[error("E_SPEC_SCHEMA: expected schema {SPEC_SCHEMA}, got {0}")]
    Schema(String),
    #[error("E_SPEC_NAME: name must be 1..=20 bytes of lowercase kebab ([a-z0-9-]): {0}")]
    Name(String),
    #[error("E_SPEC_EMPTY: a spec must contain at least one rule")]
    NoRules,
    #[error("E_SPEC_NO_CALLS: rule {0} has no allowed calls (default-deny needs a grant)")]
    NoCalls(usize),
    #[error(
        "E_SPEC_SIGNER_POLICY: rule {rule} must contain exactly one generated \
         signer-enforcing policy; found {generated}"
    )]
    SignerPolicy { rule: usize, generated: usize },
    #[error("E_SPEC_NO_SIGNERS: rule {0} names a predicate over identities but lists none")]
    NoSigners(usize),
    #[error(
        "E_SPEC_STRICT_REQUIRED: rule {0} names concrete signer identities; verified mode \
         requires strict_signer_set (Decision D1)"
    )]
    StrictRequired(usize),
    #[error(
        "E_SPEC_DYNAMIC_STRICT: rule {0} uses the dynamic predicate; strict_signer_set is \
         contradictory there"
    )]
    DynamicStrict(usize),
    #[error("E_SPEC_THRESHOLD: rule {0}: threshold {1} not in 1..=signer count {2}")]
    Threshold(usize, u32, usize),
    #[error(
        "E_SPEC_DUPLICATE_SIGNER: rule {rule}: signer {duplicate} duplicates logical identity \
         at signer {first}"
    )]
    DuplicateSigner {
        rule: usize,
        first: usize,
        duplicate: usize,
    },
    #[error("E_SPEC_EXTERNAL_KEY: rule {rule}, signer {signer}: key_hex is not valid hex")]
    ExternalKey { rule: usize, signer: usize },
    #[error(
        "E_SPEC_EXTERNAL_SIGNER_UNSUPPORTED: rule {rule}, signer {signer}: Phase 1 cannot bind \
         verifier_code_hash to the verifier address, so external signers are rejected"
    )]
    ExternalSignerUnsupported { rule: usize, signer: usize },
    #[error("E_SPEC_ADDRESS: {field} is not a valid {expected} strkey: {value}")]
    Address {
        field: String,
        expected: &'static str,
        value: String,
    },
    #[error("E_SPEC_SYMBOL: {field} must be 1..=32 bytes of [A-Za-z0-9_]: {value}")]
    Symbol { field: String, value: String },
    #[error("E_SPEC_TEMPLATE_FAMILY: rule {rule}: invalid template_family: {value}")]
    TemplateFamily { rule: usize, value: String },
    #[error(
        "E_SPEC_GENERATED_KIND: rule {rule}: a generated policy must claim the kind this \
         toolkit's codegen builds ({GENERATED_POLICY_KIND}); got {value:?}"
    )]
    GeneratedKind { rule: usize, value: String },
    #[error("E_SPEC_SCVAL: rule {rule}, call '{call}', arg {arg}: {reason}")]
    Scval {
        rule: usize,
        call: String,
        arg: u32,
        reason: String,
    },
    #[error("E_SPEC_TEXT: {field}: {reason}")]
    Text { field: String, reason: String },
    #[error(
        "E_SPEC_DUPLICATE_CALL: rule {rule}: calls {first} and {duplicate} grant the same tuple"
    )]
    DuplicateCall {
        rule: usize,
        first: usize,
        duplicate: usize,
    },
    #[error("E_SPEC_DUPLICATE_EVIDENCE: recordings {first} and {duplicate} have the same hash")]
    DuplicateEvidence { first: usize, duplicate: usize },
    #[error(
        "E_SPEC_EVIDENCE_ORDER: recordings must be sorted ascending by hash; recording {index} \
         is out of order"
    )]
    EvidenceOrder { index: usize },
    #[error(
        "E_SPEC_EVIDENCE_REF: rule {rule}, call '{call}': invalid evidence reference {value:?}"
    )]
    EvidenceReference {
        rule: usize,
        call: String,
        value: String,
    },
    #[error(
        "E_SPEC_DUPLICATE_JUSTIFICATION: rule {rule}, call '{call}': justification {value:?} \
         is listed more than once"
    )]
    DuplicateJustification {
        rule: usize,
        call: String,
        value: String,
    },
    #[error(
        "E_SPEC_EXPIRY: rule {rule}: valid_until {valid_until} must be greater than evidence \
         ledger {evidence_ledger}"
    )]
    ExpiryNotAfterEvidence {
        rule: usize,
        valid_until: u32,
        evidence_ledger: u32,
    },
    #[error(
        "E_SPEC_I128: rule {rule}, call '{call}', arg {arg}: value '{value}' must be the \
         canonical decimal representation of an i128"
    )]
    I128 {
        rule: usize,
        call: String,
        arg: u32,
        value: String,
    },
    #[error(
        "E_SPEC_RANGE: rule {rule}, call '{call}', arg {arg}: range min {min} exceeds max {max}, \
         so it admits no value"
    )]
    EmptyRange {
        rule: usize,
        call: String,
        arg: u32,
        min: String,
        max: String,
    },
    #[error("E_SPEC_STATE: rule {rule}: {reason}")]
    State { rule: usize, reason: String },
    #[error("E_SPEC_REVIEWED_POLICY: rule {rule}: {reason}")]
    ReviewedPolicy { rule: usize, reason: String },
    #[error("E_SPEC_LIMITS: rule {0}: {1}")]
    Limits(usize, String),
    #[error("E_SPEC_LIMITS: {0}")]
    GlobalLimits(String),
    #[error(
        "E_SPEC_ARG_INDEXES: rule {0}, call '{1}': argument constraints must cover exactly \
         indexes 0..n-1 (complete tuples, exact arg count)"
    )]
    ArgIndexes(usize, String),
    #[error(
        "E_SPEC_WIDENING_PROVENANCE: rule {0}, call '{1}', arg {2}: bound constraints \
         require user_widened or adapter_derived provenance — never observed_exact"
    )]
    WideningProvenance(usize, String, u32),
    #[error("E_SPEC_ADAPTER_BINDING: rule {rule}, call '{call}', arg {arg}: {reason}")]
    AdapterBinding {
        rule: usize,
        call: String,
        arg: u32,
        reason: String,
    },
    #[error(
        "E_SPEC_ANY_VALUE_BLAST_RADIUS: rule {0}, call '{1}', arg {2}: an unconstrained \
         argument (any_value, or a bound spanning the whole i128 range) requires an explicit \
         high-blast-radius user decision or a target-bound adapter derivation"
    )]
    AnyValueBlastRadius(usize, String, u32),
    #[error("E_SPEC_NO_EVIDENCE: spec carries no recording references")]
    NoEvidence,
    #[error("E_SPEC_UNJUSTIFIED: rule {0}, call '{1}' maps to no justifying recording")]
    Unjustified(usize, String),
    #[error("E_SPEC_CANONICAL: canonical spec preimage cannot be encoded: {0}")]
    Canonicalization(String),
}

impl PolicySpec {
    /// Validate and seal the spec. Fail-closed: all violations are reported, none skipped.
    pub fn validate(self) -> Result<ValidatedSpec, Vec<SpecError>> {
        let mut errors = Vec::new();

        if self.schema != SPEC_SCHEMA {
            errors.push(SpecError::Schema(self.schema.clone()));
        }
        if !name_is_valid(&self.name) {
            errors.push(SpecError::Name(self.name.clone()));
        }
        if self.rules.is_empty() {
            errors.push(SpecError::NoRules);
        }
        if self.rules.len() > MAX_RULES {
            errors.push(SpecError::GlobalLimits(format!(
                "{} rules > max {MAX_RULES}",
                self.rules.len()
            )));
        }
        if self.evidence.recordings.is_empty() {
            errors.push(SpecError::NoEvidence);
        }
        if self.evidence.recordings.len() > MAX_EVIDENCE_RECORDINGS {
            errors.push(SpecError::GlobalLimits(format!(
                "{} evidence recordings > max {MAX_EVIDENCE_RECORDINGS}",
                self.evidence.recordings.len()
            )));
        }
        let mut evidence_hashes: BTreeMap<Hash32, usize> = BTreeMap::new();
        for (index, recording) in self.evidence.recordings.iter().enumerate() {
            if let Some(first) = evidence_hashes.insert(recording.hash, index) {
                errors.push(SpecError::DuplicateEvidence {
                    first,
                    duplicate: index,
                });
            }
        }
        for (index, pair) in self.evidence.recordings.windows(2).enumerate() {
            if pair[1].hash < pair[0].hash {
                errors.push(SpecError::EvidenceOrder { index: index + 1 });
            }
        }
        validate_text(
            &self.smart_account.registry_resolution,
            MAX_SHORT_METADATA_BYTES,
            "smart_account.registry_resolution",
            &mut errors,
        );
        validate_address(
            &self.smart_account.address,
            AddressExpectation::Contract,
            "smart_account.address",
            &mut errors,
        );
        for (ri, rule) in self.rules.iter().enumerate() {
            let mut rule_scval_xdr_bytes = 0usize;
            validate_address(
                &rule.context.contract,
                AddressExpectation::Contract,
                &format!("rules[{ri}].context.contract"),
                &mut errors,
            );
            if let (Some(valid_until), Some(target)) = (
                rule.valid_until.as_ref(),
                rule.context.target_code_hash.as_ref(),
            ) {
                if valid_until.ledger.0 <= target.observed_ledger.0 {
                    errors.push(SpecError::ExpiryNotAfterEvidence {
                        rule: ri,
                        valid_until: valid_until.ledger.0,
                        evidence_ledger: target.observed_ledger.0,
                    });
                }
            }
            if let Some(valid_until) = &rule.valid_until {
                if let Some(approx_time) = &valid_until.approx_time {
                    validate_text(
                        approx_time,
                        MAX_SHORT_METADATA_BYTES,
                        &format!("rules[{ri}].valid_until.approx_time"),
                        &mut errors,
                    );
                }
            }
            if rule.allowed_calls.is_empty() {
                errors.push(SpecError::NoCalls(ri));
            }
            if rule.allowed_calls.len() > MAX_CALLS_PER_RULE {
                errors.push(SpecError::Limits(
                    ri,
                    format!(
                        "{} allowed calls > max {MAX_CALLS_PER_RULE}",
                        rule.allowed_calls.len()
                    ),
                ));
            }
            if rule.policies.len() > MAX_POLICIES_PER_RULE {
                errors.push(SpecError::Limits(
                    ri,
                    format!(
                        "{} policies > max {}",
                        rule.policies.len(),
                        MAX_POLICIES_PER_RULE
                    ),
                ));
            }
            let generated_policies = rule
                .policies
                .iter()
                .filter(|policy| matches!(policy, PolicyRef::Generated { .. }))
                .count();
            if generated_policies != 1 {
                errors.push(SpecError::SignerPolicy {
                    rule: ri,
                    generated: generated_policies,
                });
            }
            for policy in &rule.policies {
                let PolicyRef::Reviewed { kind, params, .. } = policy else {
                    continue;
                };
                match (kind.as_str(), params) {
                    (
                        "oz:spending_limit",
                        ReviewedParams::SpendingLimit {
                            limit,
                            period_ledgers,
                        },
                    ) => {
                        let parsed_limit = limit
                            .parse::<i128>()
                            .ok()
                            .filter(|value| *value > 0 && value.to_string() == limit.as_str());
                        if parsed_limit.is_none() || *period_ledgers == 0 {
                            errors.push(SpecError::ReviewedPolicy {
                                rule: ri,
                                reason: "oz:spending_limit requires a canonical positive i128 \
                                         limit and a nonzero period_ledgers"
                                    .to_string(),
                            });
                        }
                        for call in &rule.allowed_calls {
                            let amount = call.args.iter().find(|arg| arg.index == 2);
                            if call.fn_name != "transfer"
                                || !amount.is_some_and(|arg| {
                                    matches!(
                                        arg.constraint,
                                        Constraint::EqI128 { .. }
                                            | Constraint::LeI128 { .. }
                                            | Constraint::GeI128 { .. }
                                            | Constraint::RangeI128 { .. }
                                    )
                                })
                            {
                                errors.push(SpecError::ReviewedPolicy {
                                    rule: ri,
                                    reason: format!(
                                        "oz:spending_limit may cover only SEP-41 transfer \
                                         tuples whose argument 2 is constrained as i128; got \
                                         '{}'",
                                        call.fn_name
                                    ),
                                });
                                continue;
                            }
                            if let (Some(limit), Some(amount)) = (parsed_limit, amount) {
                                let can_permit_nonnegative_amount = match &amount.constraint {
                                    Constraint::EqI128 { value } => value
                                        .parse::<i128>()
                                        .is_ok_and(|value| (0..=limit).contains(&value)),
                                    Constraint::LeI128 { max } => {
                                        max.parse::<i128>().is_ok_and(|max| max >= 0)
                                    }
                                    Constraint::GeI128 { min } => {
                                        min.parse::<i128>().is_ok_and(|min| min <= limit)
                                    }
                                    // [min, max] meets [0, limit]. An empty range is refused
                                    // on its own below.
                                    Constraint::RangeI128 { min, max } => {
                                        min.parse::<i128>().is_ok_and(|min| min <= limit)
                                            && max.parse::<i128>().is_ok_and(|max| max >= 0)
                                    }
                                    Constraint::EqAddress { .. }
                                    | Constraint::EqScval { .. }
                                    | Constraint::AnyValue => false,
                                };
                                if !can_permit_nonnegative_amount {
                                    errors.push(SpecError::ReviewedPolicy {
                                        rule: ri,
                                        reason: format!(
                                            "oz:spending_limit and transfer argument 2 have no \
                                             common nonnegative amount within limit {limit}"
                                        ),
                                    });
                                }
                            }
                        }
                    }
                    _ => errors.push(SpecError::ReviewedPolicy {
                        rule: ri,
                        reason: format!(
                            "reviewed kind '{kind}' does not match its supported parameter shape"
                        ),
                    }),
                }
            }
            if rule.authorization.signers.len() > MAX_SIGNERS_PER_RULE {
                errors.push(SpecError::Limits(
                    ri,
                    format!(
                        "{} signers > max {}",
                        rule.authorization.signers.len(),
                        MAX_SIGNERS_PER_RULE
                    ),
                ));
            }

            let mut signer_identities: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
            for (si, signer) in rule.authorization.signers.iter().enumerate() {
                match signer {
                    SignerSpec::Delegated { address } => validate_address(
                        address,
                        AddressExpectation::SorobanAddress,
                        &format!("rules[{ri}].authorization.signers[{si}].address"),
                        &mut errors,
                    ),
                    SignerSpec::External {
                        verifier, key_hex, ..
                    } => {
                        validate_address(
                            verifier,
                            AddressExpectation::Contract,
                            &format!("rules[{ri}].authorization.signers[{si}].verifier"),
                            &mut errors,
                        );
                        match hex::decode(key_hex) {
                            Ok(key) if !key.is_empty() && key.len() <= MAX_EXTERNAL_KEY_BYTES => {}
                            _ => errors.push(SpecError::ExternalKey {
                                rule: ri,
                                signer: si,
                            }),
                        }
                        errors.push(SpecError::ExternalSignerUnsupported {
                            rule: ri,
                            signer: si,
                        });
                    }
                }
                let identity = match logical_signer_identity(signer) {
                    Ok(identity) => identity,
                    // Identity construction fails only on non-hex external key material,
                    // which the signer branch above has already reported as `ExternalKey`;
                    // reporting it again here would duplicate the error.
                    Err(()) => continue,
                };
                if let Some(first) = signer_identities.insert(identity, si) {
                    errors.push(SpecError::DuplicateSigner {
                        rule: ri,
                        first,
                        duplicate: si,
                    });
                }
            }

            match &rule.authorization.kind {
                PredicateKind::AnyOfCurrentRuleSigners => {
                    if rule.authorization.strict_signer_set {
                        errors.push(SpecError::DynamicStrict(ri));
                    }
                }
                named => {
                    if rule.authorization.signers.is_empty() {
                        errors.push(SpecError::NoSigners(ri));
                    }
                    if !rule.authorization.strict_signer_set {
                        errors.push(SpecError::StrictRequired(ri));
                    }
                    if let PredicateKind::Threshold { n } = named {
                        let count = rule.authorization.signers.len();
                        if *n == 0 || (*n as usize) > count {
                            errors.push(SpecError::Threshold(ri, *n, count));
                        }
                    }
                }
            }

            if rule.state.len() > 1 {
                errors.push(SpecError::State {
                    rule: ri,
                    reason: "only one per-installation call-count declaration is supported"
                        .to_string(),
                });
            }
            for state in &rule.state {
                match state {
                    StateSpec::CallCountPerInstallation { max_calls: 0 } => {
                        errors.push(SpecError::State {
                            rule: ri,
                            reason: "max_calls must be greater than zero".to_string(),
                        });
                    }
                    StateSpec::CallCountPerInstallation { .. } => {}
                }
            }

            for call in &rule.allowed_calls {
                if !symbol_is_valid(&call.fn_name) {
                    errors.push(SpecError::Symbol {
                        field: format!("rules[{ri}].allowed_calls.fn"),
                        value: call.fn_name.clone(),
                    });
                }
                if call.args.len() > MAX_ARGS_PER_CALL {
                    errors.push(SpecError::Limits(
                        ri,
                        format!(
                            "call '{}' has {} args > max {MAX_ARGS_PER_CALL}",
                            call.fn_name,
                            call.args.len()
                        ),
                    ));
                }
                // Complete tuples: indexes must be exactly 0..n-1, no gaps, no dupes.
                let mut idx: Vec<u32> = call.args.iter().map(|a| a.index).collect();
                idx.sort_unstable();
                let complete = idx.iter().enumerate().all(|(i, v)| *v == i as u32);
                if !complete {
                    errors.push(SpecError::ArgIndexes(ri, call.fn_name.clone()));
                }
                for arg in &call.args {
                    let numeric: &[&String] = match &arg.constraint {
                        Constraint::EqI128 { value } => &[value],
                        Constraint::LeI128 { max } => &[max],
                        Constraint::GeI128 { min } => &[min],
                        Constraint::RangeI128 { min, max } => &[min, max],
                        Constraint::EqAddress { .. }
                        | Constraint::EqScval { .. }
                        | Constraint::AnyValue => &[],
                    };
                    for value in numeric {
                        if !is_canonical_i128(value) {
                            errors.push(SpecError::I128 {
                                rule: ri,
                                call: call.fn_name.clone(),
                                arg: arg.index,
                                value: (*value).clone(),
                            });
                        }
                    }
                    // A range that admits nothing denies every call while reading as a grant.
                    if let Constraint::RangeI128 { min, max } = &arg.constraint {
                        if let (Ok(low), Ok(high)) = (min.parse::<i128>(), max.parse::<i128>()) {
                            if low > high {
                                errors.push(SpecError::EmptyRange {
                                    rule: ri,
                                    call: call.fn_name.clone(),
                                    arg: arg.index,
                                    min: min.clone(),
                                    max: max.clone(),
                                });
                            }
                        }
                    }
                    match &arg.constraint {
                        Constraint::EqAddress {
                            value: AddressRef::Address(address),
                        } => validate_address(
                            address,
                            AddressExpectation::SorobanAddress,
                            &format!(
                                "rules[{ri}].allowed_calls[{}].args[{}].address",
                                call.fn_name, arg.index
                            ),
                            &mut errors,
                        ),
                        Constraint::EqScval { xdr_base64 } => {
                            match validate_canonical_scval(xdr_base64) {
                                Ok(size) => {
                                    rule_scval_xdr_bytes =
                                        rule_scval_xdr_bytes.saturating_add(size);
                                }
                                Err(reason) => errors.push(SpecError::Scval {
                                    rule: ri,
                                    call: call.fn_name.clone(),
                                    arg: arg.index,
                                    reason,
                                }),
                            }
                        }
                        Constraint::EqAddress {
                            value: AddressRef::SelfAccount(_),
                        }
                        | Constraint::EqI128 { .. }
                        | Constraint::LeI128 { .. }
                        | Constraint::GeI128 { .. }
                        | Constraint::RangeI128 { .. }
                        | Constraint::AnyValue => {}
                    }
                    if arg.constraint.is_widening()
                        && matches!(arg.provenance, Provenance::ObservedExact)
                    {
                        errors.push(SpecError::WideningProvenance(
                            ri,
                            call.fn_name.clone(),
                            arg.index,
                        ));
                    }
                    // AnyValue is the maximal widening; its schema contract says it exists
                    // only behind an explicit high-blast-radius acknowledgement. A user
                    // decision labelled low/medium is a contradiction the artifact must not
                    // carry. A numeric bound at both of the type's limits is the same grant on
                    // an i128 — codegen renders only the type check — so it is held to the same
                    // demand. (ObservedExact is rejected above; an adapter derivation is
                    // target-bound by the adapter-binding checks below.) An open top alone is
                    // not held here: whether it is any amount depends on what the argument
                    // means, which the spec does not record; synthesis holds it where it can.
                    if matches!(arg.constraint, Constraint::AnyValue)
                        || arg.constraint.spans_the_i128_domain()
                    {
                        if let Provenance::UserWidened { blast_radius, .. } = &arg.provenance {
                            if *blast_radius != ozpb_domain::BlastRadius::High {
                                errors.push(SpecError::AnyValueBlastRadius(
                                    ri,
                                    call.fn_name.clone(),
                                    arg.index,
                                ));
                            }
                        }
                    }
                    match &arg.provenance {
                        Provenance::ObservedExact => {}
                        Provenance::UserWidened { intent, .. } => {
                            validate_text(
                                intent,
                                MAX_SHORT_METADATA_BYTES,
                                &format!(
                                    "rules[{ri}].allowed_calls[{}].args[{}].prov.intent",
                                    call.fn_name, arg.index
                                ),
                                &mut errors,
                            );
                        }
                        Provenance::AdapterDerived { adapter, code_hash } => {
                            validate_text(
                                adapter,
                                MAX_SHORT_METADATA_BYTES,
                                &format!(
                                    "rules[{ri}].allowed_calls[{}].args[{}].prov.adapter",
                                    call.fn_name, arg.index
                                ),
                                &mut errors,
                            );
                            // An adapter claim is only meaningful against the exact target
                            // code it was reviewed for (§6.1): the rule must pin that hash,
                            // the provenance must carry the same hash, and the rule must
                            // refuse to outlive it. Anything looser lets an edited spec
                            // widen an argument under adapter authority that was never
                            // bound to this contract.
                            let mut adapter_binding = |reason: &str| {
                                errors.push(SpecError::AdapterBinding {
                                    rule: ri,
                                    call: call.fn_name.clone(),
                                    arg: arg.index,
                                    reason: reason.to_string(),
                                });
                            };
                            match &rule.context.target_code_hash {
                                None => adapter_binding(
                                    "adapter-derived constraints require the rule to pin \
                                     context.target_code_hash",
                                ),
                                Some(target) => {
                                    if *code_hash != target.hash {
                                        adapter_binding(
                                            "adapter provenance code_hash must equal the \
                                             rule's target code hash",
                                        );
                                    }
                                    if target.role != TargetHashRole::AdapterRequired {
                                        adapter_binding(
                                            "adapter-derived constraints require target hash \
                                             role adapter_required",
                                        );
                                    }
                                    if target.on_drift != DriftResponse::Refuse {
                                        adapter_binding(
                                            "adapter-derived constraints require on_drift \
                                             refuse",
                                        );
                                    }
                                }
                            }
                            // The claim must also be one an adapter this build implements
                            // makes: on a call it recognizes, at the call's exact arity, the
                            // constraint its role for this argument yields. A label alone
                            // would carry any constraint past the demands above, `any_value`
                            // past the high-blast-radius one included.
                            if let Some(reason) = adapter_derivation_error(adapter, call, arg) {
                                adapter_binding(reason);
                            }
                        }
                    }
                }
                if call.justified_by.is_empty() {
                    errors.push(SpecError::Unjustified(ri, call.fn_name.clone()));
                }
                if call.justified_by.len() > MAX_JUSTIFICATIONS_PER_CALL {
                    errors.push(SpecError::Limits(
                        ri,
                        format!(
                            "call '{}' has {} justifications > max {MAX_JUSTIFICATIONS_PER_CALL}",
                            call.fn_name,
                            call.justified_by.len()
                        ),
                    ));
                }
                let mut seen_references: BTreeSet<&str> = BTreeSet::new();
                for reference in &call.justified_by {
                    if reference.len() > MAX_SHORT_METADATA_BYTES
                        || !evidence_reference_is_valid(reference, self.evidence.recordings.len())
                    {
                        errors.push(SpecError::EvidenceReference {
                            rule: ri,
                            call: call.fn_name.clone(),
                            value: reference.clone(),
                        });
                    }
                    if !seen_references.insert(reference) {
                        errors.push(SpecError::DuplicateJustification {
                            rule: ri,
                            call: call.fn_name.clone(),
                            value: reference.clone(),
                        });
                    }
                }
            }
            if rule_scval_xdr_bytes > MAX_RULE_SCVAL_XDR_BYTES {
                errors.push(SpecError::Limits(
                    ri,
                    format!(
                        "exact ScVal XDR totals {rule_scval_xdr_bytes} bytes > max \
                         {MAX_RULE_SCVAL_XDR_BYTES} per generated rule"
                    ),
                ));
            }
            for duplicate in 1..rule.allowed_calls.len() {
                if let Some(first) = rule.allowed_calls[..duplicate]
                    .iter()
                    .position(|call| same_grant(call, &rule.allowed_calls[duplicate]))
                {
                    errors.push(SpecError::DuplicateCall {
                        rule: ri,
                        first,
                        duplicate,
                    });
                }
            }
            for policy in &rule.policies {
                match policy {
                    PolicyRef::Generated {
                        kind,
                        template_family,
                        ..
                    } => {
                        // Bound the text before judging its value: an oversized or
                        // control-character kind is refused as text, and only text that
                        // passed the bound is compared — so the mismatch error can never
                        // clone an unbounded string into its message.
                        if validate_text(
                            kind,
                            MAX_SHORT_METADATA_BYTES,
                            &format!("rules[{ri}].policies.generated.kind"),
                            &mut errors,
                        ) && kind != GENERATED_POLICY_KIND
                        {
                            errors.push(SpecError::GeneratedKind {
                                rule: ri,
                                value: kind.clone(),
                            });
                        }
                        if !template_family_is_valid(template_family) {
                            errors.push(SpecError::TemplateFamily {
                                rule: ri,
                                value: template_family.clone(),
                            });
                        }
                    }
                    PolicyRef::Reviewed { kind, params, .. } => {
                        validate_text(
                            kind,
                            MAX_SHORT_METADATA_BYTES,
                            &format!("rules[{ri}].policies.reviewed.kind"),
                            &mut errors,
                        );
                        match params {
                            ReviewedParams::SpendingLimit {
                                limit,
                                period_ledgers,
                            } => {
                                if !is_canonical_i128(limit) {
                                    errors.push(SpecError::I128 {
                                        rule: ri,
                                        call: "reviewed:spending_limit".to_string(),
                                        arg: 0,
                                        value: limit.clone(),
                                    });
                                }
                                if *period_ledgers == 0 {
                                    errors.push(SpecError::Limits(
                                        ri,
                                        "spending-limit period_ledgers must be greater than zero"
                                            .to_string(),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }

        if !errors.is_empty() {
            return Err(errors);
        }
        let hash = spec_hash(&self)?;
        Ok(ValidatedSpec { spec: self, hash })
    }
}

#[derive(Clone, Copy)]
enum AddressExpectation {
    Contract,
    SorobanAddress,
}

fn validate_address(
    value: &str,
    expectation: AddressExpectation,
    field: &str,
    errors: &mut Vec<SpecError>,
) {
    let parsed = stellar_strkey::Strkey::from_string(value);
    let valid = matches!(
        (expectation, parsed),
        (
            AddressExpectation::Contract,
            Ok(stellar_strkey::Strkey::Contract(_))
        ) | (
            AddressExpectation::SorobanAddress,
            Ok(stellar_strkey::Strkey::Contract(_) | stellar_strkey::Strkey::PublicKeyEd25519(_)),
        )
    );
    if !valid {
        errors.push(SpecError::Address {
            field: field.to_string(),
            expected: match expectation {
                AddressExpectation::Contract => "contract (C...) address",
                AddressExpectation::SorobanAddress => "contract (C...) or account (G...) address",
            },
            value: value.to_string(),
        });
    }
}

fn symbol_is_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn template_family_is_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'@'))
}

/// Bound a free-text field, reporting whether it passed. The boolean lets a caller that
/// also inspects the *value* run its check only on text already known to be bounded — an
/// unbounded value must never reach an error that clones it into a message.
/// Why `arg` is not what the adapter named `adapter` derives for `call`, if it is not. An
/// implemented adapter derives a cap from a maximum-input role and leaves a caller-chosen
/// argument to any value; it derives nothing for an argument that must stay exact, and nothing
/// at all for a call it does not recognize at exactly the arity it declares.
fn adapter_derivation_error(
    adapter: &str,
    call: &AllowedCall,
    arg: &ArgConstraint,
) -> Option<&'static str> {
    use ozpb_domain::target_adapters::{implemented, ArgumentRole};
    let Some(semantics) = implemented(adapter) else {
        return Some("adapter provenance names an adapter this build does not implement");
    };
    let Some(function) = semantics
        .functions
        .get(&call.fn_name)
        .filter(|function| function.arg_roles.len() == call.args.len())
    else {
        return Some(
            "the adapter does not declare this call: no function of that name at this arity",
        );
    };
    let derived = match function.arg_roles.get(arg.index as usize) {
        Some(ArgumentRole::MaxInput) => matches!(arg.constraint, Constraint::LeI128 { .. }),
        Some(ArgumentRole::CallerChosen) => matches!(arg.constraint, Constraint::AnyValue),
        Some(ArgumentRole::MinOutput | ArgumentRole::ExactOnly) | None => false,
    };
    (!derived).then_some(
        "the constraint is not what the adapter's role for this argument yields: a cap for a \
         maximum input, any value for a caller-chosen argument, and no widening otherwise",
    )
}

fn validate_text(value: &str, max: usize, field: &str, errors: &mut Vec<SpecError>) -> bool {
    let reason = if value.is_empty() {
        Some("must not be empty".to_string())
    } else if value.len() > max {
        Some(format!("{} bytes > max {max}", value.len()))
    } else if value.chars().any(char::is_control) {
        Some("must not contain control characters".to_string())
    } else {
        None
    };
    match reason {
        Some(reason) => {
            errors.push(SpecError::Text {
                field: field.to_string(),
                reason,
            });
            false
        }
        None => true,
    }
}

fn validate_canonical_scval(value: &str) -> Result<usize, String> {
    if value.len() > MAX_SCVAL_XDR_BYTES.div_ceil(3) * 4 {
        return Err(format!(
            "base64 text is too large for the {MAX_SCVAL_XDR_BYTES}-byte XDR limit"
        ));
    }
    let limits = Limits {
        depth: 64,
        len: MAX_SCVAL_XDR_BYTES,
    };
    let scval = ScVal::from_xdr_base64(value, limits.clone())
        .map_err(|error| format!("not a bounded ScVal XDR value: {error}"))?;
    Validate::validate(&scval).map_err(|error| format!("invalid ScVal: {error}"))?;
    let canonical = scval
        .to_xdr_base64(limits.clone())
        .map_err(|error| format!("cannot re-encode ScVal: {error}"))?;
    if canonical != value {
        return Err("base64/XDR encoding is not canonical".to_string());
    }
    scval
        .to_xdr(limits)
        .map(|bytes| bytes.len())
        .map_err(|error| format!("cannot size ScVal: {error}"))
}

fn same_grant(left: &AllowedCall, right: &AllowedCall) -> bool {
    if left.fn_name != right.fn_name || left.args.len() != right.args.len() {
        return false;
    }
    let mut left_args: Vec<_> = left
        .args
        .iter()
        .map(|arg| (arg.index, &arg.constraint))
        .collect();
    let mut right_args: Vec<_> = right
        .args
        .iter()
        .map(|arg| (arg.index, &arg.constraint))
        .collect();
    left_args.sort_by_key(|(index, _)| *index);
    right_args.sort_by_key(|(index, _)| *index);
    left_args == right_args
}

/// Parse an evidence-path index in its single canonical spelling: ASCII digits with no
/// leading zero (and no sign — `usize::from_str` would accept a leading `+`). References
/// are hashed strings, so each recorded invocation must have exactly one spelling; aliases
/// like `auth[01]` or `auth[+1]` would name it under several distinct hashed forms.
fn canonical_index(value: &str) -> Option<usize> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

fn evidence_reference_is_valid(value: &str, recording_count: usize) -> bool {
    let Some(rest) = value.strip_prefix("recordings[") else {
        return false;
    };
    let Some((recording, rest)) = rest.split_once(']') else {
        return false;
    };
    let Some(recording) = canonical_index(recording) else {
        return false;
    };
    if recording >= recording_count || !rest.starts_with("/auth[") {
        return false;
    }
    let Some((auth, mut rest)) = rest[6..].split_once(']') else {
        return false;
    };
    if canonical_index(auth).is_none() {
        return false;
    }
    while let Some(after_prefix) = rest.strip_prefix("/sub[") {
        let Some((sub, after)) = after_prefix.split_once(']') else {
            return false;
        };
        if canonical_index(sub).is_none() {
            return false;
        }
        rest = after;
    }
    rest.is_empty() || rest == "/root"
}

fn logical_signer_identity(signer: &SignerSpec) -> Result<Vec<u8>, ()> {
    match signer {
        SignerSpec::Delegated { address } => {
            let mut identity = b"delegated:".to_vec();
            identity.extend_from_slice(address.as_bytes());
            Ok(identity)
        }
        SignerSpec::External {
            verifier, key_hex, ..
        } => {
            let key = hex::decode(key_hex).map_err(|_| ())?;
            let mut identity = b"external:".to_vec();
            identity.extend_from_slice(verifier.as_bytes());
            identity.push(0);
            identity.extend_from_slice(&key);
            Ok(identity)
        }
    }
}

fn is_canonical_i128(value: &str) -> bool {
    value
        .parse::<i128>()
        .map(|parsed| parsed.to_string() == value)
        .unwrap_or(false)
}

fn name_is_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn spec_hash(spec: &PolicySpec) -> Result<Hash32, Vec<SpecError>> {
    ozpb_domain::canonical_hash(domains::POLICY_SPEC, spec).map_err(|error| {
        vec![match error {
            // The bounded canonical encoder is the arbiter of the global budget: it measures
            // the real preimage, so the check cannot drift from the encoding the way a
            // reimplemented byte estimate would. Its refusal is a limit, and is reported as
            // one — not as a canonicalization accident.
            ozpb_domain::DomainError::PreimageTooLarge(max) => SpecError::GlobalLimits(format!(
                "canonical spec preimage exceeds the {max}-byte budget (per-field limits bound \
                 single items; this budget bounds their composition)"
            )),
            other => SpecError::Canonicalization(other.to_string()),
        }]
    })
}

// ---------------------------------------------------------------------------------------
// Shared fixture (used across crates' tests; deterministic)
// ---------------------------------------------------------------------------------------

// Deterministic test-support builders shared across crates. `unwrap`/`panic` on
// known-good literals is intentional; the core-logic lint stays in force elsewhere.
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub mod fixtures {
    use super::*;
    use ozpb_domain::sha256;

    // Real strkeys, with valid checksums, rather than readable mnemonics.
    //
    // The mnemonic versions could not exist: codegen rejects them (`E_CODEGEN_ADDRESS`), so a
    // spec built from this fixture was one the toolkit would refuse to generate from. That went
    // unnoticed while the committed example was maintained by hand with real values — the
    // fixture and the artifact a reader runs had quietly diverged, and only generating the
    // example *from* the fixture surfaced it.
    pub const ACCOUNT: &str = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526";
    pub const TOKEN: &str = "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ";
    pub const MERCHANT: &str = "GABQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQHGPC";
    pub const DELEGATE: &str = "GADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOZPI";

    /// A W2-style subscription grant: `transfer(from=SELF, to=merchant, amount==50)`
    /// on one exact token contract, any_of over one delegated signer, strict set,
    /// composed with a reviewed spending-limit policy and a per-installation call cap.
    pub fn subscription_spec() -> PolicySpec {
        let params = ReviewedParams::SpendingLimit {
            limit: "500000000".to_string(),
            period_ledgers: 120960,
        };
        PolicySpec {
            schema: SPEC_SCHEMA.to_string(),
            name: "sub-transfer".to_string(),
            network_id: NetworkId::from_passphrase(ozpb_domain::TESTNET_PASSPHRASE),
            registry_snapshot: sha256(b"fixture-registry-snapshot"),
            smart_account: SmartAccountRecord {
                address: ACCOUNT.to_string(),
                observed_code_hash: sha256(b"fixture-account-wasm"),
                registry_resolution: "stellar-accounts@0.7.x (fixture)".to_string(),
            },
            rules: vec![RuleSpec {
                context: ContextSpec {
                    context_type: ContextType::CallContract,
                    contract: TOKEN.to_string(),
                    target_code_hash: Some(TargetCodeHash {
                        hash: sha256(b"fixture-token-wasm"),
                        role: TargetHashRole::EvidenceOnly,
                        observed_ledger: LedgerSeq(4_100_000),
                        on_drift: DriftResponse::Warn,
                    }),
                },
                valid_until: Some(ValidUntil {
                    ledger: LedgerSeq(4_223_456),
                    // This is a deterministic fixture ledger, not a wall-clock prediction.
                    approx_time: None,
                }),
                authorization: AuthorizationSpec {
                    kind: PredicateKind::AnyOf,
                    strict_signer_set: true,
                    signers: vec![SignerSpec::Delegated {
                        address: DELEGATE.to_string(),
                    }],
                },
                allowed_calls: vec![AllowedCall {
                    fn_name: "transfer".to_string(),
                    args: vec![
                        ArgConstraint {
                            index: 0,
                            constraint: Constraint::EqAddress {
                                value: AddressRef::self_account(),
                            },
                            provenance: Provenance::ObservedExact,
                        },
                        ArgConstraint {
                            index: 1,
                            constraint: Constraint::EqAddress {
                                value: AddressRef::address(MERCHANT),
                            },
                            provenance: Provenance::ObservedExact,
                        },
                        ArgConstraint {
                            index: 2,
                            constraint: Constraint::EqI128 {
                                value: "500000000".to_string(),
                            },
                            provenance: Provenance::ObservedExact,
                        },
                    ],
                    justified_by: vec!["recordings[0]/auth[0]/root".to_string()],
                }],
                policies: vec![
                    PolicyRef::Reviewed {
                        kind: "oz:spending_limit".to_string(),
                        capability: sha256(b"fixture-spending-limit-wasm"),
                        params,
                    },
                    PolicyRef::Generated {
                        kind: "gen:scope+count".to_string(),
                        template_family: "policy-templates/scope@2".to_string(),
                        capability_schema: sha256(b"fixture-template-capability"),
                    },
                ],
                state: vec![StateSpec::CallCountPerInstallation { max_calls: 12 }],
            }],
            evidence: Evidence {
                recordings: vec![RecordingRef {
                    hash: sha256(b"fixture-recording"),
                    trust: ozpb_domain::TrustLevel::self_supplied(),
                }],
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::subscription_spec;
    use super::*;
    use stellar_xdr::{Limits, ScVal, WriteXdr};

    #[test]
    fn fixture_spec_validates() {
        let v = subscription_spec().validate();
        assert!(v.is_ok(), "fixture must validate: {:?}", v.err());
    }

    #[test]
    fn spec_hash_is_deterministic() {
        let a = subscription_spec().validate().unwrap();
        let b = subscription_spec().validate().unwrap();
        assert_eq!(a.hash(), b.hash());
    }

    #[test]
    fn spec_round_trips_through_json_with_closed_schema() {
        let s = subscription_spec();
        let json = serde_json::to_string(&s).unwrap();
        let back: PolicySpec = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
        // Unknown fields anywhere are rejected.
        let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
        v["surprise"] = serde_json::Value::Bool(true);
        let r: Result<PolicySpec, _> = serde_json::from_value(v);
        assert!(r.is_err());
    }

    #[test]
    fn wrong_schema_fails() {
        let mut s = subscription_spec();
        s.schema = "policy-spec/v0".to_string();
        let errs = s.validate().unwrap_err();
        assert!(matches!(errs[0], SpecError::Schema(_)));
    }

    #[test]
    fn bad_names_fail() {
        for bad in [
            "",
            "UPPER",
            "way-too-long-a-name-for-oz",
            "has space",
            "uné",
        ] {
            let mut s = subscription_spec();
            s.name = bad.to_string();
            let errs = s.validate().unwrap_err();
            assert!(
                errs.iter().any(|e| matches!(e, SpecError::Name(_))),
                "expected name error for {bad:?}"
            );
        }
    }

    #[test]
    fn zero_rules_fails() {
        let mut s = subscription_spec();
        s.rules.clear();
        let errs = s.validate().unwrap_err();
        assert!(errs.contains(&SpecError::NoRules));
    }

    #[test]
    fn named_predicate_without_signers_fails() {
        let mut s = subscription_spec();
        s.rules[0].authorization.signers.clear();
        let errs = s.validate().unwrap_err();
        assert!(errs.iter().any(|e| matches!(e, SpecError::NoSigners(0))));
    }

    #[test]
    fn named_identities_require_strict_signer_set() {
        // Decision D1: fixed identities are strict by default and mandatory in verified mode.
        let mut s = subscription_spec();
        s.rules[0].authorization.strict_signer_set = false;
        let errs = s.validate().unwrap_err();
        assert!(errs
            .iter()
            .any(|e| matches!(e, SpecError::StrictRequired(0))));
    }

    #[test]
    fn dynamic_predicate_rejects_strict_flag() {
        let mut s = subscription_spec();
        s.rules[0].authorization.kind = PredicateKind::AnyOfCurrentRuleSigners;
        s.rules[0].authorization.strict_signer_set = true;
        let errs = s.validate().unwrap_err();
        assert!(errs
            .iter()
            .any(|e| matches!(e, SpecError::DynamicStrict(0))));
    }

    #[test]
    fn threshold_bounds_are_checked() {
        let mut s = subscription_spec();
        s.rules[0].authorization.kind = PredicateKind::Threshold { n: 2 }; // only 1 signer
        let errs = s.validate().unwrap_err();
        assert!(errs
            .iter()
            .any(|e| matches!(e, SpecError::Threshold(0, 2, 1))));

        let mut s = subscription_spec();
        s.rules[0].authorization.kind = PredicateKind::Threshold { n: 0 };
        let errs = s.validate().unwrap_err();
        assert!(errs
            .iter()
            .any(|e| matches!(e, SpecError::Threshold(0, 0, 1))));
    }

    #[test]
    fn invalid_external_key_is_reported_once() {
        let mut spec = subscription_spec();
        spec.rules[0].authorization.signers = vec![SignerSpec::External {
            verifier: fixtures::TOKEN.to_string(),
            verifier_code_hash: ozpb_domain::sha256(b"fixture-verifier-wasm"),
            key_hex: "not hex".to_string(),
        }];
        let errors = spec.validate().unwrap_err();
        let key_errors = errors
            .iter()
            .filter(|e| matches!(e, SpecError::ExternalKey { rule: 0, signer: 0 }))
            .count();
        assert_eq!(
            key_errors, 1,
            "one invalid key must be reported exactly once: {errors:?}"
        );
    }

    #[test]
    fn duplicate_logical_signers_fail_validation() {
        let mut delegated = subscription_spec();
        delegated.rules[0].authorization.kind = PredicateKind::Threshold { n: 2 };
        let duplicate = delegated.rules[0].authorization.signers[0].clone();
        delegated.rules[0].authorization.signers.push(duplicate);
        let errs = delegated.validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.to_string().starts_with("E_SPEC_DUPLICATE_SIGNER:")),
            "duplicate delegated identity must not turn 2-of-2 into one effective signer: {errs:?}"
        );

        // External signer keys are bytes on-chain. Hex casing must not create two logical
        // identities that compile to the same Signer value and double-count one signature.
        let mut external = subscription_spec();
        external.rules[0].authorization.kind = PredicateKind::Threshold { n: 2 };
        let verifier_code_hash = ozpb_domain::sha256(b"fixture-verifier-wasm");
        external.rules[0].authorization.signers = vec![
            SignerSpec::External {
                verifier: fixtures::TOKEN.to_string(),
                verifier_code_hash,
                key_hex: "aabb".to_string(),
            },
            SignerSpec::External {
                verifier: fixtures::TOKEN.to_string(),
                verifier_code_hash,
                key_hex: "AABB".to_string(),
            },
        ];
        let errs = external.validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.to_string().starts_with("E_SPEC_DUPLICATE_SIGNER:")),
            "hex aliases of one external signer must be rejected: {errs:?}"
        );
    }

    #[test]
    fn i128_constraints_require_canonical_decimal_literals() {
        for bad in [
            "({ return true; 0 } as i128) + 0",
            "+1",
            "01",
            " 1",
            "170141183460469231731687303715884105728",
        ] {
            let mut s = subscription_spec();
            s.rules[0].policies.remove(0);
            s.rules[0].allowed_calls[0].args[2].constraint = Constraint::EqI128 {
                value: bad.to_string(),
            };
            let errs = s.validate().unwrap_err();
            assert!(
                errs.iter()
                    .any(|e| e.to_string().starts_with("E_SPEC_I128:")),
                "non-canonical or out-of-range i128 {bad:?} must fail before codegen: {errs:?}"
            );
        }

        for good in [
            i128::MIN.to_string(),
            "-1".to_string(),
            "0".to_string(),
            i128::MAX.to_string(),
        ] {
            let mut s = subscription_spec();
            s.rules[0].policies.remove(0);
            s.rules[0].allowed_calls[0].args[2].constraint = Constraint::EqI128 { value: good };
            assert!(s.validate().is_ok());
        }
    }

    fn with_amount_range(min: &str, max: &str) -> PolicySpec {
        let mut s = subscription_spec();
        s.rules[0].allowed_calls[0].args[2].constraint = Constraint::RangeI128 {
            min: min.to_string(),
            max: max.to_string(),
        };
        s.rules[0].allowed_calls[0].args[2].provenance = Provenance::UserWidened {
            intent: "spend between min and max".to_string(),
            blast_radius: ozpb_domain::BlastRadius::Medium,
        };
        s
    }

    /// A range is inclusive at both ends, and a range that admits nothing is refused: it would
    /// deny every call while reading as a grant.
    #[test]
    fn a_range_is_inclusive_and_an_empty_one_is_refused() {
        for (min, max) in [
            ("0".to_string(), "500000000".to_string()),
            ("7".to_string(), "7".to_string()),
            ("-5".to_string(), i128::MAX.to_string()),
        ] {
            let spec = with_amount_range(&min, &max);
            assert!(spec.validate().is_ok(), "{min}..={max} must validate");
        }
        // The whole type is no range at all; its blast radius is held as any_value's is
        // (`a_bound_spanning_the_i128_domain_requires_high_blast_radius`).
        let mut whole = with_amount_range(&i128::MIN.to_string(), &i128::MAX.to_string());
        assert!(whole.clone().validate().is_err());
        whole.rules[0].allowed_calls[0].args[2].provenance = Provenance::UserWidened {
            intent: "any amount".to_string(),
            blast_radius: ozpb_domain::BlastRadius::High,
        };
        assert!(whole.validate().is_ok());
        let errors = with_amount_range("2", "1").validate().unwrap_err();
        assert_eq!(
            errors,
            vec![SpecError::EmptyRange {
                rule: 0,
                call: "transfer".to_string(),
                arg: 2,
                min: "2".to_string(),
                max: "1".to_string(),
            }]
        );
        assert!(errors[0].to_string().starts_with("E_SPEC_RANGE:"));

        // Each bound is held to the canonical decimal form: both reach generated source.
        for (min, max, bad) in [("01", "5", "01"), ("0", "5; panic!()", "5; panic!()")] {
            let errors = with_amount_range(min, max).validate().unwrap_err();
            assert!(
                errors
                    .iter()
                    .any(|e| matches!(e, SpecError::I128 { value, .. } if value == bad)),
                "{bad:?} must be refused: {errors:?}"
            );
        }

        // A range is a widening: it never carries observed_exact provenance.
        let mut spec = with_amount_range("0", "500000000");
        spec.rules[0].allowed_calls[0].args[2].provenance = Provenance::ObservedExact;
        assert!(spec
            .validate()
            .unwrap_err()
            .iter()
            .any(|e| matches!(e, SpecError::WideningProvenance(0, _, 2))));
    }

    #[test]
    fn a_range_has_a_closed_wire_shape_and_its_own_kind() {
        let range = Constraint::RangeI128 {
            min: "0".to_string(),
            max: "10".to_string(),
        };
        assert_eq!(
            serde_json::to_value(&range).unwrap(),
            serde_json::json!({ "range_i128": { "min": "0", "max": "10" } })
        );
        assert_eq!(range.kind_name(), "range_i128");
        assert!(Constraint::KINDS.contains(&"range_i128"));
        assert!(range.is_widening());
        for wire in [
            serde_json::json!({ "range_i128": { "min": "0", "max": "10", "step": "1" } }),
            serde_json::json!({ "range_i128": { "min": "0" } }),
            serde_json::json!({ "range_i128": { "max": "10" } }),
        ] {
            assert!(
                serde_json::from_value::<Constraint>(wire.clone()).is_err(),
                "{wire} must be refused"
            );
        }
    }

    /// The reviewed spending limit admits amounts in 0..=limit (500000000 in this fixture); a
    /// composition is refused only when the range shares no amount with that.
    #[test]
    fn a_spending_limit_composes_with_a_range_that_meets_zero_to_the_limit() {
        for (min, max) in [
            ("0", "500000000"),
            ("-5", "0"),
            ("500000000", "500000005"),
            ("-1", "999999999"),
        ] {
            let spec = with_amount_range(min, max);
            assert!(spec.validate().is_ok(), "{min}..={max} meets 0..=500000000");
        }
        for (min, max) in [("-5", "-1"), ("500000001", "500000005")] {
            let errors = with_amount_range(min, max).validate().unwrap_err();
            assert!(
                errors
                    .iter()
                    .any(|e| matches!(e, SpecError::ReviewedPolicy { reason, .. }
                    if reason.contains("no common nonnegative amount"))),
                "{min}..={max}: {errors:?}"
            );
        }
    }

    #[test]
    fn widened_i128_constraints_reject_source_tokens() {
        for constraint in [
            Constraint::LeI128 {
                max: "({ return true; 0 } as i128) + 0".to_string(),
            },
            Constraint::GeI128 {
                min: "1; panic!()".to_string(),
            },
        ] {
            let mut s = subscription_spec();
            s.rules[0].allowed_calls[0].args[2].constraint = constraint;
            s.rules[0].allowed_calls[0].args[2].provenance = Provenance::UserWidened {
                intent: "test hostile input".to_string(),
                blast_radius: ozpb_domain::BlastRadius::High,
            };
            let errs = s.validate().unwrap_err();
            assert!(
                errs.iter()
                    .any(|e| e.to_string().starts_with("E_SPEC_I128:")),
                "widening values must never be emitted as source tokens: {errs:?}"
            );
        }
    }

    #[test]
    fn incomplete_tuples_fail() {
        // Gap: indexes {0, 2}.
        let mut s = subscription_spec();
        s.rules[0].allowed_calls[0].args.remove(1);
        let errs = s.validate().unwrap_err();
        assert!(errs
            .iter()
            .any(|e| matches!(e, SpecError::ArgIndexes(0, _))));

        // Duplicate index.
        let mut s = subscription_spec();
        s.rules[0].allowed_calls[0].args[1].index = 0;
        let errs = s.validate().unwrap_err();
        assert!(errs
            .iter()
            .any(|e| matches!(e, SpecError::ArgIndexes(0, _))));
    }

    #[test]
    fn spending_limit_requires_transfer_amount_at_argument_two() {
        let mut spec = subscription_spec();
        spec.rules[0].allowed_calls[0].args[2].constraint = Constraint::AnyValue;
        spec.rules[0].allowed_calls[0].args[2].provenance = Provenance::UserWidened {
            intent: "let caller choose the value".to_string(),
            blast_radius: ozpb_domain::BlastRadius::High,
        };
        let errors = spec.validate().unwrap_err();
        assert!(errors.iter().any(
            |error| matches!(error, SpecError::ReviewedPolicy { reason, .. }
                if reason.contains("argument 2 is constrained as i128"))
        ));

        let mut spec = subscription_spec();
        let PolicyRef::Reviewed { params, .. } = &mut spec.rules[0].policies[0] else {
            panic!("fixture must carry its reviewed spending limit")
        };
        *params = ReviewedParams::SpendingLimit {
            limit: "0500000000".to_string(),
            period_ledgers: 0,
        };
        let errors = spec.validate().unwrap_err();
        assert!(errors.iter().any(
            |error| matches!(error, SpecError::ReviewedPolicy { reason, .. }
                if reason.contains("canonical positive i128"))
        ));

        let mut spec = subscription_spec();
        spec.rules[0].allowed_calls[0].args[2].constraint = Constraint::EqI128 {
            value: "500000001".to_string(),
        };
        let errors = spec.validate().unwrap_err();
        assert!(errors.iter().any(
            |error| matches!(error, SpecError::ReviewedPolicy { reason, .. }
                if reason.contains("no common nonnegative amount"))
        ));
    }

    #[test]
    fn aggregate_exact_scval_size_is_bounded_per_rule() {
        let value = ScVal::Bytes(ScBytes(vec![7_u8; 60 * 1024].try_into().unwrap()));
        let xdr_base64 = value
            .to_xdr_base64(Limits {
                depth: 64,
                len: MAX_SCVAL_XDR_BYTES,
            })
            .unwrap();
        let mut spec = subscription_spec();
        for index in 3..8 {
            spec.rules[0].allowed_calls[0].args.push(ArgConstraint {
                index,
                constraint: Constraint::EqScval {
                    xdr_base64: xdr_base64.clone(),
                },
                provenance: Provenance::ObservedExact,
            });
        }

        let errors = spec.validate().unwrap_err();
        assert!(errors
            .iter()
            .any(|error| matches!(error, SpecError::Limits(_, reason)
                if reason.contains("exact ScVal XDR totals"))));
    }

    /// The shape the synthesizer emits for an adapter-derived widening: a call the adapter
    /// recognizes — the router's swap, five arguments — with the cap its maximum-input role
    /// yields on the input amount; the rule pins the target's code hash as
    /// adapter-required/refuse-on-drift, and the provenance carries that same hash. Argument 4,
    /// the deadline, is the caller-chosen one under `soroswap-router@1`; here it stays exact.
    fn adapter_derived_spec() -> PolicySpec {
        let mut spec = subscription_spec();
        // The reviewed spending limit is a transfer's; a swap carries the generated policy only.
        spec.rules[0]
            .policies
            .retain(|policy| matches!(policy, PolicyRef::Generated { .. }));
        let target = spec.rules[0].context.target_code_hash.as_mut().unwrap();
        target.role = TargetHashRole::AdapterRequired;
        target.on_drift = DriftResponse::Refuse;
        let code_hash = target.hash;
        let path = ScVal::Vec(Some(
            vec![
                ScVal::Address(fixtures::TOKEN.parse().unwrap()),
                ScVal::Address(fixtures::ACCOUNT.parse().unwrap()),
            ]
            .try_into()
            .unwrap(),
        ));
        let exact = |index, constraint| ArgConstraint {
            index,
            constraint,
            provenance: Provenance::ObservedExact,
        };
        let call = &mut spec.rules[0].allowed_calls[0];
        call.fn_name = "swap_exact_tokens_for_tokens".to_string();
        call.args = vec![
            ArgConstraint {
                index: 0,
                constraint: Constraint::LeI128 {
                    max: "500000000".to_string(),
                },
                provenance: Provenance::AdapterDerived {
                    adapter: "soroswap-router@1".to_string(),
                    code_hash,
                },
            },
            exact(
                1,
                Constraint::EqI128 {
                    value: "1".to_string(),
                },
            ),
            exact(
                2,
                Constraint::EqScval {
                    xdr_base64: path.to_xdr_base64(Limits::none()).unwrap(),
                },
            ),
            exact(
                3,
                Constraint::EqAddress {
                    value: AddressRef::self_account(),
                },
            ),
            exact(
                4,
                Constraint::EqScval {
                    xdr_base64: ScVal::U64(1_800_000_000)
                        .to_xdr_base64(Limits::none())
                        .unwrap(),
                },
            ),
        ];
        spec
    }

    /// [`adapter_derived_spec`] with argument `index` claimed for `adapter` as `constraint`.
    fn adapter_claim(adapter: &str, index: usize, constraint: Constraint) -> PolicySpec {
        let mut spec = adapter_derived_spec();
        let code_hash = spec.rules[0]
            .context
            .target_code_hash
            .as_ref()
            .unwrap()
            .hash;
        for arg in &mut spec.rules[0].allowed_calls[0].args {
            if let Provenance::AdapterDerived { adapter: name, .. } = &mut arg.provenance {
                *name = adapter.to_string();
            }
        }
        let arg = &mut spec.rules[0].allowed_calls[0].args[index];
        arg.constraint = constraint;
        arg.provenance = Provenance::AdapterDerived {
            adapter: adapter.to_string(),
            code_hash,
        };
        spec
    }

    #[test]
    fn every_reported_message_renders_as_one_readable_line() {
        // Rust's string-continuation escape (`\` before a newline) drops the newline *and*
        // the next line's leading whitespace, which is why the wrapped literals in this file
        // render as single spaced sentences. This pins that: a message must never carry a
        // newline or a run of two spaces, so a literal that loses the space before its
        // continuation — or grows an indented raw string — fails here instead of reaching a
        // user.
        let mut hostile = adapter_derived_spec();
        hostile.rules[0].context.target_code_hash = None;
        hostile.rules[0].authorization.strict_signer_set = false;
        hostile.rules[0].state = vec![
            StateSpec::CallCountPerInstallation { max_calls: 0 },
            StateSpec::CallCountPerInstallation { max_calls: 3 },
        ];
        hostile.rules[0].allowed_calls[0].justified_by = vec![
            "recordings[00]/auth[0]".to_string(),
            "recordings[00]/auth[0]".to_string(),
        ];
        hostile.rules[0]
            .policies
            .retain(|policy| !matches!(policy, PolicyRef::Generated { .. }));

        let mut unordered = subscription_spec();
        let trust = ozpb_domain::TrustLevel::self_supplied();
        unordered.evidence.recordings = vec![
            RecordingRef {
                hash: ozpb_domain::sha256(b"zzz"),
                trust,
            },
            RecordingRef {
                hash: ozpb_domain::sha256(b"aaa"),
                trust,
            },
        ];
        unordered.rules[0].allowed_calls[0].args[2].constraint = Constraint::AnyValue;
        unordered.rules[0].allowed_calls[0].args[2].provenance = Provenance::UserWidened {
            intent: "unacknowledged wildcard".to_string(),
            blast_radius: ozpb_domain::BlastRadius::Low,
        };

        let errors: Vec<SpecError> = [hostile, unordered]
            .into_iter()
            .flat_map(|spec| spec.validate().unwrap_err())
            .collect();
        assert!(
            errors.len() > 8,
            "the hostile specs must exercise many message shapes: {errors:?}"
        );
        for error in &errors {
            let rendered = error.to_string();
            assert!(
                !rendered.contains('\n') && !rendered.contains("  "),
                "message carries embedded layout: {rendered:?}"
            );
        }
    }

    #[test]
    fn adapter_derived_widening_requires_the_full_target_binding() {
        let bound = adapter_derived_spec();
        assert!(
            bound.validate().is_ok(),
            "the synthesizer's bound shape must stay valid"
        );

        let mut no_target = adapter_derived_spec();
        no_target.rules[0].context.target_code_hash = None;
        let mut wrong_hash = adapter_derived_spec();
        wrong_hash.rules[0].allowed_calls[0].args[0].provenance = Provenance::AdapterDerived {
            adapter: "soroswap-router@1".to_string(),
            code_hash: ozpb_domain::sha256(b"unrelated contract code"),
        };
        let mut evidence_only = adapter_derived_spec();
        evidence_only.rules[0]
            .context
            .target_code_hash
            .as_mut()
            .unwrap()
            .role = TargetHashRole::EvidenceOnly;
        let mut warns_on_drift = adapter_derived_spec();
        warns_on_drift.rules[0]
            .context
            .target_code_hash
            .as_mut()
            .unwrap()
            .on_drift = DriftResponse::Warn;

        for (name, spec) in [
            ("missing target hash", no_target),
            ("provenance hash mismatch", wrong_hash),
            ("evidence-only role", evidence_only),
            ("warn-on-drift", warns_on_drift),
        ] {
            assert!(
                spec.validate()
                    .unwrap_err()
                    .iter()
                    .any(|error| matches!(error, SpecError::AdapterBinding { rule: 0, .. })),
                "{name}: an adapter claim with no target binding must not validate"
            );
        }
    }

    #[test]
    fn any_value_demands_high_blast_radius_or_a_bound_adapter() {
        let any_value_with = |blast_radius| {
            let mut spec = subscription_spec();
            // The spending limit requires an i128-constrained transfer amount, which an
            // unconstrained argument 2 deliberately is not.
            spec.rules[0].policies.remove(0);
            spec.rules[0].allowed_calls[0].args[2].constraint = Constraint::AnyValue;
            spec.rules[0].allowed_calls[0].args[2].provenance = Provenance::UserWidened {
                intent: "let the caller choose the value".to_string(),
                blast_radius,
            };
            spec
        };

        for blast_radius in [
            ozpb_domain::BlastRadius::Low,
            ozpb_domain::BlastRadius::Medium,
        ] {
            assert!(
                any_value_with(blast_radius)
                    .validate()
                    .unwrap_err()
                    .iter()
                    .any(|error| matches!(error, SpecError::AnyValueBlastRadius(0, _, 2))),
                "an unconstrained argument acknowledged as {blast_radius:?} contradicts the \
                 schema's contract"
            );
        }
        assert!(any_value_with(ozpb_domain::BlastRadius::High)
            .validate()
            .is_ok());

        // The only non-user path to AnyValue: an adapter derivation bound to the target's
        // code hash, at an argument the adapter's role leaves to the caller (the W3 deadline).
        let adapter = adapter_claim("soroswap-router@1", 4, Constraint::AnyValue);
        assert!(adapter.validate().is_ok());
    }

    /// An adapter claim stands for what an adapter this build implements derives, not for a
    /// label anyone can write: the adapter must resolve, recognize the call at its exact
    /// arity, and yield this constraint for the argument's role — a cap for a maximum input,
    /// any value for a caller-chosen one, nothing for an argument that stays exact. Otherwise
    /// an adapter tag would carry `any_value` past the high-blast-radius demand.
    #[test]
    fn an_adapter_claim_must_be_what_an_implemented_adapter_derives() {
        let cap = || Constraint::LeI128 {
            max: "500000000".to_string(),
        };
        // Controls: each version's derivations validate.
        for (adapter, index, constraint) in [
            ("soroswap-router@1", 0, cap()),
            ("soroswap-router@1", 4, Constraint::AnyValue),
            ("soroswap-router@2", 0, cap()),
        ] {
            let result = adapter_claim(adapter, index, constraint.clone()).validate();
            assert!(
                result.is_ok(),
                "{adapter} arg {index} {constraint:?}: {:?}",
                result.err()
            );
        }

        let refused = |spec: PolicySpec, case: &str| {
            let errors = spec.validate().unwrap_err();
            assert!(
                errors
                    .iter()
                    .any(|error| matches!(error, SpecError::AdapterBinding { rule: 0, .. })),
                "{case}: {errors:?}"
            );
        };
        refused(
            adapter_claim("forged-router@1", 0, cap()),
            "an unknown adapter",
        );
        refused(
            adapter_claim("soroswap-router", 0, cap()),
            "an adapter named without its version",
        );
        // Every role at the argument it governs, with a constraint it does not yield.
        refused(
            adapter_claim("soroswap-router@1", 0, Constraint::AnyValue),
            "any value for a maximum input",
        );
        refused(
            adapter_claim(
                "soroswap-router@1",
                0,
                Constraint::EqI128 {
                    value: "500000000".to_string(),
                },
            ),
            "an exact value for a maximum input",
        );
        refused(
            adapter_claim(
                "soroswap-router@1",
                1,
                Constraint::GeI128 {
                    min: "1".to_string(),
                },
            ),
            "a floor for a minimum output",
        );
        refused(
            adapter_claim("soroswap-router@1", 3, Constraint::AnyValue),
            "any value for an exact recipient",
        );
        refused(
            adapter_claim("soroswap-router@1", 4, cap()),
            "a cap for a caller-chosen deadline",
        );
        refused(
            adapter_claim("soroswap-router@2", 4, Constraint::AnyValue),
            "any value for the deadline version 2 keeps exact",
        );
        // The call must be one the adapter recognizes, at exactly its arity.
        let mut renamed = adapter_derived_spec();
        renamed.rules[0].allowed_calls[0].fn_name = "swap_tokens_for_exact_tokens".to_string();
        refused(renamed, "a function the adapter does not declare");
        let mut shorter = adapter_derived_spec();
        shorter.rules[0].allowed_calls[0].args.pop();
        refused(shorter, "one argument fewer than the adapter's signature");
        let mut longer = adapter_derived_spec();
        longer.rules[0].allowed_calls[0].args.push(ArgConstraint {
            index: 5,
            constraint: Constraint::EqI128 {
                value: "0".to_string(),
            },
            provenance: Provenance::ObservedExact,
        });
        refused(longer, "one argument more than the adapter's signature");

        // The forged shape: a token transfer's amount left to any value under a router tag.
        // Without the tag, the same spec needs a high-blast-radius decision.
        let mut forged = subscription_spec();
        forged.rules[0].policies.remove(0);
        let target = forged.rules[0].context.target_code_hash.as_mut().unwrap();
        target.role = TargetHashRole::AdapterRequired;
        target.on_drift = DriftResponse::Refuse;
        let code_hash = target.hash;
        forged.rules[0].allowed_calls[0].args[2].constraint = Constraint::AnyValue;
        forged.rules[0].allowed_calls[0].args[2].provenance = Provenance::AdapterDerived {
            adapter: "soroswap-router@1".to_string(),
            code_hash,
        };
        refused(forged, "a router tag on a transfer");
    }

    /// A numeric bound at both of the type's limits renders only the `i128` type check: it
    /// accepts every value, exactly as `any_value` does on an amount. So it carries the same
    /// high-blast-radius demand, whichever spelling the decision used. The demand is the
    /// constraint's own and needs no argument semantics, which is why validation holds it: an
    /// open top alone is a high blast radius only where the argument is an amount, a question
    /// synthesis answers (`an_open_above_bound_requires_high_blast_radius`) and this spec cannot.
    #[test]
    fn a_bound_spanning_the_i128_domain_requires_high_blast_radius() {
        let (min, max) = (i128::MIN.to_string(), i128::MAX.to_string());
        let with = |constraint: Constraint, blast_radius| {
            let mut spec = subscription_spec();
            spec.rules[0].allowed_calls[0].args[2].constraint = constraint;
            spec.rules[0].allowed_calls[0].args[2].provenance = Provenance::UserWidened {
                intent: "any amount".to_string(),
                blast_radius,
            };
            spec
        };
        for constraint in [
            Constraint::LeI128 { max: max.clone() },
            Constraint::GeI128 { min: min.clone() },
            Constraint::RangeI128 {
                min: min.clone(),
                max: max.clone(),
            },
        ] {
            for blast_radius in [
                ozpb_domain::BlastRadius::Low,
                ozpb_domain::BlastRadius::Medium,
            ] {
                let errors = with(constraint.clone(), blast_radius)
                    .validate()
                    .unwrap_err();
                assert_eq!(
                    errors,
                    vec![SpecError::AnyValueBlastRadius(0, "transfer".to_string(), 2)],
                    "{constraint:?} rated {blast_radius:?}"
                );
            }
            assert!(
                with(constraint.clone(), ozpb_domain::BlastRadius::High)
                    .validate()
                    .is_ok(),
                "{constraint:?} rated high"
            );
        }
        // One finite end is a bound, and its rating stays the decision's.
        for constraint in [
            Constraint::LeI128 {
                max: "500000000".to_string(),
            },
            Constraint::GeI128 {
                min: "0".to_string(),
            },
            Constraint::RangeI128 {
                min: min.clone(),
                max: "500000000".to_string(),
            },
            Constraint::RangeI128 {
                min: "0".to_string(),
                max: max.clone(),
            },
        ] {
            assert!(
                with(constraint.clone(), ozpb_domain::BlastRadius::Low)
                    .validate()
                    .is_ok(),
                "{constraint:?} rated low"
            );
        }
        // An adapter derivation carries no rating; a cap at the observed i128::MAX is still its
        // target-bound claim, as an adapter's any_value is.
        let adapter = adapter_claim("soroswap-router@1", 0, Constraint::LeI128 { max });
        assert!(adapter.validate().is_ok());
    }

    #[test]
    fn bounded_widenings_accept_every_declared_blast_radius() {
        // The high-blast-radius demand is AnyValue's, and that of a bound spanning the whole
        // type (above). A bounded widening still constrains the argument, and its blast radius
        // is the user's honest assessment — Low included; tightening this to "at least Medium"
        // would be a schema change in validator's clothing.
        for blast_radius in [
            ozpb_domain::BlastRadius::Low,
            ozpb_domain::BlastRadius::Medium,
            ozpb_domain::BlastRadius::High,
        ] {
            let mut spec = subscription_spec();
            spec.rules[0].allowed_calls[0].args[2].constraint = Constraint::LeI128 {
                max: "500000000".to_string(),
            };
            spec.rules[0].allowed_calls[0].args[2].provenance = Provenance::UserWidened {
                intent: "cap the amount".to_string(),
                blast_radius,
            };
            assert!(
                spec.validate().is_ok(),
                "a bounded widening declared {blast_radius:?} must validate"
            );
        }
    }

    #[test]
    fn widening_with_observed_exact_provenance_fails() {
        let mut s = subscription_spec();
        s.rules[0].allowed_calls[0].args[2].constraint = Constraint::LeI128 {
            max: "1000000000".to_string(),
        };
        // provenance still ObservedExact -> must fail
        let errs = s.validate().unwrap_err();
        assert!(errs
            .iter()
            .any(|e| matches!(e, SpecError::WideningProvenance(0, _, 2))));

        // With user_widened provenance it validates.
        let mut s = subscription_spec();
        s.rules[0].allowed_calls[0].args[2].constraint = Constraint::LeI128 {
            max: "1000000000".to_string(),
        };
        s.rules[0].allowed_calls[0].args[2].provenance = Provenance::UserWidened {
            intent: "allow headroom up to 100".to_string(),
            blast_radius: ozpb_domain::BlastRadius::Medium,
        };
        assert!(s.validate().is_ok());
    }

    #[test]
    fn policy_and_signer_limits_enforced() {
        let mut s = subscription_spec();
        let extra = s.rules[0].policies[0].clone();
        for _ in 0..5 {
            s.rules[0].policies.push(extra.clone());
        }
        let errs = s.validate().unwrap_err();
        assert!(errs.iter().any(|e| matches!(e, SpecError::Limits(0, _))));

        let mut s = subscription_spec();
        for i in 0..16 {
            s.rules[0]
                .authorization
                .signers
                .push(SignerSpec::Delegated {
                    address: format!("GEXTRA{i}"),
                });
        }
        let errs = s.validate().unwrap_err();
        assert!(errs.iter().any(|e| matches!(e, SpecError::Limits(0, _))));
    }

    #[test]
    fn unbacked_policy_fails_validation() {
        let mut no_policy = subscription_spec();
        no_policy.rules[0].policies.clear();
        let errs = no_policy.validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.to_string().starts_with("E_SPEC_SIGNER_POLICY:")),
            "a policy-bearing account delegates signer enforcement to a policy: {errs:?}"
        );

        let mut reviewed_only = subscription_spec();
        reviewed_only.rules[0]
            .policies
            .retain(|policy| matches!(policy, PolicyRef::Reviewed { .. }));
        let errs = reviewed_only.validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.to_string().starts_with("E_SPEC_SIGNER_POLICY:")),
            "this template set requires exactly one generated signer-enforcing policy: {errs:?}"
        );

        let mut duplicate_generated = subscription_spec();
        let generated = duplicate_generated.rules[0].policies[1].clone();
        duplicate_generated.rules[0].policies.push(generated);
        let errs = duplicate_generated.validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.to_string().starts_with("E_SPEC_SIGNER_POLICY:")),
            "one rule cannot be represented by multiple generated policy contracts: {errs:?}"
        );
    }

    #[test]
    fn state_invariants_reject_zero_or_duplicate_call_caps() {
        let mut zero = subscription_spec();
        zero.rules[0].state = vec![StateSpec::CallCountPerInstallation { max_calls: 0 }];
        let errs = zero.validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.to_string().starts_with("E_SPEC_STATE:")),
            "a zero-call grant can never replay its original invocation: {errs:?}"
        );

        let mut duplicate = subscription_spec();
        duplicate.rules[0]
            .state
            .push(StateSpec::CallCountPerInstallation { max_calls: 20 });
        let errs = duplicate.validate().unwrap_err();
        assert!(
            errs.iter().any(|e| {
                let message = e.to_string();
                // The counter is per installation — `uninstall` removes it and a later
                // `install` restarts it — and the deliberately renamed public variant
                // says so; the error text must not resurrect the old "lifetime" claim.
                message.starts_with("E_SPEC_STATE:") && message.contains("per-installation")
            }),
            "duplicate state declarations currently emit duplicate constants and must fail, \
             stating the per-installation semantics: {errs:?}"
        );
    }

    #[test]
    fn spec_collections_have_explicit_resource_limits() {
        let base = subscription_spec();

        let mut too_many_rules = base.clone();
        let rule = too_many_rules.rules[0].clone();
        too_many_rules.rules = vec![rule; MAX_RULES + 1];
        let errs = too_many_rules.validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|error| error.to_string().starts_with("E_SPEC_LIMITS:")),
            "rule count must be bounded before hashing/codegen: {errs:?}"
        );

        let mut too_many_calls = base.clone();
        let call = too_many_calls.rules[0].allowed_calls[0].clone();
        too_many_calls.rules[0].allowed_calls = vec![call; MAX_CALLS_PER_RULE + 1];
        let errs = too_many_calls.validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|error| error.to_string().starts_with("E_SPEC_LIMITS:")),
            "per-rule call count must be bounded: {errs:?}"
        );

        let mut too_many_args = base;
        let arg = too_many_args.rules[0].allowed_calls[0].args[0].clone();
        too_many_args.rules[0].allowed_calls[0].args = vec![arg; MAX_ARGS_PER_CALL + 1];
        let errs = too_many_args.validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|error| error.to_string().starts_with("E_SPEC_LIMITS:")),
            "per-call argument count must be bounded: {errs:?}"
        );
    }

    #[test]
    fn missing_evidence_and_justification_fail() {
        let mut s = subscription_spec();
        s.evidence.recordings.clear();
        let errs = s.validate().unwrap_err();
        assert!(errs.contains(&SpecError::NoEvidence));

        let mut s = subscription_spec();
        s.rules[0].allowed_calls[0].justified_by.clear();
        let errs = s.validate().unwrap_err();
        assert!(errs
            .iter()
            .any(|e| matches!(e, SpecError::Unjustified(0, _))));
    }

    #[test]
    fn all_address_and_symbol_surfaces_validate_before_codegen() {
        let mut bad_account = subscription_spec();
        bad_account.smart_account.address = fixtures::DELEGATE.to_string();
        assert!(bad_account
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| matches!(error, SpecError::Address { .. })));

        let mut bad_target = subscription_spec();
        bad_target.rules[0].context.contract = "CNOT-A-STRKEY".to_string();
        assert!(bad_target
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| matches!(error, SpecError::Address { .. })));

        let mut bad_signer = subscription_spec();
        bad_signer.rules[0].authorization.signers[0] = SignerSpec::Delegated {
            address: "GNOT-A-STRKEY".to_string(),
        };
        assert!(bad_signer
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| matches!(error, SpecError::Address { .. })));

        let mut bad_arg = subscription_spec();
        bad_arg.rules[0].allowed_calls[0].args[1].constraint = Constraint::EqAddress {
            value: AddressRef::address("MALFORMED"),
        };
        assert!(bad_arg
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| matches!(error, SpecError::Address { .. })));

        for bad in ["", "has-hyphen", "line\nbreak", &"a".repeat(33)] {
            let mut spec = subscription_spec();
            spec.rules[0].allowed_calls[0].fn_name = bad.to_string();
            assert!(spec
                .validate()
                .unwrap_err()
                .iter()
                .any(|error| matches!(error, SpecError::Symbol { .. })));
        }
    }

    #[test]
    fn an_unbounded_generated_kind_is_refused_by_the_bound_not_echoed() {
        // The value-pinning check must not become a way around the text bounds: an
        // oversized or control-character `kind` has to be refused as text, and its bytes
        // must never reach the mismatch error that clones the value into a message.
        for (name, bad) in [
            ("oversized", "g".repeat(MAX_SHORT_METADATA_BYTES + 1)),
            (
                "control characters",
                "gen:scope+count\n#![cfg(any())]".to_string(),
            ),
            ("empty", String::new()),
        ] {
            let mut spec = subscription_spec();
            let PolicyRef::Generated { kind, .. } = &mut spec.rules[0].policies[1] else {
                panic!("fixture must carry its generated policy");
            };
            *kind = bad;
            let errors = spec.validate().unwrap_err();
            assert!(
                errors
                    .iter()
                    .any(|error| matches!(error, SpecError::Text { field, .. }
                        if field.ends_with("policies.generated.kind"))),
                "{name}: the text bound must refuse it: {errors:?}"
            );
            assert!(
                !errors
                    .iter()
                    .any(|error| matches!(error, SpecError::GeneratedKind { .. })),
                "{name}: an unbounded value must not be cloned into the mismatch error: \
                 {errors:?}"
            );
            assert!(
                errors
                    .iter()
                    .all(|error| error.to_string().len() <= 2 * MAX_SHORT_METADATA_BYTES),
                "{name}: every reported message must stay bounded"
            );
        }
    }

    #[test]
    fn the_generated_policy_claims_the_kind_codegen_builds() {
        // Codegen renders exactly one template pathway in Phase 1 and never reads the
        // claimed kind; the validator counts the Generated entry as the rule's
        // signer-enforcing policy. A spec claiming any other kind would receive
        // scope+count code minted under a false label.
        for wrong in ["not-a-signer-policy", "gen:scope", "GEN:SCOPE+COUNT"] {
            let mut spec = subscription_spec();
            let PolicyRef::Generated { kind, .. } = &mut spec.rules[0].policies[1] else {
                panic!("fixture must carry its generated policy");
            };
            *kind = wrong.to_string();
            assert!(
                spec.validate()
                    .unwrap_err()
                    .iter()
                    .any(|error| matches!(error, SpecError::GeneratedKind { rule: 0, .. })),
                "kind {wrong:?} does not denote the built-in signer template"
            );
        }
    }

    #[test]
    fn template_family_and_metadata_are_bounded_source_safe_text() {
        for bad in [
            "scope@2\n#![cfg(any())]".to_string(),
            "scope with spaces".to_string(),
            "a".repeat(65),
        ] {
            let mut spec = subscription_spec();
            let PolicyRef::Generated {
                template_family, ..
            } = &mut spec.rules[0].policies[1]
            else {
                panic!("fixture generated policy");
            };
            *template_family = bad;
            assert!(spec
                .validate()
                .unwrap_err()
                .iter()
                .any(|error| matches!(error, SpecError::TemplateFamily { .. })));
        }

        let mut spec = subscription_spec();
        spec.smart_account.registry_resolution = "x".repeat(MAX_SHORT_METADATA_BYTES + 1);
        assert!(spec
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| matches!(error, SpecError::Text { .. })));
    }

    #[test]
    fn eq_scval_requires_canonical_bounded_complete_xdr() {
        let canonical = ScVal::U64(42).to_xdr_base64(Limits::none()).unwrap();
        let mut valid = subscription_spec();
        valid.rules[0].policies.remove(0);
        valid.rules[0].allowed_calls[0].args[2].constraint = Constraint::EqScval {
            xdr_base64: canonical.clone(),
        };
        assert!(valid.validate().is_ok());

        for bad in [
            "not base64".to_string(),
            // Valid base64, but only a truncated XDR discriminant.
            "AAAA".to_string(),
            format!("{canonical}\n"),
            "A".repeat(MAX_SCVAL_XDR_BYTES.div_ceil(3) * 4 + 1),
        ] {
            let mut spec = subscription_spec();
            spec.rules[0].policies.remove(0);
            spec.rules[0].allowed_calls[0].args[2].constraint =
                Constraint::EqScval { xdr_base64: bad };
            assert!(spec
                .validate()
                .unwrap_err()
                .iter()
                .any(|error| matches!(error, SpecError::Scval { .. })));
        }
    }

    /// A rule carrying `calls` distinct grants of one ~63 KiB exact ScVal each — individually
    /// below every per-item limit, so only aggregate budgets can refuse a stack of them.
    fn scval_heavy_rule(calls: usize) -> RuleSpec {
        let value = ScVal::Bytes(ScBytes(vec![7_u8; 63 * 1024].try_into().unwrap()));
        let xdr_base64 = value
            .to_xdr_base64(Limits {
                depth: 64,
                len: MAX_SCVAL_XDR_BYTES,
            })
            .unwrap();
        let mut rule = subscription_spec().rules[0].clone();
        rule.policies.remove(0); // the spending limit constrains transfer shapes only
        rule.allowed_calls = (0..calls)
            .map(|call| AllowedCall {
                fn_name: format!("fn_{call}"),
                args: vec![ArgConstraint {
                    index: 0,
                    constraint: Constraint::EqScval {
                        xdr_base64: xdr_base64.clone(),
                    },
                    provenance: Provenance::ObservedExact,
                }],
                justified_by: vec![format!("recordings[0]/auth[{call}]")],
            })
            .collect();
        rule
    }

    #[test]
    fn the_global_preimage_budget_is_a_named_limit_not_a_hashing_accident() {
        // Every rule is below every per-item limit; composition is what the global budget
        // bounds. Twelve such rules encode within the canonical ceiling and must hash.
        let mut fits = subscription_spec();
        fits.rules = vec![scval_heavy_rule(4); 12];
        assert!(
            fits.validate().is_ok(),
            "a spec inside the global budget must validate and hash"
        );

        // Thirteen exceed it — the tightest whole-rule step over the ceiling, so a budget
        // drift in either direction moves one of these two assertions. The refusal must
        // name the budget (E_SPEC_LIMITS), not surface as a canonicalization accident
        // (E_SPEC_CANONICAL).
        let mut exceeds = subscription_spec();
        exceeds.rules = vec![scval_heavy_rule(4); 13];
        let errors = exceeds.validate().unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.to_string().starts_with("E_SPEC_LIMITS:")),
            "exceeding the global budget must be a named limit: {errors:?}"
        );
        assert!(
            !errors
                .iter()
                .any(|error| matches!(error, SpecError::Canonicalization(_))),
            "the budget refusal must not present as a canonicalization failure: {errors:?}"
        );
    }

    #[test]
    fn duplicate_grants_and_evidence_are_rejected() {
        let mut duplicate_call = subscription_spec();
        let mut same_grant = duplicate_call.rules[0].allowed_calls[0].clone();
        same_grant.justified_by = vec!["recordings[0]/auth[1]".to_string()];
        duplicate_call.rules[0].allowed_calls.push(same_grant);
        assert!(duplicate_call
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| matches!(error, SpecError::DuplicateCall { .. })));

        let mut duplicate_evidence = subscription_spec();
        duplicate_evidence
            .evidence
            .recordings
            .push(duplicate_evidence.evidence.recordings[0].clone());
        assert!(duplicate_evidence
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| matches!(error, SpecError::DuplicateEvidence { .. })));
    }

    #[test]
    fn evidence_references_are_structural_and_in_range() {
        for bad in [
            "recordings[1]/auth[0]",
            "recordings[0]/auth[x]",
            "recordings[0]/movement[0]",
            "../recordings[0]/auth[0]",
            "recordings[0]/auth[0]/sub[x]",
        ] {
            let mut spec = subscription_spec();
            spec.rules[0].allowed_calls[0].justified_by = vec![bad.to_string()];
            assert!(spec
                .validate()
                .unwrap_err()
                .iter()
                .any(|error| matches!(error, SpecError::EvidenceReference { .. })));
        }

        let mut nested = subscription_spec();
        nested.rules[0].allowed_calls[0].justified_by =
            vec!["recordings[0]/auth[0]/sub[2]/sub[0]".to_string()];
        assert!(nested.validate().is_ok());
    }

    #[test]
    fn evidence_reference_indexes_admit_no_aliases() {
        // Every index has exactly one canonical spelling. Leading zeros and signs would
        // let one recorded invocation be referenced under several distinct hashed strings.
        for alias in [
            "recordings[00]/auth[0]",
            "recordings[+0]/auth[0]",
            "recordings[0]/auth[01]",
            "recordings[0]/auth[+1]",
            "recordings[0]/auth[0]/sub[02]",
            "recordings[0]/auth[0]/sub[+2]",
        ] {
            let mut spec = subscription_spec();
            spec.rules[0].allowed_calls[0].justified_by = vec![alias.to_string()];
            assert!(
                spec.validate()
                    .unwrap_err()
                    .iter()
                    .any(|error| matches!(error, SpecError::EvidenceReference { .. })),
                "alias {alias:?} must be rejected"
            );
        }
    }

    #[test]
    fn duplicate_justifications_within_a_call_are_rejected() {
        let mut spec = subscription_spec();
        spec.rules[0].allowed_calls[0].justified_by = vec![
            "recordings[0]/auth[0]/root".to_string(),
            "recordings[0]/auth[0]/root".to_string(),
        ];
        assert!(spec
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| matches!(error, SpecError::DuplicateJustification { .. })));
    }

    #[test]
    fn evidence_recordings_must_be_sorted_by_hash() {
        let a = ozpb_domain::sha256(b"recording-a");
        let b = ozpb_domain::sha256(b"recording-b");
        let (low, high) = if a < b { (a, b) } else { (b, a) };
        let trust = ozpb_domain::TrustLevel::self_supplied();

        let mut sorted = subscription_spec();
        sorted.evidence.recordings = vec![
            RecordingRef { hash: low, trust },
            RecordingRef { hash: high, trust },
        ];
        assert!(sorted.validate().is_ok());

        // `justified_by` references recordings by index, so a permutation is a different
        // document; the schema promises one canonical ordering and must enforce it.
        let mut reversed = subscription_spec();
        reversed.evidence.recordings = vec![
            RecordingRef { hash: high, trust },
            RecordingRef { hash: low, trust },
        ];
        assert!(reversed
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| matches!(error, SpecError::EvidenceOrder { index: 1 })));
    }

    #[test]
    fn expiry_must_follow_the_ledger_bound_evidence() {
        for ledger in [4_099_999, 4_100_000] {
            let mut spec = subscription_spec();
            spec.rules[0].valid_until.as_mut().unwrap().ledger = LedgerSeq(ledger);
            assert!(spec
                .validate()
                .unwrap_err()
                .iter()
                .any(|error| matches!(error, SpecError::ExpiryNotAfterEvidence { .. })));
        }
        let mut spec = subscription_spec();
        spec.rules[0].valid_until.as_mut().unwrap().ledger = LedgerSeq(4_100_001);
        assert!(spec.validate().is_ok());
    }

    #[test]
    fn phase1_rejects_external_signers_until_code_hash_binding_exists() {
        let mut spec = subscription_spec();
        spec.rules[0].authorization.signers = vec![SignerSpec::External {
            verifier: fixtures::TOKEN.to_string(),
            verifier_code_hash: ozpb_domain::sha256(b"claimed verifier code"),
            key_hex: hex::encode([7u8; 32]),
        }];
        let errors = spec.validate().unwrap_err();
        assert!(errors.contains(&SpecError::ExternalSignerUnsupported { rule: 0, signer: 0 }));
    }

    #[test]
    fn signer_set_hash_is_order_independent_and_value_sensitive() {
        let a = SignerSpec::Delegated {
            address: fixtures::DELEGATE.to_string(),
        };
        // A live account can store Signer::External even though Phase 1 refuses external
        // signers in specs — the helper hashes stored sets, so the case stays covered here.
        let b = SignerSpec::External {
            verifier: fixtures::TOKEN.to_string(),
            verifier_code_hash: ozpb_domain::sha256(b"v"),
            key_hex: "aabb".to_string(),
        };
        let h1 = signer_set_hash(&[a.clone(), b.clone()]);
        let h2 = signer_set_hash(&[b.clone(), a.clone()]);
        assert_eq!(h1, h2, "sorted canonical encoding: order must not matter");
        let h3 = signer_set_hash(&[a]);
        assert_ne!(h1, h3, "different sets must hash differently");
    }

    #[test]
    fn self_marker_serializes_as_literal_self() {
        let r = AddressRef::self_account();
        assert_eq!(serde_json::to_string(&r).unwrap(), "\"SELF\"");
        let back: AddressRef = serde_json::from_str("\"SELF\"").unwrap();
        assert_eq!(back, AddressRef::self_account());
        let addr: AddressRef = serde_json::from_str("\"GABC\"").unwrap();
        assert_eq!(addr, AddressRef::address("GABC"));
    }

    /// A distinct, checksummed account strkey per seed byte.
    fn account_strkey(seed: u8) -> String {
        stellar_strkey::ed25519::PublicKey([seed; 32])
            .to_string()
            .as_str()
            .to_string()
    }

    /// `n` distinct recording references, in the canonical ascending order validation demands.
    fn sorted_recordings(n: usize) -> Vec<RecordingRef> {
        let mut hashes: Vec<Hash32> = (0..n)
            .map(|i| ozpb_domain::sha256(format!("recording-{i}").as_bytes()))
            .collect();
        hashes.sort();
        hashes
            .into_iter()
            .map(|hash| RecordingRef {
                hash,
                trust: ozpb_domain::TrustLevel::self_supplied(),
            })
            .collect()
    }

    /// A structurally valid evidence reference of exactly `len` bytes: `/sub[0]` segments,
    /// the last one widened by trailing zeros to absorb the remainder.
    fn evidence_reference_of_len(len: usize) -> String {
        let base = "recordings[0]/auth[0]";
        let segments = (len - base.len()) / 7;
        let extra = (len - base.len()) % 7;
        let mut reference = base.to_string();
        for _ in 1..segments {
            reference.push_str("/sub[0]");
        }
        reference.push_str(&format!("/sub[1{}]", "0".repeat(extra)));
        assert_eq!(reference.len(), len);
        reference
    }

    /// Base64 of an `ScVal::Bytes` whose XDR is exactly `xdr_len` bytes (a multiple of 4):
    /// 4 bytes of discriminant, 4 of length, then the payload.
    fn bytes_scval_base64(xdr_len: usize) -> String {
        let value = ScVal::Bytes(ScBytes(vec![7_u8; xdr_len - 8].try_into().unwrap()));
        let encoded = value.to_xdr(Limits::none()).unwrap();
        assert_eq!(encoded.len(), xdr_len);
        value.to_xdr_base64(Limits::none()).unwrap()
    }

    fn limit_errors(errors: &[SpecError]) -> usize {
        errors
            .iter()
            .filter(|error| matches!(error, SpecError::Limits(..) | SpecError::GlobalLimits(_)))
            .count()
    }

    #[test]
    fn stored_signer_encoding_is_the_accounts_signer_enum() {
        // `__check_auth` compares `Signer::Delegated(Address)` / `Signer::External(Address,
        // Bytes)`; the strict-set hash is over exactly that shape, variant name first.
        let delegated = SignerSpec::Delegated {
            address: fixtures::DELEGATE.to_string(),
        };
        assert_eq!(
            delegated.to_stored_scval().unwrap(),
            ScVal::Vec(Some(
                vec![
                    ScVal::Symbol("Delegated".try_into().unwrap()),
                    ScVal::String(ScString(fixtures::DELEGATE.try_into().unwrap())),
                ]
                .try_into()
                .unwrap()
            ))
        );

        let external = SignerSpec::External {
            verifier: fixtures::TOKEN.to_string(),
            verifier_code_hash: ozpb_domain::sha256(b"v"),
            key_hex: "aabb".to_string(),
        };
        assert_eq!(
            external.to_stored_scval().unwrap(),
            ScVal::Vec(Some(
                vec![
                    ScVal::Symbol("External".try_into().unwrap()),
                    ScVal::String(ScString(fixtures::TOKEN.try_into().unwrap())),
                    ScVal::Bytes(ScBytes(vec![0xaa, 0xbb].try_into().unwrap())),
                ]
                .try_into()
                .unwrap()
            ))
        );
    }

    #[test]
    fn signer_set_hash_distinguishes_single_signer_sets() {
        let one = SignerSpec::Delegated {
            address: account_strkey(1),
        };
        let two = SignerSpec::Delegated {
            address: account_strkey(2),
        };
        assert_ne!(
            signer_set_hash(&[one]).unwrap(),
            signer_set_hash(&[two]).unwrap(),
            "a strict-set check must not accept a different signer of the same set size"
        );
    }

    #[test]
    fn distinct_signers_are_not_duplicates() {
        // The duplicate-identity check must not collapse distinct signers: a 2-of-2 over two
        // different delegates is the ordinary multi-signer grant.
        let mut spec = subscription_spec();
        spec.rules[0].authorization.kind = PredicateKind::Threshold { n: 2 };
        spec.rules[0].authorization.signers = vec![
            SignerSpec::Delegated {
                address: account_strkey(1),
            },
            SignerSpec::Delegated {
                address: account_strkey(2),
            },
        ];
        let validated = spec.validate();
        assert!(validated.is_ok(), "{:?}", validated.err());
    }

    #[test]
    fn threshold_may_equal_the_signer_count() {
        let mut spec = subscription_spec();
        spec.rules[0].authorization.kind = PredicateKind::Threshold { n: 1 };
        let validated = spec.validate();
        assert!(
            validated.is_ok(),
            "1-of-1 is a valid threshold: {:?}",
            validated.err()
        );
    }

    #[test]
    fn every_collection_limit_admits_exactly_its_maximum() {
        // Each `> MAX` bound is inclusive of MAX: a spec at the cap is valid, so the published
        // limits are the ones the validator enforces.
        let mut rules = subscription_spec();
        rules.rules = vec![rules.rules[0].clone(); MAX_RULES];
        let validated = rules.validate();
        assert!(
            validated.is_ok(),
            "{MAX_RULES} rules: {:?}",
            validated.err()
        );

        let mut recordings = subscription_spec();
        recordings.evidence.recordings = sorted_recordings(MAX_EVIDENCE_RECORDINGS);
        let validated = recordings.validate();
        assert!(
            validated.is_ok(),
            "{MAX_EVIDENCE_RECORDINGS} recordings: {:?}",
            validated.err()
        );

        let mut calls = subscription_spec();
        calls.rules[0].policies.remove(0); // the spending limit covers transfer tuples only
        calls.rules[0].allowed_calls = (0..MAX_CALLS_PER_RULE)
            .map(|call| AllowedCall {
                fn_name: format!("fn_{call}"),
                args: Vec::new(),
                justified_by: vec![format!("recordings[0]/auth[{call}]")],
            })
            .collect();
        let validated = calls.validate();
        assert!(
            validated.is_ok(),
            "{MAX_CALLS_PER_RULE} calls: {:?}",
            validated.err()
        );

        let mut policies = subscription_spec();
        let reviewed = policies.rules[0].policies[0].clone();
        while policies.rules[0].policies.len() < MAX_POLICIES_PER_RULE {
            policies.rules[0].policies.push(reviewed.clone());
        }
        let validated = policies.validate();
        assert!(
            validated.is_ok(),
            "{MAX_POLICIES_PER_RULE} policies: {:?}",
            validated.err()
        );

        let mut signers = subscription_spec();
        signers.rules[0].authorization.signers = (1..=MAX_SIGNERS_PER_RULE as u8)
            .map(|seed| SignerSpec::Delegated {
                address: account_strkey(seed),
            })
            .collect();
        let validated = signers.validate();
        assert!(
            validated.is_ok(),
            "{MAX_SIGNERS_PER_RULE} signers: {:?}",
            validated.err()
        );

        let mut args = subscription_spec();
        args.rules[0].policies.remove(0);
        args.rules[0].allowed_calls[0].args = (0..MAX_ARGS_PER_CALL as u32)
            .map(|index| ArgConstraint {
                index,
                constraint: Constraint::EqI128 {
                    value: index.to_string(),
                },
                provenance: Provenance::ObservedExact,
            })
            .collect();
        let validated = args.validate();
        assert!(
            validated.is_ok(),
            "{MAX_ARGS_PER_CALL} args: {:?}",
            validated.err()
        );

        let mut justifications = subscription_spec();
        justifications.rules[0].allowed_calls[0].justified_by = (0..MAX_JUSTIFICATIONS_PER_CALL)
            .map(|auth| format!("recordings[0]/auth[{auth}]"))
            .collect();
        let validated = justifications.validate();
        assert!(
            validated.is_ok(),
            "{MAX_JUSTIFICATIONS_PER_CALL} justifications: {:?}",
            validated.err()
        );
    }

    #[test]
    fn one_past_the_evidence_and_justification_caps_is_a_named_limit() {
        let mut recordings = subscription_spec();
        recordings.evidence.recordings = sorted_recordings(MAX_EVIDENCE_RECORDINGS + 1);
        let errors = recordings.validate().unwrap_err();
        assert_eq!(limit_errors(&errors), 1, "{errors:?}");

        let mut justifications = subscription_spec();
        justifications.rules[0].allowed_calls[0].justified_by = (0..=MAX_JUSTIFICATIONS_PER_CALL)
            .map(|auth| format!("recordings[0]/auth[{auth}]"))
            .collect();
        let errors = justifications.validate().unwrap_err();
        assert_eq!(limit_errors(&errors), 1, "{errors:?}");
    }

    #[test]
    fn evidence_reference_length_bound_is_inclusive() {
        let mut at_cap = subscription_spec();
        at_cap.rules[0].allowed_calls[0].justified_by =
            vec![evidence_reference_of_len(MAX_SHORT_METADATA_BYTES)];
        let validated = at_cap.validate();
        assert!(validated.is_ok(), "{:?}", validated.err());

        // One byte longer is still structurally valid, so only the length bound refuses it.
        let mut over = subscription_spec();
        over.rules[0].allowed_calls[0].justified_by =
            vec![evidence_reference_of_len(MAX_SHORT_METADATA_BYTES + 1)];
        assert!(over
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| matches!(error, SpecError::EvidenceReference { .. })));
    }

    #[test]
    fn short_metadata_admits_exactly_its_maximum() {
        let mut spec = subscription_spec();
        spec.smart_account.registry_resolution = "x".repeat(MAX_SHORT_METADATA_BYTES);
        let validated = spec.validate();
        assert!(validated.is_ok(), "{:?}", validated.err());
    }

    #[test]
    fn exact_scval_size_limits_are_inclusive() {
        // One value at exactly MAX_SCVAL_XDR_BYTES: its base64 is at the text bound too.
        let at_value_cap = bytes_scval_base64(MAX_SCVAL_XDR_BYTES);
        assert_eq!(at_value_cap.len(), MAX_SCVAL_XDR_BYTES.div_ceil(3) * 4);
        let mut one = subscription_spec();
        one.rules[0].allowed_calls[0].args.push(ArgConstraint {
            index: 3,
            constraint: Constraint::EqScval {
                xdr_base64: at_value_cap.clone(),
            },
            provenance: Provenance::ObservedExact,
        });
        let validated = one.validate();
        assert!(validated.is_ok(), "{:?}", validated.err());

        // Four of them total exactly MAX_RULE_SCVAL_XDR_BYTES for the rule.
        assert_eq!(4 * MAX_SCVAL_XDR_BYTES, MAX_RULE_SCVAL_XDR_BYTES);
        let mut four = subscription_spec();
        for index in 3..7 {
            four.rules[0].allowed_calls[0].args.push(ArgConstraint {
                index,
                constraint: Constraint::EqScval {
                    xdr_base64: at_value_cap.clone(),
                },
                provenance: Provenance::ObservedExact,
            });
        }
        let validated = four.validate();
        assert!(validated.is_ok(), "{:?}", validated.err());
    }

    #[test]
    fn duplicate_evidence_is_reported_as_a_duplicate_not_as_misordered() {
        let mut spec = subscription_spec();
        spec.evidence
            .recordings
            .push(spec.evidence.recordings[0].clone());
        assert_eq!(
            spec.validate().unwrap_err(),
            vec![SpecError::DuplicateEvidence {
                first: 0,
                duplicate: 1
            }]
        );
    }

    fn with_spending_limit(limit: &str, period_ledgers: u32) -> PolicySpec {
        let mut spec = subscription_spec();
        let PolicyRef::Reviewed { params, .. } = &mut spec.rules[0].policies[0] else {
            panic!("fixture must carry its reviewed spending limit")
        };
        *params = ReviewedParams::SpendingLimit {
            limit: limit.to_string(),
            period_ledgers,
        };
        spec
    }

    fn reports_spending_limit_shape(spec: PolicySpec) -> bool {
        spec.validate().unwrap_err().iter().any(|error| {
            matches!(error, SpecError::ReviewedPolicy { reason, .. }
                if reason.contains("canonical positive i128"))
        })
    }

    #[test]
    fn spending_limit_must_be_positive_canonical_and_periodic() {
        // Each defect on its own, the other parameter well-formed, so neither masks the other.
        for limit in ["0", "-1", "0500000000"] {
            assert!(
                reports_spending_limit_shape(with_spending_limit(limit, 120_960)),
                "limit {limit:?} is not a canonical positive i128"
            );
        }
        assert!(
            reports_spending_limit_shape(with_spending_limit("500000000", 0)),
            "a zero-ledger period never resets"
        );
    }

    #[test]
    fn spending_limit_accepts_a_lower_bound_reaching_the_limit() {
        let with_min = |min: &str| {
            let mut spec = subscription_spec();
            spec.rules[0].allowed_calls[0].args[2].constraint = Constraint::GeI128 {
                min: min.to_string(),
            };
            spec.rules[0].allowed_calls[0].args[2].provenance = Provenance::UserWidened {
                intent: "at least the subscription fee".to_string(),
                blast_radius: ozpb_domain::BlastRadius::Medium,
            };
            spec
        };
        // The fixture's limit is 500000000: min == limit admits exactly the limit.
        let validated = with_min("500000000").validate();
        assert!(validated.is_ok(), "{:?}", validated.err());
        assert!(with_min("500000001").validate().unwrap_err().iter().any(
            |error| matches!(error, SpecError::ReviewedPolicy { reason, .. }
                if reason.contains("no common nonnegative amount"))
        ));
    }

    #[test]
    fn external_key_material_must_be_nonempty_and_bounded() {
        let external = |key_hex: String| {
            let mut spec = subscription_spec();
            spec.rules[0].authorization.signers = vec![SignerSpec::External {
                verifier: fixtures::TOKEN.to_string(),
                verifier_code_hash: ozpb_domain::sha256(b"claimed verifier code"),
                key_hex,
            }];
            spec.validate().unwrap_err()
        };
        // A well-formed key draws only the Phase 1 refusal, not a key error.
        for good in [
            hex::encode([7u8; 1]),
            hex::encode([7u8; MAX_EXTERNAL_KEY_BYTES]),
        ] {
            assert_eq!(
                external(good),
                vec![SpecError::ExternalSignerUnsupported { rule: 0, signer: 0 }]
            );
        }
        for bad in [
            String::new(),
            hex::encode([7u8; MAX_EXTERNAL_KEY_BYTES + 1]),
        ] {
            assert!(
                external(bad.clone()).contains(&SpecError::ExternalKey { rule: 0, signer: 0 }),
                "{} key bytes must be refused",
                bad.len() / 2
            );
        }
    }
}
