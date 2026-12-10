//! Deterministic code generation (architecture §4.4): `ValidatedSpec` → an immutable,
//! per-grant specialized Stellar smart-contract policy crate.
//!
//! Templates, not free-form generation: every emitted statement comes from the fixed
//! snippet set in this file; recorded values are embedded as validated literals, never
//! interpolated into identifiers. The wasm-relevant identity is the **normalized codegen
//! input** — constraint tuples, predicate, signers, lifetime, state — so the same grant
//! shape yields byte-identical source for any account (`SELF` resolves at runtime) and
//! any evidence trail. No setters, no upgrade entry point: reconfiguration is
//! remove-and-reinstall.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use ozpb_domain::{domains, policy_errors, Hash32};
use ozpb_policy_spec::{
    Constraint, PolicyRef, PredicateKind, RuleSpec, SignerSpec, StateSpec, ValidatedSpec,
};
use serde::Serialize;
use std::collections::BTreeMap;

mod render;
use render::{I128Literal, RenderConstraint, RenderRule, RenderSigner};

/// Version pins embedded in the generated crate. These must match the audited
/// `stellar-accounts` release (recorded in the BuildManifest by the caller).
#[derive(Clone, Debug)]
pub struct Pins {
    pub soroban_sdk: String,
    pub stellar_accounts: String,
    /// rustc channel the generated crate pins for itself.
    ///
    /// A wasm hash is compiler-dependent — the same source under a different rustc produces a
    /// different artifact, which is why `verify-pinned-upstream.sh` has to force a channel to
    /// reproduce upstream's hashes at all. A generated crate that pins nothing therefore has a
    /// `BuildManifest.wasm_hash` nobody else can reproduce: the manifest records which compiler
    /// was used, but a second party building the crate silently gets whatever rustc is default.
    pub rust_channel: String,
}

impl Default for Pins {
    fn default() -> Self {
        Pins {
            soroban_sdk: "28.0.0".to_string(),
            stellar_accounts: "0.8.0".to_string(),
            // Kept equal to this repository's own rust-toolchain.toml by
            // `the_pinned_channel_matches_the_repository_toolchain`.
            rust_channel: "1.91.1".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct GeneratedCrate {
    pub crate_name: String,
    /// Relative path → file contents ("Cargo.toml", "src/lib.rs", "src/contract.rs", …).
    pub files: BTreeMap<String, String>,
    /// Pre-build identity: hash of the normalized codegen input (§4.10). The exact wasm
    /// hash exists only post-build, in the BuildManifest — never here.
    pub normalized_input_hash: Hash32,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodegenError {
    #[error("E_CODEGEN_RULE_INDEX: spec has no rule {0}")]
    RuleIndex(usize),
    #[error("E_CODEGEN_NO_GENERATED_REF: rule {0} composes no generated policy")]
    NoGeneratedRef(usize),
    #[error("E_CODEGEN_ADDRESS: '{0}' is not a valid strkey")]
    Address(String),
    #[error("E_CODEGEN_SYMBOL: '{0}' is not a valid Soroban symbol (<=32 [a-zA-Z0-9_])")]
    Symbol(String),
    #[error("E_CODEGEN_SCVAL: constraint carries invalid base64 XDR")]
    Scval,
    #[error("E_CODEGEN_I128: '{0}' is not a canonical decimal i128")]
    I128(String),
    #[error("E_CODEGEN_TEMPLATE_FAMILY: '{0}' is not a valid template-family identifier")]
    TemplateFamily(String),
    #[error("E_CODEGEN_TEMPLATE_FAMILY: this generator emits only {emitted}, not {0}", emitted = EMITTED_FAMILY)]
    UnemittedTemplateFamily(String),
    #[error("E_CODEGEN_KEY: external signer key is not valid hex")]
    KeyHex,
    #[error("E_CODEGEN_RESOURCE_LIMIT: generated crate is {actual} bytes; maximum is {maximum}")]
    ResourceLimit { actual: usize, maximum: usize },
    #[error("internal: {0}")]
    Internal(String),
}

// ---------------------------------------------------------------------------------------
// Normalized codegen input — the only spec content that may influence emitted bytes.
// ---------------------------------------------------------------------------------------

#[derive(Serialize)]
struct NormalizedInput<'a> {
    codegen_version: u32,
    template_family: &'a str,
    target: &'a str,
    valid_until: Option<u32>,
    predicate: &'a PredicateKind,
    strict_signer_set: bool,
    /// The rule's signers, sorted. Carried as the specification's own values rather than a
    /// stringified encoding: the canonical encoder handles them, and a string would be a second
    /// representation of the same thing to keep in step.
    signers: Vec<&'a SignerSpec>,
    calls: Vec<NormCall<'a>>,
    state: &'a [StateSpec],
}

#[derive(Serialize)]
struct NormCall<'a> {
    fn_name: &'a str,
    args: Vec<(u32, &'a Constraint)>,
}

const CODEGEN_VERSION: u32 = 1;

/// The one template family this generator emits. Its refusal codes are
/// `ozpb_domain::policy_errors`, 3900–3910; `policy-templates/scope@1`, which numbered the same
/// refusals 1–11, is no longer emitted, and a spec naming it is refused ([`generate`]).
pub const EMITTED_FAMILY: &str = "policy-templates/scope@2";

/// The target triple every generated crate declares in its `rust-toolchain.toml`, and the one the
/// pinned `stellar contract build` compiles it for. The BuildManifest records it as
/// `build_target`.
pub const BUILD_TARGET: &str = "wasm32v1-none";

/// Where this file's test module begins. Everything before it is the emitter; everything after it
/// is tests, which [`template_pack_hash`] leaves out so that a test edit is not a template change.
/// Written with escapes so that this literal is not itself a match.
const TEST_MODULE_MARKER: &str = "\n#[cfg(test)]\nmod tests {";

/// Hash of the template pack this generator emits from.
///
/// For a generator whose templates are code, the template pack is that code: this file up to its
/// test module, `render.rs`, and the committed lockfile [`emit_lockfile`] copies into every
/// generated crate — embedded at compile time, so the value describes the binary that runs rather
/// than whatever checkout sits beside it. It moves with any edit to those, a comment included,
/// which makes it an identifier of the emitter's source and not a claim about behaviour: the
/// template family is the behavioural version, and the generated source hash says exactly what
/// was emitted.
pub fn template_pack_hash() -> Result<Hash32, CodegenError> {
    template_pack_of(
        include_str!("lib.rs"),
        include_str!("render.rs"),
        include_str!("../../../contracts/golden-transfer-policy/Cargo.lock"),
    )
}

/// [`template_pack_hash`] over given file contents. Line endings are normalized to LF first, so a
/// checkout with `core.autocrlf` compiles in the same template pack — and still finds the test
/// module, which is located by an LF marker.
fn template_pack_of(lib: &str, render: &str, lockfile: &str) -> Result<Hash32, CodegenError> {
    let lf = |text: &str| text.replace("\r\n", "\n");
    let lib = lf(lib);
    let (emitter, _tests) = lib
        .split_once(TEST_MODULE_MARKER)
        .ok_or_else(|| CodegenError::Internal("codegen test module not found".to_string()))?;
    let files = BTreeMap::from([
        ("contracts/golden-transfer-policy/Cargo.lock", lf(lockfile)),
        ("crates/codegen/src/lib.rs", emitter.to_string()),
        ("crates/codegen/src/render.rs", lf(render)),
    ]);
    ozpb_domain::canonical_hash(domains::TEMPLATE_PACK, &files)
        .map_err(|e| CodegenError::Internal(e.to_string()))
}
/// Must remain equal to build-runner's input ceiling. Enforcing it at generation keeps a caller
/// from receiving an artifact that the very next Phase 1 stage necessarily refuses.
const MAX_GENERATED_CRATE_BYTES: usize = 2 * 1024 * 1024;

pub fn normalized_input_hash(
    rule: &RuleSpec,
    template_family: &str,
) -> Result<Hash32, CodegenError> {
    let mut signers: Vec<&SignerSpec> = rule.authorization.signers.iter().collect();
    signers.sort();
    let calls: Vec<NormCall> = rule
        .allowed_calls
        .iter()
        .map(|c| NormCall {
            fn_name: &c.fn_name,
            args: c.args.iter().map(|a| (a.index, &a.constraint)).collect(),
        })
        .collect();
    let norm = NormalizedInput {
        codegen_version: CODEGEN_VERSION,
        template_family,
        target: &rule.context.contract,
        valid_until: rule.valid_until.as_ref().map(|v| v.ledger.0),
        predicate: &rule.authorization.kind,
        strict_signer_set: rule.authorization.strict_signer_set,
        signers,
        calls,
        state: &rule.state,
    };
    ozpb_domain::canonical_hash(domains::CODEGEN_INPUT, &norm)
        .map_err(|e| CodegenError::Internal(e.to_string()))
}

// ---------------------------------------------------------------------------------------
// generate()
// ---------------------------------------------------------------------------------------

pub fn generate(
    spec: &ValidatedSpec,
    rule_index: usize,
    pins: &Pins,
) -> Result<GeneratedCrate, CodegenError> {
    let rule = spec
        .spec()
        .rules
        .get(rule_index)
        .ok_or(CodegenError::RuleIndex(rule_index))?;
    let template_family = rule
        .policies
        .iter()
        .find_map(|p| match p {
            PolicyRef::Generated {
                template_family, ..
            } => Some(template_family.as_str()),
            _ => None,
        })
        .ok_or(CodegenError::NoGeneratedRef(rule_index))?;
    // Built from these templates under another family's name, the artifact would carry that name
    // in its contract meta and BuildManifest, and every reader would decode its refusals with that
    // family's codes.
    if template_family != EMITTED_FAMILY {
        return Err(CodegenError::UnemittedTemplateFamily(
            template_family.to_string(),
        ));
    }

    // Convert every recorded value into a render-safe literal BEFORE emission. This is the
    // one validation boundary: `RenderRule` cannot exist unless every strkey, symbol, i128
    // and byte string passed its own constructor, and `emit_lib` sees nothing else — so an
    // untrusted value cannot reach a source fragment even by accident (§4.4).
    let render_rule = render::RenderRule::from_rule(rule, template_family)?;

    let hash = normalized_input_hash(rule, template_family)?;
    let crate_name = format!("generated-{}-r{}", spec.spec().name, rule_index);

    let mut files = BTreeMap::new();
    files.insert("Cargo.lock".to_string(), emit_lockfile(&crate_name, pins)?);
    files.insert("Cargo.toml".to_string(), emit_cargo_toml(&crate_name, pins));
    files.insert("rust-toolchain.toml".to_string(), emit_rust_toolchain(pins));
    files.insert("rustfmt.toml".to_string(), emit_rustfmt_toml());
    let meta = contract_meta(&render_rule, &hash)?;
    let (crate_root, contract) = emit_lib(&render_rule, &hash, &meta);
    files.insert("src/lib.rs".to_string(), crate_root);
    files.insert("src/contract.rs".to_string(), contract);

    let generated_bytes = files.values().try_fold(0usize, |total, body| {
        total
            .checked_add(body.len())
            .ok_or(CodegenError::ResourceLimit {
                actual: usize::MAX,
                maximum: MAX_GENERATED_CRATE_BYTES,
            })
    })?;
    if generated_bytes > MAX_GENERATED_CRATE_BYTES {
        return Err(CodegenError::ResourceLimit {
            actual: generated_bytes,
            maximum: MAX_GENERATED_CRATE_BYTES,
        });
    }

    Ok(GeneratedCrate {
        crate_name,
        files,
        normalized_input_hash: hash,
    })
}

/// The generator's name and codegen version, as the artifact states it in `ozpb_generator`.
///
/// A codegen version rather than the toolkit's crate version or git revision, deliberately. Every
/// value here is compiled into the Wasm, so it has to be a fixed point of the emitted source: a
/// revision cannot be (the committed golden crates would have to contain the hash of the commit
/// that contains them), and the crate version is `0.1.0` across releases, so stating it would be
/// a claim the binary cannot back. The toolkit's revision belongs to the BuildManifest.
fn generator_identity() -> String {
    format!("oz-policy-builder/codegen@{CODEGEN_VERSION}")
}

/// The `contractmeta!` block of the crate root: what the artifact states about its own origin in
/// its SEP-46 `contractmetav0` section, readable with `stellar contract info meta`.
///
/// Only values the normalized codegen input already determines, because these are compiled into
/// the Wasm: the spec hash, registry snapshot and account would make one grant shape a different
/// Wasm per spec, per registry update and per account (`normalized_hash_ignores_non_code_fields`),
/// which is the property that lets equal grants share one deployment. Those stay in the
/// BuildManifest, which binds this Wasm's hash to the spec it was built from.
fn contract_meta(rule: &RenderRule, hash: &Hash32) -> Result<String, CodegenError> {
    let mut out = String::from("\n");
    out.push_str(&render::wrap_comment(
        "// ",
        "Provenance, read with `stellar contract info meta`. The spec this was built from, its \
         registry snapshot and the toolkit revision are in the BuildManifest, not here: they \
         would make one grant shape a different Wasm per spec.",
    ));
    for (key, value) in [
        (render::MetaKey::Generator, generator_identity()),
        (
            render::MetaKey::TemplateFamily,
            rule.template_family.to_string(),
        ),
        (render::MetaKey::CodegenInput, hash.to_hex()),
    ] {
        out.push_str(&render::contract_meta_entry(
            key,
            &render::MetaValue::new(&value)?,
        ));
    }
    Ok(out)
}

fn emit_lockfile(crate_name: &str, pins: &Pins) -> Result<String, CodegenError> {
    const LOCKFILE: &str = include_str!("../../../contracts/golden-transfer-policy/Cargo.lock");
    if !LOCKFILE.contains(&format!(
        "name = \"soroban-sdk\"\nversion = \"{}\"",
        pins.soroban_sdk
    )) || !LOCKFILE.contains(&format!(
        "name = \"stellar-accounts\"\nversion = \"{}\"",
        pins.stellar_accounts
    )) {
        return Err(CodegenError::Internal(
            "committed generated-contract lockfile does not match dependency pins".to_string(),
        ));
    }
    Ok(LOCKFILE.replacen(
        "name = \"generated-sub-transfer-r0\"",
        &format!("name = \"{crate_name}\""),
        1,
    ))
}

// ---------------------------------------------------------------------------------------
// Emission (fixed snippet set; deterministic ordering everywhere)
// ---------------------------------------------------------------------------------------

/// Pin the compiler and the wasm target in the crate itself, so the artifact is reproducible
/// by whoever builds it rather than only by whoever generated it.
///
/// Declaring `targets` also means the build works in a directory that inherits no toolchain
/// configuration — a generated crate is normally unpacked outside any workspace — because rustup
/// installs what the file asks for instead of failing on a missing `wasm32v1-none`.
fn emit_rust_toolchain(pins: &Pins) -> String {
    format!(
        r#"# GENERATED POLICY CRATE — DO NOT EDIT BY HAND (see src/lib.rs header).
#
# The wasm hash recorded in build-manifest.json is specific to this channel: identical source
# under a different rustc compiles to a different artifact. Changing the channel here without
# rebuilding invalidates that hash.
[toolchain]
channel = "{channel}"
targets = ["{BUILD_TARGET}"]
"#,
        channel = pins.rust_channel
    )
}

/// A `<Event> { … }.publish(e);` statement inside a trait method.
///
/// Their form exactly: the struct is constructed at the emission site and published, with no
/// `emit_*` free function in between. `code-quality.md` asks for that wrapper in a library module
/// whose events are published from a *different* file than they are declared in; here declaration
/// and use are one file and one crate, and a wrapper would add a name without adding a seam.
///
/// The layout is rustfmt's for this shape and was measured against it: a struct literal that fits
/// `struct_lit_width` — `max_width` under the shipped config — stays on the `.publish` chain's own
/// line, and one that does not takes a field per line with `.publish(e)` on the closing brace's
/// line.
///
/// Only the second form occurs for the events this emitter currently produces: the narrowest of
/// the three is 119 columns on one line, against a budget of 100. The one-line branch is kept
/// anyway, and `both_publish_layouts_are_the_ones_rustfmt_would_choose` exercises it directly,
/// because emission derives its layout instead of piping output through rustfmt — so an emitter
/// that always broke the literal would silently ship a file `cargo fmt --check` rewrites, the
/// moment an event narrow enough to fit exists. Which is a live possibility: a rule with no call
/// cap already drops a field from the enforcement event.
fn emit_publish(event: &str, fields: &[&str]) -> String {
    let indent = "        ";
    let one_line = format!("{indent}{event} {{ {} }}.publish(e);", fields.join(", "));
    if one_line.chars().count() <= render::MAX_WIDTH {
        return format!("\n{one_line}\n");
    }
    let mut out = format!("\n{indent}{event} {{\n");
    for field in fields {
        out.push_str(&format!("{indent}    {field},\n"));
    }
    out.push_str(&format!("{indent}}}\n{indent}.publish(e);\n"));
    out
}

/// A doc comment in OpenZeppelin's prescribed shape.
///
/// `paragraphs` becomes the summary and any prose after it, then each non-empty section is
/// emitted as a `# Heading` and a `*`-bullet list. Callers pass the sections in the order their
/// conventions fix — `# Arguments` → `# Errors` → `# Events` → `# Notes` → `# Security Warning`,
/// skipping what does not apply but never reordering — and an empty list drops its heading, which
/// is what makes "skip what does not apply" a property of the data rather than of every call site.
///
/// Built rather than written out because an `# Errors` list is a function of the rule. A policy
/// with no validity window can never raise `RuleExpired` and one with no call cap can never raise
/// `CallCountExceeded`; a doc listing them regardless would be prose overclaiming its code, in the
/// one artifact whose whole value is that its prose can be trusted against its behaviour.
fn emit_doc(indent: &str, paragraphs: &[String], sections: &[(&str, Vec<String>)]) -> String {
    let blank = format!("{indent}///\n");
    let mut out = String::new();
    for paragraph in paragraphs {
        if !out.is_empty() {
            out.push_str(&blank);
        }
        out.push_str(&render::wrap_comment(&format!("{indent}/// "), paragraph));
    }
    for (heading, bullets) in sections {
        if bullets.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push_str(&blank);
        }
        out.push_str(&format!("{indent}/// {heading}\n"));
        out.push_str(&blank);
        for bullet in bullets {
            out.push_str(&render::wrap_comment_bullet(indent, bullet));
        }
    }
    out
}

/// A `// ################## NAME ##################` section delimiter.
///
/// Their canonical form is eighteen hashes on each side (`code-quality.md`, "Module file
/// layout"), and it is canonical in the strong sense: the rule says variations like `// === NAME
/// ===` are to be rewritten to it. Built here from a repeat count so the two sides cannot drift,
/// and so the count is stated once rather than in every emitted heading.
///
/// The section *names* are theirs, verbatim — ERRORS and EVENTS from `smart_account/mod.rs`
/// (`:532`, `:574`), CONSTANTS / QUERY STATE / CHANGE STATE from every policy module, and HELPER
/// FUNCTIONS from `policies/spending_limit.rs:445`, which is the closest analogue to this file
/// since it is the one policy with private helpers of its own. (`smart_account/storage.rs:1210`
/// spells the same section `HELPERS`; both are theirs, and the policy's spelling is the one to
/// follow here.) `LOW-LEVEL HELPERS` was emitted for some time and is in neither file.
///
/// STORAGE KEYS is ours, and the reason is not that their key types live elsewhere — two of the
/// four sit in the same file as the policy that uses them. It is that upstream puts a storage-key
/// enum in the *undelimited preamble* above the first heading, as the last item before CONSTANTS
/// (`simple_threshold.rs:119-123`, `weighted_threshold.rs:152-159`, `spending_limit.rs:143-148`,
/// and `storage.rs:25` above QUERY STATE) — so it is under no heading at all. A generated file
/// cannot follow that: it opens with a delimiter and never has an undelimited region, because
/// emitting one would mean a reader could not tell a section boundary from the top of the file.
/// So the enum gets a heading, and the heading is a name of our own.
/// The check on an `i128` argument with an optional floor and cap: the value must be an `i128`,
/// then `x < min` and `x > max` each refuse the tuple. Two checks rather than one `||`
/// condition, because two 40-digit literals on one line outgrow rustfmt's width and the generated
/// crate must be rustfmt's own output. A bound at the type's own limit refuses nothing, and a
/// comparison against it is what rustc's `unused_comparisons` and clippy's deny-level
/// `absurd_extreme_comparisons` reject, so it is left out; the type check always stays.
fn i128_bounds(i: u32, min: Option<&I128Literal>, max: Option<&I128Literal>) -> String {
    let checks: Vec<String> = [
        min.filter(|min| !min.is_type_min()).map(|min| {
            format!("            if x < {min} {{\n                return false;\n            }}\n")
        }),
        max.filter(|max| !max.is_type_max()).map(|max| {
            format!("            if x > {max} {{\n                return false;\n            }}\n")
        }),
    ]
    .into_iter()
    .flatten()
    .collect();
    if checks.is_empty() {
        return format!(
            "    if i128::try_from_val(e, &v{i}).is_err() {{\n        return false;\n    }}\n"
        );
    }
    format!(
        "    match i128::try_from_val(e, &v{i}) {{\n        Ok(x) => {{\n{}        }}\n        Err(_) => return false,\n    }}\n",
        checks.concat()
    )
}

fn section(name: &str) -> String {
    let rule = "#".repeat(18);
    format!("// {rule} {name} {rule}\n\n")
}

/// OpenZeppelin's own rustfmt configuration, shipped inside the generated crate.
///
/// The option set is copied verbatim from `OpenZeppelin/stellar-contracts` at v0.7.2
/// (`rustfmt.toml`), in their order. The point is not tidiness: the generated crate is meant to
/// be read and re-checked by the library's own maintainers, and without their config a reviewer
/// running the command their `CONTRIBUTING.md` prescribes — `cargo +nightly fmt --all -- --check`
/// — gets a diff on an artifact our gate calls clean. Shipping it makes the two gates one gate.
///
/// Emission derives its layout from these settings instead of piping output through rustfmt,
/// which would put the rustfmt version among the inputs to every shipped wasm hash.
///
/// Upstream's file ends with a commented-out block proposing `wrap_comments` and
/// `format_code_in_doc_comments`, both of which are already enabled above it. That contradiction
/// is not copied; the options are.
fn emit_rustfmt_toml() -> String {
    r#"# GENERATED POLICY CRATE — DO NOT EDIT BY HAND (see src/lib.rs header).
#
# OpenZeppelin's own rustfmt configuration, so that `cargo fmt --check` on this crate is the same
# gate the stellar-contracts library holds itself to. Copied from OpenZeppelin/stellar-contracts
# v0.7.2 `rustfmt.toml`; most of these options are unstable, hence `unstable_features`, and a
# stable rustfmt warns about those and applies the rest.
format_macro_bodies = true
format_macro_matchers = true
format_strings = true
imports_granularity = "Crate"
reorder_impl_items = true
group_imports = "StdExternalCrate"
use_small_heuristics = "Max"
use_field_init_shorthand = true
wrap_comments = true
format_code_in_doc_comments = true
unstable_features = true
"#
    .to_string()
}

/// The `// NOTE:` comment the library's caller-managed-state exception asks for.
///
/// `code-quality.md:344` states the rule — "**Library-managed** entries extend TTL on read, not
/// on write" — and `:376-381` states the exception this artifact falls under: a utility whose
/// instance state is managed by the calling contract does *not* extend on read, `paused()` is the
/// canonical example, and such a reader is expected to carry an explanatory `// NOTE:`.
///
/// Emitted into both getters rather than once, from one string so the two cannot drift. Their
/// pattern puts the note where someone editing the reader will see it, and the edit it is there
/// to stop is a well-meaning one: a reader that touches storage and does not extend looks like an
/// oversight, and adding the call back is a one-line change that no compiler objects to.
fn caller_managed_ttl_note() -> String {
    render::wrap_comment(
        "        // ",
        "NOTE: deliberately does not extend TTL. This entry's lifetime belongs to the smart \
         account, which creates it through `install` — the path that extends — and removes it \
         through `uninstall`, which extends nothing, because buying rent on the way out would pay \
         for state about to be gone. A query is not the account exercising its grant — any caller \
         may make one — so it must not buy rent for state it does not own. The library's exception for \
         caller-managed state (`code-quality.md:376-381`, whose canonical case is `paused()`) is \
         this case, not the extend-on-read rule at `:344`.",
    )
}

/// The TTL-extension statements shared by `enforce` and `install`.
///
/// Those two and no others: a read extends nothing, for the reason
/// [`caller_managed_ttl_note`] states. Both write paths need identical wording, and a threshold
/// or an entry set that drifted between them would be a cost bug rather than a compile error, so
/// the text is written once.
///
/// The host extends when `current_ttl <= threshold` (`soroban-env-host`, `Storage::extend_ttl`).
/// The SDK's own doc comment says "below", which is off by one; the wording here follows the host.
/// Half the target is used so a busy policy pays for one extension per half-window instead of one
/// per authorization — a threshold equal to the target would write on every call.
///
/// When the rule caps its call count, `remaining` gates the whole block: an installation that has
/// just spent its last permitted call can never permit again, and buying the largest possible
/// extension at exactly that moment is the opposite of what the artifact claims to do. The shared
/// instance entry stays alive through whichever *other* installation is still active, and when
/// none is, the contract is useless to everyone and is meant to expire. `instance().extend_ttl`
/// extends the Wasm **code** entry together with the instance (soroban-sdk 28
/// `Instance::extend_ttl`, the host's `extend_current_contract_instance_and_code_ttl`), so this
/// block also pays rent on a code entry shared with every other deployment of the same Wasm. That
/// is a cost, not a safety property; §3 of the conformance record says why it stays.
///
/// The chained `extend_ttl` calls are one line each: `chain_width` is `max_width` under
/// `use_small_heuristics = "Max"`, so the three-segment chain no longer breaks across lines the
/// way rustfmt's default 60 forced it to.
fn ttl_extension_block(has_state: bool) -> String {
    if has_state {
        format!(
            "\n{}        if remaining > 0u32 {{\n            let ttl = ttl_target(e);\n            if ttl > 0 {{\n                e.storage().instance().extend_ttl(ttl / 2, ttl);\n                e.storage().persistent().extend_ttl(&installed_key, ttl / 2, ttl);\n                e.storage().persistent().extend_ttl(&key, ttl / 2, ttl);\n            }}\n        }}\n",
            render::wrap_comment(
                "        // ",
                "The `remaining` gate is not a permission check — nothing here decides \
                 anything. It is the rent rule: an installation that can never permit again \
                 stops paying. Otherwise this keeps the entries the policy depends on, and the \
                 contract instance, out of archival."
            )
        )
    } else {
        format!(
            "\n{}        let ttl = ttl_target(e);\n        if ttl > 0 {{\n            e.storage().instance().extend_ttl(ttl / 2, ttl);\n            e.storage().persistent().extend_ttl(&installed_key, ttl / 2, ttl);\n        }}\n",
            render::wrap_comment(
                "        // ",
                "Not a permission check — nothing here decides anything. This keeps this \
                 installation, the contract instance and its Wasm code out of archival: the \
                 instance extension extends the code entry with it, and that entry is shared \
                 with every deployment of the same Wasm. With no call cap there is no condition \
                 under which the extension is withheld."
            )
        )
    }
}

/// The `ttl_target` helper, emitted at the end of the artifact.
///
/// Placed last on purpose. A reader opening a generated policy is there to learn what it permits,
/// and rent arithmetic between the constants and the signer set puts prose about archival ahead of
/// the first permission. Top-to-bottom now reads constants → signers → checks, with the storage
/// bookkeeping after `uninstall`.
fn emit_ttl_target(has_valid_until: bool) -> String {
    let summary = render::wrap_comment(
        "/// ",
        "Ledgers this policy's own entries should be kept alive for.",
    );
    if has_valid_until {
        format!(
            "\n{summary}///\n{}///\n{}fn ttl_target(e: &Env) -> u32 {{\n    let remaining = VALID_UNTIL_LEDGER.saturating_sub(e.ledger().sequence());\n    let max = e.storage().max_ttl();\n    if remaining < max {{\n        remaining\n    }} else {{\n        max\n    }}\n}}\n",
            render::wrap_comment(
                "/// ",
                "Bounded twice. By the network's rolling `max_ttl()`, because a single extension \
                 can never reach further — a distant window is approached across successive calls \
                 rather than in one step. And by the rule's own window, because past \
                 VALID_UNTIL_LEDGER the two entry points that extend — `enforce` and `install` — \
                 both deny, so the policy can never permit anything again and extending beyond it \
                 would buy rent for an artifact with no remaining use. `uninstall` and the \
                 getters do keep working past expiry, deliberately: an account must always be \
                 able to detach, and asking about a dead installation is a fair question."
            ),
            render::wrap_comment(
                "/// ",
                "`saturating_sub` is defense in depth after the explicit expiry checks: later \
                 changes cannot turn an already-expired rule into the largest possible extension."
            ),
        )
    } else {
        format!(
            "\n{summary}///\n{}fn ttl_target(e: &Env) -> u32 {{\n    e.storage().max_ttl()\n}}\n",
            render::wrap_comment(
                "/// ",
                "This rule carries no validity window, so the only bound is the network's rolling \
                 `max_ttl()`; a single extension can never reach further than that."
            ),
        )
    }
}

fn emit_cargo_toml(crate_name: &str, pins: &Pins) -> String {
    format!(
        r#"# GENERATED POLICY CRATE — DO NOT EDIT BY HAND (see src/lib.rs header).
[package]
name = "{crate_name}"
version = "0.1.0"
edition = "2021"
license = "Apache-2.0 OR MIT"
publish = false

# Every package in OpenZeppelin's workspace declares this, so a generated crate dropped into it
# is shaped like the rest. Cargo ignores `package.metadata`, and the key is inert in a standalone
# crate, which is what makes carrying it free.
[package.metadata.stellar]
cargo_inherit = true

# `crate-type` keeps `lib` alongside `cdylib`. Only `cdylib` is needed to compile a policy for the
# chain; `lib` is what lets a generated crate be linked into a test process and compared against a
# reference evaluator without going through the wasm host. That is not a claim that something
# already links *this* crate — for most generated policies nothing does — it is why the target is
# emitted at all. `stellar-accounts` itself declares the same pair (its own `Cargo.toml`), so this
# is the library's shape rather than a departure from it; their example policies are the ones that
# ship `cdylib` alone. `doctest = false` is theirs too, for the reason a contract crate always has
# — no doctests to run.
[lib]
crate-type = ["lib", "cdylib"]
doctest = false

[dependencies]
soroban-sdk = "={sdk}"
stellar-accounts = "={accounts}"

[dev-dependencies]
soroban-sdk = {{ version = "={sdk}", features = ["testutils"] }}

# `stellar contract build` requires overflow-checks on the release profile; emitting it
# here lets the crate build standalone (not only inside a workspace that supplies it).
[profile.release]
opt-level = "z"
overflow-checks = true
strip = "symbols"
panic = "abort"
codegen-units = 1
lto = true
"#,
        crate_name = crate_name,
        sdk = pins.soroban_sdk,
        accounts = pins.stellar_accounts,
    )
}

/// Emit the crate root and the contract module, in that order.
///
/// Two files since the split, and the split is why this returns a pair rather than writing them:
/// the root is a header and a `pub mod contract;`, the module is the rule. A caller that took
/// only the first would have the half that does not vary with the spec.
///
/// Takes a [`RenderRule`], never a `RuleSpec`: every value here has already been through its
/// validating constructor, so no raw spec string is in scope to interpolate (§4.4 rendering
/// safety). Emission is infallible for a well-formed `RenderRule`.
fn emit_lib(rule: &RenderRule, hash: &Hash32, meta: &str) -> (String, String) {
    let template_family = &rule.template_family;
    let has_state = rule.has_state();
    let has_scval = rule.has_scval();
    let dynamic = rule.is_dynamic_predicate();
    // The signers compiled into the artifact — empty under a dynamic predicate. Everything that
    // depends on them reads this one slice: the `Bytes` import, the external-key constants and
    // the `expected_signers` body. A constant emitted without its use site is a dead-code warning
    // in a shipped crate, an import without one is an unused-import warning, and a use site
    // without its constant does not compile — so the three cannot be allowed to disagree.
    let compiled_signers = rule.compiled_signers();
    let has_external = rule.has_external_signer();

    let mut out = String::from("// SPDX-License-Identifier: Apache-2.0 OR MIT\n");
    // The header, wrapped rather than written pre-broken.
    //
    // `wrap_comments = true` re-flows any comment paragraph containing a line wider than
    // `comment_width`, so a hand-broken header is a fixed point only by luck — and two of these
    // lines carry values whose width is not ours to choose. The recorded hash is 64 characters,
    // which no label leaves room for, and a template-family identifier may be 64 (see
    // `render::TemplateFamily`), so the first line's width is a property of the spec. Emitting
    // through the same greedy fill rustfmt uses makes every paragraph here stable for any input,
    // and leaves prose edits in this function free of layout arithmetic.
    //
    // The two rent paragraphs are built from the rule's shape rather than written once for every
    // shape, because both of their load-bearing claims are shape-dependent: which entry points
    // extend (`remaining_calls` exists only where a cap does) and whether anything bounds an
    // unauthenticated read (only a validity window does). A single fixed wording would be false
    // for one shape or the other, in the one artifact whose prose has to be readable as an
    // assertion about its own behaviour.
    // The check order, with the cap clause only where a cap exists. A rule with no
    // `max_calls` has no counter, so describing how its count behaves is prose about a check the
    // artifact does not carry — the same defect as documenting a refusal it cannot raise.
    let stateful = if has_state {
        "then stateful invariants (missing state denies; the call cap never resets within an \
         installation — only `uninstall`, which the smart account alone can call, clears it)"
    } else {
        "then stateful invariants (missing state denies; this rule caps nothing, so the only \
         state is the installation marker)"
    };
    let check_order = format!(
        "Check order is the generated-code contract (§4.4): account authorization and \
         installation state first, then the signer predicate (the OZ account defers signer \
         validation to policies), then strict signer-set, then target/function/tuple scoping, \
         {stateful}. No setters, no upgrade entry point."
    );
    let cap_clause = if has_state {
        " Once a call cap is spent the policy stops extending entirely: it can never permit \
         again, so it stops paying rent."
    } else {
        ""
    };
    let storage_lifetime = format!(
        "Storage lifetime is maintained **only while this policy is used**: a permitted call, or \
         `install`, extends the entries it depends on toward the rule's validity window where \
         one is set and the network maximum otherwise — never past either. An installed but idle \
         policy still drifts into archival, and so does one that only ever denies, since a \
         denial reverts the extension along with everything else. First use after a long gap may \
         therefore cost a restore.{cap_clause}"
    );
    let rent_bound = "Those two entry points are the only ones that extend anything. A query \
                      through the getters is a pure read: it buys no rent, because these entries \
                      belong to the smart account's install/uninstall lifecycle rather than to \
                      this contract, and a caller who is not the account has no business paying \
                      to keep them alive. So the set of callers who can make this policy cost \
                      anything is exactly the set who can use it."
        .to_string();
    // Paragraph by paragraph, so the blank `//!` separators stay where they are; rustfmt joins
    // lines only inside a paragraph it has to re-flow, and it never has to re-flow these.
    for paragraph in [
        format!("GENERATED POLICY — template family `{template_family}`."),
        format!("Normalized codegen input hash: {hash}"),
        String::new(),
        "DO NOT EDIT BY HAND: any manual change switches this artifact to CUSTOM SOURCE MODE \
         (architecture §4.4) — spec conformance, differential testing, and generated-mode \
         guarantees no longer apply to an edited copy."
            .to_string(),
        String::new(),
        check_order,
        String::new(),
        storage_lifetime,
        String::new(),
        rent_bound,
    ] {
        if paragraph.is_empty() {
            out.push_str("//!\n");
        } else {
            out.push_str(&render::wrap_comment("//! ", &paragraph));
        }
    }
    // The crate root ends here, and the contract goes in a module of its own. That is the shape
    // OpenZeppelin's example policies have — `#![no_std]` and a `mod contract;`, with the contract
    // in `src/contract.rs` — and the layout rule their checklist states for an example crate.
    //
    // `pub mod`, not `mod`. Theirs are `cdylib`-only, so nothing needs to name the types from
    // outside; ours also builds as a `lib` for the in-process differential suite, which imports
    // `PolicyStorageKey` and the contract type. `pub mod` keeps them reachable and keeps the crate
    // root to declarations alone, which is the other half of their rule.
    //
    // Their example roots also carry `#![allow(dead_code)]`. Ours must not: a suppression is a
    // violation of their own lint rule, and this emitter goes to some length to emit no dead code
    // — `unbalanced_constants` exists to prove a constant is never emitted without its use site —
    // so the attribute would hide the very thing that test checks for.
    out.push_str("#![no_std]\n\npub mod contract;\n");
    out.push_str(meta);
    let crate_root = out;

    let mut out = String::new();
    out.push_str(&render::wrap_comment(
        "//! ",
        "The compiled rule. Its guarantees, its check order and the hash of the codegen input it \
         came from are stated in the crate root.",
    ));
    out.push('\n');

    // Imports (conditional to keep the generated crate warning-free).
    //
    // One grouped `use` per crate. That is what `imports_granularity = "Crate"` produces — the
    // setting in OpenZeppelin's own `rustfmt.toml` — and what both sibling policy examples show
    // (`examples/multisig-smart-account/threshold-policy/src/contract.rs:8-12` and
    // `spending-limit-policy/src/contract.rs:18-22` at v0.7.2).
    //
    // This was previously five separate statements, deliberately: under *default* rustfmt one
    // brace group naming every item ran to 148 characters, so rustfmt reflowed it, and the fill
    // it chose depended on which items the rule needed — a formatting choice that would then
    // vary from policy to policy. `render::use_statement` removes the reason for the split by
    // deriving that same fill, so the grouped form is stable for every combination instead of
    // being avoided.
    let mut sdk: Vec<&str> = vec![
        "auth::Context",
        "contract",
        "contracterror",
        "contractevent",
        "contractimpl",
        "contracttype",
        "panic_with_error",
        "Address",
        "Env",
        "Symbol",
        "TryFromVal",
        "Val",
        "Vec",
    ];
    // `xdr::ToXdr` and `BytesN` are unconditional: every policy digests the context it permitted
    // into its enforcement event (see the EVENTS section), so the serializer and the digest's type
    // are needed whatever the rule's shape. `Bytes` stays conditional — `sha256` takes one but the
    // source never names the type, so only an exact-`ScVal` comparison or an external signer's key
    // writes `Bytes` into the file.
    sdk.push("xdr::ToXdr");
    sdk.push("BytesN");
    if has_scval || has_external {
        sdk.push("Bytes");
    }
    out.push_str(&render::use_statement("soroban_sdk", &sdk));
    out.push_str(&render::use_statement(
        "stellar_accounts",
        &["policies::Policy", "smart_account::{ContextRule, Signer}"],
    ));
    out.push('\n');

    out.push_str(&section("ERRORS"));
    // Error enum: the codes of `ozpb_domain::policy_errors`, in its order, which mirror the
    // reference evaluator's deny reasons. Renumbering one is a new template family.
    //
    // Every variant is declared whatever the rule's shape, so a code means the same thing across
    // artifacts — which is also why the per-entry-point `# Errors` lists below are built from the
    // shape instead of copying this list: the enum is the vocabulary, not the set of reachable
    // refusals for a given policy.
    out.push_str(&emit_doc(
        "",
        &[
            "Every reason this policy can refuse an authorization, an install or an uninstall."
                .to_string(),
            format!(
                "The codes are {}-{}, in the block OpenZeppelin's stellar-contracts leaves to \
                 smart-account policies built outside that library (3900-3999, in the Error Codes \
                 section of its Architecture.md). Every such policy shares that block, so a code \
                 names a reason only together with the contract that raised it.",
                policy_errors::ALL[0].1,
                policy_errors::ALL[policy_errors::ALL.len() - 1].1,
            ),
            "A code identifies one refusal, an independently written reference evaluator asserts \
             the same mapping, and every variant is declared in every generated policy whatever \
             its rule's shape — so a reader can read a code the same way across artifacts of this \
             template family."
                .to_string(),
        ],
        &[],
    ));
    out.push_str(
        "#[contracterror]\n#[derive(Copy, Clone, Debug, PartialEq)]\n#[repr(u32)]\npub enum PolicyError {\n",
    );
    for (variant, code, doc) in [
        (
            "ZeroSigners",
            policy_errors::ZERO_SIGNERS,
            "No signer authenticated this authorization. The account defers signer validation \
             to its policies, so an empty set has to be refused here.",
        ),
        (
            "PredicateUnsatisfied",
            policy_errors::PREDICATE_UNSATISFIED,
            "The authenticated signers do not satisfy the rule's signer predicate.",
        ),
        (
            "SignerSetDiverged",
            policy_errors::SIGNER_SET_DIVERGED,
            "The context rule's live signer set is no longer the one compiled in, so the grant \
             a reader approved is not the grant being exercised.",
        ),
        (
            "TargetMismatch",
            policy_errors::TARGET_MISMATCH,
            "The invoked contract is not the one this policy is scoped to.",
        ),
        (
            "FunctionNotAllowed",
            policy_errors::FUNCTION_NOT_ALLOWED,
            "The invoked function is not one of the allowed calls, or the authorization is not \
             a contract invocation at all.",
        ),
        (
            "NoTupleMatched",
            policy_errors::NO_TUPLE_MATCHED,
            "The arguments satisfy no allowed call tuple: arity, a constraint, or both.",
        ),
        (
            "CallCountExceeded",
            policy_errors::CALL_COUNT_EXCEEDED,
            "This installation has used every call its cap allows. The count never resets \
             within an installation.",
        ),
        (
            "MissingState",
            policy_errors::MISSING_STATE,
            "State this policy owns for the (smart account, context rule) is absent. Missing \
             state denies rather than reading as zero.",
        ),
        (
            "RuleExpired",
            policy_errors::RULE_EXPIRED,
            "The ledger is past the rule's validity window.",
        ),
        (
            "AlreadyInstalled",
            policy_errors::ALREADY_INSTALLED,
            "The policy is already installed for this (smart account, context rule).",
        ),
        (
            "NotInstalled",
            policy_errors::NOT_INSTALLED,
            "The policy is not installed for this (smart account, context rule).",
        ),
    ] {
        out.push_str(&render::wrap_comment("    /// ", doc));
        out.push_str(&format!("    {variant} = {code},\n"));
    }
    out.push_str("}\n\n");

    out.push_str(&section("STORAGE KEYS"));
    // `PolicyStorageKey`, not `DataKey`: their convention is `<Module>StorageKey`
    // (`code-quality.md`, "Naming"), and every storage-key enum in the library follows it —
    // `SimpleThresholdStorageKey` at `policies/simple_threshold.rs:121`, and the same shape in
    // the weighted-threshold and spending-limit modules. `Policy` is the module name our error
    // enum already uses, so the pair reads together.
    out.push_str(&emit_doc(
        "",
        &[
            "Keys for the state this policy owns.".to_string(),
            "Every variant is segregated by (smart account, context rule id), which is what lets \
             one deployment serve any number of accounts without their installations observing \
             each other."
                .to_string(),
        ],
        &[],
    ));
    out.push_str(
        "#[contracttype]\n#[derive(Clone, Debug)]\npub enum PolicyStorageKey {\n    /// Installation marker, segregated by (smart account, context rule id).\n    Installed(Address, u32),\n",
    );
    if has_state {
        out.push_str(
            "    /// Call count for one installation. Never resets until `uninstall`.\n    CallCount(Address, u32),\n",
        );
    }
    out.push_str("}\n\n");

    out.push_str(&section("CONSTANTS"));
    // Compiled-in constants.
    out.push_str(&format!("const TARGET: &str = \"{}\";\n", rule.target));
    if let Some(ledger) = rule.valid_until_ledger {
        out.push_str(&format!(
            "/// Defense in depth: the account also enforces the rule's valid_until.\nconst VALID_UNTIL_LEDGER: u32 = {ledger};\n"
        ));
    }
    if let Some(max_calls) = rule.max_calls_per_installation {
        out.push_str(&format!("const MAX_CALLS: u32 = {max_calls};\n"));
    }
    // Recorded byte strings — an external signer's key, an `ScVal` an argument must equal — are
    // the only emitted literals whose length is not fixed, so they live here rather than at the
    // point of use: at module level their layout depends on nothing but their own length. Their
    // names are built from signer and argument positions inside `render`, so no recorded value
    // reaches an identifier.
    for (index, signer) in compiled_signers.iter().enumerate() {
        if let RenderSigner::External { key, .. } = signer {
            out.push_str(&key.render_signer_key_const(index));
        }
    }
    for (ci, call) in rule.calls.iter().enumerate() {
        for arg in &call.args {
            if let RenderConstraint::EqScval(bytes) = &arg.constraint {
                out.push_str(&bytes.render_arg_xdr_const(ci, arg.index));
            }
        }
    }
    out.push('\n');

    // The private helpers go last, under their own heading, which is where OpenZeppelin puts
    // theirs — HELPER FUNCTIONS at `policies/spending_limit.rs:445`, the last section of the one
    // policy module that has private helpers. They are emitted into a buffer here and appended after
    // the entry points, so a reader opening a generated policy meets the three things it exposes
    // before the arithmetic they are built from — which is the ordering the `ttl_target` note
    // already argued for, now applied to every helper rather than to that one.
    let mut helpers = String::new();

    // The contract struct, then the read-only surface, then the trait impl. Both sibling policy
    // examples expose their getters from an inherent `#[contractimpl]` block beside the trait one
    // (`threshold-policy/src/contract.rs:62-78`, `spending-limit-policy/src/contract.rs:67-87`),
    // and `code-quality.md` reserves plain `#[contractimpl]` for exactly that block.
    //
    // Until now the artifact exported only the three trait methods, so there was no on-chain way
    // to ask whether a policy was installed or how many calls an installation had left.
    //
    // Neither getter extends TTL, which is `code-quality.md:376-381` and not a departure from
    // `:344`: the rule there is for **library-managed** entries, and these are managed by the
    // caller — the smart account creates them with `install` and removes them with `uninstall`.
    // See `caller_managed_ttl_note`, whose text is emitted into both bodies.
    // Events. The trait's own documentation asks for them —
    // `stellar-accounts-0.7.2/src/policies/mod.rs:106-111` for `install` and `:144-149` for
    // `uninstall` — and all three library policies emit on all three entry points, so `enforce`
    // is included by their practice rather than by the docstring alone. Their shape, followed
    // rather than re-invented: one `#[contractevent]` struct per verb named `<Policy><Verb>`,
    // `smart_account` as the single topic, `context_rule_id` in the data, and the enforcement
    // event additionally carrying what was permitted and the policy's own running number.
    //
    // Ours is the remaining call count, which is the closest analogue to `spending_limit`'s
    // `total_spent_in_period` (`policies/spending_limit.rs:46-53`) — and it exists only where a
    // cap does, for the same reason `remaining_calls` does.
    //
    // Where the shape is NOT followed, and why. All three of their `*Enforced` events embed the
    // whole `Context` — `policies/spending_limit.rs:49`, `simple_threshold.rs:62`,
    // `weighted_threshold.rs:78` — and that field is unbounded: a `Context::Contract` carries
    // every invocation argument, and a rule that leaves an argument unconstrained puts no ceiling
    // on any of them. Mainnet meters `contract_events_size_bytes` at 16,384
    // (`InvocationResourceLimits::mainnet()`, `soroban-sdk-26.1.0/src/testutils/cost_estimate.rs:147`),
    // and the host checks it after the call returns
    // (`soroban-env-host-26.1.3/src/host/invocation_metering.rs:435-439`), so an oversized event
    // aborts the very invocation the policy has just permitted — with `Error(Budget,
    // ExceededLimit)` rather than a policy code, while the reference evaluator reports permit. So
    // this event carries a SHA-256 of the context instead of the context, which is publishable at
    // every argument size a spec admits. `docs/ECOSYSTEM-CONFORMANCE.md` §15 divergence 9 has the
    // reproduction and the argument. The sweep over argument sizes that holds it,
    // `contracts/differential/tests/event_payload.rs`, exercises a Soroswap call and is
    // later-milestone evidence.
    //
    // The digest also lets all three events derive the same set. `Context` implements none of
    // `Debug`, `Eq` or `PartialEq`, which is why all three of their `*Enforced` structs derive
    // `Clone` alone upstream and why this one did until the field left.
    //
    // A denial cannot be observed this way and that is not a gap to be worked around:
    // `panic_with_error!` reverts the invocation, so an event published before it is reverted
    // with it. Events are possible on a permit only.
    out.push_str(&section("EVENTS"));
    out.push_str(&emit_doc(
        "",
        &[
            "Emitted when this policy permits an authorization.".to_string(),
            "Names the authorization by a digest rather than embedding it, so one permitted call \
             publishes the same number of bytes whatever its arguments were. An event carrying \
             the arguments themselves has no size bound wherever a rule leaves one \
             unconstrained, and an event past the network's per-transaction event limit fails \
             the invocation this policy has already permitted."
                .to_string(),
        ],
        &[],
    ));
    out.push_str(
        "#[contractevent]\n#[derive(Clone, Debug, Eq, PartialEq)]\npub struct GeneratedPolicyEnforced {\n",
    );
    out.push_str("    /// The smart account whose authorization was permitted.\n");
    out.push_str("    #[topic]\n    pub smart_account: Address,\n");
    out.push_str(&render::wrap_comment(
        "    /// ",
        "SHA-256 of the XDR serialization of the permitted `Context`. A reader holding the \
         authorization — from the transaction's own auth entries, or from a simulation of it — \
         recomputes this digest and matches it to this event. The event alone carries neither \
         the arguments nor their encoded size. It is not a confidentiality mechanism: the \
         digest is unsalted, so equal contexts give equal digests, and a guessed low-entropy \
         argument can be confirmed by recomputing it.",
    ));
    out.push_str("    pub context_hash: BytesN<32>,\n");
    out.push_str("    /// The context rule this event is about.\n");
    out.push_str("    pub context_rule_id: u32,\n");
    if has_state {
        out.push_str(&render::wrap_comment(
            "    /// ",
            "Calls this installation may still permit after the one just spent. Zero means the \
             installation can never permit again.",
        ));
        out.push_str("    pub remaining_calls: u32,\n");
    }
    out.push_str("}\n\n");

    for (verb, summary) in [
        (
            "Installed",
            "Emitted when this policy is installed for a context rule of a smart account.",
        ),
        (
            "Uninstalled",
            "Emitted when this policy is removed from a context rule of a smart account.",
        ),
    ] {
        out.push_str(&emit_doc("", &[summary.to_string()], &[]));
        out.push_str(&format!(
            "#[contractevent]\n#[derive(Clone, Debug, Eq, PartialEq)]\npub struct GeneratedPolicy{verb} {{\n    /// The smart account whose context rule this event is about.\n    #[topic]\n    pub smart_account: Address,\n    /// The context rule this event is about.\n    pub context_rule_id: u32,\n}}\n\n"
        ));
    }

    out.push_str(&section("QUERY STATE"));
    out.push_str(&emit_doc(
        "",
        &[
            "This rule, compiled to a policy contract.".to_string(),
            "One deployment serves any number of smart accounts: everything the rule fixes is a \
             constant in this file, and everything that varies per installation is keyed by \
             (smart account, context rule id). There are no setters and no upgrade entry point, \
             so reconfiguration is remove-and-reinstall — which is what makes the wasm hash a \
             statement about behaviour rather than about a starting state."
                .to_string(),
        ],
        &[],
    ));
    out.push_str("#[contract]\npub struct GeneratedPolicy;\n\n");
    out.push_str("#[contractimpl]\nimpl GeneratedPolicy {\n");

    // One note, and the same one for every rule shape: what this function does not do. The
    // reason belongs in the docs as well as in the body comment, because a reader deciding
    // whether to call it needs to know it is free of side effects, and a reader editing it needs
    // to know the omission is deliberate.
    let is_installed_notes = vec![
        "Extends no entry's lifetime. This is a pure read: the entries it looks at belong to the \
         smart account's install/uninstall lifecycle, and `install` and a permitted `enforce` are \
         what keep them alive. A query is not the account exercising its grant — any caller may \
         make one — so it buys no rent and costs nothing beyond the read itself. The library's \
         exception for caller-managed state (`code-quality.md:376-381`) is the rule this follows; \
         the extend-on-read rule at `:344` is for library-managed entries."
            .to_string(),
    ];
    out.push_str(&emit_doc(
        "    ",
        &[
            "Whether this policy is installed for one context rule of one smart account."
                .to_string(),
            "`false` for an absent installation rather than a panic: this is a query, and a \
             missing entry is an answer to it."
                .to_string(),
        ],
        &[
            (
                "# Arguments",
                vec![
                    "`e` - Access to the Soroban environment.".to_string(),
                    "`context_rule_id` - The context rule to ask about.".to_string(),
                    "`smart_account` - The smart account to ask about.".to_string(),
                ],
            ),
            ("# Notes", is_installed_notes),
        ],
    ));
    // One body for every rule shape. It used to branch on `has_state`, because the counter had to
    // be read to decide whether extending was still worth it; with no extension there is nothing
    // for a cap to gate, and the question this function answers never depended on the count.
    out.push_str(
        "    pub fn is_installed(e: &Env, context_rule_id: u32, smart_account: Address) -> bool {\n",
    );
    out.push_str(&caller_managed_ttl_note());
    out.push_str(
        "        let installed_key = PolicyStorageKey::Installed(smart_account, context_rule_id);\n        e.storage().persistent().has(&installed_key)\n    }\n",
    );
    // `remaining_calls` exists only where a cap does. A rule with no cap has no counter to
    // report, and the alternatives are both worse than an absent function: a sentinel like
    // `u32::MAX` would be a magic value a caller has to know about, and returning zero would
    // read as "exhausted" for a policy that is in fact unlimited. The exported function list is
    // itself the answer to "does this policy cap calls".
    if has_state {
        out.push('\n');
        out.push_str(&emit_doc(
            "    ",
            &[
                "Calls this installation may still permit.".to_string(),
                "Counts down from the compiled-in cap and never resets: only `uninstall`, which \
                 the smart account alone can call, clears the count."
                    .to_string(),
            ],
            &[
                (
                    "# Arguments",
                    vec![
                        "`e` - Access to the Soroban environment.".to_string(),
                        "`context_rule_id` - The context rule to ask about.".to_string(),
                        "`smart_account` - The smart account to ask about.".to_string(),
                    ],
                ),
                (
                    "# Errors",
                    vec![
                        "[`PolicyError::MissingState`] - When no installation marker exists for \
                         this smart account and context rule, or when the marker exists and the \
                         call counter does not. A count is required setup data, so its absence \
                         is an error rather than a zero."
                            .to_string(),
                    ],
                ),
                (
                    "# Notes",
                    vec![
                        "Extends no entry's lifetime, for the reason `is_installed` gives."
                            .to_string(),
                    ],
                ),
            ],
        ));
        out.push_str(
            "    pub fn remaining_calls(e: &Env, context_rule_id: u32, smart_account: Address) -> u32 {\n",
        );
        out.push_str(&caller_managed_ttl_note());
        out.push_str(
            "        let installed_key = PolicyStorageKey::Installed(smart_account.clone(), context_rule_id);\n        if !e.storage().persistent().has(&installed_key) {\n            panic_with_error!(e, PolicyError::MissingState);\n        }\n        let key = PolicyStorageKey::CallCount(smart_account, context_rule_id);\n        let used: u32 = match e.storage().persistent().get(&key) {\n            Some(used) => used,\n            None => panic_with_error!(e, PolicyError::MissingState),\n        };\n        MAX_CALLS.saturating_sub(used)\n    }\n",
        );
    }
    out.push_str("}\n\n");

    out.push_str(&section("CHANGE STATE"));
    out.push_str("#[contractimpl]\nimpl Policy for GeneratedPolicy {\n");
    out.push_str(&render::wrap_comment(
        "    /// ",
        "Installation parameters. A generated policy has none — every limit is compiled in — so \
         this is a placeholder the smart account's `install` call has to pass something for.",
    ));
    out.push_str("    type AccountParams = u32;\n\n");

    // enforce()
    //
    // The `# Errors` list is assembled from the same conditions that decide which checks are
    // emitted, so a check and its documentation cannot get out of step: adding a refusal to the
    // body without listing it here, or listing one the body cannot raise, would take a second
    // edit in the same expression rather than in a distant string.
    let mut enforce_errors = vec![if has_state {
        // Two raise sites, so two conditions. The second is an invariant violation rather than an
        // ordinary refusal — `install` writes the marker and the counter together — and it denies
        // for the same reason the first does.
        "[`PolicyError::MissingState`] - When no installation marker exists for this smart \
         account and context rule, or when the marker exists and the call counter this policy \
         owns does not. Missing state denies rather than reading as zero."
            .to_string()
    } else {
        "[`PolicyError::MissingState`] - When no installation marker exists for this smart \
         account and context rule. Missing state denies rather than reading as zero."
            .to_string()
    }];
    if rule.valid_until_ledger.is_some() {
        enforce_errors.push(
            "[`PolicyError::RuleExpired`] - When the ledger sequence is past the rule's \
             validity window."
                .to_string(),
        );
    }
    enforce_errors.push(
        "[`PolicyError::ZeroSigners`] - When no signer authenticated this authorization."
            .to_string(),
    );
    enforce_errors.push(
        "[`PolicyError::PredicateUnsatisfied`] - When the authenticated signers do not satisfy \
         the rule's signer predicate."
            .to_string(),
    );
    if rule.strict_signer_set && !dynamic {
        enforce_errors.push(
            "[`PolicyError::SignerSetDiverged`] - When the context rule's live signer set is a \
             different size from the one compiled in, or when a compiled-in signer is absent \
             from it. Either way the grant a reader approved is not the grant being exercised."
                .to_string(),
        );
    }
    enforce_errors.push(
        "[`PolicyError::FunctionNotAllowed`] - When the authorization is not a contract \
         invocation at all, or when it invokes a function outside the allowed calls."
            .to_string(),
    );
    enforce_errors.push(
        "[`PolicyError::TargetMismatch`] - When the invoked contract is not the one this policy \
         is scoped to."
            .to_string(),
    );
    enforce_errors.push(
        "[`PolicyError::NoTupleMatched`] - When the arguments satisfy no allowed call tuple."
            .to_string(),
    );
    if has_state {
        enforce_errors.push(
            "[`PolicyError::CallCountExceeded`] - When this installation has already used every \
             call its cap allows."
                .to_string(),
        );
    }
    let mut enforce_notes = vec![
        "Refusals are ordered: the code a caller sees is the first condition that failed, in the \
         order the crate header documents, not an arbitrary one of several."
            .to_string(),
        "The event names the permitted authorization by a SHA-256 of its `Context` rather than by \
         the `Context` itself, so its size is the same for every call this policy admits. \
         Embedding the authorization would make a permitted call fail on the network's event-size \
         limit for a large enough argument."
            .to_string(),
    ];
    if has_state {
        enforce_notes.push(
            "The call counter is advanced only on the permitting path, and a panic anywhere later \
             in the invocation reverts that increment along with everything else."
                .to_string(),
        );
    }
    out.push_str(&emit_doc(
        "    ",
        &[
            "Enforces this policy for one authorization attempt.".to_string(),
            "Returning is the permit; every refusal is a panic carrying the code that names it."
                .to_string(),
        ],
        &[
            (
                "# Arguments",
                vec![
                    "`e` - Access to the Soroban environment.".to_string(),
                    "`context` - The authorization context being enforced.".to_string(),
                    "`authenticated_signers` - The signers the smart account has already \
                     verified. The account defers signer validation to its policies, so this \
                     list is checked here rather than trusted."
                        .to_string(),
                    "`context_rule` - The context rule this policy is attached to.".to_string(),
                    "`smart_account` - The smart account being authorized.".to_string(),
                ],
            ),
            ("# Errors", enforce_errors),
            (
                "# Events",
                vec![
                    "topics - `[\"generated_policy_enforced\", smart_account: Address]`"
                        .to_string(),
                    format!(
                        "data - `[context_hash: BytesN<32>, context_rule_id: u32{}]`",
                        if has_state {
                            ", remaining_calls: u32"
                        } else {
                            ""
                        }
                    ),
                ],
            ),
            ("# Notes", enforce_notes),
        ],
    ));
    out.push_str(
        "    fn enforce(\n        e: &Env,\n        context: Context,\n        authenticated_signers: Vec<Signer>,\n        context_rule: ContextRule,\n        smart_account: Address,\n    ) {\n        smart_account.require_auth();\n\n",
    );
    out.push_str(
        "        let installed_key = PolicyStorageKey::Installed(smart_account.clone(), context_rule.id);\n        if !e.storage().persistent().has(&installed_key) {\n            panic_with_error!(e, PolicyError::MissingState);\n        }\n\n",
    );
    if rule.valid_until_ledger.is_some() {
        out.push_str(
            "        if e.ledger().sequence() > VALID_UNTIL_LEDGER {\n            panic_with_error!(e, PolicyError::RuleExpired);\n        }\n\n",
        );
    }
    // `is_empty()`, not `len() == 0`: `clippy::len_zero` is warn-by-default, the generated
    // crate is linted with `-D warnings` by the contracts job, and OpenZeppelin's conventions
    // forbid silencing a lint with `#[allow]` — so the zero-length spelling is a build failure
    // in a shipped artifact rather than a matter of taste. `soroban_sdk::Vec::is_empty` exists
    // (`soroban-sdk-26.1.0/src/vec.rs:835`), so no host call is added by preferring it.
    out.push_str(
        "        if authenticated_signers.is_empty() {\n            panic_with_error!(e, PolicyError::ZeroSigners);\n        }\n",
    );
    if dynamic {
        out.push_str(
            "        let matched = matched_count(&authenticated_signers, &context_rule.signers);\n        if matched < 1u32 {\n            panic_with_error!(e, PolicyError::PredicateUnsatisfied);\n        }\n\n",
        );
    } else {
        out.push_str("        let expected = expected_signers(e);\n");
        out.push_str("        let matched = matched_count(&authenticated_signers, &expected);\n");
        match &rule.predicate {
            PredicateKind::AnyOf => out.push_str(
                "        if matched < 1u32 {\n            panic_with_error!(e, PolicyError::PredicateUnsatisfied);\n        }\n",
            ),
            PredicateKind::AllOf => out.push_str(
                "        if matched != expected.len() {\n            panic_with_error!(e, PolicyError::PredicateUnsatisfied);\n        }\n",
            ),
            PredicateKind::Threshold { n } => out.push_str(&format!(
                "        if matched < {n}u32 {{\n            panic_with_error!(e, PolicyError::PredicateUnsatisfied);\n        }}\n"
            )),
            PredicateKind::AnyOfCurrentRuleSigners => unreachable!("handled by `dynamic`"),
        }
        if rule.strict_signer_set {
            out.push_str(
                "\n        if context_rule.signers.len() != expected.len() {\n            panic_with_error!(e, PolicyError::SignerSetDiverged);\n        }\n        for exp in expected.iter() {\n            let mut found = false;\n            for live in context_rule.signers.iter() {\n                if live == exp {\n                    found = true;\n                    break;\n                }\n            }\n            if !found {\n                panic_with_error!(e, PolicyError::SignerSetDiverged);\n            }\n        }\n",
            );
        }
        out.push('\n');
    }

    // Context scoping.
    out.push_str(
        // Borrowed, not cloned. `context` is moved into the enforcement event at the end of the
        // function, so the binding has to be a reference whose last use precedes that move — it
        // is, since every check that reads `c` happens before the counter is touched. The clone
        // this replaces was not expensive (a `soroban_sdk::Vec` is a handle into a host object,
        // so copying one copies a handle) but it was unnecessary, and an unexplained `.clone()`
        // in a generated artifact is a question a reviewer has to spend a comment on.
        "        let c = match &context {\n            Context::Contract(c) => c,\n            _ => panic_with_error!(e, PolicyError::FunctionNotAllowed),\n        };\n        if c.contract != Address::from_str(e, TARGET) {\n            panic_with_error!(e, PolicyError::TargetMismatch);\n        }\n",
    );
    let fn_names: Vec<&str> = {
        let mut names: Vec<&str> = rule.calls.iter().map(|c| c.fn_name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        names
    };
    // One binding per allowed function name, so the comparison against the invoked name is
    // written once and both checks below read it. Previously each check inlined
    // `c.fn_name == Symbol::new(e, "…")`, which put the length of the `tuple_ok` line at the
    // mercy of the recorded function name: `transfer` overshot rustfmt's width by four columns
    // and `swap_exact_tokens_for_tokens` by twenty-seven, and rustfmt broke each differently.
    // A binding is at most 87 columns: the longest symbol Soroban accepts under a two-digit
    // binding index, both of which the spec's own bounds admit (MAX_CALLS_PER_RULE is 32).
    for (fi, name) in fn_names.iter().enumerate() {
        out.push_str(&format!(
            "        let fn_{fi}_ok = c.fn_name == Symbol::new(e, \"{name}\");\n"
        ));
    }
    let known_names: Vec<String> = (0..fn_names.len())
        .map(|fi| format!("fn_{fi}_ok"))
        .collect();
    // The disjunction of every binding grows with the number of unique names — up to 386
    // columns at the spec's 32-call bound — so, like the byte arrays in `render`, its layout
    // is derived from rustfmt's own rules rather than assumed. One line while the whole `if`
    // fits `MAX_WIDTH`, because rustfmt collapses a shorter chain back onto the `if` line;
    // once it does not fit, rustfmt's canonical break for an over-wide `||` chain: every
    // operand on its own line, block-indented one level, and — after a multiline condition —
    // the opening brace on its own line. The switch is measured on the rendered line, not
    // derived from the name count, because operand width varies with the index's digit count
    // (`fn_10_ok` is a column wider than `fn_9_ok`).
    //
    // A single allowed name needs no parens around the negation (clippy: unnecessary_parens).
    let known_expr = known_names.join(" || ");
    let if_line = if fn_names.len() > 1 {
        format!("        if !({known_expr}) {{")
    } else {
        format!("        if !{known_expr} {{")
    };
    // The same measure `overlong_lines` applies to every emitted line; scalar count,
    // byte length and display width all coincide here, since the operands are `fn_<n>_ok`.
    if if_line.chars().count() <= render::MAX_WIDTH {
        out.push_str(&if_line);
        out.push('\n');
    } else {
        out.push_str(&format!("        if !({}", known_names[0]));
        for name in &known_names[1..] {
            out.push_str(&format!("\n            || {name}"));
        }
        out.push_str(")\n        {\n");
    }
    out.push_str("            panic_with_error!(e, PolicyError::FunctionNotAllowed);\n        }\n");
    // The tuples, grouped by function name so that each name's guard is read once:
    // `fn_0_ok && (check_call_0(..) || check_call_1(..))`. A guard per tuple,
    // `(fn_0_ok && check_call_0(..)) || (fn_0_ok && check_call_1(..))`, means the same and is
    // what `clippy::nonminimal_bool` refuses. A group takes the place of its name's first tuple,
    // so a rule whose names have one tuple each emits what it did before grouping, and the
    // checks run in the same order: at most one name matches, and its tuples are tried in call
    // order either way.
    let mut groups: Vec<(usize, Vec<usize>)> = Vec::new();
    for (ci, call) in rule.calls.iter().enumerate() {
        // `fn_names` is sorted and deduplicated just above, so the lookup is a binary search
        // rather than a scan per call — and it uses the ordering that is already established
        // instead of building a second index beside it. (A hash map is not an option here in any
        // case: `clippy.toml` bans `HashMap` across both workspaces, because per-process
        // iteration order is how emitted bytes stop being reproducible.)
        let fi = fn_names
            .binary_search(&call.fn_name.as_str())
            .unwrap_or_else(|_| unreachable!("fn_names is built from rule.calls"));
        // A scan, over at most MAX_CALLS_PER_RULE groups, because the groups keep call order.
        match groups.iter_mut().find(|(group_fi, _)| *group_fi == fi) {
            Some((_, calls)) => calls.push(ci),
            None => groups.push((fi, vec![ci])),
        }
    }
    // rustfmt's layouts under the shipped config, measured with the pinned toolchain's rustfmt
    // and with the nightly CI pins, on generated crates of each shape: a group of several tuples
    // first, later and alone, up to 32 tuples. CI's own fmt gate sees only the committed shapes,
    // so `tuples_of_one_function_are_checked_under_one_function_guard` pins the others. Several
    // groups are parenthesized, each after the first on its own `||` line one level in; a single
    // group is not (rustc: unused_parens). A group of several tuples breaks after its guard, with
    // `&& (` one level in from the line the group starts on, and then before each further check,
    // one level deeper: even two checks, `check_call_0(..) || check_call_1(..)`, are 84 columns,
    // and after `&& (` at column 16 at the earliest, with at least `)` and one more character
    // behind them (`;` or `)`), they end at column 102. The first group starts on the `let` line,
    // a later one on its `||` line, which is a level deeper already.
    let several = groups.len() > 1;
    let tuple_expr = groups
        .iter()
        .enumerate()
        .map(|(gi, (fi, calls))| {
            let check = |ci: &usize| format!("check_call_{ci}(e, &c.args, &smart_account)");
            let group = match calls.as_slice() {
                [ci] => format!("fn_{fi}_ok && {}", check(ci)),
                _ => {
                    let (and_indent, or_indent) = if gi == 0 {
                        ("            ", "                ")
                    } else {
                        ("                ", "                    ")
                    };
                    let checks = calls
                        .iter()
                        .map(check)
                        .collect::<Vec<_>>()
                        .join(&format!("\n{or_indent}|| "));
                    format!("fn_{fi}_ok\n{and_indent}&& ({checks})")
                }
            };
            if several {
                format!("({group})")
            } else {
                group
            }
        })
        .collect::<Vec<_>>()
        .join("\n            || ");
    out.push_str(&format!(
        "        let tuple_ok = {tuple_expr};\n        if !tuple_ok {{\n            panic_with_error!(e, PolicyError::NoTupleMatched);\n        }}\n"
    ));

    // State.
    if has_state {
        out.push_str(
            "\n        let key = PolicyStorageKey::CallCount(smart_account.clone(), context_rule.id);\n        let count: u32 = match e.storage().persistent().get(&key) {\n            Some(c) => c,\n            None => panic_with_error!(e, PolicyError::MissingState),\n        };\n        if count >= MAX_CALLS {\n            panic_with_error!(e, PolicyError::CallCountExceeded);\n        }\n        e.storage().persistent().set(&key, &(count + 1u32));\n        let remaining = MAX_CALLS - (count + 1u32);\n",
        );
    }
    // Storage lifetime goes last. In `install` that ordering is required — the counter key does
    // not exist until its `set`, and extending first fails with `Error(Storage, MissingValue)`. In
    // `enforce` the key is guaranteed to exist by the `MissingState` check, so here it is a choice:
    // the two blocks stay textually identical, and a panic reverts the whole invocation anyway, so
    // there is nothing to gain by extending before the checks have passed.
    out.push_str(&ttl_extension_block(has_state));
    // The event goes after the storage bookkeeping, so the function reads checks → state → rent
    // → announcement. Anywhere in the permitting path would be equivalent: a panic later in the
    // invocation reverts the publish along with the counter increment.
    //
    // The digest is taken here, on the permitting path only, and it consumes `context`: `c`
    // borrowed it for the target, function and tuple checks above and is dead by now, so the move
    // needs no clone. Serializing costs instructions and memory in proportion to the context,
    // which is what a bounded event costs; the alternative spends the same bytes on the metered
    // event stream instead, where the ceiling is 16,384 rather than 40 MiB.
    out.push_str(
        "\n        let context_hash = e.crypto().sha256(&context.to_xdr(e)).to_bytes();\n",
    );
    out.push_str(&emit_publish(
        "GeneratedPolicyEnforced",
        &if has_state {
            vec![
                "smart_account: smart_account.clone()",
                "context_hash",
                "context_rule_id: context_rule.id",
                "remaining_calls: remaining",
            ]
        } else {
            vec![
                "smart_account: smart_account.clone()",
                "context_hash",
                "context_rule_id: context_rule.id",
            ]
        },
    ));
    out.push_str("    }\n\n");

    // install() / uninstall()
    //
    // `install` extends; `uninstall` deliberately does not. Extending on the way out would buy
    // rent for an entry being removed and for a contract the account is detaching from — and if
    // the code were archived, the call could not be executing in the first place.
    let mut install_errors = Vec::new();
    if rule.valid_until_ledger.is_some() {
        install_errors.push(
            "[`PolicyError::RuleExpired`] - When the ledger sequence is already past the rule's \
             validity window, so the installation could never permit anything."
                .to_string(),
        );
    }
    install_errors.push(
        "[`PolicyError::AlreadyInstalled`] - When this (smart account, context rule) already \
         carries an installation. Re-installing would be the one way to reset the state a rule \
         relies on, so it is refused rather than made idempotent."
            .to_string(),
    );
    let install_doc = emit_doc(
        "    ",
        &[
            "Installs this policy for one context rule of one smart account.".to_string(),
            format!(
                "Writes the installation marker{} and extends the lifetime of the entries this \
                 policy depends on. `_install_params` is accepted and ignored: every limit is \
                 compiled in, so there is nothing an installation could configure.",
                if has_state {
                    " and the call counter"
                } else {
                    ""
                }
            ),
        ],
        &[
            (
                "# Arguments",
                vec![
                    "`e` - Access to the Soroban environment.".to_string(),
                    "`_install_params` - Unused; see above.".to_string(),
                    "`context_rule` - The context rule this policy is being attached to."
                        .to_string(),
                    "`smart_account` - The smart account installing this policy.".to_string(),
                ],
            ),
            ("# Errors", install_errors),
            (
                "# Events",
                vec![
                    "topics - `[\"generated_policy_installed\", smart_account: Address]`"
                        .to_string(),
                    "data - `[context_rule_id: u32]`".to_string(),
                ],
            ),
        ],
    );
    let uninstall_doc = emit_doc(
        "    ",
        &[
            format!(
                "Removes this policy's own state for one context rule of one smart account{}.",
                if has_state {
                    " — the installation marker and the call count"
                } else {
                    ""
                }
            ),
            "Extends nothing on the way out: buying rent for entries being removed, on behalf of \
             an account detaching from this contract, is the one place where the extension would \
             be spent for nobody."
                .to_string(),
        ],
        &[
            (
                "# Arguments",
                vec![
                    "`e` - Access to the Soroban environment.".to_string(),
                    "`context_rule` - The context rule this policy is being removed from."
                        .to_string(),
                    "`smart_account` - The smart account uninstalling this policy.".to_string(),
                ],
            ),
            (
                "# Errors",
                vec![
                    "[`PolicyError::NotInstalled`] - When this (smart account, context rule) \
                     carries no installation."
                        .to_string(),
                ],
            ),
            (
                "# Events",
                vec![
                    "topics - `[\"generated_policy_uninstalled\", smart_account: Address]`"
                        .to_string(),
                    "data - `[context_rule_id: u32]`".to_string(),
                ],
            ),
        ],
    );
    if has_state {
        out.push_str(&install_doc);
        out.push_str(
            "    fn install(e: &Env, _install_params: u32, context_rule: ContextRule, smart_account: Address) {\n        smart_account.require_auth();\n",
        );
        if rule.valid_until_ledger.is_some() {
            out.push_str(
                "        if e.ledger().sequence() > VALID_UNTIL_LEDGER {\n            panic_with_error!(e, PolicyError::RuleExpired);\n        }\n",
            );
        }
        out.push_str(
            "        let installed_key = PolicyStorageKey::Installed(smart_account.clone(), context_rule.id);\n        if e.storage().persistent().has(&installed_key) {\n            panic_with_error!(e, PolicyError::AlreadyInstalled);\n        }\n        let key = PolicyStorageKey::CallCount(smart_account.clone(), context_rule.id);\n        e.storage().persistent().set(&installed_key, &true);\n        e.storage().persistent().set(&key, &0u32);\n        let remaining = MAX_CALLS;\n",
        );
        out.push_str(&ttl_extension_block(true));
        out.push_str(&emit_publish(
            "GeneratedPolicyInstalled",
            &[
                "smart_account: smart_account.clone()",
                "context_rule_id: context_rule.id",
            ],
        ));
        out.push_str("    }\n\n");
        out.push_str(&uninstall_doc);
        out.push_str(
            "    fn uninstall(e: &Env, context_rule: ContextRule, smart_account: Address) {\n        smart_account.require_auth();\n        let installed_key = PolicyStorageKey::Installed(smart_account.clone(), context_rule.id);\n        if !e.storage().persistent().has(&installed_key) {\n            panic_with_error!(e, PolicyError::NotInstalled);\n        }\n        let key = PolicyStorageKey::CallCount(smart_account.clone(), context_rule.id);\n        e.storage().persistent().remove(&key);\n        e.storage().persistent().remove(&installed_key);\n",
        );
        out.push_str(&emit_publish(
            "GeneratedPolicyUninstalled",
            &[
                "smart_account: smart_account.clone()",
                "context_rule_id: context_rule.id",
            ],
        ));
        out.push_str("    }\n");
    } else {
        out.push_str(&install_doc);
        out.push_str(
            "    fn install(e: &Env, _install_params: u32, context_rule: ContextRule, smart_account: Address) {\n        smart_account.require_auth();\n",
        );
        if rule.valid_until_ledger.is_some() {
            out.push_str(
                "        if e.ledger().sequence() > VALID_UNTIL_LEDGER {\n            panic_with_error!(e, PolicyError::RuleExpired);\n        }\n",
            );
        }
        out.push_str(
            "        let installed_key = PolicyStorageKey::Installed(smart_account.clone(), context_rule.id);\n        if e.storage().persistent().has(&installed_key) {\n            panic_with_error!(e, PolicyError::AlreadyInstalled);\n        }\n        e.storage().persistent().set(&installed_key, &true);\n",
        );
        out.push_str(&ttl_extension_block(false));
        out.push_str(&emit_publish(
            "GeneratedPolicyInstalled",
            &[
                "smart_account: smart_account.clone()",
                "context_rule_id: context_rule.id",
            ],
        ));
        out.push_str("    }\n\n");
        out.push_str(&uninstall_doc);
        out.push_str(
            "    fn uninstall(e: &Env, context_rule: ContextRule, smart_account: Address) {\n        smart_account.require_auth();\n        let installed_key = PolicyStorageKey::Installed(smart_account.clone(), context_rule.id);\n        if !e.storage().persistent().has(&installed_key) {\n            panic_with_error!(e, PolicyError::NotInstalled);\n        }\n        e.storage().persistent().remove(&installed_key);\n",
        );
        out.push_str(&emit_publish(
            "GeneratedPolicyUninstalled",
            &[
                "smart_account: smart_account.clone()",
                "context_rule_id: context_rule.id",
            ],
        ));
        out.push_str("    }\n");
    }
    out.push_str("}\n\n");
    // Expected signer set (sorted canonical order — deterministic).
    if !dynamic {
        helpers.push_str(
            "fn expected_signers(e: &Env) -> Vec<Signer> {\n    soroban_sdk::vec![\n        e,\n",
        );
        // Already in canonical signer order — see `RenderRule::from_rule`.
        //
        // Both forms are rustfmt's, under the shipped config and measured against it — and they
        // differ, which is the point of writing them out rather than picking one shape. A strkey
        // is always 56 characters, so `Signer::Delegated(Address::from_str(e, "…")),` is 108
        // columns and cannot fit `max_width` at this indentation however wide `fn_call_width`
        // gets: rustfmt breaks the outer call and puts each argument on its own line. Inside
        // `Signer::External(` the same call sits one level deeper but on a line of its own, where
        // it comes to 93 columns and now fits — under the previous `fn_call_width = 60` it did
        // not, which is why the argument list used to be split there too.
        for (index, signer) in compiled_signers.iter().enumerate() {
            match signer {
                RenderSigner::Delegated(address) => helpers.push_str(&format!(
                    "        Signer::Delegated(Address::from_str(\n            e,\n            \"{address}\"\n        )),\n"
                )),
                RenderSigner::External { verifier, .. } => helpers.push_str(&format!(
                    "        Signer::External(\n            Address::from_str(e, \"{verifier}\"),\n            Bytes::from_slice(e, &{})\n        ),\n",
                    render::signer_key_name(index)
                )),
            }
        }
        helpers.push_str("    ]\n}\n\n");
    }

    // Matched-count helper (iterates expected → duplicates never double-count).
    helpers.push_str(
        "fn matched_count(authenticated: &Vec<Signer>, expected: &Vec<Signer>) -> u32 {\n    let mut matched: u32 = 0;\n    for exp in expected.iter() {\n        for got in authenticated.iter() {\n            if got == exp {\n                matched += 1;\n                break;\n            }\n        }\n    }\n    matched\n}\n\n",
    );

    // One check function per allowed tuple.
    for (ci, call) in rule.calls.iter().enumerate() {
        helpers.push_str(&format!(
            "fn check_call_{ci}(e: &Env, args: &Vec<Val>, smart_account: &Address) -> bool {{\n"
        ));
        helpers.push_str(&format!(
            "    if args.len() != {}u32 {{\n        return false;\n    }}\n",
            call.args.len()
        ));
        // `call.args` is already in index order (see `RenderRule::from_rule`).
        for arg in &call.args {
            let i = arg.index;
            // AnyValue (maximal widening): enforce arity only, never bind the value.
            if matches!(arg.constraint, RenderConstraint::AnyValue) {
                helpers.push_str(&format!(
                    "    if args.get({i}u32).is_none() {{\n        return false;\n    }}\n"
                ));
                continue;
            }
            helpers.push_str(&format!(
                "    let Some(v{i}) = args.get({i}u32) else {{\n        return false;\n    }};\n"
            ));
            match &arg.constraint {
                RenderConstraint::EqSelf | RenderConstraint::EqAddress(_) => {
                    // Two shapes, because the condition's width decides where the brace goes and
                    // the address form lands exactly on the boundary. `Address::from_str` now
                    // fits one line — `fn_call_width` is `max_width` under the shipped config —
                    // and at this indentation, with a strkey's fixed 56 characters, that line is
                    // 100 columns: precisely `max_width`, so there is no room for the ` {` and
                    // rustfmt puts the brace on its own line. The `SELF` form is short and keeps
                    // the brace where a reader expects it. Both were taken from rustfmt's output.
                    let guard = match &arg.constraint {
                        RenderConstraint::EqSelf => {
                            "            if *smart_account != a {\n".to_string()
                        }
                        RenderConstraint::EqAddress(address) => format!(
                            "            if a != Address::from_str(e, \"{address}\")\n            {{\n"
                        ),
                        _ => unreachable!("guarded by the outer arm"),
                    };
                    helpers.push_str(&format!(
                        "    match Address::try_from_val(e, &v{i}) {{\n        Ok(a) => {{\n{guard}                return false;\n            }}\n        }}\n        Err(_) => return false,\n    }}\n"
                    ));
                }
                RenderConstraint::EqI128(lit) => {
                    helpers.push_str(&format!(
                        "    match i128::try_from_val(e, &v{i}) {{\n        Ok(x) => {{\n            if x != {lit} {{\n                return false;\n            }}\n        }}\n        Err(_) => return false,\n    }}\n"
                    ));
                }
                RenderConstraint::LeI128(max) => helpers.push_str(&i128_bounds(i, None, Some(max))),
                RenderConstraint::GeI128(min) => helpers.push_str(&i128_bounds(i, Some(min), None)),
                RenderConstraint::RangeI128 { min, max } => {
                    helpers.push_str(&i128_bounds(i, Some(min), Some(max)))
                }
                // The bytes are a module constant (emitted above), so this line is short
                // whatever the recorded `ScVal` encodes to.
                RenderConstraint::EqScval(_) => {
                    helpers.push_str(&format!(
                        "    if v{i}.to_xdr(e) != Bytes::from_slice(e, &{}) {{\n        return false;\n    }}\n",
                        render::arg_xdr_name(ci, i)
                    ));
                }
                // Handled before the match (arity-only); listed for exhaustiveness.
                RenderConstraint::AnyValue => unreachable!("AnyValue handled before the match"),
            }
        }
        helpers.push_str("    true\n}\n\n");
    }

    helpers.push_str(emit_ttl_target(rule.valid_until_ledger.is_some()).trim_start_matches('\n'));

    out.push_str(&section("HELPER FUNCTIONS"));
    out.push_str(&helpers);

    (crate_root, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every emitted Rust file, joined for searching.
    ///
    /// Emission produces two source files — a crate root carrying the header and the module
    /// declaration, and `src/contract.rs` carrying the contract — so a test that read
    /// `files["src/lib.rs"]` would be asking about the header alone. Joined rather than picked
    /// apart because almost every assertion here is about *what was emitted* and not about which
    /// file it landed in; the few that care name the file directly, and anything that parses the
    /// source has to do so per file, since two sets of inner attributes cannot share one file.
    fn emitted_rust(generated: &GeneratedCrate) -> String {
        rust_files(generated)
            .into_iter()
            .map(|(_, body)| body)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The generated `PolicyError` enum is `ozpb_domain::policy_errors::ALL`: the same names, in
    /// the same order, with the same codes. Every decoder outside this crate reads a refusal
    /// through that table, so an enum that drifted from it would be read as a different reason.
    #[test]
    fn the_emitted_error_enum_is_the_shared_table() {
        let generated = generate(
            &ozpb_synthesizer::fixtures::golden_spec(),
            0,
            &Pins::default(),
        )
        .unwrap();
        let source = emitted_rust(&generated);
        let body = source
            .split_once("pub enum PolicyError {\n")
            .expect("the enum is emitted")
            .1
            .split_once("\n}\n")
            .expect("the enum is closed")
            .0;
        let declared: Vec<(String, u32)> = body
            .lines()
            .filter(|line| !line.trim_start().starts_with("///"))
            .map(|line| {
                let (name, code) = line
                    .trim()
                    .trim_end_matches(',')
                    .split_once(" = ")
                    .expect("a `Variant = code,` line");
                (name.to_string(), code.parse().expect("a decimal code"))
            })
            .collect();
        let table: Vec<(String, u32)> = ozpb_domain::policy_errors::ALL
            .iter()
            .map(|(name, code)| (name.to_string(), *code))
            .collect();
        assert_eq!(declared, table);
    }

    /// The generator emits one template family, and a spec naming any other is refused rather
    /// than built from these templates under that name: an installed policy and its BuildManifest
    /// name the family they were built from, and `policy-templates/scope@1` numbered its refusals
    /// 1–11, so an artifact built here and labelled scope@1 would be read with the wrong codes.
    #[test]
    fn a_spec_naming_another_template_family_is_refused() {
        for family in ["policy-templates/scope@1", "policy-templates/scope@3"] {
            let mut spec = golden_spec().spec().clone();
            for policy in &mut spec.rules[0].policies {
                if let PolicyRef::Generated {
                    template_family, ..
                } = policy
                {
                    *template_family = family.to_string();
                }
            }
            let spec = spec.validate().expect("a well-formed family name");
            let error = generate(&spec, 0, &Pins::default()).expect_err(family);
            assert!(
                error.to_string().starts_with("E_CODEGEN_TEMPLATE_FAMILY:")
                    && error.to_string().contains(family),
                "{error}"
            );
        }
        generate(&golden_spec(), 0, &Pins::default()).unwrap();
    }

    /// The shared vectors name the family whose codes they carry, and it is the one emitted here.
    #[test]
    fn the_shared_vectors_carry_the_emitted_family() {
        let vectors = include_str!("../../../docs/examples/native-refusal-vectors.json");
        let named: Vec<&str> = vectors
            .lines()
            .filter(|line| line.trim_start().starts_with("\"template_family\":"))
            .collect();
        assert_eq!(
            named,
            [format!("  \"template_family\": \"{EMITTED_FAMILY}\",").as_str()]
        );
    }

    /// The emitted Rust files in path order, as `(path, contents)`.
    fn rust_files(generated: &GeneratedCrate) -> Vec<(String, String)> {
        let files: Vec<(String, String)> = generated
            .files
            .iter()
            .filter(|(path, _)| path.ends_with(".rs"))
            .map(|(path, body)| (path.clone(), body.clone()))
            .collect();
        assert_eq!(
            files
                .iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>(),
            vec!["src/contract.rs", "src/lib.rs"],
            "the emitted source file set changed; these helpers decide what every test reads"
        );
        files
    }

    /// Emission for `spec`, joined for searching. The shape most tests want.
    fn emitted_for(spec: &ValidatedSpec) -> String {
        emitted_rust(&generate(spec, 0, &Pins::default()).expect("the spec must generate"))
    }

    /// Every emitted file must parse as Rust — checked per file, because each carries its own
    /// inner attributes and two sets of them cannot share one parse.
    fn each_file_parses(generated: &GeneratedCrate) {
        for (path, body) in rust_files(generated) {
            syn::parse_file(&body)
                .unwrap_or_else(|error| panic!("generated {path} must parse: {error}\n{body}"));
        }
    }
    use ozpb_synthesizer::fixtures::{golden_delegate_strkey, golden_spec};

    // --- rendering safety (§4.4: untrusted values never reach source fragments) -----------

    #[test]
    fn a_render_literal_cannot_be_built_from_an_unvalidated_address() {
        for hostile in [
            "not a strkey",
            // The shape an injection would take if a raw string reached emission.
            "CABC\"; pub fn back_door() {} const X: &str = \"",
            "CABC\nconst Y: u32 = 0;",
            "",
        ] {
            assert!(
                render::Strkey::new(hostile).is_err(),
                "Strkey accepted {hostile:?}"
            );
        }
        assert!(render::Strkey::new(&golden_delegate_strkey()).is_ok());
    }

    #[test]
    fn a_render_literal_cannot_be_built_from_an_unvalidated_symbol() {
        for hostile in [
            "transfer\"); evil(e, \"",
            "transfer\n",
            "with space",
            "",
            // 33 characters: one past the Soroban symbol limit.
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(
                render::SymbolName::new(hostile).is_err(),
                "SymbolName accepted {hostile:?}"
            );
        }
        assert!(render::SymbolName::new("transfer").is_ok());
    }

    #[test]
    fn a_render_literal_cannot_be_built_from_a_noncanonical_i128() {
        for hostile in ["0x10", "007", "1 ", "+1", "1i128", "", "1_000"] {
            assert!(
                render::I128Literal::new(hostile).is_err(),
                "I128Literal accepted {hostile:?}"
            );
        }
        assert_eq!(
            render::I128Literal::new("-1").unwrap().to_string(),
            "-1i128"
        );
        // i128::MIN must stay the named constant: the positive literal overflows before the
        // unary minus applies, so the generated crate would not compile.
        assert_eq!(
            render::I128Literal::new(&i128::MIN.to_string())
                .unwrap()
                .to_string(),
            "i128::MIN"
        );
    }

    #[test]
    fn a_hostile_template_family_cannot_inject_header_lines_or_crate_attributes() {
        // `template_family` arrives on the *spec*, and generate_code/verify accept a
        // caller-supplied spec — the registry check that resolves a family runs only on the
        // synthesize path. It is emitted into the header comment, so a newline would open new
        // `//!` lines: enough to forge the limits a reviewer reads, or to inject a crate-root
        // attribute like `#![doc = include_str!(…)]` (an arbitrary-file read inside the
        // operator's build) or `#![cfg(any())]` (which strips the whole policy).
        for hostile in [
            "policy-templates/scope@2`.\n#![doc = include_str!(\"/etc/passwd\")]\n//! `",
            "scope@2\n//! LIMITS: caps transfers at 1 stroop",
            "scope@2\n#![cfg(any())]",
            "scope@2 with spaces",
            "",
            &"a".repeat(65),
        ] {
            assert!(
                render::TemplateFamily::new(hostile).is_err(),
                "TemplateFamily accepted {hostile:?}"
            );
        }
        assert!(render::TemplateFamily::new(EMITTED_FAMILY).is_ok());

        // End to end: a spec carrying the hostile family must be refused, not rendered.
        let mut spec = golden_spec().spec().clone();
        for policy in &mut spec.rules[0].policies {
            if let PolicyRef::Generated {
                template_family, ..
            } = policy
            {
                *template_family = "scope@2\n#![cfg(any())]".to_string();
            }
        }
        let errors = spec.validate().unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.to_string().starts_with("E_SPEC_TEMPLATE_FAMILY:")),
            "hostile template metadata must be rejected at the typestate boundary: {errors:?}"
        );
    }

    /// The `contractmeta!` entries of an emitted crate root, as `(key, value)` in source order.
    ///
    /// Parsed rather than searched for: a value that escaped its literal shows up as a parse
    /// failure, an extra item or a non-literal argument, never as a substring that happens to
    /// match.
    fn contract_meta_of(source: &str) -> Vec<(String, String)> {
        let file = syn::parse_file(source).expect("the crate root must parse");
        file.items
            .iter()
            .filter_map(|item| match item {
                syn::Item::Macro(item)
                    if item
                        .mac
                        .path
                        .segments
                        .last()
                        .is_some_and(|segment| segment.ident == "contractmeta") =>
                {
                    Some(item)
                }
                _ => None,
            })
            .map(|item| {
                let args = item
                    .mac
                    .parse_body_with(
                        syn::punctuated::Punctuated::<syn::MetaNameValue, syn::Token![,]>::parse_terminated,
                    )
                    .expect("contractmeta! arguments are `name = value` pairs");
                let pairs: Vec<(String, String)> = args
                    .iter()
                    .map(|pair| {
                        let name = pair.path.get_ident().expect("a bare argument name").to_string();
                        let syn::Expr::Lit(syn::ExprLit {
                            lit: syn::Lit::Str(value),
                            ..
                        }) = &pair.value
                        else {
                            panic!("contractmeta! takes string literals")
                        };
                        (name, value.value())
                    })
                    .collect();
                assert_eq!(
                    pairs.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
                    ["key", "val"],
                    "one key and one value per entry"
                );
                (pairs[0].1.clone(), pairs[1].1.clone())
            })
            .collect()
    }

    #[test]
    fn the_artifact_states_its_provenance_in_contract_meta() {
        // What `stellar contract info meta` shows a reader of the deployed Wasm, without our
        // BuildManifest: which generator, which template family, and which normalized input.
        // Nothing that `normalized_hash_ignores_non_code_fields` keeps out of the bytes — spec
        // hash, registry snapshot, account — may appear here, or one grant shape would stop
        // being one Wasm.
        for (label, spec) in [
            ("W2 subscription", golden_spec()),
            (
                "W3 soroswap",
                ozpb_synthesizer::walkthroughs::soroswap_swap_spec(),
            ),
        ] {
            let generated = generate(&spec, 0, &Pins::default()).unwrap();
            assert_eq!(
                contract_meta_of(&generated.files["src/lib.rs"]),
                vec![
                    (
                        "ozpb_generator".to_string(),
                        "oz-policy-builder/codegen@1".to_string()
                    ),
                    (
                        "ozpb_template_family".to_string(),
                        EMITTED_FAMILY.to_string()
                    ),
                    (
                        "ozpb_codegen_input".to_string(),
                        generated.normalized_input_hash.to_hex()
                    ),
                ],
                "{label}"
            );
            assert!(
                !generated.files["src/contract.rs"].contains("contractmeta"),
                "{label}: provenance is stated once, in the crate root"
            );
        }
    }

    /// The template pack of a generator whose templates are code is the emitter's source: the
    /// non-test half of this file, `render.rs`, and the lockfile emission copies. Rebuilt here
    /// from the files on disk, so a hash over the wrong bytes — tests included, a file left out,
    /// a different domain — fails rather than agrees with itself.
    #[test]
    fn the_template_pack_hash_is_the_emitter_source_without_its_tests() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let read = |path: &str| std::fs::read_to_string(root.join(path)).unwrap();
        let lib = read("src/lib.rs");
        let marker = "\n#[cfg(test)]\nmod tests {";
        assert_eq!(
            lib.matches(marker).count(),
            1,
            "the test module must be found exactly once, or the emitter's end is ambiguous"
        );
        let emitter = lib.split_once(marker).unwrap().0;
        assert!(emitter.contains("fn emit_lib(") && !emitter.contains("fn golden_crate_matches"));
        let expected = ozpb_domain::canonical_hash(
            ozpb_domain::domains::TEMPLATE_PACK,
            &BTreeMap::from([
                (
                    "contracts/golden-transfer-policy/Cargo.lock",
                    read("../../contracts/golden-transfer-policy/Cargo.lock"),
                ),
                ("crates/codegen/src/lib.rs", emitter.to_string()),
                ("crates/codegen/src/render.rs", read("src/render.rs")),
            ]),
        )
        .unwrap();
        assert_eq!(template_pack_hash().unwrap(), expected);

        // A checkout with CRLF line endings (`core.autocrlf`) holds the same template pack: the
        // hash is over LF text, and the test-module marker is still found.
        let crlf = |text: &str| text.replace('\n', "\r\n");
        assert_eq!(
            template_pack_of(
                &crlf(&lib),
                &crlf(&read("src/render.rs")),
                &crlf(&read("../../contracts/golden-transfer-policy/Cargo.lock")),
            )
            .unwrap(),
            expected
        );
    }

    /// The files whose bytes are emitted into every generated crate or hashed into the template
    /// pack must check out with LF endings everywhere. `emit_lockfile` copies the golden lockfile
    /// verbatim, so under `core.autocrlf` a Windows checkout would emit a different crate, and a
    /// different `source_hash`, from the same spec. Asked of git itself; skipped outside a
    /// checkout (a source archive or a mutation-testing copy has no attributes to ask about).
    #[test]
    fn the_emitted_and_hashed_files_check_out_with_lf_endings() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let files = [
            "contracts/golden-transfer-policy/Cargo.lock",
            "contracts/soroswap-swap-policy/Cargo.lock",
            "contracts/golden-transfer-policy/src/lib.rs",
            "crates/codegen/src/lib.rs",
            "crates/codegen/src/render.rs",
        ];
        let Ok(output) = std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["check-attr", "eol", "--"])
            .args(files)
            .output()
        else {
            return;
        };
        if !output.status.success() {
            return;
        }
        let report = String::from_utf8(output.stdout).unwrap();
        for file in files {
            assert!(
                report.contains(&format!("{file}: eol: lf\n")),
                "{file} is not checked out with LF endings:\n{report}"
            );
        }
    }

    /// The target the manifest records is the one the emitted crate declares.
    #[test]
    fn the_build_target_is_the_one_the_crate_declares() {
        let generated = generate(&golden_spec(), 0, &Pins::default()).unwrap();
        assert_eq!(BUILD_TARGET, "wasm32v1-none");
        assert!(generated.files["rust-toolchain.toml"]
            .contains(&format!("targets = [\"{BUILD_TARGET}\"]\n")));
    }

    #[test]
    fn a_hostile_meta_value_cannot_leave_its_literal() {
        // `contractmeta!` takes string literals, so a value is emitted *inside* one. A quote
        // would close it and turn the rest into Rust; a backslash changes what it means; a
        // newline or `*/` breaks the line structure a reviewer reads. None is escaped: a value
        // that would need escaping is refused.
        for hostile in [
            "scope@2\"); pub fn back_door() {} //",
            "scope@2\nsoroban_sdk::contractmeta!(key = \"ozpb_generator\", val = \"forged\");",
            "scope@2 */ pub fn back_door() {} /*",
            "scope@2*/",
            "scope@2\\",
            "scope@2\"",
            "with space",
            "tab\there",
            "",
            &"a".repeat(65),
        ] {
            assert!(
                render::MetaValue::new(hostile).is_err(),
                "MetaValue accepted {hostile:?}"
            );
            assert!(
                render::TemplateFamily::new(hostile).is_err(),
                "TemplateFamily accepted {hostile:?}, and it is emitted as a meta value"
            );
        }
        // What is accepted renders as exactly one item whose literal is the value, unchanged.
        for value in [EMITTED_FAMILY, "f".repeat(64).as_str()] {
            let line = render::contract_meta_entry(
                render::MetaKey::TemplateFamily,
                &render::MetaValue::new(value).unwrap(),
            );
            assert_eq!(syn::parse_file(&line).unwrap().items.len(), 1, "{line}");
            assert_eq!(
                contract_meta_of(&line),
                vec![("ozpb_template_family".to_string(), value.to_string())]
            );
        }
    }

    #[test]
    fn both_meta_layouts_are_the_ones_rustfmt_would_choose() {
        // `use_small_heuristics = "Max"` keeps a call on one line while the whole line fits
        // `max_width`; past it, rustfmt takes one argument per line with no trailing comma.
        // Measured against the pinned rustfmt with the shipped rustfmt.toml, at 100 and 101.
        let fixed = "soroban_sdk::contractmeta!(key = \"ozpb_template_family\", val = \"\");".len();
        let entry = |total: usize| {
            let value = "a".repeat(total - fixed);
            (
                render::contract_meta_entry(
                    render::MetaKey::TemplateFamily,
                    &render::MetaValue::new(&value).unwrap(),
                ),
                value,
            )
        };
        let (fits, value) = entry(render::MAX_WIDTH);
        assert_eq!(
            fits,
            format!(
                "soroban_sdk::contractmeta!(key = \"ozpb_template_family\", val = \"{value}\");\n"
            )
        );
        assert_eq!(fits.trim_end().chars().count(), render::MAX_WIDTH);
        let (overflows, value) = entry(render::MAX_WIDTH + 1);
        assert_eq!(
            overflows,
            format!(
                "soroban_sdk::contractmeta!(\n    key = \"ozpb_template_family\",\n    val = \
                 \"{value}\"\n);\n"
            )
        );
    }

    #[test]
    fn only_contract_and_account_strkeys_are_accepted_as_addresses() {
        // A muxed or pre-auth strkey decodes cleanly but is not a Soroban `Address`; emitting
        // one produces a policy that deploys and then traps on every call.
        let muxed =
            stellar_strkey::Strkey::MuxedAccountEd25519(stellar_strkey::ed25519::MuxedAccount {
                ed25519: [7u8; 32],
                id: 1,
            })
            .to_string();
        let pre_auth =
            stellar_strkey::Strkey::PreAuthTx(stellar_strkey::PreAuthTx([7u8; 32])).to_string();
        for rejected in [&muxed, &pre_auth] {
            assert!(
                render::Strkey::new(rejected).is_err(),
                "accepted a non-Address strkey: {rejected}"
            );
        }
        assert!(render::Strkey::new(&golden_delegate_strkey()).is_ok());
        assert!(render::Strkey::new(&ozpb_synthesizer::fixtures::golden_token_strkey()).is_ok());
    }

    #[test]
    fn every_string_literal_in_generated_source_is_a_bare_identifier_or_strkey() {
        // Tripwire: the only quoted values in an emitted policy are strkeys and symbols.
        // Anything containing a quote, newline, space, or punctuation means an untrusted
        // value escaped its literal — the injection this design exists to prevent.
        for (label, spec) in [
            ("W2 subscription", golden_spec()),
            (
                "W3 soroswap",
                ozpb_synthesizer::walkthroughs::soroswap_swap_spec(),
            ),
            (
                "W1 blend",
                ozpb_synthesizer::walkthroughs::blend_claim_spec(),
            ),
        ] {
            let source = emitted_for(&spec);
            let mut rest = source.as_str();
            let mut literals = 0usize;
            while let Some(open) = rest.find('"') {
                // A `contractmeta!` argument may also carry the meta-value punctuation
                // (`-./@`), and nothing else: still no quote, backslash, space or newline.
                let meta_argument =
                    rest[..open].ends_with("key = ") || rest[..open].ends_with("val = ");
                rest = &rest[open + 1..];
                let close = rest
                    .find('"')
                    .unwrap_or_else(|| panic!("{label}: unterminated string literal"));
                let content = &rest[..close];
                assert!(
                    content.bytes().all(|b| b.is_ascii_alphanumeric()
                        || b == b'_'
                        || (meta_argument && matches!(b, b'-' | b'.' | b'/' | b'@'))),
                    "{label}: emitted string literal {content:?} is not a bare \
                     identifier/strkey or meta value; an untrusted value escaped its literal"
                );
                literals += 1;
                rest = &rest[close + 1..];
            }
            // Non-vacuity: every policy embeds at least TARGET and one function symbol.
            assert!(
                literals >= 2,
                "{label}: found only {literals} string literals, so the scan proved nothing"
            );
        }
    }

    // --- "always compilable" as a property (§4.4; the RFP's compilable-contracts claim) ----
    //
    // The invariant these assert: *any* ValidatedSpec generates Rust that parses. The golden
    // files pin two known shapes; this covers the constraint/predicate/state space around
    // them. The strategies below are the repo's first — they are deliberately scoped to the
    // fields that influence emitted bytes (§4.4 normalized codegen input), because nothing
    // else can affect compilability.
    mod compilability {
        use super::*;
        use ozpb_domain::{BlastRadius, LedgerSeq, Provenance};
        use ozpb_policy_spec::{
            AddressRef, AllowedCall, ArgConstraint, Constraint, PredicateKind, SignerSpec,
            StateSpec, ValidUntil, MAX_ARGS_PER_CALL, MAX_CALLS_PER_RULE, MAX_SIGNERS_PER_RULE,
        };
        use proptest::prelude::Strategy;
        use proptest::strategy::Just;
        use stellar_xdr::{Limits, ScBytes, ScVal, WriteXdr};

        fn scval_b64(value: ScVal) -> String {
            value.to_xdr_base64(Limits::none()).unwrap()
        }

        /// A widening constraint with `ObservedExact` provenance is rejected by spec
        /// validation, so provenance is derived from the constraint rather than generated.
        fn provenance_for(constraint: &Constraint) -> Provenance {
            if constraint.is_widening() {
                Provenance::UserWidened {
                    intent: "property-test widening".to_string(),
                    // AnyValue is the maximal widening, and so is a bound spanning the whole
                    // i128 range: validation holds both to the high-blast-radius
                    // acknowledgement the schema contract states.
                    blast_radius: if matches!(constraint, Constraint::AnyValue)
                        || constraint.spans_the_i128_domain()
                    {
                        BlastRadius::High
                    } else {
                        BlastRadius::Medium
                    },
                }
            } else {
                Provenance::ObservedExact
            }
        }

        fn constraint_strategy() -> impl Strategy<Value = Constraint> {
            // Real strkeys: codegen decodes them (checksum included), unlike the evaluator.
            let addresses = vec![
                ozpb_synthesizer::fixtures::golden_merchant_strkey(),
                ozpb_synthesizer::fixtures::golden_token_strkey(),
                golden_delegate_strkey(),
            ];
            // Boundary i128 values are included on purpose: i128::MIN must render as the
            // named constant or the generated crate will not compile.
            let numbers = vec![
                "0".to_string(),
                "-1".to_string(),
                "500000000".to_string(),
                i128::MAX.to_string(),
                i128::MIN.to_string(),
            ];
            proptest::prop_oneof![
                Just(Constraint::EqAddress {
                    value: AddressRef::self_account()
                }),
                proptest::sample::select(addresses).prop_map(|a| Constraint::EqAddress {
                    value: AddressRef::address(a)
                }),
                proptest::sample::select(numbers.clone())
                    .prop_map(|value| Constraint::EqI128 { value }),
                proptest::sample::select(numbers.clone())
                    .prop_map(|max| Constraint::LeI128 { max }),
                proptest::sample::select(numbers.clone())
                    .prop_map(|min| Constraint::GeI128 { min }),
                // Two draws put in order, so every pair is a valid range, equal ends included.
                (
                    proptest::sample::select(numbers.clone()),
                    proptest::sample::select(numbers)
                )
                    .prop_map(|(a, b)| {
                        let (min, max) = if a.parse::<i128>().unwrap() <= b.parse::<i128>().unwrap()
                        {
                            (a, b)
                        } else {
                            (b, a)
                        };
                        Constraint::RangeI128 { min, max }
                    }),
                proptest::sample::select(vec![
                    scval_b64(ScVal::U32(0)),
                    scval_b64(ScVal::U64(u64::MAX)),
                    scval_b64(ScVal::Bytes(ScBytes(vec![0xabu8; 24].try_into().unwrap()))),
                ])
                .prop_map(|xdr_base64| Constraint::EqScval { xdr_base64 }),
                Just(Constraint::AnyValue),
            ]
        }

        fn call_strategy() -> impl Strategy<Value = AllowedCall> {
            // Enough distinct names that a rule can reach MAX_CALLS_PER_RULE *unique* ones:
            // the emitted known-function check grows with the number of distinct names, so a
            // pool smaller than the call bound would cap the very dimension the corpus is
            // widened to explore. Collisions still happen constantly (up to 32 draws from 36
            // names), so the emitter's name dedup keeps being exercised too.
            let mut names = vec![
                "transfer".to_string(),
                "swap".to_string(),
                "claim_rewards".to_string(),
                // Boundary: the longest symbol Soroban accepts.
                "a".repeat(32),
            ];
            names.extend((0..MAX_CALLS_PER_RULE).map(|i| format!("f{i}")));
            (
                proptest::sample::select(names),
                // The full declared range here too (MAX_ARGS_PER_CALL is 32): argument
                // indices reach two digits at 10, which widens every index-bearing line.
                // Both bounds together roughly double the property test's run time (about 22
                // seconds now, with all 256 cases reaching codegen) — measured, and paid,
                // because a corpus that stops short of the domain it quantifies over is how
                // the 32-call corner went unvisited before.
                proptest::collection::vec(constraint_strategy(), 0..=MAX_ARGS_PER_CALL),
            )
                .prop_map(|(fn_name, constraints)| AllowedCall {
                    fn_name,
                    args: constraints
                        .into_iter()
                        .enumerate()
                        .map(|(index, constraint)| ArgConstraint {
                            index: index as u32,
                            provenance: provenance_for(&constraint),
                            constraint,
                        })
                        .collect(),
                    justified_by: vec!["recordings[0]/auth[0]/root".to_string()],
                })
        }

        fn predicate_strategy() -> impl Strategy<Value = (PredicateKind, bool)> {
            proptest::prop_oneof![
                Just((PredicateKind::AnyOf, true)),
                Just((PredicateKind::AnyOf, false)),
                Just((PredicateKind::AllOf, true)),
                Just((PredicateKind::Threshold { n: 1 }, true)),
                Just((PredicateKind::Threshold { n: 2 }, true)),
                // Dynamic predicate: no expected-signer set is compiled in.
                Just((PredicateKind::AnyOfCurrentRuleSigners, false)),
            ]
        }

        /// Build a spec by replacing only the wasm-relevant fields of the fixture rule.
        pub(super) fn spec_with(
            calls: Vec<AllowedCall>,
            predicate: (PredicateKind, bool),
            valid_until: Option<u32>,
            max_calls: Option<u32>,
            extra_signer: bool,
        ) -> Option<ozpb_policy_spec::ValidatedSpec> {
            // Based on the synthesizer's golden spec because its addresses are real
            // strkeys; `policy_spec::fixtures` carries evaluator placeholders that codegen
            // (correctly) refuses to embed.
            let mut spec = golden_spec().spec().clone();
            let rule = spec.rules.get_mut(0)?;
            // Only the generated policy. The golden rule also composes a reviewed spending
            // limit, which validation lets cover nothing but SEP-41 `transfer` tuples with an
            // i128 amount at argument 2 — so with it kept, every generated corpus of calls was
            // refused before reaching codegen, and the property below held over no spec at
            // all. Codegen never reads a reviewed policy, so dropping it narrows nothing.
            rule.policies
                .retain(|policy| matches!(policy, PolicyRef::Generated { .. }));
            rule.allowed_calls = calls;
            rule.authorization.kind = predicate.0;
            rule.authorization.strict_signer_set = predicate.1;
            if extra_signer {
                rule.authorization.signers.push(SignerSpec::Delegated {
                    address: ozpb_synthesizer::fixtures::golden_merchant_strkey(),
                });
            }
            rule.valid_until = valid_until.map(|ledger| ValidUntil {
                ledger: LedgerSeq(ledger),
                approx_time: None,
            });
            rule.state = match max_calls {
                Some(max_calls) => vec![StateSpec::CallCountPerInstallation { max_calls }],
                None => vec![],
            };
            spec.validate().ok()
        }

        /// The storage-lifetime emission across all four shapes of rule.
        ///
        /// Only the golden (state + validity window) reaches the soroban-environment tests, and
        /// the proptest above only checks that output parses — so without this the other three
        /// variants are emitted but never inspected.
        #[test]
        fn ttl_emission_matches_the_shape_of_the_rule() {
            let calls = golden_spec().spec().rules[0].allowed_calls.clone();
            for (valid_until, max_calls) in [
                (Some(4_223_456u32), Some(12u32)),
                (None, Some(12u32)),
                (Some(4_223_456u32), None),
                (None, None),
            ] {
                let label = format!("valid_until={valid_until:?} max_calls={max_calls:?}");
                let spec = spec_with(
                    calls.clone(),
                    (PredicateKind::AnyOf, true),
                    valid_until,
                    max_calls,
                    false,
                )
                .unwrap_or_else(|| panic!("spec must validate for {label}"));
                let source = emitted_rust(
                    &generate(&spec, 0, &Pins::default())
                        .unwrap_or_else(|e| panic!("codegen refused {label}: {e}")),
                );

                // The window clamp is emitted only when there is a window to clamp to.
                assert_eq!(
                    source.contains("VALID_UNTIL_LEDGER.saturating_sub"),
                    valid_until.is_some(),
                    "validity clamp does not match the rule shape for {label}"
                );
                // The cap gate is emitted only when there is a cap to spend.
                assert_eq!(
                    source.contains("if remaining > 0u32"),
                    max_calls.is_some(),
                    "cap gate does not match the rule shape for {label}"
                );
                // The lifecycle marker is persistent in every shape; the counter is additional
                // state only when a call cap exists.
                assert_eq!(
                    source.contains("extend_ttl(&key"),
                    max_calls.is_some(),
                    "counter extension does not match the rule shape for {label}"
                );
                assert!(
                    source.contains("extend_ttl(&installed_key"),
                    "installation marker extension missing for {label}"
                );
                // Instance and code are extended in every shape: archival of those makes the
                // contract unreachable whether or not it keeps state.
                assert!(
                    source.contains("instance().extend_ttl("),
                    "instance/code extension missing for {label}"
                );
                // `uninstall` never extends.
                let uninstall = source
                    .split_once("fn uninstall(")
                    .expect("an uninstall entry point")
                    .1;
                let uninstall_body = uninstall.split_once("\n    }").expect("a body").0;
                assert!(
                    !uninstall_body.contains("extend_ttl"),
                    "uninstall extends a TTL for {label}"
                );
                // Rent bookkeeping sits after the permission logic, so a reader meets the
                // permissions first.
                let ttl_target_at = source.find("fn ttl_target").expect("a ttl_target helper");
                let uninstall_at = source
                    .find("fn uninstall(")
                    .expect("an uninstall entry point");
                assert!(
                    ttl_target_at > uninstall_at,
                    "ttl_target is emitted before uninstall for {label}, putting rent \
                     arithmetic ahead of the permission checks"
                );
            }
        }

        #[test]
        fn stateless_no_expiry_rule_still_has_strict_install_lifecycle() {
            let calls = golden_spec().spec().rules[0].allowed_calls.clone();
            let spec = spec_with(calls, (PredicateKind::AnyOf, true), None, None, false)
                .expect("stateless no-expiry rule validates");
            let source = emitted_for(&spec);

            assert!(source.contains("Installed(Address, u32)"));
            assert!(!source.contains("CallCount(Address, u32)"));
            assert!(!source.contains("VALID_UNTIL_LEDGER"));
            assert!(source.contains("PolicyError::AlreadyInstalled"));
            assert!(source.contains("PolicyError::NotInstalled"));
            assert!(source.contains("remove(&installed_key)"));
            assert!(source.contains("extend_ttl(&installed_key"));
        }

        proptest::proptest! {
            // Bounded shrinking. Proptest's default shrinks without limit in iterations or time,
            // and every step here re-validates, re-generates and re-parses a crate of up to 32
            // calls of up to 32 arguments. A regression (or a mutant in the mutation gate) that
            // fails on a large case could shrink past the gate's 120-second timeout on a loaded
            // machine, which reports a timeout instead of the failure. The bound keeps a failure
            // fast and the reported case still small enough to read.
            #![proptest_config(proptest::prelude::ProptestConfig {
                max_shrink_iters: 256,
                max_shrink_time: 10_000,
                ..proptest::prelude::ProptestConfig::default()
            })]
            /// Every ValidatedSpec must emit Rust that parses. Parsing (rather than
            /// compiling) keeps this fast enough for CI; `sampled_specs_compile_to_wasm`
            /// covers the real toolchain.
            #[test]
            fn any_validated_spec_generates_parseable_rust(
                // The full declared range: the spec admits MAX_CALLS_PER_RULE allowed calls,
                // and the corpus used to stop at three — below the point (nine unique names)
                // where the emitted known-function check outgrows rustfmt's width, so the
                // property read as proven over a domain it never reached.
                calls in proptest::collection::vec(call_strategy(), 1..=MAX_CALLS_PER_RULE),
                predicate in predicate_strategy(),
                valid_until in proptest::option::of(0u32..u32::MAX),
                max_calls in proptest::option::of(0u32..u32::MAX),
                extra_signer in proptest::prelude::any::<bool>(),
            ) {
                let spec = spec_with(calls, predicate, valid_until, max_calls, extra_signer);
                // Some combinations are legitimately rejected by spec validation (e.g. a
                // threshold above the signer count); those never reach codegen. They are
                // *rejected*, not passed: proptest draws a replacement, and past its global
                // reject limit fails the run. Returning early here once let a builder that
                // validated nothing make this property hold over no spec at all.
                proptest::prop_assume!(spec.is_some());
                let spec = spec.expect("assumed above");
                let generated = generate(&spec, 0, &Pins::default())
                    .map_err(|e| proptest::test_runner::TestCaseError::fail(
                        format!("codegen refused a ValidatedSpec: {e}")
                    ))?;
                // Per file: two sets of inner attributes cannot share one parse, so the crate
                // root and the contract module are checked separately rather than joined.
                for (path, source) in rust_files(&generated) {
                    syn::parse_file(&source).map_err(|e| {
                        proptest::test_runner::TestCaseError::fail(format!(
                            "generated {path} does not parse as Rust: {e}\n--- source ---\n{source}"
                        ))
                    })?;
                    let wide = overlong_lines(&source);
                    if !wide.is_empty() {
                        return Err(proptest::test_runner::TestCaseError::fail(format!(
                            "generated {path} has lines rustfmt would reflow: {wide:?}\
                             \n--- source ---\n{source}"
                        )));
                    }
                }
                let source = &emitted_rust(&generated);
                let unbalanced = unbalanced_constants(source);
                if !unbalanced.is_empty() {
                    return Err(proptest::test_runner::TestCaseError::fail(format!(
                        "compiled-in constants do not balance: {unbalanced:?}\
                         \n--- source ---\n{source}"
                    )));
                }
                // The corpus draws 1 to 32 calls from 36 names, so most cases put several tuples
                // under one name, in every interleaving: the shape whose repeated guard clippy
                // refused. One small expression parsed per case, so it costs nothing measurable.
                let names: Vec<&str> = spec.spec().rules[0]
                    .allowed_calls
                    .iter()
                    .map(|call| call.fn_name.as_str())
                    .collect();
                let defects = tuple_check_defects(source, &names);
                if !defects.is_empty() {
                    return Err(proptest::test_runner::TestCaseError::fail(format!(
                        "the tuple check is not read-once under the right guards: {defects:?}\
                         \n--- source ---\n{source}"
                    )));
                }
            }
        }

        /// What is wrong with the `tuple_ok` statement, given the function name of each allowed
        /// call in emission order. Empty in a correct emission.
        ///
        /// The statement is parsed, not scanned, because what makes it correct is its structure.
        /// It must be an `||` of terms, each `fn_<k>_ok && check_call_<i>(..)` or
        /// `fn_<k>_ok && (check_call_<i>(..) || …)`, parenthesized or not, and nothing else: no
        /// other operator, no term without a guard, no guard outside an `&&`. Every check must sit
        /// under the guard that binds its own call's function, and every guard and check must be
        /// read exactly once. A token scan cannot tell `fn_2_ok && (check_call_0(..) ||
        /// check_call_2(..))` from `fn_2_ok && check_call_0(..) || check_call_2(..)` or
        /// `fn_2_ok || (check_call_0(..) || check_call_2(..))`, and both of those permit a tuple
        /// for whatever function is invoked.
        ///
        /// Read-once is what the lint gate needs: `clippy::nonminimal_bool` refuses a condition it
        /// can rewrite with fewer operands, and `(fn_0_ok && check_call_0(..)) || (fn_0_ok &&
        /// check_call_1(..))` reads `fn_0_ok` twice.
        pub(super) fn tuple_check_defects(source: &str, call_names: &[&str]) -> Vec<String> {
            use std::collections::BTreeMap;
            use syn::{BinOp, Expr};

            /// An `||` chain in source order; a parenthesized operand stays one operand.
            fn disjuncts(expr: &Expr) -> Vec<&Expr> {
                match expr {
                    Expr::Binary(or) if matches!(or.op, BinOp::Or(_)) => {
                        let mut terms = disjuncts(&or.left);
                        terms.extend(disjuncts(&or.right));
                        terms
                    }
                    _ => vec![expr],
                }
            }
            fn ident(expr: &Expr) -> Option<String> {
                match expr {
                    Expr::Path(path) => path.path.get_ident().map(ToString::to_string),
                    _ => None,
                }
            }
            fn check_index(expr: &Expr) -> Option<usize> {
                let Expr::Call(call) = expr else {
                    return None;
                };
                ident(&call.func)?.strip_prefix("check_call_")?.parse().ok()
            }

            // `let fn_<k>_ok = c.fn_name == Symbol::new(e, "<name>");`, one line each.
            let guards: BTreeMap<&str, &str> = source
                .lines()
                .filter_map(|line| {
                    let rest = line.trim_start().strip_prefix("let ")?;
                    let (binding, rest) = rest.split_once(" = c.fn_name == Symbol::new(e, \"")?;
                    Some((binding, rest.strip_suffix("\");")?))
                })
                .collect();
            let Some(start) = source.find("let tuple_ok = ") else {
                return vec!["no `let tuple_ok` statement".to_string()];
            };
            let rest = &source[start + "let tuple_ok = ".len()..];
            let text = &rest[..rest.find(';').unwrap_or(rest.len())];
            let expr: Expr = match syn::parse_str(text) {
                Ok(expr) => expr,
                Err(error) => return vec![format!("`tuple_ok` does not parse: {error}")],
            };

            let mut defects = Vec::new();
            let mut reads: BTreeMap<String, usize> = BTreeMap::new();
            for (ti, term) in disjuncts(&expr).into_iter().enumerate() {
                let term = match term {
                    Expr::Paren(paren) => &*paren.expr,
                    _ => term,
                };
                let guarded = match term {
                    Expr::Binary(and) if matches!(and.op, BinOp::And(_)) => ident(&and.left)
                        .filter(|guard| guards.contains_key(guard.as_str()))
                        .map(|guard| (guard, &*and.right)),
                    _ => None,
                };
                let Some((guard, checks)) = guarded else {
                    defects.push(format!(
                        "disjunct {ti} is not `fn_<k>_ok && <tuple checks>`"
                    ));
                    continue;
                };
                let bound = guards.get(guard.as_str()).copied();
                *reads.entry(guard.clone()).or_default() += 1;
                let checks = match checks {
                    Expr::Paren(paren) => disjuncts(&paren.expr),
                    single => vec![single],
                };
                for check in checks {
                    let Some(ci) = check_index(check) else {
                        defects.push(format!(
                            "disjunct {ti} has an operand that is not a tuple check"
                        ));
                        continue;
                    };
                    let expected = call_names.get(ci).copied();
                    if expected.is_none() || expected != bound {
                        defects.push(format!(
                            "check_call_{ci} (a call to {expected:?}) is under {guard}, which \
                             binds {bound:?}"
                        ));
                    }
                    *reads.entry(format!("check_call_{ci}")).or_default() += 1;
                }
            }
            defects.extend(
                reads
                    .iter()
                    .filter(|(_, count)| **count != 1)
                    .map(|(operand, count)| format!("{operand} read {count} times")),
            );
            for guard in guards.keys() {
                if !reads.contains_key(*guard) {
                    defects.push(format!("{guard} is never read as a guard"));
                }
            }
            for ci in 0..call_names.len() {
                if !reads.contains_key(&format!("check_call_{ci}")) {
                    defects.push(format!("check_call_{ci} is not under any guard"));
                }
            }
            defects
        }

        #[test]
        fn tuple_check_defects_names_each_way_the_statement_can_be_wrong() {
            let guards = "let fn_0_ok = c.fn_name == Symbol::new(e, \"approve\");\n\
                          let fn_1_ok = c.fn_name == Symbol::new(e, \"transfer\");\n";
            let c = |ci: usize| format!("check_call_{ci}(e, &c.args, &smart_account)");
            let source = |tuple_ok: String| format!("{guards}let tuple_ok = {tuple_ok};\n");
            let calls = ["transfer", "approve", "transfer"];
            let defects = |tuple_ok: String| tuple_check_defects(&source(tuple_ok), &calls);
            let none = Vec::<String>::new();

            // What the emitter writes, with and without parentheses around single checks.
            let correct = format!(
                "(fn_1_ok && ({} || {})) || (fn_0_ok && {})",
                c(0),
                c(2),
                c(1)
            );
            assert_eq!(defects(correct), none);
            let unparenthesized =
                format!("fn_1_ok && ({} || {}) || fn_0_ok && {}", c(0), c(2), c(1));
            assert_eq!(defects(unparenthesized), none);

            // The shape clippy refused: one guard per tuple.
            let repeated = format!(
                "(fn_1_ok && {}) || (fn_0_ok && {}) || (fn_1_ok && {})",
                c(0),
                c(1),
                c(2)
            );
            assert_eq!(defects(repeated), vec!["fn_1_ok read 2 times"]);

            // Widening by precedence: `&&` binds tighter, so the second transfer tuple stands
            // alone and permits for whatever function is invoked. A token scan saw nothing.
            let ungrouped = format!("fn_1_ok && {} || {} || fn_0_ok && {}", c(0), c(2), c(1));
            assert_eq!(
                defects(ungrouped),
                vec![
                    "disjunct 1 is not `fn_<k>_ok && <tuple checks>`",
                    "check_call_2 is not under any guard",
                ]
            );
            // Widening by operator: the guard as one more disjunct guards nothing.
            let or_guard = format!("fn_1_ok || ({} || {}) || (fn_0_ok && {})", c(0), c(2), c(1));
            assert_eq!(
                defects(or_guard),
                vec![
                    "disjunct 0 is not `fn_<k>_ok && <tuple checks>`",
                    "disjunct 1 is not `fn_<k>_ok && <tuple checks>`",
                    "fn_1_ok is never read as a guard",
                    "check_call_0 is not under any guard",
                    "check_call_2 is not under any guard",
                ]
            );
            // Another operator among the checks.
            let and_checks = format!(
                "(fn_1_ok && ({} && {})) || (fn_0_ok && {})",
                c(0),
                c(2),
                c(1)
            );
            assert_eq!(
                defects(and_checks),
                vec![
                    "disjunct 0 has an operand that is not a tuple check",
                    "check_call_0 is not under any guard",
                    "check_call_2 is not under any guard",
                ]
            );
            // Each tuple under the other function's guard, every operand still read once.
            let misplaced = format!(
                "(fn_1_ok && ({} || {})) || (fn_0_ok && {})",
                c(0),
                c(1),
                c(2)
            );
            assert_eq!(
                defects(misplaced),
                vec![
                    "check_call_1 (a call to Some(\"approve\")) is under fn_1_ok, which binds \
                     Some(\"transfer\")",
                    "check_call_2 (a call to Some(\"transfer\")) is under fn_0_ok, which binds \
                     Some(\"approve\")",
                ]
            );
            // A guard never read, and a check this rule does not have: `check_call_10` is not
            // a read of `check_call_1`.
            let foreign = format!("fn_1_ok && ({} || {})", c(1), c(10));
            assert_eq!(
                tuple_check_defects(&source(foreign), &["approve", "transfer"]),
                vec![
                    "check_call_10 (a call to None) is under fn_1_ok, which binds \
                     Some(\"transfer\")",
                    "fn_0_ok is never read as a guard",
                    "check_call_0 is not under any guard",
                ]
            );
            assert_eq!(
                tuple_check_defects(guards, &calls),
                vec!["no `let tuple_ok` statement"]
            );
            assert!(defects("fn_1_ok && (".to_string())[0].starts_with("`tuple_ok` does not parse"));
        }

        /// Constants the emitted source declares but never reads, and constants it reads but
        /// never declares. Both are empty in a correct emission, and each failure mode is real:
        /// the first is a dead-code warning in a shipped crate, the second does not compile.
        ///
        /// This exists because the two sides are produced by different code — `render_*_const`
        /// writes the declaration, `render::*_name` the reference — and a compiled-in constant's
        /// name and its emission condition were each, at one point, decided in two places. The
        /// shapes the committed crates contain are caught by a real compile; the shapes they do
        /// not contain (a dynamic predicate, which must hoist no constant at all) are caught
        /// here, alongside the proptest corpus.
        fn unbalanced_constants(source: &str) -> Vec<String> {
            use std::collections::BTreeSet;
            // A set because the reference direction below asks membership once per distinct
            // token, and a maximal spec declares up to a constant per (call, argument) pair
            // — about a thousand names for a linear scan to walk per lookup. Ordered, so
            // the reported problems keep their deterministic order.
            let declared: BTreeSet<&str> = source
                .lines()
                .filter_map(|line| line.strip_prefix("const "))
                .filter_map(|rest| rest.split(':').next())
                .collect();
            // What counts as a read is an identifier *token* in code: substring counting
            // would credit a declared name with occurrences inside any longer identifier,
            // and text in a comment or a string literal was never a read at all. Comments
            // are dropped by line prefix (every comment the emitter produces is a whole
            // line); literals are dropped by keeping only the even-numbered segments
            // between quotes, which is exact for this grammar because
            // `every_string_literal_in_generated_source_is_a_bare_identifier_or_strkey`
            // pins emitted literals to one quote-free, backslash-free line. The literal
            // case is reachable, not theoretical: `TARGET` is a valid Soroban symbol, so a
            // rule may allow a function of that name and emit `Symbol::new(e, "TARGET")`.
            // Today's names happen to make substring and token counts agree — the
            // `_XDR`/`_KEY` suffix follows the index, so no emitted name nests in another —
            // but the checker must not lean on the naming scheme it exists to check.
            // Counted once into a map, so each direction below is a lookup rather than a
            // scan over every token per name — the boundary-sized sources this now runs on
            // hold a few thousand tokens. A BTreeMap, not a HashMap: `clippy.toml` bans
            // HashMap across both workspaces, and a test helper is not the place to start
            // depending on per-process iteration order.
            let mut token_counts: BTreeMap<&str, usize> = BTreeMap::new();
            let tokens = source
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .flat_map(|line| line.split('"').step_by(2))
                .flat_map(|code| code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')))
                .filter(|token| !token.is_empty());
            for token in tokens {
                *token_counts.entry(token).or_insert(0) += 1;
            }
            let mut problems = Vec::new();
            for name in &declared {
                // Once for the declaration; a read is any further occurrence.
                if token_counts.get(name).copied().unwrap_or(0) < 2 {
                    problems.push(format!("`{name}` is declared and never read"));
                }
            }
            // The generated names, wherever they appear. Anything matching that is not declared
            // is a reference emission failed to back with a constant.
            for token in token_counts.keys() {
                let generated = token.starts_with("SIGNER_") || token.starts_with("CALL_");
                if generated && !declared.contains(token) {
                    problems.push(format!("`{token}` is read and never declared"));
                }
            }
            problems.sort();
            problems.dedup();
            problems
        }

        /// The balance check counts identifier tokens, not substrings or prose.
        ///
        /// Counting with `source.matches(name)` credits a declared name with every occurrence
        /// of its text, including inside a *longer* identifier and inside comments. No two
        /// names the emitter produces today can nest — the `_XDR`/`_KEY` suffix follows the
        /// index, so ten-and-up argument indices do not contain their one-digit neighbours —
        /// but that is an accident of the suffix position, and this checker exists to catch
        /// precisely the renames that would not preserve such accidents. Both directions the
        /// accident could break are constructed here; substring counting is silent on each.
        #[test]
        fn unbalanced_constants_counts_identifier_tokens_not_substrings() {
            // Keep the "cannot nest today" claim checked where it is relied on.
            assert!(!"CALL_0_ARG_10_XDR".contains("CALL_0_ARG_1_XDR"));
            assert!(!"SIGNER_10_KEY".contains("SIGNER_1_KEY"));

            // Eleven arguments under index-*last* names — the shape `arg_xdr_name` would
            // produce if the suffix moved ahead of the index. The first argument's constant
            // is declared and its read has been lost; every declaration and read of the
            // eleventh contains the dead name as a prefix, so `source.matches` counts them
            // as its reads and reports nothing.
            let mut source = String::new();
            for i in 0..11 {
                source.push_str(&format!("const CALL_0_XDR_ARG_{i}: [u8; 1] = [0x00];\n"));
            }
            source.push_str("fn check_call_0(e: &Env, args: &Vec<Val>) -> bool {\n");
            for i in (0..11).filter(|i| *i != 1) {
                source.push_str(&format!(
                    "    if v.to_xdr(e) != Bytes::from_slice(e, &CALL_0_XDR_ARG_{i}) {{\n        \
                     return false;\n    }}\n"
                ));
            }
            source.push_str("    true\n}\n");
            assert_eq!(
                unbalanced_constants(&source),
                vec!["`CALL_0_XDR_ARG_1` is declared and never read".to_string()],
                "a dead constant whose name prefixes a live one's must still be reported"
            );

            // Prose is not a read: a doc comment naming a constant — as the emitted
            // `ttl_target` comment names VALID_UNTIL_LEDGER — must not keep it alive.
            let commented = "const SIGNER_0_KEY: [u8; 1] = [0x00];\n\
                             // SIGNER_0_KEY is compared against the caller's key.\n";
            assert_eq!(
                unbalanced_constants(commented),
                vec!["`SIGNER_0_KEY` is declared and never read".to_string()],
                "a constant read only by its own documentation is dead code"
            );

            // A string literal is not a read either, and the collision is reachable:
            // `TARGET` is a valid Soroban symbol, so a spec may name a function after the
            // constant, and the emitted `Symbol::new(e, "TARGET")` must not keep a constant
            // alive whose real read has been lost…
            let quoted = "const TARGET: &str = \"CAAAA\";\n\
                          let fn_0_ok = c.fn_name == Symbol::new(e, \"TARGET\");\n";
            assert_eq!(
                unbalanced_constants(quoted),
                vec!["`TARGET` is declared and never read".to_string()],
                "a constant whose name appears only inside a string literal is dead code"
            );
            // …nor may a symbol that merely *looks* like a generated constant name conjure
            // up a read of something never declared.
            let shaped = "let fn_0_ok = c.fn_name == Symbol::new(e, \"CALL_0_ARG_0_XDR\");\n";
            assert_eq!(
                unbalanced_constants(shaped),
                Vec::<String>::new(),
                "a quoted symbol shaped like a constant name is not a read of one"
            );
        }

        /// Lines rustfmt would have to reflow, as `(line, columns)`.
        ///
        /// Both widths are read from `render`, the module emission derives its layout from. A
        /// second copy of either number here would let the two drift, and the drift would show up
        /// as a passing test over source `cargo fmt --check` rejects.
        ///
        /// Comments are **included** now, because the shipped `rustfmt.toml` sets
        /// `wrap_comments = true`. Their budget is not `max_width`, and it is not one number
        /// either: [`render::comment_is_overlong`] holds both rules, and this reads it rather than
        /// restating them, so the emitter and the test cannot disagree about where a comment ends.
        /// The reported column count is always the whole line, whichever budget rejected it.
        ///
        /// This closes the hole that made the previous exclusion necessary: the header carries a
        /// template-family identifier and a 64-character digest, neither of whose width is ours
        /// to choose, and the answer is now that the emitter wraps them rather than that the test
        /// looks away. Every over-wide comment in a paragraph pulls the whole paragraph into a
        /// re-flow, so the condition is exact rather than approximate: nothing over the budget
        /// means nothing to re-flow, and rustfmt never joins lines it does not have to.
        pub(super) fn overlong_lines(source: &str) -> Vec<(usize, usize)> {
            source
                .lines()
                .enumerate()
                .filter(|(_, line)| {
                    if line.trim_start().starts_with("//") {
                        render::comment_is_overlong(line)
                    } else {
                        line.chars().count() > render::MAX_WIDTH
                    }
                })
                .map(|(index, line)| (index + 1, line.chars().count()))
                .collect()
        }

        /// Emission keeps every line inside the widths the shipped `rustfmt.toml` enforces.
        ///
        /// That is what makes the generated crates `cargo fmt --check`-clean without running
        /// rustfmt over codegen's output, which would put the rustfmt version among the inputs
        /// to every shipped wasm hash. The fmt gate adjudicates whichever crates a milestone
        /// commits; this
        /// covers the shapes they do not contain, choosing the awkward ones deliberately: the
        /// longest symbol Soroban accepts, an `ScVal` long enough to wrap, and more than one
        /// allowed call.
        #[test]
        fn emitted_code_stays_inside_rustfmt_width() {
            let long_scval = Constraint::EqScval {
                xdr_base64: scval_b64(ScVal::Bytes(ScBytes(vec![0xabu8; 40].try_into().unwrap()))),
            };
            let merchant = Constraint::EqAddress {
                value: AddressRef::address(ozpb_synthesizer::fixtures::golden_merchant_strkey()),
            };
            let justified = vec!["recordings[0]/auth[0]/root".to_string()];
            let mut spec = golden_spec().spec().clone();
            let rule = &mut spec.rules[0];
            rule.policies
                .retain(|policy| matches!(policy, PolicyRef::Generated { .. }));
            rule.allowed_calls = vec![
                AllowedCall {
                    // The longest symbol Soroban accepts: the shape that used to decide how
                    // rustfmt broke the `tuple_ok` line.
                    fn_name: "a".repeat(32),
                    args: vec![
                        ArgConstraint {
                            index: 0,
                            provenance: provenance_for(&long_scval),
                            constraint: long_scval,
                        },
                        ArgConstraint {
                            index: 1,
                            provenance: provenance_for(&merchant),
                            constraint: merchant,
                        },
                    ],
                    justified_by: justified.clone(),
                },
                AllowedCall {
                    fn_name: "transfer".to_string(),
                    args: vec![],
                    justified_by: justified,
                },
            ];
            let spec = spec.validate().expect("the awkward spec must validate");
            let source = emitted_rust(
                &generate(&spec, 0, &Pins::default())
                    .expect("codegen must accept the awkward spec"),
            );

            // Non-vacuity: a pass means nothing unless the awkward shapes are really emitted.
            for expected in ["const CALL_0_ARG_0_XDR: [u8; 48] = [", "let fn_1_ok = "] {
                assert!(
                    source.contains(expected),
                    "this test does not exercise what it claims: no {expected:?} in\n{source}"
                );
            }

            let wide = overlong_lines(&source);
            assert!(
                wide.is_empty(),
                "emitted lines rustfmt would reflow (line, columns): {wide:?}\n{source}"
            );
            // This spec carries both kinds of hoisted constant, so it is where a declaration and
            // a reference built by different code would show up as disagreeing.
            let unbalanced = unbalanced_constants(&source);
            assert!(
                unbalanced.is_empty(),
                "compiled-in constants do not balance: {unbalanced:?}\n{source}"
            );
        }

        #[test]
        fn maximum_rule_shape_stays_within_the_builder_input_limit() {
            let large_scval = scval_b64(ScVal::Bytes(ScBytes(
                vec![0xabu8; 60 * 1024].try_into().unwrap(),
            )));
            let mut spec = golden_spec().spec().clone();
            let rule = &mut spec.rules[0];
            rule.policies
                .retain(|policy| matches!(policy, PolicyRef::Generated { .. }));
            rule.allowed_calls = (0..ozpb_policy_spec::MAX_CALLS_PER_RULE)
                .map(|call_index| AllowedCall {
                    fn_name: format!("f_{call_index:02}"),
                    args: (0..ozpb_policy_spec::MAX_ARGS_PER_CALL)
                        .map(|arg_index| {
                            let constraint = if call_index == 0 && arg_index < 4 {
                                Constraint::EqScval {
                                    xdr_base64: large_scval.clone(),
                                }
                            } else {
                                Constraint::EqI128 {
                                    value: "0".to_string(),
                                }
                            };
                            ArgConstraint {
                                index: arg_index as u32,
                                provenance: Provenance::ObservedExact,
                                constraint,
                            }
                        })
                        .collect(),
                    justified_by: vec!["recordings[0]/auth[0]/root".to_string()],
                })
                .collect();

            let validated = spec
                .validate()
                .expect("the published maximum per-rule collection shape must validate");
            let generated = generate(&validated, 0, &Pins::default())
                .expect("the maximum accepted rule must fit the builder input boundary");
            let bytes: usize = generated.files.values().map(String::len).sum();
            assert!(
                bytes <= MAX_GENERATED_CRATE_BYTES,
                "generated {bytes} bytes"
            );
        }

        /// Emission stays rustfmt-clean at the largest spec validation admits.
        ///
        /// The property test samples the interior of the space; this pins its far corner
        /// deterministically: MAX_CALLS_PER_RULE allowed calls carrying that many *unique*
        /// function names, one call at MAX_ARGS_PER_CALL constraints, and the rule at
        /// MAX_SIGNERS_PER_RULE signers. The known-function check is the one statement that
        /// grows with every unique name — 32 of them joined on a single line reach 386
        /// columns — so this corner is where "generated source is rustfmt-clean" was
        /// contradicted while the corpus stopped at three calls.
        #[test]
        fn emitted_code_stays_inside_rustfmt_width_at_the_spec_size_boundary() {
            let justified = vec!["recordings[0]/auth[0]/root".to_string()];
            let mut calls: Vec<AllowedCall> = (0..MAX_CALLS_PER_RULE)
                .map(|i| AllowedCall {
                    fn_name: format!("f{i}"),
                    args: vec![],
                    justified_by: justified.clone(),
                })
                .collect();
            // The longest symbol Soroban accepts, on the call that also carries the full
            // argument load.
            calls[0].fn_name = "a".repeat(32);
            calls[0].args = (0..MAX_ARGS_PER_CALL as u32)
                .map(|i| {
                    let constraint = match i {
                        // One- and two-digit XDR constants side by side: CALL_0_ARG_1_XDR
                        // and CALL_0_ARG_10_XDR are the adjacent names the constant-balance
                        // check must tell apart. A canonical 40-byte ScVal::Bytes encodes to
                        // 48 XDR bytes — wide enough to force the wrapped array layout.
                        1 | 10 => Constraint::EqScval {
                            xdr_base64: scval_b64(ScVal::Bytes(ScBytes(
                                vec![0xabu8; 40].try_into().unwrap(),
                            ))),
                        },
                        2 => Constraint::EqAddress {
                            value: AddressRef::self_account(),
                        },
                        3 => Constraint::EqAddress {
                            value: AddressRef::address(
                                ozpb_synthesizer::fixtures::golden_merchant_strkey(),
                            ),
                        },
                        // The i128 boundaries, and a bound on the last argument index so a
                        // two-digit `v31` binding is emitted (AnyValue binds nothing).
                        4 => Constraint::EqI128 {
                            value: i128::MIN.to_string(),
                        },
                        5 => Constraint::LeI128 {
                            max: i128::MAX.to_string(),
                        },
                        6 | 31 => Constraint::GeI128 {
                            min: "-1".to_string(),
                        },
                        // The widest range line: both ends 40 characters, neither the named
                        // constant.
                        7 => Constraint::RangeI128 {
                            min: (i128::MIN + 1).to_string(),
                            max: i128::MAX.to_string(),
                        },
                        _ => Constraint::AnyValue,
                    };
                    ArgConstraint {
                        index: i,
                        provenance: provenance_for(&constraint),
                        constraint,
                    }
                })
                .collect();

            let mut spec = golden_spec().spec().clone();
            let rule = &mut spec.rules[0];
            // The fixture composes oz:spending_limit, which F-06 validation ties to a SEP-41
            // transfer shape; this rule's calls are f0..f31, so the reviewed policy goes.
            rule.policies
                .retain(|policy| matches!(policy, PolicyRef::Generated { .. }));
            rule.allowed_calls = calls;
            // Fill the signer set to its bound. Delegated, not External: since the F-01
            // hardening a validated spec cannot carry external signers, so the bound is
            // exercised with minted, pairwise-distinct delegated addresses instead.
            while rule.authorization.signers.len() < MAX_SIGNERS_PER_RULE {
                let n = rule.authorization.signers.len() as u8;
                rule.authorization.signers.push(SignerSpec::Delegated {
                    // format!: the crate's inherent `to_string` returns its heapless string.
                    address: format!("{}", stellar_strkey::ed25519::PublicKey([n | 0x80; 32])),
                });
            }
            let spec = spec
                .validate()
                .expect("the spec-size boundary is a valid spec");
            let generated = generate(&spec, 0, &Pins::default())
                .expect("codegen must accept the boundary spec");
            let source = emitted_rust(&generated);

            // Non-vacuity: every bound must actually be reached in the emitted source.
            for expected in [
                // 32 allowed calls under 32 unique names.
                "let fn_31_ok = ",
                "fn check_call_31(",
                // One call at the argument bound, with two-digit indices in play.
                "if args.len() != 32u32 {",
                "let Some(v31) = args.get(31u32)",
                "if args.get(30u32).is_none()",
                "const CALL_0_ARG_1_XDR: [u8; 48]",
                "const CALL_0_ARG_10_XDR: [u8; 48]",
            ] {
                assert!(
                    source.contains(expected),
                    "this test does not exercise what it claims: no {expected:?} in\n{source}"
                );
            }

            // The signer set at its bound: the last minted delegated address must be
            // compiled in. (The SIGNER_<i>_KEY constant family is external-only and external
            // signers are rejected at validation, so it cannot appear via a validated spec;
            // the two-digit-adjacency concern is carried by CALL_0_ARG_1/10_XDR above.)
            let last_signer = format!(
                "{}",
                stellar_strkey::ed25519::PublicKey([(MAX_SIGNERS_PER_RULE - 1) as u8 | 0x80; 32])
            );
            assert!(
                source.contains(&last_signer),
                "this test does not exercise the signer bound: no {last_signer} in\n{source}"
            );

            let wide = overlong_lines(&source);
            assert!(
                wide.is_empty(),
                "emitted lines rustfmt would reflow (line, columns): {wide:?}\n{source}"
            );
            // Width alone under-approximates "rustfmt-clean": rustfmt does not *tolerate*
            // within-width layouts of an over-wide `||` chain, it rewrites to exactly one —
            // each operand on its own line, block-indented, brace on its own line (verified
            // against the pinned toolchain's rustfmt). Pin that form so a within-width
            // variant rustfmt would still reflow cannot pass.
            let canonical_break = "        if !(fn_0_ok\n            || fn_1_ok\n";
            let canonical_close = "\n            || fn_31_ok)\n        {\n            \
                                   panic_with_error!(e, PolicyError::FunctionNotAllowed);\n        }\n";
            for expected in [canonical_break, canonical_close] {
                assert!(
                    source.contains(expected),
                    "the known-function check is not rustfmt's canonical multiline form \
                     (expected {expected:?}):\n{source}"
                );
            }

            each_file_parses(&generated);
            let unbalanced = unbalanced_constants(&source);
            assert!(
                unbalanced.is_empty(),
                "compiled-in constants do not balance: {unbalanced:?}\n{source}"
            );
        }

        /// A dynamic predicate carrying named signers compiles none of them into the artifact.
        ///
        /// The rule's list is irrelevant for this predicate: runtime `context_rule.signers` are
        /// authoritative. Get it wrong and the generated crate carries constants/imports with no
        /// use or, worse, silently narrows the dynamic rule to a stale compiled list.
        #[test]
        fn a_dynamic_predicate_compiles_in_no_signer_even_when_the_rule_carries_one() {
            let mut spec = golden_spec().spec().clone();
            let rule = &mut spec.rules[0];
            rule.authorization.kind = PredicateKind::AnyOfCurrentRuleSigners;
            // Dynamic rules may not be strict; spec validation rejects the pair.
            rule.authorization.strict_signer_set = false;
            rule.authorization.signers.push(SignerSpec::Delegated {
                address: ozpb_synthesizer::fixtures::golden_merchant_strkey(),
            });
            let signer_count = rule.authorization.signers.len();
            let spec = spec
                .validate()
                .expect("a dynamic rule carrying signers is a valid spec");
            // Non-vacuity: the point is that the rule *does* carry named signers.
            assert_eq!(
                signer_count, 2,
                "the rule must carry the signers under test"
            );

            let generated = generate(&spec, 0, &Pins::default())
                .expect("codegen must accept a dynamic rule carrying named signers");
            each_file_parses(&generated);
            let source = emitted_rust(&generated);
            for absent in [
                "SIGNER_",
                "expected_signers",
                // The only use of `Bytes` in this shape would have been the key. Probed as the
                // import item and as the type's one use form, not as the bare word: every policy
                // imports `BytesN` for its enforcement-event digest, and a substring search for
                // "Bytes" has matched that since — reporting a violation on every shape, this one
                // included, which is how it was noticed rather than left as a search that had
                // stopped asking anything.
                " Bytes,",
                "Bytes::",
            ] {
                assert!(
                    !source.contains(absent),
                    "a dynamic predicate compiles in no signer, so {absent:?} has no use here:\
                     \n{source}"
                );
            }
            assert!(
                unbalanced_constants(&source).is_empty(),
                "no constant is declared or read in this shape:\n{source}"
            );
            // What it reads instead.
            assert!(
                source.contains("matched_count(&authenticated_signers, &context_rule.signers)"),
                "a dynamic predicate must be evaluated against the rule's live signers:\n{source}"
            );
        }

        /// The real-compile counterpart lives in `ozpb-build-runner`
        /// (`boundary_specs_compile_to_wasm`): codegen cannot dev-depend on build-runner
        /// without duplicating its own types, since build-runner depends on codegen.
        const _REAL_COMPILE_LIVES_IN_BUILD_RUNNER: () = ();
    }

    #[test]
    fn generation_is_byte_deterministic() {
        let spec = golden_spec();
        let a = generate(&spec, 0, &Pins::default()).unwrap();
        let b = generate(&spec, 0, &Pins::default()).unwrap();
        assert_eq!(a, b);
        assert_eq!(emitted_rust(&a), emitted_rust(&b));
    }

    #[test]
    fn normalized_hash_ignores_non_code_fields() {
        // Two specs differing only in evidence/name/account metadata must produce the
        // same wasm-relevant bytes (§4.4 normalized codegen input).
        let base = golden_spec();
        let mut renamed = base.spec().clone();
        renamed.name = "other-name".to_string();
        renamed.registry_snapshot = ozpb_domain::sha256(b"different-snapshot");
        renamed.smart_account.address = format!("{}", stellar_strkey::Contract([9u8; 32]));
        let renamed = renamed.validate().unwrap();

        let a = generate(&base, 0, &Pins::default()).unwrap();
        let b = generate(&renamed, 0, &Pins::default()).unwrap();
        assert_eq!(a.normalized_input_hash, b.normalized_input_hash);
        assert_eq!(
            emitted_rust(&a),
            emitted_rust(&b),
            "lib.rs must be identical for identical constraint content"
        );
        assert_ne!(
            a.crate_name, b.crate_name,
            "crate name follows the grant name"
        );
    }

    /// A bound at the type's own limit refuses nothing, and a comparison against it is what
    /// rustc's `unused_comparisons` and clippy's deny-level `absurd_extreme_comparisons` reject:
    /// a generated crate must stay lint-clean whatever bound a user chose. Such a check is not
    /// emitted; the i128 type check stays, so a wrong-typed argument is still refused.
    #[test]
    fn a_bound_at_the_i128_limit_emits_no_vacuous_comparison() {
        use ozpb_policy_spec::Constraint;
        let max = i128::MAX.to_string();
        let min = i128::MIN.to_string();
        let source_for = |constraint: Constraint| {
            let mut spec = golden_spec().spec().clone();
            let amount = &mut spec.rules[0].allowed_calls[0].args[2];
            amount.constraint = constraint;
            // High: validation holds a bound spanning the whole i128 range to it, as it does
            // any_value.
            amount.provenance = ozpb_domain::Provenance::UserWidened {
                intent: "a bound at the limit".to_string(),
                blast_radius: ozpb_domain::BlastRadius::High,
            };
            let generated = generate(&spec.validate().unwrap(), 0, &Pins::default()).unwrap();
            for (path, source) in rust_files(&generated) {
                syn::parse_file(&source).unwrap_or_else(|e| panic!("{path}: {e}"));
                assert!(compilability::overlong_lines(&source).is_empty(), "{path}");
            }
            emitted_rust(&generated)
        };
        let vacuous = |source: &str| {
            source.contains("x < i128::MIN") || source.contains(&format!("x > {max}i128"))
        };
        let type_checked = |source: &str| source.contains("i128::try_from_val(e, &v2)");
        for constraint in [
            Constraint::LeI128 { max: max.clone() },
            Constraint::GeI128 { min: min.clone() },
            Constraint::RangeI128 {
                min: min.clone(),
                max: max.clone(),
            },
        ] {
            let source = source_for(constraint.clone());
            assert!(!vacuous(&source), "{constraint:?}");
            assert!(type_checked(&source), "{constraint:?}");
            assert!(
                !source.contains("if x < ") && !source.contains("if x > "),
                "{constraint:?}"
            );
        }
        // One end at the limit: only the other end is checked.
        let upper = source_for(Constraint::RangeI128 {
            min: min.clone(),
            max: "5".to_string(),
        });
        assert!(!vacuous(&upper) && upper.contains("if x > 5i128 {") && !upper.contains("if x < "));
        let lower = source_for(Constraint::RangeI128 {
            min: "-5".to_string(),
            max: max.clone(),
        });
        assert!(
            !vacuous(&lower) && lower.contains("if x < -5i128 {") && !lower.contains("if x > ")
        );
    }

    #[test]
    fn normalized_hash_changes_with_constraints() {
        let base = golden_spec();
        let mut widened = base.spec().clone();
        widened.rules[0].allowed_calls[0].args[2].constraint =
            ozpb_policy_spec::Constraint::LeI128 {
                max: "1000000000".to_string(),
            };
        widened.rules[0].allowed_calls[0].args[2].provenance =
            ozpb_domain::Provenance::UserWidened {
                intent: "headroom".to_string(),
                blast_radius: ozpb_domain::BlastRadius::Medium,
            };
        let widened = widened.validate().unwrap();
        let a = generate(&base, 0, &Pins::default()).unwrap();
        let b = generate(&widened, 0, &Pins::default()).unwrap();
        assert_ne!(a.normalized_input_hash, b.normalized_input_hash);
        assert!(emitted_rust(&b).contains("if x > 1000000000i128"));
    }

    #[test]
    fn i128_min_emits_a_compilable_named_constant_not_an_overflowing_literal() {
        // i128::MIN passes spec validation (it is canonical decimal), but its positive
        // magnitude is i128::MAX + 1, so `-170...728i128` is NOT a legal Rust literal — the
        // positive part overflows before the unary minus applies. Codegen must emit the
        // named constant so the "a ValidatedSpec always generates compilable Rust" invariant
        // holds across the full i128 range (§4.4).
        let mut spec = golden_spec().spec().clone();
        spec.rules[0]
            .policies
            .retain(|policy| matches!(policy, PolicyRef::Generated { .. }));
        spec.rules[0].allowed_calls[0].args[2].constraint = ozpb_policy_spec::Constraint::EqI128 {
            value: i128::MIN.to_string(),
        };
        let spec = spec
            .validate()
            .expect("i128::MIN is a canonical, valid i128 constraint");
        let lib = emitted_for(&spec);
        assert!(
            lib.contains("if x != i128::MIN"),
            "i128::MIN must be emitted as the named constant, got:\n{lib}"
        );
        assert!(
            !lib.contains(&format!("{}i128", i128::MIN)),
            "the overflowing positive literal must never be emitted as a source token"
        );
    }

    /// The three lifecycle events are declared, published, and documented where they are emitted.
    ///
    /// Behaviour is the differential suite's job (`contracts/differential/tests/events.rs`);
    /// this is the shape, over every rule form, including the two the goldens do not cover.
    ///
    /// The `# Events` doc sections quote a topic symbol the `#[contractevent]` macro derives from
    /// the struct name, so nothing here can hold them to the artifact — the differential suite
    /// reads the published topics back and compares. What *is* checkable offline is that a
    /// function which publishes documents doing so, which is the direction that goes stale first.
    #[test]
    fn every_entry_point_declares_publishes_and_documents_its_event() {
        let calls = golden_spec().spec().rules[0].allowed_calls.clone();
        for (valid_until, max_calls) in [
            (Some(4_223_456u32), Some(12u32)),
            (None, Some(12u32)),
            (Some(4_223_456u32), None),
            (None, None),
        ] {
            let spec = compilability::spec_with(
                calls.clone(),
                (PredicateKind::AnyOf, true),
                valid_until,
                max_calls,
                false,
            )
            .expect("every shape of the golden rule validates");
            let source = emitted_for(&spec);
            let shape = format!("valid_until={valid_until:?} max_calls={max_calls:?}");

            for (verb, entry) in [
                ("Enforced", "enforce"),
                ("Installed", "install"),
                ("Uninstalled", "uninstall"),
            ] {
                let event = format!("GeneratedPolicy{verb}");
                // One derive set for all three. The enforcement event derived `Clone` alone
                // while it embedded a `Context`, which implements none of the other three;
                // since it carries a digest instead, nothing on it is underivable.
                assert!(
                    source.contains(&format!(
                        "#[contractevent]\n#[derive(Clone, Debug, Eq, PartialEq)]\npub struct \
                         {event} {{\n"
                    )),
                    "{shape}: {event} must be a `#[contractevent]` struct with the derives its \
                     fields allow:\n{source}"
                );
                // The single topic is the smart account, as it is in all three library policies.
                let declaration = &source[source
                    .find(&format!("pub struct {event} {{"))
                    .expect("just asserted")..];
                let declaration = &declaration[..declaration.find("\n}\n").expect("a struct ends")];
                assert!(
                    declaration.contains("    #[topic]\n    pub smart_account: Address,"),
                    "{shape}: {event}'s only topic must be the smart account:\n{declaration}"
                );
                assert_eq!(
                    declaration.matches("#[topic]").count(),
                    1,
                    "{shape}: {event} must carry exactly one topic:\n{declaration}"
                );
                assert!(
                    declaration.contains("pub context_rule_id: u32,"),
                    "{shape}: {event} must carry the context rule id:\n{declaration}"
                );

                // Published from the body of the entry point it belongs to, not merely declared.
                let body = body_of(&source, entry);
                assert!(
                    body.contains(&format!("{event} {{")) && body.contains(".publish(e);"),
                    "{shape}: `{entry}` must publish {event}:\n{body}"
                );
                // …and documented there, in the form their conventions fix.
                let doc = docs_of(&source, entry);
                assert!(
                    doc.contains("# Events")
                        && doc.contains("* topics - ")
                        && doc.contains("* data - "),
                    "{shape}: `{entry}` must document the event it publishes:\n{doc}"
                );
            }

            // The running number rides on the enforcement event only where a cap exists — the
            // same condition that decides whether `remaining_calls` is exported at all.
            let enforced = &source[source
                .find("pub struct GeneratedPolicyEnforced {")
                .expect("the enforcement event is declared")..];
            let enforced = &enforced[..enforced.find("\n}\n").expect("a struct ends")];
            assert_eq!(
                enforced.contains("pub remaining_calls: u32,"),
                max_calls.is_some(),
                "{shape}: the enforcement event carries a count iff the rule caps calls"
            );
            // Searched against the doc with its wrapping undone: `wrap_comments` may split any
            // phrase across two lines, and a substring search over the raw text would then be
            // asking about the line breaks rather than about the content.
            let enforce_doc = docs_of(&source, "enforce")
                .replace("///", " ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            assert_eq!(
                enforce_doc.contains("remaining_calls: u32"),
                max_calls.is_some(),
                "{shape}: and the doc says so iff the field is there:\n{enforce_doc}"
            );
            // What was permitted always rides on it — an event naming only the account and the
            // rule would not say what it approved, which is the one thing a reader wants from it
            // — but as a digest, never as the authorization itself. Both directions, because the
            // absence is the load-bearing half: `pub context: Context` is what all three library
            // policies write, it is one word away, and it compiles. What it costs is an
            // unbounded event on a permitted call (divergence 9 of
            // `docs/ECOSYSTEM-CONFORMANCE.md` §15), which no assertion about the emitted text
            // would notice. Catching it on the compiled artifact is
            // `contracts/differential/tests/event_payload.rs`, which sweeps a Soroswap call and
            // is therefore later-milestone evidence.
            assert!(
                enforced.contains("pub context_hash: BytesN<32>,"),
                "{shape}: the enforcement event must name what it permitted:\n{enforced}"
            );
            assert!(
                !enforced.contains("pub context: Context,"),
                "{shape}: the enforcement event must not embed the authorization it \
                 permitted:\n{enforced}"
            );
            let enforce_data = enforce_doc
                .split("* data - ")
                .nth(1)
                .expect("the enforce doc lists the event's data fields");
            assert!(
                enforce_data.starts_with("`[context_hash: BytesN<32>,"),
                "{shape}: and the doc says which of the two it is:\n{enforce_doc}"
            );
        }
    }

    /// The artifact exposes its state for reading, and the reads are free of side effects.
    ///
    /// Both sibling policy examples expose getters from an inherent `#[contractimpl]` block beside
    /// the trait one; ours exported the three trait methods and nothing else, so there was no
    /// on-chain way to ask whether a policy was installed or how many calls an installation had
    /// left.
    ///
    /// The TTL half is asserted here only as an absence, to keep this test from passing on a
    /// surface that quietly started buying rent;
    /// `only_the_write_paths_extend_and_the_getters_say_why_they_do_not` carries the argument for
    /// why a read must not extend.
    ///
    /// `remaining_calls` is emitted only where a cap exists. A rule with no cap has no counter to
    /// report, and both alternatives are worse than an absent function — a `u32::MAX` sentinel is
    /// a magic value a caller has to know about, and zero reads as "exhausted" for a policy that
    /// is in fact unlimited. So the assertion is two-sided: present with a cap, absent without.
    #[test]
    fn the_artifact_exposes_its_state_for_reading() {
        let calls = golden_spec().spec().rules[0].allowed_calls.clone();
        for (valid_until, max_calls) in [
            (Some(4_223_456u32), Some(12u32)),
            (None, Some(12u32)),
            (Some(4_223_456u32), None),
            (None, None),
        ] {
            let spec = compilability::spec_with(
                calls.clone(),
                (PredicateKind::AnyOf, true),
                valid_until,
                max_calls,
                false,
            )
            .expect("every shape of the golden rule validates");
            let source = emitted_for(&spec);
            let shape = format!("valid_until={valid_until:?} max_calls={max_calls:?}");

            // The crate header describes the check order, and a rule with no cap has no count
            // whose behaviour there is anything to describe. Prose in the header is read as an
            // assertion about the file under it, so it is held to the shape like the `# Errors`
            // lists are.
            assert_eq!(
                source.contains("the call cap never resets within an installation"),
                max_calls.is_some(),
                "{shape}: the header describes the call cap iff the rule has one"
            );

            // The inherent block is the one their conventions reserve plain `#[contractimpl]`
            // for, and it must be distinct from the trait impl rather than folded into it.
            assert!(
                source.contains("#[contractimpl]\nimpl GeneratedPolicy {\n"),
                "{shape}: the getters must live in an inherent `#[contractimpl]` block:\n{source}"
            );
            assert!(
                source.contains("#[contractimpl]\nimpl Policy for GeneratedPolicy {\n"),
                "{shape}: the trait impl must stay its own block:\n{source}"
            );
            assert!(
                source.contains("pub fn is_installed(e: &Env, context_rule_id: u32, "),
                "{shape}: `is_installed` must be exported:\n{source}"
            );
            assert_eq!(
                source.contains("pub fn remaining_calls("),
                max_calls.is_some(),
                "{shape}: `remaining_calls` is emitted iff the rule caps calls"
            );

            // What the getters answer, and — checked per function body, because an `extend_ttl`
            // anywhere in the file would satisfy a whole-source search — that neither of them
            // touches a TTL. `only_the_write_paths_extend_and_the_getters_say_why_they_do_not`
            // carries the argument; this keeps the exported-surface test from passing on a
            // surface that quietly started buying rent.
            let is_installed = body_of(&source, "is_installed");
            assert!(
                is_installed.contains("e.storage().persistent().has(&installed_key)"),
                "{shape}: `is_installed` must answer from the marker's presence:\n{is_installed}"
            );
            assert!(
                !is_installed.contains("extend_ttl"),
                "{shape}: `is_installed` is a pure read:\n{is_installed}"
            );
            if max_calls.is_some() {
                let remaining = body_of(&source, "remaining_calls");
                assert!(
                    remaining.contains("MAX_CALLS.saturating_sub(used)"),
                    "{shape}: `remaining_calls` must count down from the cap:\n{remaining}"
                );
                assert!(
                    !remaining.contains("extend_ttl"),
                    "{shape}: `remaining_calls` is a pure read:\n{remaining}"
                );
            }
            // A missing count is an error rather than a zero, matching `enforce`.
            if max_calls.is_some() {
                assert!(
                    body_of(&source, "remaining_calls")
                        .contains("None => panic_with_error!(e, PolicyError::MissingState)"),
                    "{shape}: an absent counter must deny rather than read as zero"
                );
            }
        }
    }

    /// The emitted file is divided by OpenZeppelin's canonical section delimiter, in their order.
    ///
    /// Their rule is unusually specific: eighteen hashes each side, and variations such as
    /// `// === NAME ===` are to be rewritten to that form. So the form is asserted exactly — a
    /// heading with seventeen hashes reads the same to a human and is a violation.
    ///
    /// The order matters more than the presence, and it is ours rather than a concatenation of
    /// theirs — a claim this docstring used to make and that does not survive reading their files.
    /// `smart_account/mod.rs` runs CONSTANTS → ERRORS → EVENTS; `storage.rs` runs QUERY STATE →
    /// CHANGE STATE → SIGNER MANAGEMENT → POLICY MANAGEMENT → HELPERS; each policy module runs
    /// CONSTANTS → QUERY STATE → CHANGE STATE, with its error enum, event structs and storage-key
    /// enum in an undelimited preamble above the first heading. No upstream file has the sequence
    /// below, because no upstream file declares all of these things in one place.
    ///
    /// What the sequence follows instead is declarations before the code that reads them, and
    /// exports before the arithmetic they are built from: types (ERRORS → STORAGE KEYS →
    /// CONSTANTS → EVENTS), then the entry points (QUERY STATE → CHANGE STATE), then the private
    /// helpers. The errors-then-storage-keys pair is the one ordering taken directly from
    /// upstream, where the two enums appear in that order in all three policy modules.
    /// Exactly two entry points check the validity window: the two that extend.
    ///
    /// `ttl_target`'s doc comment justifies its upper bound with what happens past
    /// VALID_UNTIL_LEDGER, so which functions refuse there is load-bearing prose and not a
    /// remark. It said "every entry point denies" and three of the five do not — `uninstall`
    /// deliberately works past expiry, because an account must always be able to detach, and the
    /// getters answer questions about a dead installation because that is still a fair question.
    ///
    /// Asserted both ways round. An expiry check appearing in a getter would be a behaviour
    /// change nobody asked for; one disappearing from `enforce` would let an expired rule permit.
    #[test]
    fn the_validity_window_is_checked_by_the_two_entry_points_that_extend() {
        let spec = compilability::spec_with(
            golden_spec().spec().rules[0].allowed_calls.clone(),
            (PredicateKind::AnyOf, true),
            Some(4_223_456),
            Some(12),
            false,
        )
        .expect("the golden rule with a window validates");
        let source = emitted_for(&spec);

        for (entry, checks) in [
            ("enforce", true),
            ("install", true),
            ("uninstall", false),
            ("is_installed", false),
            ("remaining_calls", false),
        ] {
            assert_eq!(
                body_of(&source, entry).contains("> VALID_UNTIL_LEDGER"),
                checks,
                "`{entry}` must {} the validity window; `ttl_target`'s doc comment describes \
                 which entry points refuse past it, and that description is only true if this \
                 split is",
                if checks { "check" } else { "not check" }
            );
        }
    }

    /// The two write paths extend the same entries to the same bound, and nothing else extends.
    ///
    /// Both halves matter and the second is the one a later edit will break. A reader that touches
    /// storage and does not extend looks like an oversight — the library's own rule is
    /// "extend TTL on read" (`code-quality.md:344`) and it takes one line to comply — so this
    /// asserts the **absence**, and asserts that the `// NOTE:` explaining it is there to be read
    /// by whoever tries. The exception the getters follow is `:376-381`: a utility whose state is
    /// managed by the calling contract does not extend on read, `paused()` being the canonical
    /// case. A generated policy is that case. Its entries are created by the smart account's
    /// `install` and destroyed by its `uninstall`, so the account's own calls are what keep them
    /// alive, and a query by an arbitrary caller has no business buying rent for them.
    ///
    /// The first half is asserted as an identity between the two write bodies rather than against
    /// a written-down list, because a list is a second copy of the intent and would be updated in
    /// the same edit that broke the code. The emitter has one extension block and both write
    /// paths use it; this is what says so.
    ///
    /// This replaces a version that asserted the opposite — that all four entry points extend the
    /// same entries — written from the extend-on-read rule without its exception. The design it
    /// checked was coherent and bounded, and it was still the wrong one: it made an
    /// unauthenticated `is_installed` a way for a third party to pay this policy's rent, which is
    /// a thing the account cannot stop and had no reason to want.
    #[test]
    fn only_the_write_paths_extend_and_the_getters_say_why_they_do_not() {
        let calls = golden_spec().spec().rules[0].allowed_calls.clone();
        for (valid_until, max_calls) in [
            (Some(4_223_456u32), Some(12u32)),
            (None, Some(12u32)),
            (Some(4_223_456u32), None),
            (None, None),
        ] {
            let spec = compilability::spec_with(
                calls.clone(),
                (PredicateKind::AnyOf, true),
                valid_until,
                max_calls,
                false,
            )
            .expect("every shape of the golden rule validates");
            let source = emitted_for(&spec);
            let shape = format!("valid_until={valid_until:?} max_calls={max_calls:?}");

            let expected = extended_entries(&body_of(&source, "enforce"));
            assert!(
                expected.contains(&"instance".to_string())
                    && expected.contains(&"installed_key".to_string()),
                "{shape}: `enforce` must extend the instance and the marker, or this test has \
                 nothing to compare against: {expected:?}"
            );
            for entry in ["enforce", "install"] {
                let body = body_of(&source, entry);
                assert_eq!(
                    extended_entries(&body),
                    expected,
                    "{shape}: `{entry}` extends a different entry set from `enforce`, which \
                     leaves one of this policy's entries to archive while the others are kept \
                     alive"
                );
                assert!(
                    body.contains("let ttl = ttl_target(e);"),
                    "{shape}: `{entry}` must take its target from `ttl_target`, which is the only \
                     thing that bounds an extension by the rule's own window:\n{body}"
                );
            }

            // Nothing else extends. `uninstall` is here for its own reason — buying rent for
            // entries it is removing — and the getters for theirs.
            let mut silent = vec!["uninstall", "is_installed"];
            if max_calls.is_some() {
                silent.push("remaining_calls");
            }
            for entry in silent {
                let body = body_of(&source, entry);
                assert!(
                    extended_entries(&body).is_empty(),
                    "{shape}: `{entry}` must extend nothing, and extends {:?}. For a getter that \
                     is the caller-managed-state exception (`code-quality.md:376-381`): these \
                     entries live and die with the smart account's install/uninstall, so a query \
                     must not pay their rent. Adding `extend_ttl` back also hands an \
                     unauthenticated caller a way to keep an installation out of archival",
                    extended_entries(&body)
                );
            }

            // And the absence is explained where someone editing it will look, which is what the
            // exception asks for. Asserted on the two getters only: `uninstall` states its own
            // reason in its doc comment, and it is a different reason.
            let mut readers = vec!["is_installed"];
            if max_calls.is_some() {
                readers.push("remaining_calls");
            }
            for entry in readers {
                let body = body_of(&source, entry);
                assert!(
                    body.contains("NOTE: deliberately does not extend TTL"),
                    "{shape}: `{entry}` must carry the `// NOTE:` the caller-managed-state \
                     exception asks for, or the omission reads as an oversight and the next \
                     editor fixes it:\n{body}"
                );
                assert!(
                    body.contains("code-quality.md:376-381"),
                    "{shape}: the note in `{entry}` must cite the clause it follows, so a reader \
                     can check it rather than take our word:\n{body}"
                );
            }
        }
    }

    /// The entries one function body extends, named by what they are rather than by the call text.
    fn extended_entries(body: &str) -> Vec<String> {
        body.lines()
            .filter(|line| line.contains(".extend_ttl("))
            .map(|line| {
                let line = line.trim();
                if line.contains("instance()") {
                    "instance".to_string()
                } else if let Some(rest) = line.split(".extend_ttl(&").nth(1) {
                    rest.split(',')
                        .next()
                        .expect("an extend_ttl argument")
                        .to_string()
                } else {
                    panic!("an extension of nothing recognizable: {line}")
                }
            })
            .collect()
    }

    #[test]
    fn the_emitted_file_carries_the_canonical_section_delimiters_in_order() {
        let rule = "#".repeat(18);
        // Every section a generated policy has. Both EVENTS and QUERY STATE are unconditional:
        // every policy announces its three lifecycle steps and answers `is_installed`, whether or
        // not it also counts calls.
        let expected = [
            "ERRORS",
            "STORAGE KEYS",
            "CONSTANTS",
            "EVENTS",
            "QUERY STATE",
            "CHANGE STATE",
            "HELPER FUNCTIONS",
        ];
        for (label, spec) in [
            ("golden transfer", golden_spec()),
            (
                "W3 swap",
                ozpb_synthesizer::walkthroughs::soroswap_swap_spec(),
            ),
        ] {
            let source = emitted_rust(
                &generate(&spec, 0, &Pins::default())
                    .unwrap_or_else(|error| panic!("{label} must generate: {error}")),
            );

            // Every delimiter in the file, in the order it appears, read back from the text.
            let found: Vec<String> = source
                .lines()
                .filter_map(|line| line.strip_prefix(&format!("// {rule} ")))
                .filter_map(|rest| rest.strip_suffix(&format!(" {rule}")))
                .map(str::to_string)
                .collect();
            assert_eq!(
                found, expected,
                "{label}: section delimiters are missing, mis-formed or out of order"
            );

            // No near-miss forms: anything that looks like a heading must be the canonical one.
            let malformed: Vec<&str> = source
                .lines()
                .filter(|line| line.starts_with("// #") || line.starts_with("// ==="))
                .filter(|line| {
                    !line.starts_with(&format!("// {rule} "))
                        || !line.ends_with(&format!(" {rule}"))
                })
                .collect();
            assert!(
                malformed.is_empty(),
                "{label}: non-canonical section delimiters: {malformed:?}"
            );

            // The private helpers really are after the entry points, which is the ordering claim
            // the section list above only implies.
            let helpers = source
                .find(&format!("// {rule} HELPER FUNCTIONS"))
                .expect("the helper section must exist");
            for helper in ["fn matched_count(", "fn ttl_target(", "fn check_call_0("] {
                let at = source
                    .find(helper)
                    .unwrap_or_else(|| panic!("{label}: no {helper} in the emitted source"));
                assert!(
                    at > helpers,
                    "{label}: {helper} is emitted before the HELPER FUNCTIONS heading"
                );
            }
            assert!(
                source.find("fn enforce(").expect("enforce is emitted") < helpers,
                "{label}: the entry points must come before the helpers"
            );
        }
    }

    /// Every public item carries a doc comment, and every entry point an `# Errors` section.
    ///
    /// OpenZeppelin's conventions ask for a one-line summary on every public item and an
    /// `# Errors` section on every public function that can panic; ours panic several ways each.
    /// The asymmetry this removes is worth naming: the private `ttl_target` helper carried three
    /// paragraphs while `enforce`, `install` and `uninstall` — the whole callable surface of the
    /// artifact — carried none.
    ///
    /// Checked through `syn` rather than by searching for `///`, because the property is about
    /// items and not about text: a substring search cannot tell a doc comment attached to the
    /// enum from one attached to its first variant, and the variants are half of what was
    /// missing. `syn` is already a dev-dependency here for the parse check.
    #[test]
    fn every_public_item_of_the_generated_crate_is_documented() {
        fn documented(attrs: &[syn::Attribute]) -> bool {
            attrs.iter().any(|attr| attr.path().is_ident("doc"))
        }
        fn public(vis: &syn::Visibility) -> bool {
            matches!(vis, syn::Visibility::Public(_))
        }

        let mut stateless = golden_spec().spec().clone();
        stateless.rules[0].state.clear();
        stateless.rules[0].valid_until = None;
        let stateless = stateless
            .validate()
            .expect("a stateless rule with no window is a valid spec");

        // The roster is shape-dependent: `remaining_calls` exists only where a cap does, so a
        // fixed list would either miss it or demand it from a policy that has no counter.
        for (label, spec, capped) in [
            ("golden transfer", golden_spec(), true),
            (
                "W3 swap",
                ozpb_synthesizer::walkthroughs::soroswap_swap_spec(),
                true,
            ),
            ("stateless, no window", stateless, false),
        ] {
            let generated = generate(&spec, 0, &Pins::default())
                .unwrap_or_else(|error| panic!("{label} must generate: {error}"));
            each_file_parses(&generated);

            // Items from every emitted file. `pub mod contract;` is deliberately not among the
            // items checked below: a module's documentation is the `//!` block inside its own
            // file, which is asserted separately, and rustdoc renders it in the same place a
            // `///` on the declaration would have gone.
            let mut items: Vec<syn::Item> = Vec::new();
            for (path, body) in rust_files(&generated) {
                let parsed = syn::parse_file(&body).expect("just asserted to parse");
                if path == "src/contract.rs" {
                    assert!(
                        body.starts_with("//! "),
                        "{label}: the contract module must open with its own `//!` doc:\n{body}"
                    );
                }
                items.extend(parsed.items);
            }
            let source = emitted_rust(&generated);

            let mut undocumented: Vec<String> = Vec::new();
            let mut entry_points: Vec<String> = Vec::new();
            for item in &items {
                match item {
                    syn::Item::Enum(item) if public(&item.vis) => {
                        if !documented(&item.attrs) {
                            undocumented.push(format!("enum {}", item.ident));
                        }
                        for variant in &item.variants {
                            if !documented(&variant.attrs) {
                                undocumented
                                    .push(format!("variant {}::{}", item.ident, variant.ident));
                            }
                        }
                    }
                    syn::Item::Struct(item) if public(&item.vis) => {
                        if !documented(&item.attrs) {
                            undocumented.push(format!("struct {}", item.ident));
                        }
                    }
                    // Trait-impl members carry no `pub` of their own — they are as public as the
                    // trait — so visibility cannot be the filter here. This is the artifact's
                    // callable surface, which is exactly why it is checked.
                    syn::Item::Impl(item) => {
                        for member in &item.items {
                            let (kind, ident, attrs) = match member {
                                syn::ImplItem::Fn(member) => {
                                    ("fn", member.sig.ident.to_string(), member.attrs.clone())
                                }
                                syn::ImplItem::Type(member) => {
                                    ("type", member.ident.to_string(), member.attrs.clone())
                                }
                                _ => continue,
                            };
                            if !documented(&attrs) {
                                undocumented.push(format!("{kind} {ident}"));
                            }
                            if kind == "fn" {
                                entry_points.push(ident);
                            }
                        }
                    }
                    _ => {}
                }
            }
            assert!(
                undocumented.is_empty(),
                "{label}: public items without a doc comment: {undocumented:?}"
            );
            // Non-vacuity: an empty walk would also report nothing undocumented.
            entry_points.sort();
            let mut expected = vec!["enforce", "install", "is_installed", "uninstall"];
            if capped {
                expected.push("remaining_calls");
            }
            expected.sort();
            assert_eq!(
                entry_points, expected,
                "{label}: the walk did not reach the callable surface"
            );

            for entry in ["enforce", "install", "uninstall"] {
                let doc = docs_of(&source, entry);
                assert!(
                    doc.contains("# Errors"),
                    "{label}: `{entry}` has no `# Errors` section:\n{doc}"
                );
                assert!(
                    doc.contains("# Arguments"),
                    "{label}: `{entry}` has no `# Arguments` section:\n{doc}"
                );
                // Their section order is fixed: Arguments before Errors, never reordered.
                assert!(
                    doc.find("# Arguments") < doc.find("# Errors"),
                    "{label}: `{entry}` lists its sections out of order:\n{doc}"
                );
            }
        }
    }

    /// The doc comment immediately above `fn <name>`, as one string.
    ///
    /// Read off the emitted text rather than through `syn`, because what is under test is what a
    /// reader sees — the rendered section headings and bullets, not a token stream.
    fn docs_of(source: &str, name: &str) -> String {
        let lines: Vec<&str> = source.lines().collect();
        let at = lines
            .iter()
            .position(|line| {
                line.trim_start()
                    .trim_start_matches("pub ")
                    .starts_with(&format!("fn {name}("))
            })
            .unwrap_or_else(|| panic!("no `fn {name}` in the emitted source"));
        let mut start = at;
        while start > 0 && lines[start - 1].trim_start().starts_with("///") {
            start -= 1;
        }
        lines[start..at].join("\n")
    }

    /// The `# Errors` bullets of one entry point, as (variant, prose) pairs.
    ///
    /// The prose matters as much as the variant. A list that names the right eleven codes while
    /// describing one of two conditions that raise a code is the failure this parses for, and it
    /// is invisible to any check that reads only the identifiers.
    fn error_bullets(doc: &str) -> Vec<(String, String)> {
        let mut bullets: Vec<(String, String)> = Vec::new();
        let mut inside = false;
        for line in doc.lines() {
            let text = line.trim_start().trim_start_matches("///").trim();
            if text.starts_with("# ") {
                inside = text == "# Errors";
                continue;
            }
            if !inside || text.is_empty() {
                continue;
            }
            if let Some(rest) = text.strip_prefix("* ") {
                let variant = rest
                    .split("[`PolicyError::")
                    .nth(1)
                    .and_then(|r| r.split('`').next())
                    .unwrap_or_else(|| panic!("an `# Errors` bullet that names no variant: {rest}"))
                    .to_string();
                bullets.push((variant, rest.to_string()));
            } else if let Some(last) = bullets.last_mut() {
                // A wrapped continuation line. Joined with a space so a condition broken across
                // two lines is still one occurrence of the word that introduces it.
                last.1.push(' ');
                last.1.push_str(text);
            }
        }
        bullets
    }

    /// An `# Errors` list names every refusal the emitted body can raise, no others, **and as
    /// many conditions as the body has raise sites for it**.
    ///
    /// This is the property that makes the section worth having in a generated artifact. The enum
    /// declares all eleven codes whatever the rule's shape, so copying that list into every
    /// entry point's docs would be easy and would be wrong: a rule with no validity window can
    /// never raise `RuleExpired`, and one with no call cap can never raise `CallCountExceeded`.
    ///
    /// Checked in three directions against the body itself: every `panic_with_error!` reachable
    /// from the function is listed, every listed error appears in one, and a code raised from *n*
    /// distinct sites is described by *n* conditions rather than one. That last direction is
    /// the one a variant-name comparison cannot see, and it is not hypothetical — `enforce`
    /// raises `MissingState` for a missing marker *and* for a missing counter, `SignerSetDiverged`
    /// from a size check *and* a membership loop, and `FunctionNotAllowed` from a non-contract
    /// context *and* a disallowed function name. Each was documented as one condition, so a
    /// reader of the docs knew about half of the code.
    ///
    /// A condition is counted by the word that introduces it — every bullet reads
    /// "`When` …, or `when` …" — which makes the count a property of the prose a reader
    /// actually sees rather than of a table kept beside it.
    ///
    /// All five entry points, not the three on the `Policy` trait. `is_installed` is here for the
    /// opposite reason to the others: it must document no refusal, because it can raise none, and
    /// a getter that started panicking without a doc would otherwise pass unnoticed.
    #[test]
    fn each_entry_point_documents_exactly_the_refusals_its_body_can_raise() {
        let calls = golden_spec().spec().rules[0].allowed_calls.clone();
        for (valid_until, max_calls) in [
            (Some(4_223_456u32), Some(12u32)),
            (None, Some(12u32)),
            (Some(4_223_456u32), None),
            (None, None),
        ] {
            let spec = compilability::spec_with(
                calls.clone(),
                (PredicateKind::AnyOf, true),
                valid_until,
                max_calls,
                false,
            )
            .expect("every shape of the golden rule validates");
            let source = emitted_for(&spec);
            let shape = format!("valid_until={valid_until:?} max_calls={max_calls:?}");

            // `remaining_calls` is emitted only where a cap exists; the other four always are.
            let mut entries = vec!["enforce", "install", "uninstall", "is_installed"];
            if max_calls.is_some() {
                entries.push("remaining_calls");
            }

            for entry in entries {
                let doc = docs_of(&source, entry);
                let bullets = error_bullets(&doc);
                let listed: Vec<String> = bullets.iter().map(|(v, _)| v.clone()).collect();
                let raised: Vec<String> = body_of(&source, entry)
                    .split("panic_with_error!(e, PolicyError::")
                    .skip(1)
                    .filter_map(|rest| rest.split(')').next())
                    .map(str::to_string)
                    .collect();

                for error in &raised {
                    assert!(
                        listed.contains(error),
                        "{shape}: `{entry}` can raise {error} and does not document it: \
                         {listed:?}"
                    );
                }
                for error in &listed {
                    assert!(
                        raised.contains(error),
                        "{shape}: `{entry}` documents {error}, which its body cannot raise: \
                         {raised:?}"
                    );
                }

                // One condition per raise site. The bullets for a variant are taken together, so
                // the emitter may either split a twice-raised code into two bullets or name both
                // conditions in one — what it may not do is describe fewer conditions than the
                // body has ways of reaching the code.
                for variant in &listed {
                    let sites = raised.iter().filter(|r| *r == variant).count();
                    let described: usize = bullets
                        .iter()
                        .filter(|(v, _)| v == variant)
                        .map(|(_, prose)| prose.to_lowercase().matches("when ").count())
                        .sum();
                    assert_eq!(
                        described,
                        sites,
                        "{shape}: `{entry}` raises {variant} from {sites} site(s) and its \
                         `# Errors` prose describes {described} condition(s); a code reachable \
                         two ways documented once tells a reader about one of them:\n{:?}",
                        bullets
                            .iter()
                            .filter(|(v, _)| v == variant)
                            .map(|(_, prose)| prose)
                            .collect::<Vec<_>>()
                    );
                }

                if entry == "is_installed" {
                    assert!(
                        raised.is_empty() && listed.is_empty(),
                        "{shape}: `is_installed` answers a query and must refuse nothing: \
                         raises {raised:?}, documents {listed:?}"
                    );
                } else {
                    assert!(
                        !raised.is_empty(),
                        "{shape}: no refusal found in `{entry}`, so this proves nothing"
                    );
                }
            }

            // The shape-dependent pair, stated directly: these are the two errors a copied list
            // would carry into a policy that cannot raise them.
            let enforce_doc = docs_of(&source, "enforce");
            assert_eq!(
                enforce_doc.contains("PolicyError::RuleExpired"),
                valid_until.is_some(),
                "{shape}: `RuleExpired` is documented iff the rule has a window"
            );
            assert_eq!(
                enforce_doc.contains("PolicyError::CallCountExceeded"),
                max_calls.is_some(),
                "{shape}: `CallCountExceeded` is documented iff the rule caps calls"
            );
        }
    }

    /// The body of `fn <name>`, from its signature to the line that closes it.
    ///
    /// Brace counting rather than `syn`, because the doc list above is compared against the
    /// emitted `panic_with_error!` calls and both should be read from the same text.
    fn body_of(source: &str, name: &str) -> String {
        let lines: Vec<&str> = source.lines().collect();
        let at = lines
            .iter()
            .position(|line| {
                line.trim_start()
                    .trim_start_matches("pub ")
                    .starts_with(&format!("fn {name}("))
            })
            .unwrap_or_else(|| panic!("no `fn {name}` in the emitted source"));
        let mut depth = 0i32;
        let mut end = at;
        let mut opened = false;
        for (offset, line) in lines[at..].iter().enumerate() {
            depth += line.matches('{').count() as i32;
            depth -= line.matches('}').count() as i32;
            if line.contains('{') {
                opened = true;
            }
            if opened && depth <= 0 {
                end = at + offset;
                break;
            }
        }
        lines[at..=end].join("\n")
    }

    /// `emit_publish` chooses the layout rustfmt would, on both sides of the boundary.
    ///
    /// The multi-line form is the only one the three current events reach, so without this the
    /// one-line branch would be unreachable code carrying a claim about rustfmt that nothing
    /// checked. The boundary is what matters rather than either form on its own: it has to be
    /// `struct_lit_width`, which `use_small_heuristics = "Max"` raises to `max_width`, because
    /// rustfmt joins a literal that fits and this emitter never runs rustfmt to find out.
    ///
    /// Asserted at exactly the budget and one column past it, with a synthetic field wide enough
    /// to land on each, rather than by rendering a real event — the real events are all far past
    /// the boundary, which is the reason this test exists.
    #[test]
    fn both_publish_layouts_are_the_ones_rustfmt_would_choose() {
        // `        E { <field> }.publish(e);` — everything but the field is fixed.
        let fixed = "        E { ".len() + " }.publish(e);".len();
        let field_of = |total: usize| format!("f: {}", "x".repeat(total - fixed - "f: ".len()));

        let fits = emit_publish("E", &[&field_of(render::MAX_WIDTH)]);
        assert_eq!(
            fits.lines().filter(|l| !l.is_empty()).count(),
            1,
            "a literal that fits `struct_lit_width` stays on one line, because rustfmt would \
             join it:\n{fits}"
        );
        assert_eq!(
            fits.trim_matches('\n').chars().count(),
            render::MAX_WIDTH,
            "the boundary case must be exactly the budget, or it is testing some other width"
        );

        let overflows = emit_publish("E", &[&field_of(render::MAX_WIDTH + 1)]);
        assert!(
            overflows.contains("E {\n") && overflows.contains("\n        .publish(e);\n"),
            "one column past the budget takes a field per line with `.publish(e)` on the closing \
             brace's line:\n{overflows}"
        );

        // And the events actually emitted are all on the far side of it — the fact that makes the
        // branch above unreachable through `generate`, stated as a measurement rather than left
        // for a reader to assume either way.
        for (event, fields) in [
            (
                "GeneratedPolicyEnforced",
                &[
                    "smart_account: smart_account.clone()",
                    "context",
                    "context_rule_id: context_rule.id",
                    "remaining_calls: remaining",
                ][..],
            ),
            (
                "GeneratedPolicyInstalled",
                &[
                    "smart_account: smart_account.clone()",
                    "context_rule_id: context_rule.id",
                ][..],
            ),
        ] {
            let rendered = emit_publish(event, fields);
            assert!(
                rendered.contains(&format!("{event} {{\n")),
                "{event} is wider than the budget and must take the multi-line form"
            );
        }
    }

    /// `wrap_comments` bounds a doc comment and an ordinary comment from different columns.
    ///
    /// This is the one rule in the emitted layout that no amount of reading the option's
    /// description would produce, and getting it backwards is invisible in exactly the wrong
    /// direction: emission would look right, this file's own width test would pass, and
    /// `cargo fmt --check` on the shipped artifact would rewrite it.
    ///
    /// Measured against the pinned toolchain's rustfmt with single-character words, so each
    /// boundary below is the exact last accepted width rather than wherever some sentence
    /// happened to break:
    ///
    ///   * `///` and `//!` are bounded by `comment_width` from **column zero** — 80 columns at
    ///     indent 0, and still 80 at indent 4 or 8, so the indentation is spent out of the same
    ///     budget as the text;
    ///   * `//` is bounded by `comment_width` from **its own marker** — 84 columns at indent 4,
    ///     88 at indent 8 — so the indentation costs it nothing.
    ///
    /// The pair at indent 8 is the whole point: 88 columns is a fixed point for `//` and eight
    /// columns too wide for `///`.
    ///
    /// The boundary is asserted through [`render::comment_is_overlong`] at width B and B+1 rather
    /// than by reading the widest line the wrapper produces. That reading is parity-dependent —
    /// with one-character words a `///` line at indent 0 can only land on odd widths, so it stops
    /// at 79 under a budget of 80 — and a test that expected 79 would be pinning the test's own
    /// word list instead of rustfmt's rule.
    #[test]
    fn a_doc_comment_and_a_plain_comment_are_bounded_from_different_columns() {
        for (indent, marker, budget) in [
            ("", "///", 80usize),
            ("", "//!", 80),
            ("    ", "///", 80),
            ("        ", "///", 80),
            ("    ", "//", 84),
            ("        ", "//", 88),
        ] {
            let prefix = format!("{indent}{marker} ");
            let at = |width: usize| format!("{prefix}{}", "a".repeat(width - prefix.len()));
            assert!(
                !render::comment_is_overlong(&at(budget)),
                "{marker} at indent {}: {budget} columns must be a fixed point",
                indent.len()
            );
            assert!(
                render::comment_is_overlong(&at(budget + 1)),
                "{marker} at indent {}: {} columns must not be",
                indent.len(),
                budget + 1
            );

            // The wrapper's output is a fixed point *and* greedily filled: every line fits, and
            // no line could have taken the next line's first word. Together those are exactly
            // what rustfmt leaves alone, so this is the property rather than a proxy for it.
            let wrapped = render::wrap_comment(&prefix, &"a ".repeat(120));
            let lines: Vec<&str> = wrapped.lines().collect();
            assert!(
                lines.len() > 1,
                "{marker} at indent {} did not wrap at all",
                indent.len()
            );
            for (index, line) in lines.iter().enumerate() {
                assert!(
                    !render::comment_is_overlong(line),
                    "wrapped line {} is over budget: {line:?}",
                    index + 1
                );
                if let Some(next) = lines.get(index + 1) {
                    let first_word = next
                        .trim_start()
                        .trim_start_matches('/')
                        .split_whitespace()
                        .next()
                        .expect("a wrapped line carries at least one word");
                    assert!(
                        render::comment_is_overlong(&format!("{line} {first_word}")),
                        "line {} left room for {first_word:?}, so the fill is not greedy: \
                         {line:?}",
                        index + 1
                    );
                }
            }
        }
    }

    /// The import block is one grouped `use` per crate, filled the way rustfmt fills one.
    ///
    /// `imports_granularity = "Crate"` is what OpenZeppelin's `rustfmt.toml` sets and what both
    /// sibling policy examples show. The exact text is asserted, not just the statement count,
    /// because the fill is derived from item widths: the interesting property is that the
    /// derivation agrees with rustfmt for every item set a rule can produce, and only a
    /// byte-for-byte comparison against text taken from rustfmt's own output says that.
    ///
    /// Both reachable sets are covered — the transfer rule, which needs no `Bytes`, and the W3
    /// swap rule, whose exact-`ScVal` comparison does — and `use_statement` is exercised directly
    /// for the two shapes no rule can reach: `Bytes` without `xdr::ToXdr`, which no policy has
    /// produced since every one of them digests its context, and a group short enough to stay on
    /// one line.
    #[test]
    fn imports_are_one_grouped_use_per_crate() {
        let expected_accounts = "use stellar_accounts::{\n    policies::Policy,\n    \
                                smart_account::{ContextRule, Signer},\n};\n";
        for (label, spec, expected_sdk) in [
            (
                "golden transfer",
                golden_spec(),
                "use soroban_sdk::{\n    auth::Context, contract, contracterror, contractevent, contractimpl, \
                 contracttype,\n    panic_with_error, xdr::ToXdr, Address, BytesN, Env, Symbol, \
                 TryFromVal, Val, Vec,\n};\n",
            ),
            (
                "W3 swap",
                ozpb_synthesizer::walkthroughs::soroswap_swap_spec(),
                "use soroban_sdk::{\n    auth::Context, contract, contracterror, contractevent, \
                 contractimpl, contracttype,\n    panic_with_error, xdr::ToXdr, Address, Bytes, \
                 BytesN, Env, Symbol, TryFromVal, Val, Vec,\n};\n",
            ),
        ] {
            let source = emitted_rust(
                    &generate(&spec, 0, &Pins::default())
                        .unwrap_or_else(|error| panic!("{label} must generate: {error}")),
                );
            assert!(
                source.contains(expected_sdk),
                "{label}: soroban_sdk import block is not rustfmt's grouped form\n\
                 expected:\n{expected_sdk}\ngot:\n{source}"
            );
            assert!(
                source.contains(expected_accounts),
                "{label}: stellar_accounts import block is not rustfmt's grouped form\n\
                 expected:\n{expected_accounts}\ngot:\n{source}"
            );
            // Two crates, therefore two statements. A split block satisfies the substrings
            // above only if it happens to contain them, so the count is what forbids the
            // per-item spelling this replaced.
            let statements = source.matches("\nuse ").count();
            assert_eq!(
                statements, 2,
                "{label}: expected one `use` per crate, found {statements}:\n{source}"
            );
        }

        // `Bytes` without `xdr::ToXdr` — the external-signer shape. Reachable through
        // `use_statement` only: a validated spec cannot carry an external signer.
        assert_eq!(
            render::use_statement(
                "soroban_sdk",
                &[
                    "auth::Context",
                    "contract",
                    "contracterror",
                    "contractimpl",
                    "contracttype",
                    "panic_with_error",
                    "Address",
                    "Bytes",
                    "Env",
                    "Symbol",
                    "TryFromVal",
                    "Val",
                    "Vec",
                ],
            ),
            "use soroban_sdk::{\n    auth::Context, contract, contracterror, contractimpl, \
             contracttype, panic_with_error, Address,\n    Bytes, Env, Symbol, TryFromVal, Val, \
             Vec,\n};\n"
        );
        // Short enough for one line, and nothing nested — the case the fill must not wrap.
        assert_eq!(
            render::use_statement("soroban_sdk", &["Env", "auth::Context"]),
            "use soroban_sdk::{auth::Context, Env};\n"
        );
        // Nested, and short: a brace group forces the vertical layout at any width.
        assert_eq!(
            render::use_statement("stellar_accounts", &["smart_account::{Signer}", "a::B"]),
            "use stellar_accounts::{\n    a::B,\n    smart_account::{Signer},\n};\n"
        );
    }

    /// Emission never writes a length comparison against zero.
    ///
    /// `clippy::len_zero` is warn-by-default and the generated crate ships with `-D warnings`
    /// over it, so this is a build failure in the artifact this project hands to a reviewer —
    /// and OpenZeppelin's own conventions forbid silencing it with `#[allow]`
    /// (`.claude/commands/code-quality.md`, "Lint suppression"). Written as a scan for the
    /// shape rather than an assertion about one statement, because every emitted `.len()` is a
    /// candidate: the arity check, the strict-signer-set comparison and the predicate all
    /// measure a `soroban_sdk::Vec`, and only `is_empty()` is accepted for the zero case.
    ///
    /// The corpus is the three specs whose emission differs most: the golden transfer rule, the
    /// W3 swap rule (bounds, exact `ScVal`, `AnyValue`) and a dynamic predicate, which is the
    /// one shape that compares against `context_rule.signers` instead of a compiled-in set.
    #[test]
    fn emission_never_compares_a_length_against_zero() {
        let mut dynamic = golden_spec().spec().clone();
        dynamic.rules[0].authorization.kind = PredicateKind::AnyOfCurrentRuleSigners;
        dynamic.rules[0].authorization.strict_signer_set = false;
        let dynamic = dynamic.validate().expect("a dynamic rule is a valid spec");

        for (label, spec) in [
            ("golden transfer", golden_spec()),
            (
                "W3 swap",
                ozpb_synthesizer::walkthroughs::soroswap_swap_spec(),
            ),
            ("dynamic predicate", dynamic),
        ] {
            let source = emitted_rust(
                &generate(&spec, 0, &Pins::default())
                    .unwrap_or_else(|error| panic!("{label} must generate: {error}")),
            );
            // Non-vacuity: a pass means nothing unless the predicate check is really emitted.
            assert!(
                source.contains("PolicyError::ZeroSigners"),
                "{label} does not emit the check this test is about:\n{source}"
            );
            let offenders: Vec<&str> = source
                .lines()
                .filter(|line| {
                    line.contains(".len() == 0")
                        || line.contains(".len() != 0")
                        || line.contains(".len() > 0")
                        || line.contains("0 == ") && line.contains(".len()")
                })
                .collect();
            assert!(
                offenders.is_empty(),
                "{label} emits a zero-length comparison clippy::len_zero rejects: {offenders:?}"
            );
        }
    }

    #[test]
    fn emitted_code_contains_the_generated_code_contract() {
        let spec = golden_spec();
        let g = generate(&spec, 0, &Pins::default()).unwrap();
        let lib = &emitted_rust(&g);
        // Signer predicate first, with strict set.
        assert!(lib.contains("PolicyError::ZeroSigners"));
        assert!(lib.contains("SignerSetDiverged"));
        assert!(lib.contains(&golden_delegate_strkey()));
        // SELF resolves at runtime (no account literal in the tuple check).
        assert!(lib.contains("*smart_account != a"));
        // The storage-key enum takes their `<Module>StorageKey` form, and the old name is gone
        // rather than aliased: `#[contracttype]` puts this name in the contract spec, so two
        // spellings would be two types on the wire.
        assert!(
            lib.contains("pub enum PolicyStorageKey {"),
            "the storage-key enum must be named for its module:\n{lib}"
        );
        assert!(
            !lib.contains("DataKey"),
            "the previous storage-key name must not survive anywhere:\n{lib}"
        );
        // Missing state denies; install-only init; no setters, no upgrade hook.
        assert!(lib.contains("PolicyError::MissingState"));
        assert!(lib.contains("AlreadyInstalled"));
        assert!(!lib.contains("fn set_"));
        assert!(!lib.contains("fn upgrade"));
        // Exact amount.
        assert!(lib.contains("if x != 500000000i128"));
        // Pinned dependencies in the crate manifest.
        let manifest = &g.files["Cargo.toml"];
        assert!(manifest.contains("soroban-sdk = \"=28.0.0\""));
        assert!(manifest.contains("stellar-accounts = \"=0.8.0\""));
        // The two declarations OpenZeppelin's packages all carry. `doctest = false` sits under
        // `[lib]`, so the assertion pins the block it belongs to rather than the bare line —
        // `doctest` is a valid key in `[dev-dependencies]`-adjacent tables too, and a stray one
        // elsewhere in the file would satisfy a substring search while changing nothing.
        assert!(
            manifest.contains("[package.metadata.stellar]\ncargo_inherit = true\n"),
            "the manifest must declare `[package.metadata.stellar] cargo_inherit`:\n{manifest}"
        );
        assert!(
            manifest.contains("[lib]\ncrate-type = [\"lib\", \"cdylib\"]\ndoctest = false\n"),
            "`[lib]` must keep the load-bearing `lib` and declare `doctest = false`:\n{manifest}"
        );
    }

    /// The generated crate ships OpenZeppelin's rustfmt configuration, option for option.
    ///
    /// The emitted text is laid out to satisfy that file, so a crate that carried the layout
    /// without the config would be formatted to rules nobody could check it against, and a crate
    /// that carried the config without the layout would fail the reviewer's own fmt command. The
    /// option set is therefore asserted in full rather than sampled: dropping one line from it
    /// silently changes which of the two the artifact is.
    #[test]
    fn the_generated_crate_ships_the_upstream_rustfmt_config() {
        let generated = generate(&golden_spec(), 0, &Pins::default()).unwrap();
        let config = generated
            .files
            .get("rustfmt.toml")
            .expect("the generated crate must carry a rustfmt.toml");
        // Their file, option for option — the same list read in both directions below, so
        // neither a dropped option nor an added one can pass.
        let theirs = [
            "format_macro_bodies = true",
            "format_macro_matchers = true",
            "format_strings = true",
            "imports_granularity = \"Crate\"",
            "reorder_impl_items = true",
            "group_imports = \"StdExternalCrate\"",
            "use_small_heuristics = \"Max\"",
            "use_field_init_shorthand = true",
            "wrap_comments = true",
            "format_code_in_doc_comments = true",
            "unstable_features = true",
        ];
        for option in theirs {
            assert!(
                config.lines().any(|line| line == option),
                "rustfmt.toml is missing OpenZeppelin's `{option}`:\n{config}"
            );
        }
        // And nothing else. A setting of our own here would be a rule the library is not held to,
        // which is the opposite of the reason for shipping the file — so every line that is not a
        // comment has to be one of theirs, verbatim. Filtering out "lines that look like
        // settings" instead, which is what this did, left the only thing it was looking for
        // unreachable: `our_own_option = true` is a setting, so the filter dropped it and the
        // assertion below then held over an empty list.
        let ours: Vec<&str> = config
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .filter(|line| !theirs.contains(line))
            .collect();
        assert!(
            ours.is_empty(),
            "rustfmt.toml carries settings that are not OpenZeppelin's: {ours:?}"
        );
    }

    /// A byte-array constant takes whichever of three layouts rustfmt would give it.
    ///
    /// `use_small_heuristics = "Max"` raises `array_width` to `max_width`, and that turns two
    /// forms into three: the middle one — the literal alone on the next line at one indent —
    /// exists only in a window between "fits on the `=` line" and "has to be chunked", and
    /// nothing emitted before the config change ever reached it.
    ///
    /// The boundaries are a function of the constant's *name* as well as its length, since both
    /// share the first line, so they are stated for the name this test renders and were read off
    /// the pinned toolchain's rustfmt for exactly that name.
    #[test]
    fn a_byte_array_constant_takes_rustfmts_layout_for_its_length() {
        let render_of = |len: usize| {
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD.encode(vec![0xabu8; len]);
            render::ByteArray::from_base64(&bytes)
                .expect("valid base64")
                .render_arg_xdr_const(0, 0)
        };
        // 10 elements: the whole item still fits `max_width` (96 columns).
        assert_eq!(
            render_of(10),
            "const CALL_0_ARG_0_XDR: [u8; 10] = [0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, \
             0xab, 0xab];\n"
        );
        // 11: two over, so the literal moves to its own line — and the `=` loses its trailing
        // space, which is the detail a hand-written template would get wrong.
        assert_eq!(
            render_of(11),
            "const CALL_0_ARG_0_XDR: [u8; 11] =\n    [0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, \
             0xab, 0xab, 0xab, 0xab];\n"
        );
        // 15: the last length that still fits on that line (95 columns).
        assert!(render_of(15).starts_with("const CALL_0_ARG_0_XDR: [u8; 15] =\n    [0xab,"));
        // 16: one over again, so the greedy fill takes over — sixteen to a line.
        assert_eq!(
            render_of(16),
            "const CALL_0_ARG_0_XDR: [u8; 16] = [\n    0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, \
             0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,\n];\n"
        );
        // Every one of them a line rustfmt would leave alone.
        for len in [10, 11, 15, 16, 32, 48] {
            let rendered = render_of(len);
            let wide = compilability::overlong_lines(&rendered);
            assert!(wide.is_empty(), "{len} elements: {wide:?}\n{rendered}");
        }
    }

    #[test]
    fn rules_without_generated_ref_fail_before_codegen() {
        let base = golden_spec();
        let mut stripped = base.spec().clone();
        stripped.rules[0]
            .policies
            .retain(|p| matches!(p, ozpb_policy_spec::PolicyRef::Reviewed { .. }));
        let errors = stripped.validate().unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.to_string().starts_with("E_SPEC_SIGNER_POLICY:")),
            "validated typestate must guarantee a signer-enforcing generated policy: {errors:?}"
        );
        assert_eq!(
            generate(&base, 5, &Pins::default()).unwrap_err(),
            CodegenError::RuleIndex(5)
        );
    }

    #[test]
    fn invalid_literals_fail_before_emission() {
        let base = golden_spec();
        let mut bad = base.spec().clone();
        bad.rules[0].allowed_calls[0].args[1].constraint =
            ozpb_policy_spec::Constraint::EqAddress {
                value: ozpb_policy_spec::AddressRef::address("NOT-A-STRKEY"),
            };
        let errors = bad.validate().unwrap_err();
        assert!(errors
            .iter()
            .any(|error| error.to_string().starts_with("E_SPEC_ADDRESS:")));

        let mut bad_fn = base.spec().clone();
        bad_fn.rules[0]
            .policies
            .retain(|policy| matches!(policy, PolicyRef::Generated { .. }));
        bad_fn.rules[0].allowed_calls[0].fn_name = "not a symbol!".to_string();
        let errors = bad_fn.validate().unwrap_err();
        assert!(errors
            .iter()
            .any(|error| error.to_string().starts_with("E_SPEC_SYMBOL:")));
    }

    #[test]
    fn numeric_source_tokens_cannot_cross_the_validated_typestate() {
        let base = golden_spec();
        let mut hostile = base.spec().clone();
        hostile.rules[0].allowed_calls[0].args[2].constraint =
            ozpb_policy_spec::Constraint::LeI128 {
                max: "({ return true; 0 } as i128) + 0".to_string(),
            };
        hostile.rules[0].allowed_calls[0].args[2].provenance =
            ozpb_domain::Provenance::UserWidened {
                intent: "attempt source injection".to_string(),
                blast_radius: ozpb_domain::BlastRadius::High,
            };

        let errors = hostile.validate().unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.to_string().starts_with("E_SPEC_I128:")),
            "codegen must be unreachable for non-numeric source tokens: {errors:?}"
        );
    }

    /// Every file under `root`, recursively, ignoring build output.
    ///
    /// `target/` is skipped because it is not part of the crate and is not in `.gitignore`'s gift
    /// to keep out of a working tree that has been built in. Nothing else is skipped: the point
    /// of this walk is that a file the emitter does not know about is visible to it.
    fn walk(root: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut found = Vec::new();
        let Ok(entries) = std::fs::read_dir(root) else {
            return found;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n == "target") {
                    continue;
                }
                found.extend(walk(&path));
            } else {
                found.push(path);
            }
        }
        found
    }

    /// The committed golden crate under contracts/ must exactly match regeneration.
    /// Run with UPDATE_GOLDEN=1 to (re)write it after intentional template changes.
    #[test]
    fn golden_crate_matches_committed_output() {
        let spec = golden_spec();
        let g = generate(&spec, 0, &Pins::default()).unwrap();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/golden-transfer-policy");
        if std::env::var("UPDATE_GOLDEN").is_ok() {
            std::fs::create_dir_all(root.join("src")).unwrap();
            for (rel, content) in &g.files {
                std::fs::write(root.join(rel), content).unwrap();
            }
            return;
        }
        // One entry in this loop cannot fail, and saying so is better than implying coverage that
        // does not exist. `emit_lockfile` is `include_str!` of *this crate's* `Cargo.lock` with the
        // package name substituted, and for this crate the substitution is a no-op — so the
        // `Cargo.lock` assertion compares the file with itself. It is kept in the loop because
        // removing it would be a special case that later hides a real change, but the drift it
        // looks for is structurally impossible here.
        //
        // Lockfile drift is caught in two other places instead. A lockfile that is not a complete
        // resolution of the emitted manifest fails the `--locked` build in `BUILD_ARGS`, which is
        // what `ozpb generate` and the nightly wasm job run. And the W3 golden below compares the
        // *other* generated crate's committed lockfile against this one, which is what detects the
        // two drifting apart.
        // Both directions. The loop below compares every generated file against its committed
        // copy, which says nothing about a committed file the emitter does not produce — and
        // `verify` stopped being one-directional in the same change that split the crate, since
        // it now regenerates a map of files and compares it against the map it was given.
        //
        // What a stray file does *not* do is reach the wasm: rustc compiles what `lib.rs` and
        // `contract.rs` declare, both of which are compared byte for byte, so an undeclared
        // `src/old.rs` is dead. An earlier version of this comment claimed it "would compile
        // into the artifact", which was the same kind of overclaim the rest of this change is
        // about. The real reason is smaller and still sufficient: this directory is a reviewed
        // artifact, a reader opening it takes every file in it as part of the policy, and
        // `UPDATE_GOLDEN=1` writes files without ever removing one — so a rename leaves its
        // previous output behind and nothing else in the tree notices.
        let mut committed_files: Vec<String> = Vec::new();
        for entry in walk(&root) {
            let rel = entry
                .strip_prefix(&root)
                .expect("a path under the golden crate root")
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/");
            committed_files.push(rel);
        }
        committed_files.sort();
        let mut generated_files: Vec<String> = g.files.keys().cloned().collect();
        generated_files.sort();
        assert_eq!(
            committed_files, generated_files,
            "the committed golden crate and codegen's output are not the same set of files; a \
             file present here and absent from the emitter is compiled into the artifact by a \
             build that reads the directory, and no comparison of the emitter's own output can \
             see it"
        );

        for (rel, content) in &g.files {
            let committed = std::fs::read_to_string(root.join(rel)).unwrap_or_else(|_| {
                panic!("missing committed golden file {rel}; run with UPDATE_GOLDEN=1")
            });
            assert_eq!(
                &committed, content,
                "golden {rel} drifted from codegen output; regenerate deliberately with \
                 UPDATE_GOLDEN=1 (custom-source edits are not allowed on the golden).\n\
                 If the emitter changed rather than the spec, that is a change to the template \
                 family: decide whether it needs a new one. A behavioural change — a different \
                 check, a different order, a different deny path — is a new family \
                 (`scope@N+1`), because installed policies and their BuildManifests name the \
                 family they were built from and nothing else distinguishes two emitters that \
                 share a name. A change that cannot alter what a policy permits (a comment, a \
                 doc header) keeps the family. Say which one it is in the commit message either \
                 way."
            );
        }
    }

    /// The committed swap policy is a complete generated source crate for W3. Its
    /// amount bounds, exact route, and caller-chosen deadline exercise distinct
    /// emission paths, so compare the entire crate, including its lockfile.
    #[test]
    fn soroswap_crate_matches_committed_output() {
        let spec = ozpb_synthesizer::walkthroughs::soroswap_swap_spec();
        let generated = generate(&spec, 0, &Pins::default()).unwrap();
        let source = emitted_rust(&generated);
        // Keep each comparison tied to its argument. Independent substring
        // searches could pass if the emitter swapped the two amount bounds.
        assert!(source.contains(
            "let Some(v0) = args.get(0u32) else {\n        return false;\n    };\n    \
             match i128::try_from_val(e, &v0) {\n        Ok(x) => {\n            \
             if x > 1000000000i128 {"
        ));
        assert!(source.contains(
            "let Some(v1) = args.get(1u32) else {\n        return false;\n    };\n    \
             match i128::try_from_val(e, &v1) {\n        Ok(x) => {\n            \
             if x < 950000000i128 {"
        ));
        assert!(source.contains("if v2.to_xdr(e) != Bytes::from_slice(e, &CALL_0_ARG_2_XDR)"));
        assert!(source.contains("if args.get(4u32).is_none()"));
        assert!(!source.contains("let Some(v4)"));

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/soroswap-swap-policy");
        if std::env::var("UPDATE_GOLDEN").is_ok() {
            std::fs::create_dir_all(root.join("src")).unwrap();
            for (rel, content) in &generated.files {
                std::fs::write(root.join(rel), content).unwrap();
            }
            return;
        }

        let mut committed_files: Vec<String> = walk(&root)
            .iter()
            .map(|path| {
                path.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/")
            })
            .collect();
        committed_files.sort();
        let mut generated_files: Vec<String> = generated.files.keys().cloned().collect();
        generated_files.sort();
        assert_eq!(
            committed_files, generated_files,
            "the committed swap policy and codegen output have different file sets"
        );
        for (rel, content) in &generated.files {
            let committed = std::fs::read_to_string(root.join(rel))
                .unwrap_or_else(|_| panic!("missing committed swap policy file {rel}"));
            assert_eq!(
                &committed, content,
                "committed swap policy file {rel} differs from codegen output"
            );
        }
    }

    /// The ranged transfer's committed crate: the one fixture whose amount is bounded on both
    /// sides, compiled by the contracts differential suite (`range_generated_suite.rs`). The
    /// whole crate is compared, lockfile included.
    #[test]
    fn range_crate_matches_committed_output() {
        let spec = ozpb_synthesizer::walkthroughs::range_transfer_spec();
        let generated = generate(&spec, 0, &Pins::default()).unwrap();
        let source = emitted_rust(&generated);
        // Both ends, in order, on the amount argument and nowhere else: the floor first, then
        // the cap, each refusing the tuple the way the single bounds do.
        assert!(source.contains(
            "let Some(v2) = args.get(2u32) else {\n        return false;\n    };\n    \
             match i128::try_from_val(e, &v2) {\n        Ok(x) => {\n            \
             if x < 0i128 {\n                return false;\n            }\n            \
             if x > 1000000000i128 {\n                return false;\n            }\n        }\n        \
             Err(_) => return false,\n    }\n"
        ));
        assert_eq!(source.matches("if x < ").count(), 1);
        assert_eq!(source.matches("if x > ").count(), 1);

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/range-transfer-policy");
        if std::env::var("UPDATE_GOLDEN").is_ok() {
            std::fs::create_dir_all(root.join("src")).unwrap();
            for (rel, content) in &generated.files {
                std::fs::write(root.join(rel), content).unwrap();
            }
            return;
        }

        let mut committed_files: Vec<String> = walk(&root)
            .iter()
            .map(|path| {
                path.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/")
            })
            .collect();
        committed_files.sort();
        let mut generated_files: Vec<String> = generated.files.keys().cloned().collect();
        generated_files.sort();
        assert_eq!(
            committed_files, generated_files,
            "the committed range policy and codegen output have different file sets"
        );
        for (rel, content) in &generated.files {
            let committed = std::fs::read_to_string(root.join(rel))
                .unwrap_or_else(|_| panic!("missing committed range policy file {rel}"));
            assert_eq!(
                &committed, content,
                "committed range policy file {rel} differs from codegen output"
            );
        }
    }

    /// The committed two-payment policy is the only generated crate whose rule accepts two
    /// tuples of one function, differing in two positions. The differential suite runs its
    /// cross products through a smart account; this keeps that compiled fixture what codegen
    /// emits for the spec, lockfile included.
    #[test]
    fn two_payment_crate_matches_committed_output() {
        let spec = ozpb_synthesizer::walkthroughs::two_payment_spec();
        let generated = generate(&spec, 0, &Pins::default()).unwrap();
        let source = emitted_rust(&generated);
        // One whole-tuple check per accepted call, and no third.
        assert!(source.contains("fn check_call_0("));
        assert!(source.contains("fn check_call_1("));
        assert!(!source.contains("fn check_call_2("));

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/two-payment-policy");
        if std::env::var("UPDATE_GOLDEN").is_ok() {
            std::fs::create_dir_all(root.join("src")).unwrap();
            for (rel, content) in &generated.files {
                std::fs::write(root.join(rel), content).unwrap();
            }
            return;
        }

        let mut committed_files: Vec<String> = walk(&root)
            .iter()
            .map(|path| {
                path.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/")
            })
            .collect();
        committed_files.sort();
        let mut generated_files: Vec<String> = generated.files.keys().cloned().collect();
        generated_files.sort();
        assert_eq!(
            committed_files, generated_files,
            "the committed two-payment policy and codegen output have different file sets"
        );
        for (rel, content) in &generated.files {
            let committed = std::fs::read_to_string(root.join(rel))
                .unwrap_or_else(|_| panic!("missing committed two-payment policy file {rel}"));
            assert_eq!(
                &committed, content,
                "committed two-payment policy file {rel} differs from codegen output"
            );
        }
    }

    #[test]
    fn generated_crate_contains_the_pinned_dependency_lockfile() {
        let generated = generate(&golden_spec(), 0, &Pins::default()).unwrap();
        let lockfile = generated
            .files
            .get("Cargo.lock")
            .expect("verified generated mode must be buildable with --locked");
        assert!(lockfile.contains("name = \"soroban-sdk\""));
        assert!(lockfile.contains("version = \"28.0.0\""));
        assert!(lockfile.contains("name = \"stellar-accounts\""));
        assert!(lockfile.contains("version = \"0.8.0\""));
    }

    #[test]
    fn the_generated_crate_may_reach_exactly_the_builder_input_limit() {
        // The bound is on the whole crate, whatever makes it large. The rust channel pin is the
        // one free-form input that lands in it verbatim, once, so it can size a crate exactly.
        let spec = golden_spec();
        let generated_with = |channel: String| {
            let pins = Pins {
                rust_channel: channel,
                ..Pins::default()
            };
            generate(&spec, 0, &pins).map(|g| g.files.values().map(String::len).sum::<usize>())
        };
        let base = generated_with("x".to_string()).unwrap();
        assert_eq!(generated_with("xx".to_string()).unwrap(), base + 1);

        let at_limit = "x".repeat(1 + MAX_GENERATED_CRATE_BYTES - base);
        assert_eq!(generated_with(at_limit).unwrap(), MAX_GENERATED_CRATE_BYTES);
        let over = "x".repeat(2 + MAX_GENERATED_CRATE_BYTES - base);
        assert_eq!(
            generated_with(over).unwrap_err(),
            CodegenError::ResourceLimit {
                actual: MAX_GENERATED_CRATE_BYTES + 1,
                maximum: MAX_GENERATED_CRATE_BYTES,
            }
        );
    }

    #[test]
    fn the_lockfile_is_refused_when_either_pin_disagrees_with_it() {
        for pins in [
            Pins {
                soroban_sdk: "0.0.1".to_string(),
                ..Pins::default()
            },
            Pins {
                stellar_accounts: "0.0.1".to_string(),
                ..Pins::default()
            },
        ] {
            assert!(
                matches!(
                    generate(&golden_spec(), 0, &pins),
                    Err(CodegenError::Internal(message)) if message.contains("lockfile")
                ),
                "{pins:?}"
            );
        }
    }

    #[test]
    fn several_allowed_names_are_checked_as_one_negated_disjunction() {
        let transfer = golden_spec().spec().rules[0].allowed_calls[0].clone();
        let mut approve = transfer.clone();
        approve.fn_name = "approve".to_string();
        let mut spec = golden_spec().spec().clone();
        // A reviewed spending limit covers transfer tuples only.
        spec.rules[0]
            .policies
            .retain(|policy| matches!(policy, PolicyRef::Generated { .. }));
        spec.rules[0].allowed_calls = vec![transfer, approve];
        let spec = spec
            .validate()
            .expect("two calls under distinct names validate");
        let source = emitted_for(&spec);
        // Names are bound in sorted order: fn_0 is `approve`, fn_1 is `transfer`. The negation
        // must cover the whole disjunction, and each tuple pairs its own name with its check.
        assert!(
            source.contains("        if !(fn_0_ok || fn_1_ok) {\n"),
            "{source}"
        );
        assert!(
            source.contains(
                "        let tuple_ok = (fn_1_ok && check_call_0(e, &c.args, &smart_account))\n            \
                 || (fn_0_ok && check_call_1(e, &c.args, &smart_account));\n"
            ),
            "{source}"
        );

        // One call: neither parenthesized (clippy: unnecessary_parens).
        let source = emitted_for(&golden_spec());
        assert!(source.contains("        if !fn_0_ok {\n"), "{source}");
        assert!(
            source.contains(
                "        let tuple_ok = fn_0_ok && check_call_0(e, &c.args, &smart_account);\n"
            ),
            "{source}"
        );
    }

    /// Several accepted tuples of one function are checked under that function's guard once.
    /// Repeating the guard per tuple, `(fn_0_ok && check_call_0(..)) || (fn_0_ok &&
    /// check_call_1(..))`, means the same thing, and `clippy::nonminimal_bool` refuses it, which
    /// kept the two-payment crate out of the lint gate. Each layout below is rustfmt's for the
    /// shape: `cargo fmt --check`, with the pinned toolchain and with the nightly CI pins, left
    /// generated crates of these shapes untouched, and `cargo clippy -- -D warnings` passed them.
    /// Only the two-payment shape is committed, so this test is what holds the mixed one.
    #[test]
    fn tuples_of_one_function_are_checked_under_one_function_guard() {
        // Two tuples of one function: the committed two-payment fixture.
        let source = emitted_for(&ozpb_synthesizer::walkthroughs::two_payment_spec());
        assert!(
            source.contains(
                "        let tuple_ok = fn_0_ok\n            \
                 && (check_call_0(e, &c.args, &smart_account)\n                \
                 || check_call_1(e, &c.args, &smart_account));\n"
            ),
            "{source}"
        );

        // A mix: two names with two tuples each, interleaved, and a third name with one. A group
        // keeps the position of its name's first tuple, so a rule whose names each have one
        // tuple emits what it did before grouping; the first group continues the `let` line and
        // every later one starts its own `||` line, one level deeper.
        let transfer = golden_spec().spec().rules[0].allowed_calls[0].clone();
        let mut other_amount = transfer.clone();
        other_amount.args[2].constraint = Constraint::EqI128 {
            value: "7".to_string(),
        };
        let renamed = |call: &ozpb_policy_spec::AllowedCall, name: &str| {
            let mut call = call.clone();
            call.fn_name = name.to_string();
            call
        };
        let mut spec = golden_spec().spec().clone();
        // A reviewed spending limit covers transfer tuples only.
        spec.rules[0]
            .policies
            .retain(|policy| matches!(policy, PolicyRef::Generated { .. }));
        spec.rules[0].allowed_calls = vec![
            transfer.clone(),
            renamed(&transfer, "approve"),
            other_amount.clone(),
            renamed(&other_amount, "approve"),
            renamed(&transfer, "burn"),
        ];
        let spec = spec
            .validate()
            .expect("five distinct tuples under three names validate");
        let source = emitted_for(&spec);
        // Bound in sorted order: fn_0 `approve`, fn_1 `burn`, fn_2 `transfer`.
        assert!(
            source.contains(
                "        let tuple_ok = (fn_2_ok\n            \
                 && (check_call_0(e, &c.args, &smart_account)\n                \
                 || check_call_2(e, &c.args, &smart_account)))\n            \
                 || (fn_0_ok\n                \
                 && (check_call_1(e, &c.args, &smart_account)\n                    \
                 || check_call_3(e, &c.args, &smart_account)))\n            \
                 || (fn_1_ok && check_call_4(e, &c.args, &smart_account));\n"
            ),
            "{source}"
        );
        assert_eq!(
            compilability::tuple_check_defects(
                &source,
                &["transfer", "approve", "transfer", "approve", "burn"]
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_filled_import_line_may_reach_exactly_max_width() {
        // `    A…A, B…B,` is 4 + 46 + 2 + 47 + 1 = 100 columns: rustfmt's `max_width` is
        // inclusive, so the line stays, and only `C` moves to the next.
        let a = "A".repeat(46);
        let b = "B".repeat(47);
        assert_eq!(
            render::use_statement("soroban_sdk", &[a.as_str(), b.as_str(), "C"]),
            format!("use soroban_sdk::{{\n    {a}, {b},\n    C,\n}};\n")
        );
    }

    #[test]
    fn a_symbol_renders_as_exactly_its_validated_text() {
        assert_eq!(
            render::SymbolName::new("swap_exact_tokens_for_tokens")
                .unwrap()
                .to_string(),
            "swap_exact_tokens_for_tokens"
        );
    }

    /// The golden rule, unvalidated, with its signers replaced. Validation refuses external
    /// signers in Phase 1, so this is how the external-signer rendering is reached at all.
    fn render_rule_with(signers: Vec<SignerSpec>, kind: PredicateKind, strict: bool) -> RenderRule {
        let mut rule = golden_spec().spec().rules[0].clone();
        rule.authorization.signers = signers;
        rule.authorization.kind = kind;
        rule.authorization.strict_signer_set = strict;
        RenderRule::from_rule(&rule, EMITTED_FAMILY).unwrap()
    }

    fn external_signer() -> SignerSpec {
        SignerSpec::External {
            verifier: golden_spec().spec().rules[0].context.contract.clone(),
            verifier_code_hash: ozpb_domain::sha256(b"verifier"),
            key_hex: "aabb".to_string(),
        }
    }

    #[test]
    fn an_external_signer_compiles_in_one_key_constant_under_one_name() {
        assert_eq!(render::signer_key_name(3), "SIGNER_3_KEY");
        assert_eq!(
            render::ByteArray::from_hex("aabb")
                .unwrap()
                .render_signer_key_const(3),
            "const SIGNER_3_KEY: [u8; 2] = [0xaa, 0xbb];\n"
        );

        let rule = render_rule_with(vec![external_signer()], PredicateKind::AnyOf, true);
        assert!(rule.has_external_signer());
        let (root, contract) = emit_lib(&rule, &ozpb_domain::sha256(b"input"), "");
        let source = format!("{root}\n{contract}");
        assert!(
            source.contains("const SIGNER_0_KEY: [u8; 2] = [0xaa, 0xbb];\n"),
            "{source}"
        );
        assert!(
            source.contains("Bytes::from_slice(e, &SIGNER_0_KEY)"),
            "{source}"
        );

        // Under a dynamic predicate nothing is compiled in, so there is no key to declare.
        let dynamic = render_rule_with(
            vec![external_signer()],
            PredicateKind::AnyOfCurrentRuleSigners,
            false,
        );
        assert!(!dynamic.has_external_signer());
        let delegated = render_rule_with(
            vec![SignerSpec::Delegated {
                address: golden_delegate_strkey(),
            }],
            PredicateKind::AnyOf,
            true,
        );
        assert!(!delegated.has_external_signer());
    }

    #[test]
    fn enforce_documents_signer_set_divergence_exactly_when_it_can_raise_it() {
        // Validation pairs strictness with named predicates, but emission reads the two flags
        // separately; its documentation has to follow the same flags as its checks.
        let delegate = || SignerSpec::Delegated {
            address: golden_delegate_strkey(),
        };
        for (strict, kind) in [
            (true, PredicateKind::AnyOf),
            (false, PredicateKind::AnyOf),
            (false, PredicateKind::AnyOfCurrentRuleSigners),
        ] {
            let rule = render_rule_with(vec![delegate()], kind.clone(), strict);
            let (root, contract) = emit_lib(&rule, &ozpb_domain::sha256(b"input"), "");
            let source = format!("{root}\n{contract}");
            let documented = error_bullets(&docs_of(&source, "enforce"))
                .iter()
                .any(|(variant, _)| variant == "SignerSetDiverged");
            let raised = body_of(&source, "enforce")
                .contains("panic_with_error!(e, PolicyError::SignerSetDiverged)");
            assert_eq!(documented, raised, "strict={strict} {kind:?}");
            assert_eq!(
                raised,
                strict && kind == PredicateKind::AnyOf,
                "strict={strict} {kind:?}"
            );
        }
    }
}
