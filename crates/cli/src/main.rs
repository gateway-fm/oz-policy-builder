//! `ozpb` — the human-oriented shell over the same toolkit library the MCP server uses
//! (architecture §4.11: one core, multiple shells). Subcommands mirror the MCP tools.
//!
//! Everything reads/writes JSON on stdio so the steps compose in a pipeline:
//!   ozpb record --tx-hash … --rpc-url … --network … > rec.json
//!   ozpb synthesize --bundle rec.json --decisions d.json --account a.json … > syn.json
//!   # `synthesize` prints an envelope; the stages below take a bare `PolicySpec`, and
//!   # `PolicySpec` is `deny_unknown_fields`, so handing over the envelope is a parse error:
//!   python3 -c 'import json,sys; json.dump(json.load(sys.stdin)["spec"], sys.stdout)' \\
//!     < syn.json > spec.json
//!   ozpb generate --spec spec.json --rule 0 --out ./generated
//!   ozpb reference-suite --spec spec.json
//!   ozpb reference-suite --spec spec.json --emit-cases   # the suite's cases and suite hash
//!   ozpb verify --spec spec.json --rule 0 --generated-dir ./generated \\
//!     --wasm ./generated/generated_sub_transfer_r0.wasm \\
//!     --manifest ./generated/build-manifest.json
//!   ozpb publish-artifact --spec spec.json --generated-dir ./generated \\
//!     --wasm ./generated/generated_sub_transfer_r0.wasm \\
//!     --manifest ./generated/build-manifest.json --out ./published
//!   ozpb verify-published ./published/<wasm hash>/<build manifest hash>
//!   ozpb evaluate --spec spec.json --context c.json --invocation i.json

mod authority;
mod capture;
mod dry_run;
mod key_file;
mod policy_check;
mod preflight;
mod publication;
mod registry;
mod verification;

use anyhow::{Context, Result};
use base64::Engine;
use clap::{Args, Parser, Subcommand};
use ozpb_api_types::{
    EvaluateSpecInput, GenerateCodeInput, GenerateCodeOutput, RecordOutput, SynthesizeInput,
    SynthesizeOutput,
};
use ozpb_recorder_core::RecordOptions;
use ozpb_source_rpc::{get_transaction, simulate_transaction, HttpTransport};
use ozpb_toolkit::{ImportError, MAX_IMPORT_JSON_BYTES};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "ozpb", version, about = "OZ Accounts Policy Builder CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Operator-side build settings, shared by every subcommand that compiles a policy.
///
/// These are deliberately *not* part of the MCP wire contract: a caller-chosen timeout is
/// resource exhaustion and a caller-chosen builder path is arbitrary execution, so they stay
/// on the operator side. The env fallbacks are the same keys the MCP server reads, so both
/// shells are configured identically.
#[derive(Args, Clone, Debug)]
struct BuildConfigArgs {
    /// Fixed operator-owned executable that runs a disposable build worker.
    #[arg(long, env = ozpb_toolkit::ENV_BUILD_WORKER_LAUNCHER)]
    build_worker_launcher: Option<PathBuf>,
    /// Wall-clock limit for one policy build, in seconds.
    #[arg(long, env = ozpb_toolkit::ENV_BUILD_TIMEOUT_SECS)]
    build_timeout_secs: Option<u64>,
    /// Persistent compilation cache. Omitted uses a shared default; a cold cache means every
    /// build recompiles the whole dependency tree.
    #[arg(long, env = ozpb_toolkit::ENV_BUILD_CACHE_DIR)]
    build_cache_dir: Option<PathBuf>,
    /// Compiler parallelism (`CARGO_BUILD_JOBS`). Does not affect output bytes.
    #[arg(long, env = ozpb_toolkit::ENV_BUILD_JOBS)]
    build_jobs: Option<u32>,
    /// Path to the `stellar` CLI used for `stellar contract build`.
    #[arg(long, env = ozpb_toolkit::ENV_STELLAR_BINARY)]
    stellar_binary: Option<PathBuf>,
}

impl BuildConfigArgs {
    /// Note there is no flag for the builder kind: the hermetic stub emits unattestable wasm
    /// and must never be selectable by configuration.
    fn resolve(&self) -> Result<ozpb_toolkit::BuildConfig> {
        let mut config = ozpb_toolkit::BuildConfig {
            worker_launcher: self.build_worker_launcher.clone(),
            ..ozpb_toolkit::BuildConfig::default()
        };
        if let Some(seconds) = self.build_timeout_secs {
            config.timeout = std::time::Duration::from_secs(seconds);
        }
        if let Some(jobs) = self.build_jobs {
            config.jobs = jobs;
        }
        if let Some(dir) = &self.build_cache_dir {
            config.target_dir = Some(dir.clone());
        }
        if let Some(binary) = &self.stellar_binary {
            config.stellar_binary = binary.clone();
        }
        // The bounds live in one place, so a flag cannot accept what the matching env var
        // would reject. A hand-rolled check here would silently omit the ceilings.
        config.validated().map_err(anyhow::Error::from)
    }
}

#[derive(Subcommand)]
enum Command {
    /// Record an executed transaction by hash (network read).
    Record {
        #[arg(long)]
        tx_hash: String,
        /// Direct endpoint for scripts using a public URL.
        #[arg(
            long,
            required_unless_present = "rpc_source",
            conflicts_with = "rpc_source"
        )]
        rpc_url: Option<String>,
        /// Name of the operator endpoint in --rpc-sources. Keeps its URL out of process arguments.
        #[arg(long, requires = "rpc_sources")]
        rpc_source: Option<String>,
        /// Operator source map binding each endpoint to its network passphrase.
        #[arg(long, requires = "rpc_source")]
        rpc_sources: Option<PathBuf>,
        #[arg(long)]
        network: String,
        #[arg(long)]
        operation_index: Option<u32>,
        #[arg(long, default_value_t = false)]
        allow_failed: bool,
    },
    /// Record a simulated unsigned envelope (network read; record mode).
    Simulate {
        /// File containing the base64 transaction envelope XDR (kept out of process arguments,
        /// which other local users can read).
        #[arg(
            long,
            conflicts_with = "envelope_xdr",
            required_unless_present = "envelope_xdr"
        )]
        envelope_file: Option<PathBuf>,
        /// The envelope inline, for scripts. It is confidential and process arguments are not:
        /// prefer --envelope-file.
        #[arg(long)]
        envelope_xdr: Option<String>,
        #[arg(long)]
        rpc_url: String,
        #[arg(long)]
        network: String,
    },
    /// Simulate an exact transaction envelope, including intended authorization entries.
    /// Returns endpoint-reported, state-dependent evidence; never submits it. Signed entries
    /// stay live authorizations until their signatureExpirationLedger: anyone who sees the
    /// envelope, including the RPC endpoint, can submit them.
    PreflightTransaction {
        /// File containing base64 transaction envelope XDR (kept out of process arguments).
        #[arg(long)]
        envelope_file: PathBuf,
        #[arg(long)]
        rpc_url: String,
        #[arg(long)]
        network: String,
    },
    /// Read who can change the account or reset the policies being installed, for one spec rule
    /// (network read through a configured RPC source). Advisory: it never says "safe"; the
    /// wallet holding the owner key must recompute and decide. Exits 0 for any answer,
    /// refused or not — read `refusals` and `unresolved`.
    CheckPolicyCallSurface {
        /// CheckPolicyCallSurfaceInput JSON (spec, rule_index, binding_set, signed registry
        /// snapshot, account, network, rpc_source name).
        #[arg(long)]
        request: PathBuf,
        /// Out-of-band root policy JSON for the signed registry snapshot.
        #[arg(long, env = "OZPB_REGISTRY_ROOTS_FILE")]
        registry_roots: PathBuf,
        /// Persisted minimum accepted snapshot version (anti-rollback floor).
        #[arg(long, env = "OZPB_REGISTRY_MIN_VERSION")]
        registry_min_version: u64,
        /// JSON map of source name to {rpc_url, network_passphrase}. The request names a
        /// source; it never carries a URL.
        #[arg(long, env = "OZPB_RPC_SOURCES_FILE")]
        rpc_sources: PathBuf,
        /// Print the plain-words reading instead of JSON.
        #[arg(long, default_value_t = false)]
        text: bool,
        #[command(flatten)]
        build: BuildConfigArgs,
    },
    /// Observe modeled authority around an exact retained installed grant; never prepares installation.
    ///
    /// Prints the observation as JSON. With --recorded-authority-commitment and --min-ledger the
    /// exit status is for cron: 0 unchanged (the exact recorded rule, nothing allocated after it,
    /// and the recorded commitment); 3 changed (the rule, its signers or policies, a later rule,
    /// or the modeled authority); 5 inactive (expired, otherwise unchanged); 4 no answer (the read
    /// or the check refused: incomplete or archived state, code other than the recognized code,
    /// an endpoint failure, or an observation older than --min-ledger; the state is unknown); 1 an
    /// error before any read (configuration, request, registry trust including an expired or
    /// superseded snapshot, build); 2 a usage error (a malformed or missing flag). Treat any other
    /// non-zero status as an alert too.
    CheckInstalledGrant(authority::InstalledGrantArgs),
    /// Run the live authority check and, only when nothing is refused or unresolved, print the
    /// exact `add_context_rule` arguments with the answer they were checked against. Never signs
    /// or submits; the wallet holding the owner key recomputes the check and decides. A refusal or an
    /// unresolved item exits non-zero with every finding.
    PrepareInstallIntent {
        /// The same request as `check-policy-call-surface`.
        #[arg(long)]
        request: PathBuf,
        #[arg(long, env = "OZPB_REGISTRY_ROOTS_FILE")]
        registry_roots: PathBuf,
        #[arg(long, env = "OZPB_REGISTRY_MIN_VERSION")]
        registry_min_version: u64,
        #[arg(long, env = "OZPB_RPC_SOURCES_FILE")]
        rpc_sources: PathBuf,
        #[command(flatten)]
        build: BuildConfigArgs,
    },
    /// Recheck authority and assemble unsigned install/restoration XDR with current sequence
    /// and fees. Never signs or submits; the wallet must independently validate and simulate.
    AssembleInstallTransaction {
        /// AssembleInstallTransactionInput JSON, including intent_request and fee bounds.
        #[arg(long)]
        request: PathBuf,
        #[arg(long, env = "OZPB_REGISTRY_ROOTS_FILE")]
        registry_roots: PathBuf,
        #[arg(long, env = "OZPB_REGISTRY_MIN_VERSION")]
        registry_min_version: u64,
        #[arg(long, env = "OZPB_RPC_SOURCES_FILE")]
        rpc_sources: PathBuf,
        #[command(flatten)]
        build: BuildConfigArgs,
    },
    /// Predict one installed rule at a current ledger, conditional on candidate signers
    /// authenticating. Recognition-scoped; repeat the check and enforce-simulate before signing.
    CheckAgainstPolicy {
        #[arg(long)]
        request: PathBuf,
        #[arg(long, env = "OZPB_REGISTRY_ROOTS_FILE")]
        registry_roots: PathBuf,
        #[arg(long, env = "OZPB_REGISTRY_MIN_VERSION")]
        registry_min_version: u64,
        #[arg(long, env = "OZPB_RPC_SOURCES_FILE")]
        rpc_sources: PathBuf,
        #[command(flatten)]
        build: BuildConfigArgs,
    },
    /// Capture the target state of one unsigned native Stellar Asset Contract transfer through a
    /// configured RPC source (network read; record-mode simulation is acquisition only, never
    /// evidence that a policy permits the call). Prints the `rpc_reported` capture the native
    /// worker's captured-target modes read; it does not run that layer, sign or submit.
    CaptureTarget {
        /// CaptureTargetInput JSON: network_id, rpc_source name, and the unsigned
        /// envelope_xdr_base64 (confidential; kept out of process arguments).
        #[arg(long)]
        request: PathBuf,
        /// JSON map of source name to {rpc_url, network_passphrase}. The request names a
        /// source; it never carries a URL.
        #[arg(long, env = "OZPB_RPC_SOURCES_FILE")]
        rpc_sources: PathBuf,
    },
    /// Prepare a candidate and run the operator's native worker for the account-Wasm layer and,
    /// with --capture-request, the captured-target layer; print one four-layer report. Signs
    /// only offline-domain worker requests, with the spec delegate's key read from a 0600 file;
    /// never signs for a live network, submits or installs. The live layer is reported
    /// unavailable: it needs the wallet owner's consent. Exits 0 only when the report's
    /// `acceptance` meets the permit/deny bar.
    DryRun(dry_run::DryRunArgs),
    /// Record from an imported raw-XDR evidence bundle (offline; self_supplied at most —
    /// incomplete without the transaction result XDR).
    Import {
        #[arg(long)]
        bundle: PathBuf,
    },
    /// Synthesize a PolicySpec (pure).
    Synthesize {
        /// One or more RecordingBundle JSON files.
        #[arg(long = "bundle", required = true)]
        bundles: Vec<PathBuf>,
        #[arg(long)]
        selected_authorizer: String,
        #[arg(long)]
        account: PathBuf,
        /// Signed registry snapshot JSON.
        #[arg(long)]
        signed_registry: PathBuf,
        /// Out-of-band threshold root policy JSON file (threshold, signer-id -> key map,
        /// and optional durable transparency checkpoint).
        #[arg(long, env = "OZPB_REGISTRY_ROOTS_FILE")]
        registry_roots: PathBuf,
        /// Persisted minimum accepted snapshot version (anti-rollback floor).
        #[arg(long, env = "OZPB_REGISTRY_MIN_VERSION")]
        registry_min_version: u64,
        #[arg(long)]
        decisions: PathBuf,
        #[arg(long)]
        spending_limit_capability: Option<String>,
        #[arg(long)]
        template_family: String,
    },
    /// Evaluate an invocation against a spec via the reference evaluator (pure).
    Evaluate {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        context: PathBuf,
        #[arg(long)]
        invocation: PathBuf,
    },
    /// Generate and build the immutable policy artifact (never deploys or signs).
    Generate {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long, default_value_t = 0)]
        rule: usize,
        /// Directory to write the generated crate into.
        #[arg(long)]
        out: Option<PathBuf>,
        #[command(flatten)]
        build: BuildConfigArgs,
    },
    /// Reference evaluation and artifact reproduction commands.
    #[command(flatten)]
    Verification(verification::Command),
    /// Lay out a generated artifact for publication under its Wasm hash: the crate exactly as
    /// generated, the spec, the BuildManifest, the Wasm and a SHA256SUMS index, written to
    /// `<out>/<wasm hash>/<build manifest hash>/`. Refuses files the manifest does not describe
    /// and a destination holding other content; republishing the same build is a no-op. Writes
    /// locally only (docs/PUBLISHING.md).
    PublishArtifact(publication::PublishArgs),
    /// Check a published build's index, then rebuild it from its spec through `verify` and
    /// compare with its Wasm and manifest. Exits 0 when the report matches, 3 when it does not
    /// (a dimension did not reproduce, or the offline behavioural check failed), and 1 when the
    /// directory is refused or the build fails.
    VerifyPublished(publication::VerifyPublishedArgs),
    /// Registry governance: custodian keys, successors, signing, verification before
    /// distribution, and monitoring of a published registry (docs/REGISTRY-GOVERNANCE.md).
    #[command(subcommand)]
    Registry(registry::Command),
    /// Write the development registry trust files (signed snapshot + root policy).
    ///
    /// The pipeline cannot run without them, and they are derived from the code — emitting
    /// them beats committing copies that drift from `registry::dev`. The root key is a
    /// development key derived from a fixed string: it makes the demo reproducible by anyone
    /// and is unusable as a production governance root, by design.
    DevRegistry {
        /// Directory to write `registry.signed.json` and `registry-roots.json` into.
        #[arg(long, default_value = "docs/examples")]
        out: PathBuf,
    },
}

fn read_json(path: &PathBuf) -> Result<serde_json::Value> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    from_json_text(text.as_bytes()).with_context(|| format!("parsing {}", path.display()))
}

/// Parse a JSON document from a file, refusing one in which an object names a key twice.
///
/// Read into a `serde_json::Value`, a text keeps the last of two equal keys and says nothing. A
/// reader that keeps the first, or a person reading down the file, sees the other value, so one
/// text would describe two documents, and a reviewer could approve a spec the tool never used. Keys
/// are compared after unescaping, so `"a"` and `"\u0061"` are one key.
pub(crate) fn from_json_text<T: serde::de::DeserializeOwned>(text: &[u8]) -> serde_json::Result<T> {
    let mut document = serde_json::Deserializer::from_slice(text);
    serde::de::DeserializeSeed::deserialize(NoRepeatedKeys, &mut document)?;
    document.end()?;
    serde_json::from_slice(text)
}

/// Walks a JSON value and stops at the first object that names a key twice.
struct NoRepeatedKeys;

impl<'de> serde::de::DeserializeSeed<'de> for NoRepeatedKeys {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for NoRepeatedKeys {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    // The number is dropped unread: this pass looks only at keys, and refusing a float here
    // would refuse a document for something other than a repeated key. It reaches no hash.
    #[allow(clippy::disallowed_types)]
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
        while items.next_element_seed(NoRepeatedKeys)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut entries: A) -> Result<(), A::Error> {
        let mut keys = std::collections::BTreeSet::new();
        while let Some(key) = entries.next_key::<String>()? {
            if keys.contains(&key) {
                // The key is the file's own text: escaped and cut short, so a hostile file
                // cannot write control sequences or megabytes into the error.
                let mut shown: String = key.escape_debug().take(100).collect();
                if key.escape_debug().nth(100).is_some() {
                    shown.push('…');
                }
                return Err(serde::de::Error::custom(format_args!(
                    "duplicate key `{shown}`: a reader that keeps the first and one that keeps \
                     the last would see different documents"
                )));
            }
            entries.next_value_seed(NoRepeatedKeys)?;
            keys.insert(key);
        }
        Ok(())
    }
}

/// Read an import document without allocating for one that cannot be admitted. The reader
/// stops one byte past `MAX_IMPORT_JSON_BYTES`, so an oversized file costs a bounded read
/// rather than being loaded in full to reach the same refusal.
///
/// Bytes, not a `String`. The cut lands at a fixed offset with no regard for what is there, so
/// on an oversized file it can fall inside a multi-byte character — and decoding that prefix as
/// UTF-8 fails with an encoding error, which would replace a named `E_RESOURCE_LIMIT` with an
/// unnamed read failure for the very input the bound exists to refuse. The length is decided
/// first, and only an admissible document is decoded.
///
/// The size reported is the file's, not the prefix we stopped at: a caller told its document is
/// one byte over when it is five gigabytes over cannot act on that. Floored at the bytes actually
/// read, so it can never name a size the ceiling would have admitted.
fn read_import_document(path: &PathBuf) -> Result<String> {
    use std::io::Read;
    let mut file =
        std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_IMPORT_JSON_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    if bytes.len() > MAX_IMPORT_JSON_BYTES {
        return Err(ImportError::TooLarge {
            bytes: reported_document_size(file.metadata().ok().map(|meta| meta.len()), bytes.len()),
            max: MAX_IMPORT_JSON_BYTES,
        }
        .into());
    }
    String::from_utf8(bytes)
        .map_err(|error| anyhow::anyhow!("{} is not valid UTF-8: {error}", path.display()))
}

/// The size to report with an oversized-document refusal: the file's length, floored at the bytes
/// actually read.
///
/// The floor is the whole point. `u64 -> usize` is not lossless on a 32-bit target, so an
/// unchecked cast of a 4 GiB length yields zero — a refusal for exceeding a ceiling that names a
/// figure satisfying it, which is the caller-misleading shape this reader exists to avoid. The
/// same floor covers a stat that failed and a file that shrank between the read and the stat.
fn reported_document_size(file_len: Option<u64>, read: usize) -> usize {
    file_len
        .and_then(|len| usize::try_from(len).ok())
        .unwrap_or(0)
        .max(read)
}

fn print_json<T: serde::Serialize>(v: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Record {
            tx_hash,
            rpc_url,
            rpc_source,
            rpc_sources,
            network,
            operation_index,
            allow_failed,
        } => {
            // Checked before the read, as the MCP server does: a named source withholds the
            // read's refusals as though the endpoint had answered badly, and this one is the
            // caller's own input.
            if ozpb_domain::Hash32::from_hex(&tx_hash).is_err() {
                anyhow::bail!("E_RPC: transaction hash must be exactly 64 hexadecimal characters");
            }
            let snapshot = match (rpc_url, rpc_source, rpc_sources) {
                (Some(url), None, None) => {
                    get_transaction(&HttpTransport::new(url), &network, &tx_hash)?
                }
                (None, Some(name), Some(path)) => {
                    let config =
                        std::fs::read_to_string(path).context("reading the RPC source file")?;
                    let sources = ozpb_toolkit::rpc_sources_from_json(&config)
                        .map_err(|_| anyhow::anyhow!("invalid RPC source configuration"))?;
                    let network_id = ozpb_domain::NetworkId::from_passphrase(&network).0.to_hex();
                    let source = ozpb_toolkit::resolve_rpc_source(&sources, &name, &network_id)?;
                    get_transaction(
                        &HttpTransport::new(source.rpc_url.clone()),
                        &network,
                        &tx_hash,
                    )
                    .map_err(|error| {
                        ozpb_toolkit::rpc_tool_err(error, ozpb_toolkit::RpcErrorText::Withheld)
                    })?
                }
                _ => anyhow::bail!("choose a direct URL or a named RPC source and its file"),
            };
            let out = record(
                &snapshot,
                RecordOptions {
                    operation_index,
                    allow_failed,
                },
            )?;
            print_json(&out)?;
        }
        Command::Simulate {
            envelope_file,
            envelope_xdr,
            rpc_url,
            network,
        } => {
            let envelope_xdr = match envelope_file {
                Some(path) => preflight::read_envelope(&path)?,
                None => envelope_xdr.context("simulate takes --envelope-file or --envelope-xdr")?,
            };
            let transport = HttpTransport::new(rpc_url);
            let snapshot = simulate_transaction(&transport, &network, &envelope_xdr)?;
            let out = record(&snapshot, RecordOptions::default())?;
            print_json(&out)?;
        }
        Command::PreflightTransaction {
            envelope_file,
            rpc_url,
            network,
        } => preflight::run(rpc_url, network, envelope_file)?,
        Command::CheckPolicyCallSurface {
            request,
            registry_roots,
            registry_min_version,
            rpc_sources,
            text,
            build,
        } => authority::check(
            authority::AuthorityArgs {
                request,
                registry_roots,
                registry_min_version,
                rpc_sources,
                build_config: build.resolve()?,
            },
            text,
        )?,
        Command::CheckInstalledGrant(args) => authority::installed_grant(args)?,
        Command::PrepareInstallIntent {
            request,
            registry_roots,
            registry_min_version,
            rpc_sources,
            build,
        } => authority::intent(authority::AuthorityArgs {
            request,
            registry_roots,
            registry_min_version,
            rpc_sources,
            build_config: build.resolve()?,
        })?,
        Command::AssembleInstallTransaction {
            request,
            registry_roots,
            registry_min_version,
            rpc_sources,
            build,
        } => authority::assemble(authority::AuthorityArgs {
            request,
            registry_roots,
            registry_min_version,
            rpc_sources,
            build_config: build.resolve()?,
        })?,
        Command::CheckAgainstPolicy {
            request,
            registry_roots,
            registry_min_version,
            rpc_sources,
            build,
        } => policy_check::check(authority::AuthorityArgs {
            request,
            registry_roots,
            registry_min_version,
            rpc_sources,
            build_config: build.resolve()?,
        })?,
        Command::CaptureTarget {
            request,
            rpc_sources,
        } => capture::run(&request, &rpc_sources)?,
        Command::DryRun(args) => dry_run::run(args)?,
        Command::Import { bundle } => {
            let out = ozpb_toolkit::import_recording(
                &read_import_document(&bundle)?,
                RecordOptions::default(),
            )
            .map_err(anyhow::Error::from)?;
            print_json(&out)?;
        }
        Command::Synthesize {
            bundles,
            selected_authorizer,
            account,
            signed_registry,
            registry_roots,
            registry_min_version,
            decisions,
            spending_limit_capability,
            template_family,
        } => {
            let bundle_values: Vec<serde_json::Value> =
                bundles.iter().map(read_json).collect::<Result<_>>()?;
            // Each recorded output has a `bundle` field; accept either the full record
            // output or a bare bundle.
            let bundle_values = bundle_values
                .into_iter()
                .map(|v| v.get("bundle").cloned().unwrap_or(v))
                .collect();
            let input = SynthesizeInput {
                bundles: bundle_values,
                // The CLI keeps asking for these: a script is explicit by nature, and the
                // derivation exists for an agent holding a recording, not for a pipeline that
                // already knows every path it passes.
                selected_authorizer: Some(selected_authorizer),
                account: Some(read_json(&account)?),
                signed_registry_snapshot: Some(read_json(&signed_registry)?),
                decisions: read_json(&decisions)?,
                spending_limit_capability,
                template_family,
            };
            let roots_json = std::fs::read_to_string(&registry_roots)
                .with_context(|| format!("reading {}", registry_roots.display()))?;
            let registry_trust =
                ozpb_toolkit::registry_trust_from_roots_json(&roots_json, registry_min_version)?;
            let out: SynthesizeOutput = ozpb_toolkit::synthesize_policy(&input, &registry_trust)
                .map_err(anyhow::Error::from)?;
            print_json(&out)?;
        }
        Command::Evaluate {
            spec,
            context,
            invocation,
        } => {
            let input = EvaluateSpecInput {
                spec: read_json(&spec)?,
                context: read_json(&context)?,
                invocation: read_json(&invocation)?,
            };
            let out = ozpb_toolkit::evaluate_spec(&input).map_err(anyhow::Error::from)?;
            print_json(&out)?;
        }
        Command::Generate {
            spec,
            rule,
            out,
            build,
        } => {
            let input = GenerateCodeInput {
                spec: read_json(&spec)?,
                rule_index: rule,
            };
            let generated =
                ozpb_toolkit::generate_code_with_build_config(&input, &build.resolve()?)
                    .map_err(anyhow::Error::from)?;
            if let Some(dir) = out {
                write_generation(&dir, &generated)?;
                eprintln!(
                    "wrote crate '{}' ({} files), Wasm {}, and BuildManifest {} to {}",
                    generated.crate_name,
                    generated.files.len(),
                    generated.wasm_hash,
                    generated.build_manifest_hash,
                    dir.display(),
                );
            } else {
                print_json(&generated)?;
            }
        }
        Command::Verification(command) => command.run()?,
        Command::PublishArtifact(args) => publication::publish(args)?,
        Command::VerifyPublished(args) => publication::verify_published(args)?,
        Command::Registry(command) => registry::run(command)?,
        Command::DevRegistry { out } => {
            std::fs::create_dir_all(&out)?;
            let (snapshot_json, roots_json) = ozpb_registry::dev::dev_trust_files(
                ozpb_domain::NetworkId::from_passphrase(ozpb_domain::TESTNET_PASSPHRASE),
                ozpb_registry::dev::SIGNED_EXAMPLE_VERSION,
            )
            .map_err(|e| anyhow::anyhow!("building the development trust files: {e}"))?;
            let snapshot_path = out.join("registry.signed.json");
            let roots_path = out.join("registry-roots.json");
            std::fs::write(&snapshot_path, snapshot_json)?;
            std::fs::write(&roots_path, roots_json)?;
            eprintln!(
                "wrote {} and {}",
                snapshot_path.display(),
                roots_path.display()
            );
            eprintln!("root key is a DEVELOPMENT key — not usable as a production governance root");
        }
    }
    Ok(())
}

/// Write what `generate --out` writes: the crate, `<crate_name>.wasm` with `-` as `_`, and
/// `build-manifest.json`. Returns the Wasm's path.
fn write_generation(dir: &std::path::Path, generated: &GenerateCodeOutput) -> Result<PathBuf> {
    for (rel, content) in &generated.files {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, content)?;
    }
    let wasm = base64::engine::general_purpose::STANDARD
        .decode(&generated.wasm_base64)
        .context("decoding generated Wasm")?;
    let wasm_path = dir.join(format!("{}.wasm", generated.crate_name.replace('-', "_")));
    std::fs::write(&wasm_path, wasm)?;
    std::fs::write(
        dir.join("build-manifest.json"),
        serde_json::to_vec_pretty(&generated.build_manifest)?,
    )?;
    Ok(wasm_path)
}

fn record(
    snapshot: &ozpb_recorder_core::EvidenceSnapshot,
    options: RecordOptions,
) -> Result<RecordOutput> {
    ozpb_toolkit::record_snapshot(snapshot, options).map_err(anyhow::Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example spec's text with its rule's expiry named twice, a far later ledger first.
    /// A `serde_json::Value` keeps the last of the two, while a reader that keeps the first, or a
    /// person reading down the file, sees the other: one file, two specs.
    pub(crate) fn spec_text_with_a_repeated_key() -> (String, String) {
        let example = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../docs/examples/subscription-spec.json"),
        )
        .expect("the example spec");
        let marker = "\"valid_until\": {";
        assert_eq!(
            example.matches(marker).count(),
            1,
            "one expiry in the example"
        );
        let repeated = example.replacen(
            marker,
            &format!(
                "\"valid_until\": {{\"ledger\": 99999999, \"approx_time\": null}},\n      {marker}"
            ),
            1,
        );
        (example, repeated)
    }

    #[test]
    fn a_spec_file_that_repeats_a_key_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("spec.json");
        let (example, repeated) = spec_text_with_a_repeated_key();

        std::fs::write(&path, &repeated).expect("write");
        let error = read_json(&path).expect_err("a repeated key must be refused");
        assert!(
            format!("{error:#}").contains("duplicate key `valid_until`"),
            "{error:#}"
        );

        std::fs::write(&path, &example).expect("write");
        assert_eq!(
            read_json(&path).expect("the example reads"),
            serde_json::from_str::<serde_json::Value>(&example).expect("the example is JSON")
        );
    }

    /// A key is repeated only within one object, and two spellings of a key are one key. The
    /// file's own text is escaped and cut short in the refusal.
    #[test]
    fn a_key_is_repeated_only_within_one_object_and_after_unescaping() {
        let parse = |text: &[u8]| from_json_text::<serde_json::Value>(text);
        let siblings = br#"{"a": {"x": 1}, "b": {"x": 2.5}, "c": [{"x": -3}, {"x": "4"}], "x": {"x": {"x": null}}}"#;
        assert!(
            parse(siblings).is_ok(),
            "the same key in different objects, with any kind of value"
        );

        let spelled_twice = parse(br#"{"a": 1, "\u0061": 2}"#).expect_err("one key, two spellings");
        assert!(
            spelled_twice.to_string().contains("duplicate key `a`"),
            "{spelled_twice}"
        );
        let nested = parse(br#"[{"k": [{"y": 1, "y": 1}]}]"#).expect_err("deep in an array");
        assert!(nested.to_string().contains("duplicate key `y`"), "{nested}");

        let key = format!("\\u001b{}", "k".repeat(500));
        let hostile = format!(r#"{{"{key}": 1, "{key}": 2}}"#);
        let message = parse(hostile.as_bytes()).expect_err("repeated").to_string();
        assert!(
            !message.contains('\u{1b}')
                && message.contains("\\u{1b}")
                && message.contains('…')
                && message.len() < 400,
            "{message}"
        );
    }

    /// An oversized import must be refused by name, whatever happens to sit on the cut.
    ///
    /// The bounded read stops at a fixed offset, so on one document the byte at that offset is
    /// ASCII and on another it is the middle of a multi-byte character. The pair differs in
    /// nothing else — the same length, the same padding, one `é` moved onto the boundary — and
    /// both must arrive as `E_RESOURCE_LIMIT`, naming the file's real size rather than the
    /// prefix the reader stopped at.
    #[test]
    fn an_oversized_import_is_refused_by_name_even_when_the_cut_splits_a_character() {
        let dir = tempfile::tempdir().expect("temp dir");
        // Two bytes over the ceiling, so the read stops with one byte to spare either way.
        let over = MAX_IMPORT_JSON_BYTES + 2;
        let write = |name: &str, body: String| {
            let path = dir.path().join(name);
            std::fs::write(&path, body).expect("writing the fixture");
            path
        };

        let ascii = write("ascii.json", "A".repeat(over));
        // 'é' is two bytes; placing it so its first byte is the last one read puts the cut
        // inside the character.
        let mut split = "A".repeat(MAX_IMPORT_JSON_BYTES);
        split.push('é');
        assert_eq!(split.len(), over, "the pair must be the same length");
        let split = write("split.json", split);

        for path in [&ascii, &split] {
            let error = read_import_document(path)
                .expect_err("a document over the ceiling must be refused");
            let message = error.to_string();
            assert!(
                message.starts_with("E_RESOURCE_LIMIT: "),
                "the refusal must name the code the caller receives, got: {message}"
            );
            assert!(
                message.contains(&over.to_string()),
                "the refusal must name the file's size, not the prefix read, got: {message}"
            );
        }

        // Control: the same reader accepts a document under the ceiling, multi-byte character
        // and all, so the cases above fail on size and not on the reader refusing everything.
        let ok = write("ok.json", "\"é\"".to_string());
        assert_eq!(
            read_import_document(&ok).expect("under the ceiling"),
            "\"é\""
        );
    }

    /// The size attached to an oversized-document refusal may never be one the ceiling would have
    /// admitted, whatever the filesystem said — including a length that does not survive the
    /// target's pointer width.
    ///
    /// Asserted as the invariant over adversarial lengths rather than as a value, because the
    /// truthful answer for a stat that reports 4 GiB differs between a 32- and a 64-bit target
    /// while the property does not. The 32-bit truncation itself is unreachable from the test
    /// above: it needs a 4 GiB fixture.
    #[test]
    fn the_reported_document_size_never_names_an_admissible_figure() {
        let read = MAX_IMPORT_JSON_BYTES + 1;
        for file_len in [
            None,                     // stat failed
            Some(0),                  // stat disagrees with the read
            Some(1),                  // ditto, and under the ceiling
            Some(read as u64),        // stat agrees
            Some(read as u64 + 4096), // the file grew after the read
            Some(1 << 32),            // truncates to zero on a 32-bit target
            Some(5 * (1 << 30)),      // the five-gigabyte document
            Some(u64::MAX),           // does not fit any pointer width we build for
        ] {
            let reported = reported_document_size(file_len, read);
            assert!(
                reported >= read,
                "reported {reported} is below the {read} bytes actually read (stat: {file_len:?})"
            );
            assert!(
                reported > MAX_IMPORT_JSON_BYTES,
                "reported {reported} satisfies the ceiling it is refused against \
                 ({MAX_IMPORT_JSON_BYTES}), for stat {file_len:?}"
            );
        }

        // Control: when the file's length is both representable and larger than what was read, it
        // is the length that gets reported — the floor must not flatten the real size away.
        assert_eq!(
            reported_document_size(Some(read as u64 + 4096), read),
            read + 4096
        );
    }

    fn args() -> BuildConfigArgs {
        BuildConfigArgs {
            build_worker_launcher: None,
            build_timeout_secs: None,
            build_cache_dir: None,
            build_jobs: None,
            stellar_binary: None,
        }
    }

    #[test]
    fn build_flags_can_never_select_the_unattestable_stub_builder() {
        let resolved = BuildConfigArgs {
            build_worker_launcher: None,
            build_timeout_secs: Some(30),
            build_cache_dir: Some(PathBuf::from("/operator/cache")),
            build_jobs: Some(2),
            stellar_binary: Some(PathBuf::from("/opt/bin/stellar")),
        }
        .resolve()
        .unwrap();
        // Compared through Debug so the facade need not re-export the stub variant at all.
        assert_eq!(
            format!("{:?}", resolved.builder),
            "Local",
            "the hermetic stub emits unattestable wasm and must not be configurable"
        );
    }

    #[test]
    fn build_flags_are_applied_and_nonsense_is_rejected() {
        let resolved = BuildConfigArgs {
            build_timeout_secs: Some(300),
            build_jobs: Some(4),
            ..args()
        }
        .resolve()
        .unwrap();
        assert_eq!(resolved.timeout, std::time::Duration::from_secs(300));
        assert_eq!(resolved.jobs, 4);

        for bad in [
            BuildConfigArgs {
                build_timeout_secs: Some(0),
                ..args()
            },
            BuildConfigArgs {
                build_jobs: Some(0),
                ..args()
            },
        ] {
            assert!(
                bad.resolve().is_err(),
                "a zero bound must fail closed, not disable the bound"
            );
        }
    }

    #[test]
    fn the_documented_build_flags_parse() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "ozpb",
            "generate",
            "--spec",
            "spec.json",
            "--build-timeout-secs",
            "42",
            "--build-jobs",
            "2",
            "--build-cache-dir",
            "/tmp/cache",
            "--stellar-binary",
            "/opt/bin/stellar",
        ])
        .expect("build flags must be accepted by `ozpb generate`");
        match cli.command {
            Command::Generate { build, .. } => {
                assert_eq!(build.build_timeout_secs, Some(42));
                assert_eq!(build.build_jobs, Some(2));
            }
            _ => panic!("expected the Generate subcommand"),
        }
    }

    /// The envelope comes from a file, or inline for scripts, never both and never neither.
    #[test]
    fn simulate_takes_the_envelope_from_a_file_or_inline() {
        use clap::Parser;
        let parse = |envelope: &[&str]| {
            let mut arguments = vec!["ozpb", "simulate"];
            arguments.extend_from_slice(envelope);
            arguments.extend_from_slice(&[
                "--rpc-url",
                "https://rpc.example",
                "--network",
                "Test SDF Network ; September 2015",
            ]);
            Cli::try_parse_from(arguments)
        };
        match parse(&["--envelope-file", "unsigned.xdr.base64"])
            .expect("the file form")
            .command
        {
            Command::Simulate {
                envelope_file: Some(path),
                envelope_xdr: None,
                ..
            } => assert_eq!(path, PathBuf::from("unsigned.xdr.base64")),
            _ => panic!("expected simulate with an envelope file"),
        }
        match parse(&["--envelope-xdr", "AAAA"])
            .expect("the inline form")
            .command
        {
            Command::Simulate {
                envelope_file: None,
                envelope_xdr: Some(envelope),
                ..
            } => assert_eq!(envelope, "AAAA"),
            _ => panic!("expected simulate with an inline envelope"),
        }
        for refused in [
            &[
                "--envelope-file",
                "unsigned.xdr.base64",
                "--envelope-xdr",
                "AAAA",
            ][..],
            &[],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn preflight_is_an_explicit_network_read_command() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "ozpb",
            "preflight-transaction",
            "--envelope-file",
            "envelope.xdr.base64",
            "--rpc-url",
            "https://rpc.example",
            "--network",
            "Test SDF Network ; September 2015",
        ])
        .expect("preflight command");
        assert!(matches!(cli.command, Command::PreflightTransaction { .. }));
    }
}
