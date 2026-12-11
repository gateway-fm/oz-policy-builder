//! Exercise the CLI path through a local RPC responder.

#[path = "../../../tests/support/preflight_rpc.rs"]
mod preflight_rpc;

use preflight_rpc::ENDPOINT_DETAIL;
use std::process::{Command, Output};

/// Run the command on an envelope file holding exactly `contents`.
fn preflight(rpc_url: &str, contents: &str) -> Output {
    let directory = tempfile::tempdir().expect("temporary envelope directory");
    let envelope_file = directory.path().join("authorization.xdr.base64");
    std::fs::write(&envelope_file, contents).expect("write envelope file");
    Command::new(env!("CARGO_BIN_EXE_ozpb"))
        .arg("preflight-transaction")
        .arg("--envelope-file")
        .arg(&envelope_file)
        .args(["--rpc-url", rpc_url, "--network", preflight_rpc::NETWORK])
        .output()
        .expect("run CLI")
}

#[test]
fn preflight_command_reports_the_same_bounded_evidence_as_rpc_acquisition() {
    let envelope = preflight_rpc::envelope();
    let (rpc_url, requests) = preflight_rpc::spawn(preflight_rpc::success(&envelope));
    let output = preflight(&rpc_url, &format!("{envelope}\n"));
    assert!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("CLI JSON output");
    assert_eq!(result["outcome"], "simulated_success");
    assert_eq!(
        result["insufficient_declared_resources"],
        serde_json::json!([])
    );
    assert_eq!(result["below_endpoint_estimate"], serde_json::json!([]));
    assert_eq!(result["auth_mode"], "enforce");
    assert_eq!(result["evidence_trust"], "rpc_reported");
    assert_eq!(result["reported_ledger"], 4_104_380);
    assert_eq!(result["state_dependent"], true);
    assert_eq!(result["writes_committed"], false);
    assert!(result.get("policy_verdict").is_none());
    let requests = requests.join().expect("RPC fixture thread");
    assert_eq!(requests[0]["method"], "getNetwork");
    assert_eq!(requests[1]["method"], "simulateTransaction");
    assert_eq!(requests[1]["params"]["authMode"], "enforce");
    assert_eq!(requests[1]["params"]["transaction"], envelope);
}

#[test]
fn every_simulation_outcome_is_reported_without_endpoint_text() {
    let envelope = preflight_rpc::envelope();
    for case in preflight_rpc::outcome_cases(&envelope) {
        let (rpc_url, requests) = preflight_rpc::spawn(case.simulation);
        let output = preflight(&rpc_url, &format!("{envelope}\n"));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        // A reported outcome is a completed observation, so the command exits 0 for each one;
        // a caller reads `outcome` rather than the exit status.
        assert!(output.status.success(), "{}: {stderr}", case.name);
        let result: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("CLI JSON output");
        assert_eq!(result["outcome"], case.outcome, "{}: {result}", case.name);
        assert_eq!(
            result["insufficient_declared_resources"],
            serde_json::json!(case.insufficient_declared_resources),
            "{}: {result}",
            case.name
        );
        assert_eq!(
            result["below_endpoint_estimate"],
            serde_json::json!(case.below_endpoint_estimate),
            "{}: {result}",
            case.name
        );
        assert!(
            !stdout.contains(ENDPOINT_DETAIL) && !stderr.contains(ENDPOINT_DETAIL),
            "{}: endpoint text reached the output",
            case.name
        );
        requests.join().expect("RPC fixture thread");
    }
}

#[test]
fn an_endpoint_refusal_is_an_rpc_error_without_endpoint_text() {
    let envelope = preflight_rpc::envelope();
    let (rpc_url, requests) = preflight_rpc::spawn(preflight_rpc::refusal());
    let output = preflight(&rpc_url, &format!("{envelope}\n"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(output.stdout.is_empty(), "a refusal prints no observation");
    assert!(stderr.contains("E_RPC: rpc error"), "{stderr}");
    assert!(stderr.contains("withheld"), "{stderr}");
    assert!(!stderr.contains(ENDPOINT_DETAIL), "{stderr}");
    requests.join().expect("RPC fixture thread");
}

#[test]
fn malformed_envelope_fails_before_any_rpc_request() {
    let endpoint = preflight_rpc::CountingEndpoint::bind();
    let output = preflight(&endpoint.url, "not-base64");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("E_ENVELOPE_PARSE: invalid transaction envelope"),
        "{stderr}"
    );
    assert!(!stderr.contains("transport"), "{stderr}");
    assert_eq!(
        endpoint.connections(),
        0,
        "the envelope reached the network: {stderr}"
    );
}

#[test]
fn whitespace_inside_the_envelope_is_refused_before_the_network() {
    let envelope = preflight_rpc::envelope();
    for whitespace in preflight_rpc::ENVELOPE_WHITESPACE {
        let endpoint = preflight_rpc::CountingEndpoint::bind();
        let spaced = preflight_rpc::with_inner(&envelope, whitespace);
        // The file still ends with the one line break a text editor adds.
        let output = preflight(&endpoint.url, &format!("{spaced}\n"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{whitespace:?}: {stderr}");
        assert!(
            stderr.contains(preflight_rpc::WHITESPACE_REFUSAL),
            "{whitespace:?}: {stderr}"
        );
        assert_eq!(endpoint.connections(), 0, "{whitespace:?}: {stderr}");
    }
}

#[test]
fn an_oversized_envelope_file_is_a_resource_limit_before_the_network() {
    let limit = ozpb_source_rpc::MAX_XDR_BASE64_BYTES;
    // One byte over the envelope bound fits the file reader's allowance for a line ending, so
    // the shared envelope check refuses it; three bytes over, the file reader itself does.
    for contents in ["A".repeat(limit + 1), "A".repeat(limit + 3)] {
        let endpoint = preflight_rpc::CountingEndpoint::bind();
        let output = preflight(&endpoint.url, &contents);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains("E_RESOURCE_LIMIT: "), "{stderr}");
        assert!(!stderr.contains("E_RPC"), "{stderr}");
        assert_eq!(endpoint.connections(), 0, "{stderr}");
    }
}

/// `simulate` takes its confidential envelope from a file, as `preflight-transaction` does, so
/// it stays out of process arguments other local users can read: under the same bound, with
/// the one line break a text editor adds, and judged as the inline form is, before the network.
#[test]
fn simulate_reads_its_envelope_from_a_bounded_file_as_it_would_inline() {
    let simulate = |rpc_url: &str, envelope: [&std::ffi::OsStr; 2]| {
        Command::new(env!("CARGO_BIN_EXE_ozpb"))
            .arg("simulate")
            .args(envelope)
            .args(["--rpc-url", rpc_url, "--network", preflight_rpc::NETWORK])
            .output()
            .expect("run CLI")
    };
    let directory = tempfile::tempdir().expect("temporary envelope directory");
    let file = directory.path().join("unsigned.xdr.base64");
    for (contents, reaches_the_network) in [
        (preflight_rpc::unauthorized_envelope(), true),
        ("not-base64".to_string(), false),
    ] {
        std::fs::write(&file, format!("{contents}\n")).expect("write envelope file");
        let endpoint = preflight_rpc::CountingEndpoint::bind();
        let from_file = simulate(
            &endpoint.url,
            ["--envelope-file".as_ref(), file.as_os_str()],
        );
        let stderr = String::from_utf8_lossy(&from_file.stderr).into_owned();
        assert_eq!(endpoint.connections() > 0, reaches_the_network, "{stderr}");
        let endpoint = preflight_rpc::CountingEndpoint::bind();
        let inline = simulate(
            &endpoint.url,
            ["--envelope-xdr".as_ref(), contents.as_ref()],
        );
        assert_eq!(endpoint.connections() > 0, reaches_the_network);
        assert_eq!(from_file.status.code(), inline.status.code(), "{stderr}");
    }
    let endpoint = preflight_rpc::CountingEndpoint::bind();
    std::fs::write(&file, "A".repeat(ozpb_source_rpc::MAX_XDR_BASE64_BYTES + 3))
        .expect("write oversized envelope file");
    let output = simulate(
        &endpoint.url,
        ["--envelope-file".as_ref(), file.as_os_str()],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("E_RESOURCE_LIMIT: "), "{stderr}");
    assert_eq!(endpoint.connections(), 0, "{stderr}");
}

#[test]
fn record_uses_a_private_source_file_and_preserves_a_missing_transaction() {
    let (url, requests) =
        preflight_rpc::spawn_reply("getTransaction", serde_json::json!({"status":"NOT_FOUND"}));
    let dir = tempfile::tempdir().expect("private sources");
    let file = dir.path().join("sources.json");
    std::fs::write(&file, serde_json::to_string(&serde_json::json!({
        "wallet": {"rpc_url": format!("{url}/synthetic-provider-marker"), "network_passphrase": preflight_rpc::NETWORK}
    })).unwrap()).unwrap();
    let record = |network: &str| {
        Command::new(env!("CARGO_BIN_EXE_ozpb"))
            .args(["record", "--rpc-source", "wallet", "--rpc-sources"])
            .arg(&file)
            .args(["--network", network, "--tx-hash", &"ab".repeat(32)])
            .output()
            .unwrap()
    };
    let wrong = record("another network");
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("E_NETWORK_MISMATCH"));
    let missing = record(preflight_rpc::NETWORK);
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("E_TX_NOT_FOUND"), "{stderr}");
    assert!(!stderr.contains("synthetic-provider-marker"));
    let reads = requests.join().unwrap();
    assert_eq!(reads.len(), 2);
    assert_eq!(reads[1]["method"], "getTransaction");
}

#[test]
fn record_reports_a_malformed_transaction_hash_as_one_before_any_read() {
    // A named source withholds what the read reports, as though its endpoint had answered badly,
    // so the caller's own hash is checked first. Both ways of naming the endpoint say the same.
    let endpoint = preflight_rpc::CountingEndpoint::bind();
    let dir = tempfile::tempdir().expect("private sources");
    let file = dir.path().join("sources.json");
    std::fs::write(
        &file,
        serde_json::json!({
            "wallet": {"rpc_url": endpoint.url, "network_passphrase": preflight_rpc::NETWORK}
        })
        .to_string(),
    )
    .unwrap();
    let named: [&std::ffi::OsStr; 4] = [
        "--rpc-source".as_ref(),
        "wallet".as_ref(),
        "--rpc-sources".as_ref(),
        file.as_os_str(),
    ];
    let direct: [&std::ffi::OsStr; 2] = ["--rpc-url".as_ref(), endpoint.url.as_ref()];
    let malformed = [
        "not-a-hash".to_string(),
        "a".repeat(63),
        "a".repeat(65),
        format!("0x{}", "a".repeat(64)),
        format!("{} ", "a".repeat(64)),
    ];
    for source in [&named[..], &direct[..]] {
        for hash in &malformed {
            let output = Command::new(env!("CARGO_BIN_EXE_ozpb"))
                .arg("record")
                .args(source)
                .args(["--network", preflight_rpc::NETWORK, "--tx-hash", hash])
                .output()
                .expect("run CLI");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{hash:?}: {stderr}");
            assert!(
                stderr
                    .contains("E_RPC: transaction hash must be exactly 64 hexadecimal characters"),
                "{hash:?}: {stderr}"
            );
        }
    }
    assert_eq!(endpoint.connections(), 0);
}
