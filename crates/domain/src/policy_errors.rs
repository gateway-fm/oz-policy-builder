//! The deny-reason codes of the policies `crates/codegen` generates: the `PolicyError` enum every
//! generated policy of template family `policy-templates/scope@2` declares, as numbers.
//!
//! They are 3900–3910, the start of the block OpenZeppelin's stellar-contracts leaves to
//! smart-account policies built outside that repository: its `Architecture.md`, "Error Codes"
//! (<https://github.com/OpenZeppelin/stellar-contracts/blob/ddc327eb92d63709436da3a8455f641c2d5476c5/Architecture.md#error-codes>,
//! tag v0.8.0), gives each package of the library a disjoint range, never allocates 3900–3999
//! itself, and leaves codes below 100 to contract-specific errors. The block is shared by every
//! third-party policy, not reserved for this project, so a code says which reason only once the
//! raising contract is known. Family `policy-templates/scope@1` numbered the same reasons 1–11;
//! no reader here accepts those any more.
//!
//! One table for every reader. The emitter declares the enum from it, and the toolkit's dry-run
//! report and the native worker decode refusals with it; `docs/examples/native-refusal-vectors.json`
//! carries the same name→code map for the readers that cannot import this crate (the wallet and
//! the testnet harness), and a test in this module holds the two equal. A code is part of its
//! template family's behaviour: renumbering one is a new family.
//!
//! A code alone does not name its contract. `Error(Contract, #N)` says only that some contract in
//! the call tree raised `N`, so every reader attributes a refusal by the raising contract's ID
//! first and reads the code second.

/// No signer authenticated the authorization.
pub const ZERO_SIGNERS: u32 = 3900;
/// The authenticated signers do not satisfy the rule's signer predicate.
pub const PREDICATE_UNSATISFIED: u32 = 3901;
/// The context rule's live signer set is not the one compiled in.
pub const SIGNER_SET_DIVERGED: u32 = 3902;
/// The invoked contract is not the policy's target.
pub const TARGET_MISMATCH: u32 = 3903;
/// The invoked function is not allowed, or the context is not a contract call.
pub const FUNCTION_NOT_ALLOWED: u32 = 3904;
/// The arguments satisfy no allowed call tuple.
pub const NO_TUPLE_MATCHED: u32 = 3905;
/// The installation has used every call its cap allows.
pub const CALL_COUNT_EXCEEDED: u32 = 3906;
/// State the policy owns for the (smart account, context rule) is absent.
pub const MISSING_STATE: u32 = 3907;
/// The ledger is past the rule's validity window.
pub const RULE_EXPIRED: u32 = 3908;
/// The policy is already installed for the (smart account, context rule).
pub const ALREADY_INSTALLED: u32 = 3909;
/// The policy is not installed for the (smart account, context rule).
pub const NOT_INSTALLED: u32 = 3910;

/// Every `PolicyError` variant with its code, in the order the generated enum declares them.
pub const ALL: [(&str, u32); 11] = [
    ("ZeroSigners", ZERO_SIGNERS),
    ("PredicateUnsatisfied", PREDICATE_UNSATISFIED),
    ("SignerSetDiverged", SIGNER_SET_DIVERGED),
    ("TargetMismatch", TARGET_MISMATCH),
    ("FunctionNotAllowed", FUNCTION_NOT_ALLOWED),
    ("NoTupleMatched", NO_TUPLE_MATCHED),
    ("CallCountExceeded", CALL_COUNT_EXCEEDED),
    ("MissingState", MISSING_STATE),
    ("RuleExpired", RULE_EXPIRED),
    ("AlreadyInstalled", ALREADY_INSTALLED),
    ("NotInstalled", NOT_INSTALLED),
];

#[cfg(test)]
mod tests {
    use super::*;

    /// The vectors the wallet and the toolkit both read carry this table as a name→code map,
    /// so the JavaScript readers, which cannot import this crate, are held to the same values.
    #[test]
    fn the_shared_vectors_carry_exactly_this_table() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/examples/native-refusal-vectors.json"
        ))
        .unwrap();
        let map = vectors["policy_errors"]
            .as_object()
            .expect("native-refusal-vectors.json names every policy error");
        assert_eq!(map.len(), ALL.len());
        for (name, code) in ALL {
            assert_eq!(map[name].as_u64(), Some(u64::from(code)), "{name}");
        }
    }

    /// OpenZeppelin's `Architecture.md` leaves 3900–3999 to smart-account policies built outside
    /// stellar-contracts, and these are such policies: the table starts the block and stays in it.
    #[test]
    fn the_codes_sit_in_openzeppelins_third_party_policy_block() {
        assert_eq!(ALL[0].1, 3900);
        assert!(ALL.iter().all(|(_, code)| (3900..=3999).contains(code)));
    }

    /// One code per reason, declared in one order: a reader decoding a code must not have two
    /// candidate names, and the emitter declares the variants in this order.
    #[test]
    fn names_and_codes_are_distinct_and_consecutive() {
        for (index, (name, code)) in ALL.iter().enumerate() {
            assert_eq!(*code, ALL[0].1 + index as u32, "{name}");
            assert!(
                ALL[index + 1..].iter().all(|(other, _)| other != name),
                "{name} is declared twice"
            );
        }
        assert_eq!(
            ALL.map(|(_, code)| code),
            [
                ZERO_SIGNERS,
                PREDICATE_UNSATISFIED,
                SIGNER_SET_DIVERGED,
                TARGET_MISMATCH,
                FUNCTION_NOT_ALLOWED,
                NO_TUPLE_MATCHED,
                CALL_COUNT_EXCEEDED,
                MISSING_STATE,
                RULE_EXPIRED,
                ALREADY_INSTALLED,
                NOT_INSTALLED,
            ]
        );
    }
}
