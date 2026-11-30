// The generated policy's `PolicyError` codes by variant name: `ozpb_domain::policy_errors` in
// crates/domain, the table the emitter declares the enum from. Written out rather than read from
// docs/examples/native-refusal-vectors.json because this file is copied into PollyWallet without
// it; wallet/tests/policy-errors.test.mjs holds the two equal. A code alone does not name its
// contract: every reader attributes a refusal by the raising contract's ID before reading it.
export const POLICY_ERRORS = Object.freeze({
  ZeroSigners: 1,
  PredicateUnsatisfied: 2,
  SignerSetDiverged: 3,
  TargetMismatch: 4,
  FunctionNotAllowed: 5,
  NoTupleMatched: 6,
  CallCountExceeded: 7,
  MissingState: 8,
  RuleExpired: 9,
  AlreadyInstalled: 10,
  NotInstalled: 11,
});
