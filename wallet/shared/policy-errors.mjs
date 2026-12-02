// The generated policy's `PolicyError` codes by variant name: `ozpb_domain::policy_errors` in
// crates/domain, the table the emitter declares the enum from. Written out rather than read from
// docs/examples/native-refusal-vectors.json because this file is copied into PollyWallet without
// it; wallet/tests/policy-errors.test.mjs holds the two equal. The codes sit in the block
// OpenZeppelin leaves to third-party smart-account policies (3900–3999), which every such policy
// shares: a code alone does not name its contract, so every reader attributes a refusal by the
// raising contract's ID before reading it.

/** The template family these codes belong to: the one the generator emits. */
export const POLICY_TEMPLATE_FAMILY = 'policy-templates/scope@2';

export const POLICY_ERRORS = Object.freeze({
  ZeroSigners: 3900,
  PredicateUnsatisfied: 3901,
  SignerSetDiverged: 3902,
  TargetMismatch: 3903,
  FunctionNotAllowed: 3904,
  NoTupleMatched: 3905,
  CallCountExceeded: 3906,
  MissingState: 3907,
  RuleExpired: 3908,
  AlreadyInstalled: 3909,
  NotInstalled: 3910,
});
