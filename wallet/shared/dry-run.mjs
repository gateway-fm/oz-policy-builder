import { POLICY_ERRORS as E } from './policy-errors.mjs';

// The coordinator's own refusal attribution, kept independent of the native worker's verdict.
// Shared conformance vectors also exercise the Rust coordinator's copy of this contract.
export function predictedRefusal(mutation, enforcer, code) {
  if (!Number.isSafeInteger(code) || code < 0 || code > 0xffffffff) return false;
  if (enforcer === 'account') {
    if (['different_contract', 'time_boundary'].includes(mutation)) return code === 3002;
    return ['wrong_signer', 'signer_boundary', 'strict_set_mutation'].includes(mutation) && code === 3016;
  }
  if (enforcer !== 'policy') return false;
  if (['wrong_signer', 'signer_boundary'].includes(mutation)) return code >= E.ZeroSigners && code <= E.SignerSetDiverged;
  const tuple = E.NoTupleMatched;
  const expected = { zero_signers: E.ZeroSigners, strict_set_mutation: E.SignerSetDiverged, different_function: E.FunctionNotAllowed,
    arg_equality: tuple, numeric_boundary: tuple, different_address_arg: tuple, arg_arity: tuple, type_confusion: tuple,
    tuple_cross_product: tuple, call_count_boundary: E.CallCountExceeded, missing_state: E.MissingState, time_boundary: E.RuleExpired };
  return Object.hasOwn(expected, mutation) && code === expected[mutation];
}

/** Same offline permit/deny bar as the CLI; full wallet installation remains a separate gate. */
export function dryRunAcceptance(layers) {
  const executedLayers = layers.filter((l) => ['account_wasm', 'captured_target'].includes(l.layer)
    && (l.status === 'failed' || l.evidence?.caseResults !== undefined)).map((layer) => {
    const passed = layer.status === 'passed', cases = layer.evidence?.caseResults ?? [];
    return { layer: layer.layer, status: layer.status,
      originalPermitted: passed && cases.some((c) => c.class === 'original' && c.expectedPermit === true
        && c.permitted === true && c.agree === true),
      revertedDenials: passed ? cases.filter((c) => c.expectedPermit === false && c.permitted === false
        && c.agree === true && c.stateUnchanged === true && predictedRefusal(c.class, c.refusedBy, c.refusalCode)).length : 0 };
  });
  const originalPermitted = executedLayers.length > 0 && executedLayers.every((l) => l.status === 'passed' && l.originalPermitted);
  return { requiredRevertedDenials: 5, originalPermitted, executedLayers,
    meetsMinimum: layers.find((l) => l.layer === 'reference')?.status === 'passed' && originalPermitted
      && executedLayers.some((l) => l.revertedDenials >= 5) };
}
