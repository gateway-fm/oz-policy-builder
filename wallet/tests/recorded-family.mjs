// The testnet recordings these tests replay (grant-use-testnet.json, live-enforcement-testnet.json
// and the 21 October record in docs/evidence/) were made against generated policies of template
// family policy-templates/scope@1, which numbered its refusals 1–11. They stay byte for byte as
// recorded. The validators read only the current family's codes, so a test that replays one as a
// current answer rewrites the policy's code in memory first, and a test of the recording itself
// asserts that it is refused. Nothing outside the tests reads the earlier family's codes.
import { xdr } from '@stellar/stellar-sdk';

/** The recorded scope@1 codes: NoTupleMatched and CallCountExceeded. */
export const RECORDED_SCOPE1 = Object.freeze({ NoTupleMatched: 6, CallCountExceeded: 7 });

const FAILING = 'failing with contract error';

function remap(value, from, to) {
  if (value?.type === 'scvError') {
    return value.error.type === 'sceContract' && value.error.contractCode === from ? xdr.ScVal.scvError(xdr.ScError.sceContract(to)) : value;
  }
  if (value?.type !== 'scvVec' || !value.vec) return value;
  const items = value.vec;
  // The policy's own error event carries its code a second time, as a u32 beside the message.
  if (items.length === 2 && items[0].type === 'scvString' && items[0].str.toString() === FAILING
    && items[1].type === 'scvU32' && items[1].u32 === from) return xdr.ScVal.scvVec([items[0], xdr.ScVal.scvU32(to)]);
  return xdr.ScVal.scvVec(items.map((item) => remap(item, from, to)));
}

/** `simulation` with every report of contract error `from` reported as `to`, in its events and its printed log. */
export function withPolicyCode(simulation, from, to) {
  const events = simulation.events?.map((text) => {
    const event = xdr.DiagnosticEvent.fromXDR(text, 'base64');
    const body = event.event.body.v0;
    body.topics = body.topics.map((topic) => remap(topic, from, to));
    body.data = remap(body.data, from, to);
    return event.toXDR('base64');
  });
  const error = typeof simulation.error === 'string'
    ? simulation.error.replaceAll(`Error(Contract, #${from})`, `Error(Contract, #${to})`)
      .replaceAll(`"${FAILING}", ${from}]`, `"${FAILING}", ${to}]`)
    : simulation.error;
  return { ...simulation, ...(events === undefined ? {} : { events }), ...(simulation.error === undefined ? {} : { error }) };
}
