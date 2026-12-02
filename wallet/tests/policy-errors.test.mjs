import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { POLICY_ERRORS, POLICY_TEMPLATE_FAMILY } from '../shared/policy-errors.mjs';

const vectors = JSON.parse(readFileSync(new URL('../../docs/examples/native-refusal-vectors.json', import.meta.url)));
const overlay = (path) => readFileSync(new URL(`../overlay/files/src/${path}`, import.meta.url), 'utf8');

test('the wallet\'s policy error codes are the shared table, which the Rust crates hold to ozpb_domain', () => {
  assert.deepEqual(POLICY_ERRORS, vectors.policy_errors);
  assert.deepEqual(Object.keys(POLICY_ERRORS), Object.keys(vectors.policy_errors), 'declaration order');
  assert.ok(Object.isFrozen(POLICY_ERRORS));
  // The codes are the family's: codegen holds `EMITTED_FAMILY` to the vectors' family.
  assert.equal(POLICY_TEMPLATE_FAMILY, vectors.template_family);
});

// The template family whose codes these were is refused, not read: a decoder that still takes 6
// for NoTupleMatched would name the wrong reason for a refusal of the current family.
test('no code of the earlier family is a current code', () => {
  for (let old = 1; old <= 11; old += 1) assert.ok(!Object.values(POLICY_ERRORS).includes(old), String(old));
});

test('the live-enforcement declaration uses the current tuple-refusal code', () => {
  const declaration = readFileSync(new URL('../shared/live-enforcement.d.mts', import.meta.url), 'utf8');
  assert.match(declaration, new RegExp(`export const POLICY_NO_TUPLE_MATCHED: ${POLICY_ERRORS.NoTupleMatched};`));
  assert.match(declaration, /readonly code: typeof POLICY_NO_TUPLE_MATCHED;/);
});

// The overlay's page code keeps its one policy code as a literal; it is held to the table here.
test('the overlay names the call cap\'s refusal by the current code', () => {
  const code = POLICY_ERRORS.CallCountExceeded;
  assert.match(overlay('policy-builder/client/controller.mjs'), new RegExp(`repeat\\.code === ${code} `));
  assert.match(overlay('routes/policy-builder.tsx'), new RegExp(`CallCountExceeded \\(${code}\\)`));
});
