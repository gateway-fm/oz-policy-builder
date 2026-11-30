import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { POLICY_ERRORS } from '../shared/policy-errors.mjs';

const vectors = JSON.parse(readFileSync(new URL('../../docs/examples/native-refusal-vectors.json', import.meta.url)));
const overlay = (path) => readFileSync(new URL(`../overlay/files/src/${path}`, import.meta.url), 'utf8');

test('the wallet\'s policy error codes are the shared table, which the Rust crates hold to ozpb_domain', () => {
  assert.deepEqual(POLICY_ERRORS, vectors.policy_errors);
  assert.deepEqual(Object.keys(POLICY_ERRORS), Object.keys(vectors.policy_errors), 'declaration order');
  assert.ok(Object.isFrozen(POLICY_ERRORS));
});

// The overlay's page code keeps its one policy code as a literal; it is held to the table here.
test('the overlay names the call cap\'s refusal by the current code', () => {
  const code = POLICY_ERRORS.CallCountExceeded;
  assert.match(overlay('policy-builder/client/controller.mjs'), new RegExp(`repeat\\.code === ${code} `));
  assert.match(overlay('routes/policy-builder.tsx'), new RegExp(`CallCountExceeded \\(${code}\\)`));
});
