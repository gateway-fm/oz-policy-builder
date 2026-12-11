import assert from 'node:assert/strict';
import test from 'node:test';
import { StrKey, xdr } from '@stellar/stellar-sdk';
import { ACCOUNT_WASM, WEBAUTHN_WASM } from '../shared/approval.mjs';
import { WALLET_NETWORKS } from '../shared/networks.mjs';
import { deploymentFixture, setup } from './actions-fixture.mjs';
const NETWORK_ID = WALLET_NETWORKS.testnet.networkId;

test('account preview performs no writes and separately discloses funding and fees', async () => {
  const { actions, calls, f } = setup();
  const preview = await actions['prepare-account']({ credentialId: f.wallet.credentialId, publicKey: f.wallet.publicKey });
  assert.deepEqual(calls, []);
  assert.equal(preview.summary.accountWasm, ACCOUNT_WASM);
  assert.equal(preview.summary.verifierWasm, WEBAUTHN_WASM);
  assert.equal(preview.summary.sampleFundingStroops, '10000000');
  assert.equal(preview.summary.maxTotalFeeStroops, 30_000_000);
  const result = await actions['confirm-account']({ id: preview.action.id });
  assert.deepEqual(result.wallet, f.wallet);
  assert.equal(result.receipts.length, 3);
  await assert.rejects(() => actions['confirm-account']({ id: preview.action.id }), /unavailable|refused/);
  assert.equal(calls.filter((call) => call === 'deploy-account').length, 1);
});
test('an account creation refused before anything left can be confirmed again; an uncertain one cannot', async () => {
  for (const [name, refuseOnce, again] of [
    ['the payer', (network) => { const fund = network.fundPayer; network.fundPayer = async () => { network.fundPayer = fund; throw Object.assign(new Error('refused'), { reason: 'payer_unfunded' }); }; }, true],
    ['missing pinned code', (network) => { const code = network.codePresent; network.codePresent = async (hash) => { network.codePresent = code; return { present: false, ledger: 124 }; }; }, true],
    ['the verifier\'s creation, before it was signed', (network) => { const create = network.create; network.create = async () => { network.create = create; throw Object.assign(new Error('refused'), { reason: 'fee_cap' }); }; }, true],
    ['an uncertain creation', (network) => { network.create = async () => { network.spentStroops = '1000'; network.canSubmit = false; throw new Error('ambiguous'); }; }, false],
  ]) {
    const { actions, network, f } = setup();
    refuseOnce(network);
    const preview = await actions['prepare-account']({ credentialId: f.wallet.credentialId, publicKey: f.wallet.publicKey });
    await assert.rejects(() => actions['confirm-account']({ id: preview.action.id }), undefined, name);
    const retry = actions['prepare-account']({ credentialId: f.wallet.credentialId, publicKey: f.wallet.publicKey });
    if (!again) { await assert.rejects(() => retry, /refused/, name); continue; }
    const result = await actions['confirm-account']({ id: (await retry).action.id });
    assert.deepEqual(result.wallet, f.wallet, name);
  }
});
test('an account creation refused unsent after its verifier was created reuses that verifier when confirmed again', async () => {
  const { actions, network, calls, f } = setup();
  const create = network.create;
  let refusedOnce = false;
  network.create = async (hash, args, stage) => {
    if (stage === 'deploy-account' && !refusedOnce) { refusedOnce = true; throw Object.assign(new Error('refused'), { reason: 'fee_cap' }); }
    return create(hash, args, stage);
  };
  const preview = await actions['prepare-account']({ credentialId: f.wallet.credentialId, publicKey: f.wallet.publicKey });
  await assert.rejects(() => actions['confirm-account']({ id: preview.action.id }), (error) => error.reason === 'fee_cap');
  const again = await actions['prepare-account']({ credentialId: f.wallet.credentialId, publicKey: f.wallet.publicKey });
  const before = calls.length;
  const result = await actions['confirm-account']({ id: again.action.id });
  assert.deepEqual(result.wallet, f.wallet);
  assert.equal(calls.filter((call) => call === 'deploy-verifier').length, 1, 'one verifier for the session');
  assert.ok(calls.slice(before).some((call) => Array.isArray(call) && call[0] === 'instance' && call[1] === f.wallet.verifier
    && call[2] === WEBAUTHN_WASM), 'the reused verifier is read back with the pinned code');
  assert.equal(result.receipts.length, 3, 'the verifier\'s receipt, the account\'s and the sample funding');
});
test('a verifier an earlier try created is read again from a node at or past its creation, and never created twice', async () => {
  const { actions, network, calls, f } = setup();
  const create = network.create;
  let refusedOnce = false;
  network.create = async (hash, args, stage) => {
    if (stage === 'deploy-account' && !refusedOnce) { refusedOnce = true; throw Object.assign(new Error('refused'), { reason: 'fee_cap' }); }
    return create(hash, args, stage);
  };
  const confirm = async () => actions['confirm-account']({
    id: (await actions['prepare-account']({ credentialId: f.wallet.credentialId, publicKey: f.wallet.publicKey })).action.id });
  const creations = () => calls.filter((call) => typeof call === 'string' && call.startsWith('deploy-'));
  await assert.rejects(confirm(), (error) => error.reason === 'fee_cap');
  // The verifier was created at ledger 124. Each read of it takes the next answer: a node that does not
  // answer, or the ledger of one that does.
  const instance = network.requireInstance;
  let answers = [];
  network.requireInstance = async (address, hash) => {
    const answer = address === f.wallet.verifier ? answers.shift() : undefined;
    if (answer === 'unanswered') throw new Error('wallet network operation refused');
    const read = await instance(address, hash);
    return answer === undefined ? read : { ...read, instanceLedger: answer };
  };
  // Nodes that never catch up refuse the try before anything is sent; it may be confirmed again.
  answers = ['unanswered', 123, 123, 123, 123];
  await assert.rejects(confirm(), /refused/);
  assert.deepEqual(creations(), ['deploy-verifier'], 'nothing is created while the verifier does not read back');
  answers = [123, 'unanswered', 124];
  const result = await confirm();
  assert.deepEqual(result.wallet, f.wallet);
  assert.deepEqual(creations(), ['deploy-verifier', 'deploy-account']);
});
for (const change of [{ id: xdr.ScVal.scvU32(8) }, { id: xdr.ScVal.scvU32(0), name: xdr.ScVal.scvU32(1) }]) {
test(`wrong fresh owner ${change.name ? 'name type' : 'rule ID'} never triggers sample funding or returns a wallet`, async () => {
  const { actions, network, calls, f } = setup();
  network.view = async () => ({ value: xdr.ScVal.fromXDR(f.ruleXdr(change), 'base64'), ledger: 124 });
  const preview = await actions['prepare-account']({ credentialId: f.wallet.credentialId, publicKey: f.wallet.publicKey });
  await assert.rejects(() => actions['confirm-account']({ id: preview.action.id }), /refused/);
  assert.ok(!calls.includes('fund-account'));
});
}
test('a new account\'s owner rule read from a node behind its deployment is asked again, not refused', async () => {
  const { actions, network, calls, f } = setup();
  const ledgers = [];
  network.view = async () => {
    // A node behind the account's deployment (ledger 124) either fails the call, not knowing the
    // contract yet, or answers from an earlier ledger.
    ledgers.push(ledgers.length);
    if (ledgers.length === 1) throw new Error('wallet network operation refused');
    const ledger = ledgers.length === 2 ? 123 : 124;
    return { value: xdr.ScVal.fromXDR(f.ruleXdr({ id: xdr.ScVal.scvU32(0) }), 'base64'), ledger };
  };
  const preview = await actions['prepare-account']({ credentialId: f.wallet.credentialId, publicKey: f.wallet.publicKey });
  const result = await actions['confirm-account']({ id: preview.action.id });
  assert.deepEqual(result.wallet, f.wallet);
  assert.equal(ledgers.length, 3, 'asked until a node at the deployment answered');
  const g = setup();
  g.network.view = async () => ({ value: xdr.ScVal.fromXDR(g.f.ruleXdr({ id: xdr.ScVal.scvU32(0) }), 'base64'), ledger: 123 });
  const again = await g.actions['prepare-account']({ credentialId: g.f.wallet.credentialId, publicKey: g.f.wallet.publicKey });
  await assert.rejects(() => g.actions['confirm-account']({ id: again.action.id }), /refused/, 'a node that never catches up');
  assert.ok(!g.calls.includes('fund-account'));
});
test('recording and synthesis accept no caller RPC, paths, current ledger, or invented runtime result', async () => {
  const { actions, calls, f } = setup();
  await actions.record({ wallet: f.wallet, transactionHash: 'a'.repeat(64) });
  await assert.rejects(() => actions.record({ wallet: f.wallet, transactionHash: 'a'.repeat(64), rpcUrl: 'http://attacker' }), /refused/);
  await actions.generate({ recordId: '4'.repeat(64), delegateAddress: StrKey.encodeEd25519PublicKey(Buffer.alloc(32, 1)),
    grantName: 'test', maxCalls: 1, validUntilLedger: 150 });
  assert.equal(calls.find((call) => Array.isArray(call) && call[0] === 'generate')[1].currentLedger, 123);
  await assert.rejects(() => actions.generate({ recordId: '4'.repeat(64), currentLedger: 1 }), /refused/);
});
test('missing runtime layers keep installation unavailable even if the caller supplies passed evidence', async () => {
  const { actions, calls } = setup();
  const status = await actions.status({});
  assert.equal(status.networkId, NETWORK_ID);
  assert.equal(status.capabilities.install, false);
  assert.equal(status.verification.complete, false);
  await assert.rejects(() => actions.assemble({ reviewId: 'f'.repeat(64), verification: { complete: true } }), /unavailable|refused/);
  await assert.rejects(() => actions.submit({ pendingId: 'f'.repeat(64), signedAuthEntriesXdr: [], complete: true }), /unavailable|refused/);
  assert.deepEqual(calls, []);
});

test('deployment consent retains exact artifact and a review selects the actual nonzero owner rule', async () => {
  const f = deploymentFixture();
  const preview = await f.actions['prepare-deploy']({ artifactId: f.artifactId });
  assert.equal(preview.summary.wasmHash, f.artifact.wasmHash);
  assert.equal(preview.summary.maxTotalFeeStroops, 160_000_000);
  assert.deepEqual(f.calls, []);
  const deployed = await f.actions['confirm-deploy']({ id: preview.action.id });
  assert.equal(deployed.policyAddress, f.policy);
  assert.equal(deployed.bindingSetHash, f.f.expected.bindingSetHash);
  const review = await f.actions.review({ deploymentId: deployed.deploymentId, wallet: f.f.wallet });
  assert.equal(review.ownerRuleXdr, f.f.ownerRuleXdr);
  assert.equal(review.verification.complete, false);
  assert.equal(review.verification.layers[0].status, 'passed');
  assert.equal(review.verification.layers[3].status, 'unavailable');
  await assert.rejects(() => f.actions['prepare-deploy']({ artifactId: f.artifactId }), /refused/);
});
test('failed deployment cannot become an implicit upload retry', async () => {
  // An upload whose result is uncertain, as the network leaves it: signed and counted, no further write.
  const f = deploymentFixture((value) => { value.network.upload = async () => {
    value.calls.push('upload'); value.network.spentStroops = '1000'; value.network.canSubmit = false; throw new Error('ambiguous');
  }; });
  const preview = await f.actions['prepare-deploy']({ artifactId: f.artifactId });
  await assert.rejects(() => f.actions['confirm-deploy']({ id: preview.action.id }));
  await assert.rejects(() => f.actions['prepare-deploy']({ artifactId: f.artifactId }), /refused/);
  assert.deepEqual(f.calls.filter((call) => call === 'upload'), ['upload']);
});
const unfunded = () => Object.assign(new Error('wallet network operation refused'), { reason: 'payer_unfunded' });
test('a deployment refused before anything left can be confirmed again; stored code is not uploaded twice', async () => {
  for (const [name, refuseOnce] of [
    ['the payer, before the first write', (f) => { const fund = f.network.fundPayer; f.network.fundPayer = async () => { f.network.fundPayer = fund; throw unfunded(); }; }],
    ['the upload, before it was signed', (f) => { const upload = f.network.upload; f.network.upload = async () => { f.network.upload = upload; throw unfunded(); }; }],
    ['the creation, before it was signed, after the upload', (f) => { const create = f.network.create; f.network.create = async () => { f.network.create = create; throw unfunded(); }; }],
  ]) {
    const f = deploymentFixture(refuseOnce);
    const preview = await f.actions['prepare-deploy']({ artifactId: f.artifactId });
    await assert.rejects(() => f.actions['confirm-deploy']({ id: preview.action.id }), (error) => error.reason === 'payer_unfunded', name);
    const again = await f.actions['prepare-deploy']({ artifactId: f.artifactId });
    const deployed = await f.actions['confirm-deploy']({ id: again.action.id });
    assert.equal(deployed.policyAddress, f.policy, name);
    assert.equal(f.calls.filter((call) => call === 'upload').length, 1, `${name}: the code is uploaded once`);
    assert.equal(deployed.receipts.length, 2, name);
    if (name.endsWith('after the upload')) assert.deepEqual(deployed.receipts[0], { status: 'already_stored', wasmHash: f.artifact.wasmHash });
    else assert.equal(deployed.receipts[0].hash, 'c'.repeat(64), name);
  }
});
/** A creation that was confirmed and paid for but has not read back yet, as the network reports it once (it keeps the contract). */
const confirmedUnread = (network, calls) => { const create = network.create; network.create = async (...args) => {
  network.create = create; calls.push(`unread ${args[2]}`); network.spentStroops = '1000';
  throw Object.assign(new Error('wallet network operation refused'), { confirmedUnread: true });
}; };
test('a deployment whose creation was confirmed but has not read back can be confirmed again, with nothing uploaded twice', async () => {
  const f = deploymentFixture((value) => confirmedUnread(value.network, value.calls));
  const preview = await f.actions['prepare-deploy']({ artifactId: f.artifactId });
  await assert.rejects(() => f.actions['confirm-deploy']({ id: preview.action.id }));
  const again = await f.actions['prepare-deploy']({ artifactId: f.artifactId });
  const deployed = await f.actions['confirm-deploy']({ id: again.action.id });
  assert.equal(deployed.policyAddress, f.policy);
  assert.deepEqual(f.calls.filter((call) => ['upload', 'deploy-policy', 'unread deploy-policy'].includes(call)),
    ['upload', 'unread deploy-policy', 'deploy-policy']);
});
test('a deployment whose upload was confirmed but has not read back can be confirmed again, without uploading twice', async () => {
  // The code is stored and paid for; the network refuses the step as confirmed but unread.
  const f = deploymentFixture((value) => { const upload = value.network.upload; value.network.upload = async (...args) => {
    value.network.upload = upload; await upload(...args); value.network.spentStroops = '1000';
    throw Object.assign(new Error('wallet network operation refused'), { confirmedUnread: true });
  }; });
  const preview = await f.actions['prepare-deploy']({ artifactId: f.artifactId });
  await assert.rejects(() => f.actions['confirm-deploy']({ id: preview.action.id }), (error) => error.confirmedUnread === true);
  const again = await f.actions['prepare-deploy']({ artifactId: f.artifactId });
  const deployed = await f.actions['confirm-deploy']({ id: again.action.id });
  assert.equal(deployed.policyAddress, f.policy);
  assert.deepEqual(f.calls.filter((call) => ['upload', 'deploy-policy'].includes(call)), ['upload', 'deploy-policy']);
  assert.deepEqual(deployed.receipts[0], { status: 'already_stored', wasmHash: f.artifact.wasmHash });
});
test('an account creation whose verifier was confirmed but has not read back can be confirmed again; one whose account was stays spent', async () => {
  for (const stage of ['deploy-verifier', 'deploy-account']) {
    const { actions, network, calls, f } = setup();
    const create = network.create;
    let reported = false;
    network.create = async (...args) => {
      if (args[2] !== stage || reported) return create(...args);
      reported = true; calls.push(`unread ${stage}`); network.spentStroops = '1000';
      throw Object.assign(new Error('wallet network operation refused'), { confirmedUnread: true });
    };
    const creations = () => calls.filter((call) => typeof call === 'string' && call.includes('deploy-'));
    const preview = await actions['prepare-account']({ credentialId: f.wallet.credentialId, publicKey: f.wallet.publicKey });
    await assert.rejects(() => actions['confirm-account']({ id: preview.action.id }), undefined, stage);
    if (stage === 'deploy-account') {
      // The account's creation names the verifier and the credential, and another try could name others:
      // a second account would be created and paid for, so none is offered.
      await assert.rejects(() => actions['prepare-account']({ credentialId: f.wallet.credentialId, publicKey: f.wallet.publicKey }), /refused/, stage);
      assert.deepEqual(creations(), ['deploy-verifier', 'unread deploy-account'], stage);
      continue;
    }
    const retry = await actions['prepare-account']({ credentialId: f.wallet.credentialId, publicKey: f.wallet.publicKey });
    const result = await actions['confirm-account']({ id: retry.action.id });
    assert.deepEqual(result.wallet, f.wallet, stage);
    // The kept verifier is asked for again, then the account is created.
    assert.deepEqual(creations(), ['unread deploy-verifier', 'deploy-verifier', 'deploy-account'], stage);
  }
});
test('a deployment whose creation may have left, or that failed after it, stays spent', async () => {
  for (const [name, change] of [
    ['an uncertain creation', (f) => { f.network.create = async () => { f.network.spentStroops = '1000'; f.network.canSubmit = false; throw new Error('ambiguous'); }; }],
    ['a refusal after the creation returned', (f) => { f.toolchain.authority = async () => ({ binding_set_hash: 'not a hash' }); }],
  ]) {
    const f = deploymentFixture(change);
    const preview = await f.actions['prepare-deploy']({ artifactId: f.artifactId });
    await assert.rejects(() => f.actions['confirm-deploy']({ id: preview.action.id }), undefined, name);
    await assert.rejects(() => f.actions['prepare-deploy']({ artifactId: f.artifactId }), /refused/, name);
  }
});
test('authority intent cannot substitute a policy after the browser has retained the deployment', async () => {
  const f = deploymentFixture();
  const preview = await f.actions['prepare-deploy']({ artifactId: f.artifactId });
  const deployed = await f.actions['confirm-deploy']({ id: preview.action.id });
  f.f.intent.policies[0].address = f.f.wallet.verifier;
  await assert.rejects(() => f.actions.review({ deploymentId: deployed.deploymentId, wallet: f.f.wallet }), /refused/);
});
