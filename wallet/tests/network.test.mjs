import assert from 'node:assert/strict';
import { syncBuiltinESMExports } from 'node:module';
import fs, { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { Account, Address, Asset, Keypair, Networks, Operation, SorobanDataBuilder, TransactionBuilder, hash, rpc, xdr } from '@stellar/stellar-sdk';
import { MAX_FEE_STROOPS, MAX_UPLOAD_FEE_STROOPS, assembleTransaction, boundedRpcServer, checkPreparedEnvelope, WalletNetwork, TESTNET_FEES } from '../server/network.mjs';
import { WALLET_NETWORKS } from '../shared/networks.mjs';
import { sampleTransfer } from './sample-fixture.mjs';
import { reviewSample, sampleCall, validateSampleAssembly } from '../shared/sample.mjs';
const NETWORK_ID = WALLET_NETWORKS.testnet.networkId;

const contract = Asset.native().contractId(Networks.TESTNET);
function invocation(payer) {
  return Operation.invokeContractFunction({ contract, function: 'transfer', args: [
    new Address(payer).toScVal(), new Address(contract).toScVal(), xdr.ScVal.scvI128(new xdr.Int128Parts({ hi: 0n, lo: 1n })),
  ] });
}
function transaction() {
  const payer = Keypair.random();
  return new TransactionBuilder(new Account(payer.publicKey(), '7'), { fee: '1000', networkPassphrase: Networks.TESTNET })
    .addOperation(invocation(payer.publicKey())).setTimeout(60).build();
}
function prepared(original) {
  const envelope = xdr.TransactionEnvelope.fromXDR(original.toEnvelope().toXDR());
  envelope.v1.tx.fee = 2000;
  envelope.v1.tx.ext = xdr.TransactionExt.sorobanData(new SorobanDataBuilder().setResourceFee(1000).build());
  return TransactionBuilder.fromXDR(envelope.toXDR('base64'), Networks.TESTNET);
}

test('enforcing assembly can change only bounded resources and fee', () => {
  const original = transaction();
  const assembled = prepared(original);
  assert.doesNotThrow(() => checkPreparedEnvelope(assembled, original.toEnvelope().toXDR(), Networks.TESTNET, TESTNET_FEES));
});
for (const mutation of ['network', 'source', 'sequence', 'call', 'auth', 'signature', 'timeout', 'fee', 'resource fee']) {
  test(`enforcing assembly refuses substituted ${mutation}`, () => {
    const original = transaction();
    const envelope = prepared(original).toEnvelope();
    const tx = envelope.v1.tx;
    if (mutation === 'source') tx.sourceAccount = xdr.MuxedAccount.keyTypeEd25519(Keypair.random().rawPublicKey());
    if (mutation === 'sequence') tx.seqNum += 1n;
    if (mutation === 'call') tx.operations[0].body.invokeHostFunctionOp.hostFunction.invokeContract.functionName = 'burn';
    if (mutation === 'auth') tx.operations[0].body.invokeHostFunctionOp.auth = [new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
      rootInvocation: new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(tx.operations[0].body.invokeHostFunctionOp.hostFunction.invokeContract),
        subInvocations: [],
      }),
    })];
    if (mutation === 'signature') envelope.v1.signatures.push(new xdr.DecoratedSignature({ hint: Buffer.alloc(4), signature: Buffer.alloc(64) }));
    if (mutation === 'timeout') tx.cond.timeBounds.maxTime += 1n;
    if (mutation === 'fee') tx.fee = 10_000_001;
    if (mutation === 'resource fee') tx.ext.sorobanData.resourceFee = 2001n;
    const changed = TransactionBuilder.fromXDR(envelope.toXDR('base64'), mutation === 'network' ? Networks.PUBLIC : Networks.TESTNET);
    assert.throws(() => checkPreparedEnvelope(changed, original.toEnvelope().toXDR(), Networks.TESTNET, TESTNET_FEES), /refused/);
  });
}

test('RPC transport uses only fixed endpoint and rejects oversized responses and redirects', async () => {
  const calls = [];
  let oversized = false;
  const server = boundedRpcServer('https://rpc.example/testnet', async (url, options) => {
    calls.push({ url, options });
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { passphrase: Networks.TESTNET } }),
      { headers: { 'content-length': oversized ? String(32 * 1024 * 1024) : '100' } });
  });
  assert.equal((await server.getNetwork()).passphrase, Networks.TESTNET);
  assert.equal(calls[0].url, 'https://rpc.example/testnet');
  assert.equal(calls[0].options.redirect, 'error');
  assert.equal(calls[0].options.credentials, 'omit');
  oversized = true;
  await assert.rejects(() => server.getNetwork(), /refused/);
});

function networkFixture(t, change = () => {}, options = {}) {
  const root = mkdtempSync(join(tmpdir(), 'wallet-network-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const calls = [];
  let sent;
  const server = {
    getNetwork: async () => ({ passphrase: Networks.TESTNET, protocolVersion: 30 }),
    getAccount: async (address) => new Account(address, '7'),
    simulateTransaction: async (tx, _resources, mode) => {
      calls.push({ mode, tx });
      return { latestLedger: 100, result: { auth: [], retval: xdr.ScVal.scvVoid() } };
    },
    sendTransaction: async (tx) => {
      calls.push({ sent: tx });
      sent = tx;
      assert.ok(readdirSync(root).some((name) => name.endsWith('.intended.json')), 'journal must exist before send');
      return { status: 'PENDING', hash: Buffer.from(tx.hash()).toString('hex') };
    },
    getTransaction: async () => ({
      status: 'SUCCESS', ledger: 101, latestLedger: 101, envelopeXdr: sent.toEnvelope(),
      resultXdr: new xdr.TransactionResult({ feeCharged: 2000n, ext: xdr.TransactionResultExt.v0(),
        result: xdr.TransactionResultResult.txSuccess([xdr.OperationResult.opInner(xdr.OperationResultTr.invokeHostFunction(
          xdr.InvokeHostFunctionResult.invokeHostFunctionSuccess(Buffer.from(hash(
            new xdr.InvokeHostFunctionSuccessPreImage({ returnValue: xdr.ScVal.scvVoid(), events: [] }).toXDR())),
          ),
        ))]),
      }),
      resultMetaXdr: xdr.TransactionMeta.v3(new xdr.TransactionMetaV3({ ext: xdr.ExtensionPoint.v0(),
        txChangesBefore: [], operations: [new xdr.OperationMeta({ changes: [] })], txChangesAfter: [],
        sorobanMeta: new xdr.SorobanTransactionMeta({ ext: xdr.SorobanTransactionMetaExt.v0(),
          events: [], returnValue: xdr.ScVal.scvVoid(), diagnosticEvents: [] }),
      })),
    }),
  };
  change(server);
  const network = new WalletNetwork({ network: WALLET_NETWORKS.testnet, rpcUrl: 'https://rpc.example/testnet', journalRoot: root, server,
    fetchImpl: async (url) => { calls.push({ funded: url }); return new Response('{}'); },
    assemble: (tx) => ({ build: () => prepared(tx) }), pause: async () => {}, ...options });
  return { network, server, root, calls };
}

function sampleNetworkFixture(t, mutation, version = 'legacy') {
  const f = networkFixture(t);
  const sample = sampleTransfer();
  sample.descriptor.recipient = f.network.payerAddress;
  f.server.getLatestLedger = async () => ({ sequence: 103 });
  f.server.getLedgerEntries = async (key) => {
    const value = new xdr.AccountEntry({ accountId: Keypair.fromPublicKey(f.network.payerAddress).xdrPublicKey(),
      balance: 100_000_000n, seqNum: 7n, numSubEntries: 0, inflationDest: null, flags: 0,
      homeDomain: '', thresholds: Buffer.alloc(4), signers: [], ext: xdr.AccountEntryExt.v0() });
    if (mutation === 'source identity') value.accountId = Keypair.random().xdrPublicKey();
    const response = { latestLedger: 101, entries: [{ key, lastModifiedLedgerSeq: 100, val: xdr.LedgerEntryData.account(value) }] };
    if (mutation === 'source key') response.entries[0].key = xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: Keypair.random().xdrPublicKey() }));
    return response;
  };
  f.server.simulateTransaction = async (tx, _resources, mode) => {
    assert.equal(mode, 'record');
    f.calls.push({ mode, tx });
    const call = sampleCall({ wallet: sample.wallet, recipient: f.network.payerAddress, networkId: NETWORK_ID });
    if (mutation === 'call') call.functionName = 'burn';
    const entry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials[version === 'v2' ? 'sorobanCredentialsAddressV2' : 'sorobanCredentialsAddress'](new xdr.SorobanAddressCredentials({
        address: new Address(sample.wallet.contractId).toScAddress(), nonce: 4n,
        signatureExpirationLedger: 0, signature: xdr.ScVal.scvVoid(),
      })), rootInvocation: new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(call), subInvocations: [],
      }),
    });
    if (mutation === 'nested') entry.rootInvocation.subInvocations.push(xdr.SorobanAuthorizedInvocation.fromXDR(entry.rootInvocation.toXDR()));
    if (mutation === 'signed') entry.credentials.address.signature = xdr.ScVal.scvU32(1);
    return { latestLedger: mutation === 'old ledger' ? 99 : 102,
      result: { auth: mutation === 'two entries' ? [entry, entry] : [entry], retval: xdr.ScVal.scvVoid() } };
  };
  return { ...f, sample };
}

test('sample preparation records the fixed call without signing or sending and returns a checked draft', async (t) => {
  const f = sampleNetworkFixture(t);
  await f.network.fundPayer();
  const result = await f.network.prepareSample({ ...f.sample, ownerReadLedger: 100 });
  const checked = validateSampleAssembly({ ...result, ownerRuleXdr: f.sample.ownerRuleXdr, approval: reviewSample({ ...f.sample, networkId: NETWORK_ID }) });
  assert.equal(checked.ownerRuleId, 0);
  assert.equal(result.limits.sourceSequence, '7');
  assert.equal(result.assembly.sequence_read_ledger, 101);
  assert.equal(result.assembly.max_ledger, 221);
  assert.ok(!f.calls.some((call) => call.sent));
  assert.deepEqual(readdirSync(f.root), ['0000.session.json'], 'only the session record: nothing was journaled');
});
for (const mutation of ['source identity', 'source key', 'call', 'nested', 'signed', 'two entries', 'old ledger']) {
  test(`sample preparation rejects ${mutation} from its own RPC`, async (t) => {
    const f = sampleNetworkFixture(t, mutation);
    await f.network.fundPayer();
    await assert.rejects(() => f.network.prepareSample({ ...f.sample, ownerReadLedger: 100 }), /refused/);
    assert.ok(!f.calls.some((call) => call.sent));
  });
}

test('testnet funding that fails or reads back late is tried again, and says why when it gives up', async (t) => {
  let fetches = 0;
  let failing = true;
  const { network } = networkFixture(t, (server) => {
    const original = server.getAccount;
    server.getAccount = async (address) => { if (failing) throw new Error('account not found'); return original(address); };
  }, { fetchImpl: async () => { fetches++; if (fetches === 1) throw new Error('friendbot unavailable'); return new Response('{}'); } });
  await assert.rejects(() => network.fundPayer(), (error) => error.reason === 'payer_unfunded');
  assert.equal(network.canSubmit, false);
  // A later step tries again: Friendbot is asked once more, and the account now reads back.
  failing = false;
  await network.fundPayer();
  assert.equal(network.canSubmit, true);
  assert.equal(fetches, 2);
  // An account that reads back only after a few tries is funded on the first call.
  let lag = 2;
  const late = networkFixture(t, (server) => {
    const original = server.getAccount;
    server.getAccount = async (address) => { if (lag-- > 0) throw new Error('not yet'); return original(address); };
  });
  await late.network.fundPayer();
  assert.equal(late.network.canSubmit, true);
});

test('startup and reads never fund; wrong network prevents Friendbot and transaction submission', async (t) => {
  const { network, calls } = networkFixture(t, (server) => { server.getNetwork = async () => ({ passphrase: Networks.PUBLIC }); });
  assert.deepEqual(calls, []);
  await assert.rejects(() => network.fundPayer(), /refused/);
  assert.deepEqual(calls, []);
});

test('wallet constructs source authorization, enforces it and journals before sending', async (t) => {
  const { network, calls, root } = networkFixture(t);
  await network.fundPayer();
  const result = await network.submitOperation(invocation(network.payerAddress), 'sample-funding');
  assert.match(result.hash, /^[a-f0-9]{64}$/);
  assert.equal(result.ledger, 101);
  assert.equal(calls.find((call) => call.mode).mode, 'enforce');
  const simulated = calls.find((call) => call.mode).tx.toEnvelope().v1.tx.operations[0].body.invokeHostFunctionOp;
  assert.equal(simulated.auth.length, 1);
  assert.equal(simulated.auth[0].credentials.type, 'sorobanCredentialsSourceAccount');
  assert.equal(simulated.auth[0].rootInvocation.subInvocations.length, 0);
  const receipts = readdirSync(root).filter((name) => name.endsWith('.confirmed.json'));
  assert.equal(receipts.length, 1);
  assert.equal(JSON.parse(readFileSync(join(root, receipts[0]))).hash, result.hash);
  assert.match(calls.find((call) => call.funded).funded, /^https:\/\/friendbot\.stellar\.org\/\?addr=G/);
});

test('a failed directory sync stops both submission and authorization journaling', async (t) => {
  const { network, calls } = networkFixture(t);
  await network.fundPayer();
  const original = fs.fsyncSync;
  const barrier = t.mock.method(fs, 'fsyncSync', (fd) => {
    if (fs.fstatSync(fd).isDirectory()) throw new Error('injected directory sync failure');
    return original(fd);
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(() => network.submitOperation(invocation(network.payerAddress), 'sample-funding'), /refused/);
    assert.ok(!calls.some((call) => call.sent));
    assert.throws(() => network.recordInstallObligation({}), /injected directory sync failure/);
  } finally {
    barrier.mock.restore();
    syncBuiltinESMExports();
  }
});

test('ambiguous submission blocks later writes and retains the intended hash', async (t) => {
  let sends = 0;
  const { network, root } = networkFixture(t, (server) => { server.sendTransaction = async () => { sends++; throw new Error('lost response'); }; });
  await network.fundPayer();
  await assert.rejects(() => network.submitOperation(invocation(network.payerAddress), 'sample-funding'), /refused/);
  await assert.rejects(() => network.submitOperation(invocation(network.payerAddress), 'sample-funding'), /refused/);
  assert.equal(sends, 1);
  const intention = readdirSync(root).find((name) => name.endsWith('.intended.json'));
  assert.match(JSON.parse(readFileSync(join(root, intention))).hash, /^[a-f0-9]{64}$/);
});

for (const mismatch of ['envelope', 'result', 'events']) {
  test(`confirmed ${mismatch} mismatch cannot become a success receipt`, async (t) => {
    const { network, root } = networkFixture(t, (server) => {
      const original = server.getTransaction;
      server.getTransaction = async () => {
        const receipt = await original();
        if (mismatch === 'envelope') receipt.envelopeXdr.v1.tx.seqNum += 1n;
        if (mismatch === 'result') receipt.resultXdr.result = xdr.TransactionResultResult.txFailed([]);
        if (mismatch === 'events') receipt.resultMetaXdr.v3.sorobanMeta.returnValue = xdr.ScVal.scvU32(1);
        return receipt;
      };
    });
    await network.fundPayer();
    await assert.rejects(() => network.submitOperation(invocation(network.payerAddress), 'sample-funding'), /refused/);
    assert.equal(readdirSync(root).filter((name) => name.endsWith('.confirmed.json')).length, 0);
  });
}

function entryServer(mode = 'valid') {
  const code = Buffer.from([0,97,115,109,1,0,0,0]);
  const wasmHash = Buffer.from(hash(code)).toString('hex');
  const instance = new Address(contract).toScAddress();
  const server = { getLedgerEntries: async (requested) => {
    const isCode = requested.type === 'contractCode';
    const key = xdr.LedgerKey.fromXDR(requested.toXDR());
    let val = isCode
      ? xdr.LedgerEntryData.contractCode(new xdr.ContractCodeEntry({
        ext: xdr.ContractCodeEntryExt.v0(), hash: Buffer.from(wasmHash, 'hex'), code,
      }))
      : xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({
        ext: xdr.ExtensionPoint.v0(), contract: instance, key: xdr.ScVal.scvLedgerKeyContractInstance(),
        durability: xdr.ContractDataDurability.persistent,
        val: xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({
          executable: xdr.ContractExecutable.contractExecutableWasm(Buffer.from(wasmHash, 'hex')), storage: [],
        })),
      }));
    if (mode === 'wrong key') {
      if (isCode) key.contractCode.hash = new xdr.Hash(Buffer.alloc(32));
      else key.contractData.key = xdr.ScVal.scvU32(1);
    }
    if (mode === 'wrong value key' && !isCode) val.contractData.key = xdr.ScVal.scvU32(1);
    if (mode === 'wrong code hash' && isCode) val.contractCode.hash = new xdr.Hash(Buffer.alloc(32));
    if (mode === 'wrong code bytes' && isCode) val.contractCode.code = Buffer.from('wrong');
    if (mode === 'wrong instance hash' && !isCode) val.contractData.val.instance.executable = xdr.ContractExecutable.contractExecutableWasm(Buffer.alloc(32));
    if (mode === 'wrong type') val = xdr.LedgerEntryData.contractCode(new xdr.ContractCodeEntry({
      ext: xdr.ContractCodeEntryExt.v0(), hash: Buffer.alloc(32), code: Buffer.alloc(0),
    }));
    if (mode === 'wrong durability' && !isCode) val.contractData.durability = xdr.ContractDataDurability.temporary;
    if (mode === 'native executable' && !isCode) val.contractData.val.instance.executable = xdr.ContractExecutable.contractExecutableStellarAsset();
    const latestLedger = isCode && mode === 'drift' ? 113 : isCode && mode === 'backwards' ? 99 : 100;
    return { latestLedger, entries: [{
      // Real wire round trip makes the fixture exercise SDK17 field shapes.
      key: xdr.LedgerKey.fromXDR(key.toXDR()), val: xdr.LedgerEntryData.fromXDR(val.toXDR()),
      lastModifiedLedgerSeq: mode === 'future modification' ? 101 : 90,
      liveUntilLedgerSeq: mode === 'expired' ? 99 : 200,
    }] };
  } };
  return { server, wasmHash };
}
test('instance recognition checks exact live keys, retained code bytes and separate observation ledgers', async (t) => {
  const { server, wasmHash } = entryServer();
  const { network } = networkFixture(t, (stub) => { stub.getLedgerEntries = server.getLedgerEntries; });
  assert.deepEqual(await network.requireInstance(contract, wasmHash), { contractId: contract, wasmHash, ledger: 100, instanceLedger: 100, codeLedger: 100, nonAtomic: true });
});
for (const mode of ['wrong key', 'wrong value key', 'wrong code hash', 'wrong code bytes', 'wrong instance hash',
  'wrong type', 'wrong durability', 'native executable', 'future modification', 'expired', 'drift', 'backwards']) {
  test(`recognition refuses inconsistent ledger evidence: ${mode}`, async (t) => {
    const { server, wasmHash } = entryServer(mode);
    const { network } = networkFixture(t, (stub) => { stub.getLedgerEntries = server.getLedgerEntries; });
    await assert.rejects(() => network.requireInstance(contract, wasmHash), /refused/);
  });
}
for (const mismatch of [false, true]) {
  test(`creation independently binds its predicted address before accepting readback: mismatch=${mismatch}`, async (t) => {
    const { network } = networkFixture(t);
    let readbacks = 0;
    network.requireCode = async () => {};
    network.requireInstance = async () => { readbacks++; return { instanceLedger: 100 }; };
    const wasmHash = 'aa'.repeat(32);
    network.submitOperation = async (operation) => {
      const create = operation.body.invokeHostFunctionOp.hostFunction.createContractV2;
      assert.equal(Buffer.from(create.executable.wasmHash.value).toString('hex'), wasmHash);
      assert.equal(Address.fromScAddress(create.contractIdPreimage.fromAddress.address).toString(), network.payerAddress);
      const raw = xdr.HashIdPreimage.envelopeTypeContractId(new xdr.HashIdPreimageContractId({
        networkId: Buffer.from(NETWORK_ID, 'hex'), contractIdPreimage: create.contractIdPreimage,
      })).toXDR();
      const expected = new Address(mismatch ? contract : Address.contract(hash(raw)).toString());
      return { hash: 'bb'.repeat(32), ledger: 100, returnValue: expected.toScVal() };
    };
    const result = network.create(wasmHash, [xdr.ScVal.scvVec([])], 'deploy-account');
    if (mismatch) { await assert.rejects(result, /refused/); assert.equal(readbacks, 0); }
    else { assert.match((await result).contractId, /^C/); assert.equal(readbacks, 1); }
  });
}

/**
 * A creation confirmed at ledger 100, read back through the actual instance and code reads. Each read of
 * the new instance takes the next of `reads` (the last repeats): the node's ledger, and whether it holds
 * the instance yet.
 */
function creationFixture(t, reads) {
  const code = Buffer.from([0,97,115,109,1,0,0,0]);
  const wasmHash = Buffer.from(hash(code)).toString('hex');
  const f = { wasmHash, reads, created: [], instanceReads: 0 };
  let current = 100;
  const { network } = networkFixture(t, (stub) => {
    stub.getLedgerEntries = async (requested) => {
      const key = xdr.LedgerKey.fromXDR(requested.toXDR());
      if (requested.type === 'contractCode') {
        return { latestLedger: current, entries: [{ key, lastModifiedLedgerSeq: 90, liveUntilLedgerSeq: 200,
          val: xdr.LedgerEntryData.contractCode(new xdr.ContractCodeEntry({ ext: xdr.ContractCodeEntryExt.v0(), hash: Buffer.from(wasmHash, 'hex'), code })) }] };
      }
      const read = f.reads[Math.min(f.instanceReads++, f.reads.length - 1)];
      current = read.ledger;
      if (!read.found) return { latestLedger: read.ledger, entries: [] };
      return { latestLedger: read.ledger, entries: [{ key, lastModifiedLedgerSeq: 100, liveUntilLedgerSeq: 200,
        val: xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({ ext: xdr.ExtensionPoint.v0(), contract: key.contractData.contract,
          key: xdr.ScVal.scvLedgerKeyContractInstance(), durability: xdr.ContractDataDurability.persistent,
          val: xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({
            executable: xdr.ContractExecutable.contractExecutableWasm(Buffer.from(wasmHash, 'hex')), storage: [] })) })) }] };
    };
  });
  network.submitOperation = async (operation) => {
    const create = operation.body.invokeHostFunctionOp.hostFunction.createContractV2;
    const id = Address.contract(hash(xdr.HashIdPreimage.envelopeTypeContractId(new xdr.HashIdPreimageContractId({
      networkId: Buffer.from(NETWORK_ID, 'hex'), contractIdPreimage: create.contractIdPreimage })).toXDR())).toString();
    f.created.push(id);
    current = 100;
    return { hash: 'bb'.repeat(32), ledger: 100, returnValue: new Address(id).toScVal() };
  };
  return { network, wasmHash, f };
}

test('a creation whose first read-back finds nothing is read again, from a node at or past its receipt', async (t) => {
  const c = creationFixture(t, [{ ledger: 99, found: false }, { ledger: 100, found: true }]);
  const created = await c.network.create(c.wasmHash, [], 'deploy-policy');
  assert.deepEqual(c.f.created, [created.contractId]);
  assert.equal(c.f.instanceReads, 2);
});

test('a confirmed creation that does not read back is kept: the same creation asked again reads it back and creates nothing', async (t) => {
  const c = creationFixture(t, [{ ledger: 100, found: false }]);
  await assert.rejects(c.network.create(c.wasmHash, [], 'deploy-policy'), (error) => error.confirmedUnread === true);
  assert.equal(c.f.created.length, 1);
  c.f.reads = [{ ledger: 101, found: true }];
  const again = await c.network.create(c.wasmHash, [], 'deploy-policy');
  assert.deepEqual(c.f.created, [again.contractId], 'one contract, created once');
  // Another creation, with other constructor arguments, is a new one.
  await c.network.create(c.wasmHash, [xdr.ScVal.scvU32(1)], 'deploy-policy');
  assert.equal(c.f.created.length, 2);
});

test('sample preparation preserves the recorded AddressV2 arm without downgrading its payload', async (t) => {
  const f = sampleNetworkFixture(t, undefined, 'v2');
  await f.network.fundPayer();
  const result = await f.network.prepareSample({ ...f.sample, ownerReadLedger: 100 });
  const auth = xdr.TransactionEnvelope.fromXDR(result.assembly.envelope_xdr_base64, 'base64').v1.tx.operations[0].body.invokeHostFunctionOp.auth[0];
  assert.equal(auth.credentials.type, 'sorobanCredentialsAddressV2');
  assert.equal(auth.credentials.addressV2.signature.type, 'scvVoid');
  assert.ok(!f.calls.some((call) => call.sent));
});

function nativeSourceServer(mode = 'valid') {
  const code = Buffer.from([0,97,115,109,1,0,0,0, mode === 'wrong code bytes' ? 1 : 0]);
  const wasmHash = Buffer.from(hash(Buffer.from([0,97,115,109,1,0,0,0,0]))).toString('hex');
  const zero = Buffer.alloc(32);
  const header = new xdr.LedgerHeader({ ledgerVersion: mode === 'header protocol' ? 31 : 30, previousLedgerHash: zero,
    scpValue: new xdr.StellarValue({ txSetHash: zero, closeTime: 18446744073709551615n, upgrades: [],
      ext: xdr.StellarValueExt.stellarValueBasic() }), txSetResultHash: zero, bucketListHash: zero,
    ledgerSeq: mode === 'header sequence' ? 999 : 1000, totalCoins: 0n, feePool: 0n, inflationSeq: 0, idPool: 0n,
    baseFee: 100, baseReserve: 5000000, maxTxSetSize: 100, skipList: [zero, zero, zero, zero], ext: xdr.LedgerHeaderExt.v0() });
  const id = mode === 'header hash' ? 'ab'.repeat(32) : Buffer.from(hash(header.toXDR())).toString('hex');
  const server = {
    getNetwork: async () => ({ passphrase: Networks.TESTNET, protocolVersion: mode === 'network protocol' ? 31 : 30 }),
    getLatestLedger: async () => ({ id, sequence: 1000, protocolVersion: 30, headerXdr: xdr.LedgerHeader.fromXDR(header.toXDR()) }),
    getLedgerEntries: async (requested) => {
      const key = xdr.LedgerKey.fromXDR(requested.toXDR());
      if (requested.type === 'contractCode') {
        const val = xdr.LedgerEntryData.contractCode(new xdr.ContractCodeEntry({ ext: xdr.ContractCodeEntryExt.v0(),
          hash: Buffer.from(wasmHash, 'hex'), code }));
        return { latestLedger: mode === 'late code' ? 1013 : 1001, entries: [{ key, val: xdr.LedgerEntryData.fromXDR(val.toXDR()),
          lastModifiedLedgerSeq: 90, liveUntilLedgerSeq: 5000 }] };
      }
      const settings = new xdr.StateArchivalSettings({ maxEntryTtl: 3110400, minTemporaryTtl: mode === 'ttl order' ? 4000000 : 720,
        minPersistentTtl: 120960, persistentRentRateDenominator: 1n, tempRentRateDenominator: 1n, maxEntriesToArchive: 1,
        liveSorobanStateSizeWindowSampleSize: 1, liveSorobanStateSizeWindowSamplePeriod: 1, evictionScanSize: 1, startingEvictionScanLevel: 1 });
      const val = mode === 'wrong config'
        ? xdr.LedgerEntryData.configSetting(xdr.ConfigSettingEntry.configSettingContractMaxSizeBytes(1))
        : xdr.LedgerEntryData.configSetting(xdr.ConfigSettingEntry.configSettingStateArchival(settings));
      return { latestLedger: mode === 'stale config' ? 999 : 1000, entries: [{ key, val: xdr.LedgerEntryData.fromXDR(val.toXDR()),
        lastModifiedLedgerSeq: 900 }] };
    },
  };
  return { server, wasmHash, code };
}
test('native source reads one coherent protocol-30 ledger, archival limits and exact account code', async (t) => {
  const { server, wasmHash, code } = nativeSourceServer();
  const { network } = networkFixture(t, (stub) => Object.assign(stub, server));
  assert.deepEqual(await network.nativeSource(wasmHash), {
    ledger: { protocol_version: 30, sequence: 1000, timestamp: '18446744073709551615', base_reserve: 5000000,
      min_temp_entry_ttl: 720, min_persistent_entry_ttl: 120960, max_entry_ttl: 3110400 },
    accountWasmBase64: code.toString('base64') });
});
for (const mode of ['network protocol', 'header protocol', 'header sequence', 'header hash', 'wrong config', 'stale config',
  'ttl order', 'wrong code bytes', 'late code']) {
  test(`native source refuses ${mode}`, async (t) => {
    const { server, wasmHash } = nativeSourceServer(mode);
    const { network } = networkFixture(t, (stub) => Object.assign(stub, server));
    await assert.rejects(() => network.nativeSource(wasmHash), /refused/);
  });
}

test('the capture envelope is the fee payer\'s unsigned call: nothing is simulated, signed, journaled or sent', async (t) => {
  const { network, calls, root } = networkFixture(t);
  const call = xdr.InvokeContractArgs.fromXDR(invocation(network.payerAddress).body.invokeHostFunctionOp.hostFunction.invokeContract.toXDR());
  const envelope = await network.targetEnvelope(call);
  const tx = TransactionBuilder.fromXDR(envelope, Networks.TESTNET);
  assert.equal(tx.source, network.payerAddress);
  assert.equal(tx.sequence, '8');
  assert.equal(tx.signatures.length, 0);
  const op = xdr.TransactionEnvelope.fromXDR(envelope, 'base64').v1.tx.operations[0].body.invokeHostFunctionOp;
  assert.equal(op.auth.length, 0);
  assert.equal(op.hostFunction.invokeContract.toXDR('base64'), call.toXDR('base64'));
  assert.deepEqual(calls, []);
  assert.deepEqual(readdirSync(root), ['0000.session.json'], 'only the session record: nothing was journaled');
  const other = networkFixture(t, (server) => { server.getNetwork = async () => ({ passphrase: Networks.PUBLIC, protocolVersion: 30 }); });
  await assert.rejects(() => other.network.targetEnvelope(call), /refused/);
});

test('policy upload reads the stored Wasm hash from the receipt as the RPC decodes it', async (t) => {
  const { network } = networkFixture(t);
  const wasm = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]);
  const wasmHash = Buffer.from(hash(wasm)).toString('hex');
  let stored = wasmHash;
  // A receipt's return value arrives decoded from XDR, where Bytes is a wrapper, not a Buffer.
  network.submitOperation = async () => ({ hash: 'a'.repeat(64), ledger: 101, trust: 'rpc_reported',
    returnValue: xdr.ScVal.fromXDR(xdr.ScVal.scvBytes(Buffer.from(stored, 'hex')).toXDR()) });
  network.requireCode = async (requested) => { assert.equal(requested, wasmHash); return { hash: requested, ledger: 101 }; };
  assert.equal((await network.upload(wasm, wasmHash)).ledger, 101);
  stored = 'b'.repeat(64);
  await assert.rejects(() => network.upload(wasm, wasmHash), /refused/);
});

test('a node behind this session\'s own upload cannot report that code absent', async (t) => {
  const wasm = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]);
  const wasmHash = Buffer.from(hash(wasm)).toString('hex');
  const stored = xdr.LedgerEntryData.contractCode(new xdr.ContractCodeEntry({ ext: xdr.ContractCodeEntryExt.v0(),
    hash: Buffer.from(wasmHash, 'hex'), code: wasm }));
  let node = 100;
  const { network } = networkFixture(t, (stub) => {
    // A node that has not reached the upload's ledger holds no entry for its code yet.
    stub.getLedgerEntries = async (requested) => ({ latestLedger: node, entries: node < 100 ? [] : [{
      key: xdr.LedgerKey.fromXDR(requested.toXDR()), val: stored, lastModifiedLedgerSeq: 100, liveUntilLedgerSeq: 200 }] });
  });
  let uploads = 0;
  network.submitOperation = async () => { uploads++; return { hash: 'a'.repeat(64), ledger: 100, trust: 'rpc_reported',
    returnValue: xdr.ScVal.fromXDR(xdr.ScVal.scvBytes(Buffer.from(wasmHash, 'hex')).toXDR()) }; };
  await network.upload(wasm, wasmHash);
  node = 99;
  await assert.rejects(() => network.codePresent(wasmHash), /refused/);
  node = 100;
  assert.deepEqual(await network.codePresent(wasmHash), { present: true, ledger: 100 });
  assert.equal(uploads, 1);
});

/**
 * An upload confirmed at ledger 100, read back through the actual code read. Each read takes the next of
 * `reads` (the last repeats): the node's ledger, and whether it holds the code yet.
 */
function uploadFixture(t, reads) {
  const wasm = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]);
  const wasmHash = Buffer.from(hash(wasm)).toString('hex');
  const f = { wasm, wasmHash, reads, uploads: 0, codeReads: 0 };
  const stored = xdr.LedgerEntryData.contractCode(new xdr.ContractCodeEntry({ ext: xdr.ContractCodeEntryExt.v0(),
    hash: Buffer.from(wasmHash, 'hex'), code: wasm }));
  const { network } = networkFixture(t, (stub) => {
    stub.getLedgerEntries = async (requested) => {
      const read = f.reads[Math.min(f.codeReads++, f.reads.length - 1)];
      return { latestLedger: read.ledger, entries: read.found ? [{ key: xdr.LedgerKey.fromXDR(requested.toXDR()), val: stored,
        lastModifiedLedgerSeq: 100, liveUntilLedgerSeq: 200 }] : [] };
    };
  });
  network.submitOperation = async () => { f.uploads++; return { hash: 'a'.repeat(64), ledger: 100, trust: 'rpc_reported',
    returnValue: xdr.ScVal.fromXDR(xdr.ScVal.scvBytes(Buffer.from(wasmHash, 'hex')).toXDR()) }; };
  return { network, f };
}

test('an upload whose first read-back finds nothing is read again, from a node at or past its receipt', async (t) => {
  const { network, f } = uploadFixture(t, [{ ledger: 99, found: false }, { ledger: 100, found: true }]);
  await network.upload(f.wasm, f.wasmHash);
  assert.equal(f.uploads, 1);
  assert.equal(f.codeReads, 2);
});

test('a confirmed upload that does not read back is refused as unread, and its code is not uploaded again', async (t) => {
  const { network, f } = uploadFixture(t, [{ ledger: 99, found: false }]);
  await assert.rejects(network.upload(f.wasm, f.wasmHash), (error) => error.confirmedUnread === true);
  assert.equal(f.codeReads, 5, 'asked a few times');
  // The deployment's next try asks whether the code is stored: a node behind the upload cannot say no.
  await assert.rejects(network.codePresent(f.wasmHash), /refused/);
  f.reads = [{ ledger: 100, found: true }];
  assert.deepEqual(await network.codePresent(f.wasmHash), { present: true, ledger: 100 });
  assert.equal(f.uploads, 1);
});

// The CLI's unsigned installation has ledger bounds and no time bounds. The SDK's builder refuses to
// build such a transaction, so its enforce-mode assembly must not go through the builder.
function cliShaped(payer, sequence = '7') {
  const call = new xdr.InvokeContractArgs({ contractAddress: new Address(contract).toScAddress(), functionName: 'add_context_rule', args: [] });
  const entry = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddressV2(new xdr.SorobanAddressCredentials({
      address: new Address(contract).toScAddress(), nonce: 9n, signatureExpirationLedger: 219, signature: xdr.ScVal.scvU32(1) })),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(call), subInvocations: [] }) });
  const envelope = new TransactionBuilder(new Account(payer, sequence), { fee: '100', networkPassphrase: Networks.TESTNET })
    .addOperation(Operation.invokeHostFunction({ func: xdr.HostFunction.hostFunctionTypeInvokeContract(call), auth: [entry] }))
    .setLedgerbounds(100, 220).setTimeout(0).setSorobanData(new SorobanDataBuilder().setResourceFee(300).build()).build().toEnvelope();
  envelope.v1.tx.cond.v2.timeBounds = null;
  return envelope;
}
const enforced = (resourceFee) => ({ latestLedger: 101, minResourceFee: String(resourceFee),
  transactionData: new SorobanDataBuilder().setResourceFee(resourceFee).build().toXDR('base64'),
  results: [{ auth: [], xdr: xdr.ScVal.scvVoid().toXDR('base64') }] });

test('enforcing assembly of an envelope without time bounds changes only its resources and fee', () => {
  const payer = Keypair.random().publicKey();
  const envelope = cliShaped(payer);
  const original = TransactionBuilder.fromXDR(envelope.toXDR('base64'), Networks.TESTNET);
  assert.throws(() => rpc.assembleTransaction(original, enforced(4000)).build(), /TimeBounds/, 'the SDK builder alone cannot');
  const assembled = assembleTransaction(original, enforced(4000)).build();
  checkPreparedEnvelope(assembled, envelope.toXDR(), Networks.TESTNET, TESTNET_FEES);
  const tx = assembled.toEnvelope().v1.tx;
  assert.equal(tx.fee, 100 + 4000, 'the inclusion bid plus the enforced resource fee');
  assert.equal(tx.ext.sorobanData.resourceFee, 4000n);
  assert.equal(tx.cond.v2.timeBounds, null);
  assert.equal(tx.operations[0].body.invokeHostFunctionOp.auth[0].toXDR('base64'),
    envelope.v1.tx.operations[0].body.invokeHostFunctionOp.auth[0].toXDR('base64'), 'the signed entry is untouched');
});

test('the fee payer submits an envelope without time bounds after enforce-mode assembly', async (t) => {
  const { network, server, calls } = networkFixture(t, () => {}, { assemble: undefined });
  // The SDK server returns the parsed simulation.
  server.simulateTransaction = async (tx, _resources, mode) => { calls.push({ mode, tx }); return rpc.parseRawSimulation(enforced(4000)); };
  await network.fundPayer();
  const envelope = cliShaped(network.payerAddress, '7');
  const result = await network.submitEnvelope(envelope.toXDR('base64'), 'install-policy');
  assert.match(result.hash, /^[0-9a-f]{64}$/);
  const sent = calls.find((call) => call.sent).sent.toEnvelope();
  assert.equal(sent.v1.tx.cond.v2.timeBounds, null);
  assert.equal(sent.v1.signatures.length, 1);
  assert.equal(result.feeChargedStroops, '2000');
});

// Testnet's resource fee for a ~21 KB policy Wasm upload passed 10 XLM (101,422,794 stroops on
// 22 October 2026). Only the code upload may name up to 15 XLM; every other transaction keeps 1 XLM.
function upload(fee, resourceFee = fee - 1000) {
  const payer = Keypair.random();
  const original = new TransactionBuilder(new Account(payer.publicKey(), '7'), { fee: '1000', networkPassphrase: Networks.TESTNET })
    .addOperation(Operation.uploadContractWasm({ wasm: Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]) })).setTimeout(60).build();
  const envelope = xdr.TransactionEnvelope.fromXDR(original.toEnvelope().toXDR());
  envelope.v1.tx.fee = fee;
  envelope.v1.tx.ext = xdr.TransactionExt.sorobanData(new SorobanDataBuilder().setResourceFee(resourceFee).build());
  return { original, assembled: TransactionBuilder.fromXDR(envelope.toXDR('base64'), Networks.TESTNET) };
}
test('a policy Wasm upload may cost up to 15 testnet XLM; nothing else above 1', () => {
  assert.equal(MAX_UPLOAD_FEE_STROOPS, 150_000_000);
  assert.equal(MAX_FEE_STROOPS, 10_000_000);
  for (const fee of [101_422_794 + 1000, 150_000_000]) {
    const { original, assembled } = upload(fee);
    assert.doesNotThrow(() => checkPreparedEnvelope(assembled, original.toEnvelope().toXDR(), Networks.TESTNET, TESTNET_FEES), String(fee));
  }
  const over = upload(150_000_001);
  assert.throws(() => checkPreparedEnvelope(over.assembled, over.original.toEnvelope().toXDR(), Networks.TESTNET, TESTNET_FEES), /refused/);
  const original = transaction();
  const envelope = xdr.TransactionEnvelope.fromXDR(original.toEnvelope().toXDR());
  envelope.v1.tx.fee = 101_422_794;
  envelope.v1.tx.ext = xdr.TransactionExt.sorobanData(new SorobanDataBuilder().setResourceFee(101_421_794).build());
  assert.throws(() => checkPreparedEnvelope(TransactionBuilder.fromXDR(envelope.toXDR('base64'), Networks.TESTNET),
    original.toEnvelope().toXDR(), Networks.TESTNET, TESTNET_FEES), /refused/, 'a contract call above 1 XLM stays refused');
});

test('target identity reports the canonical native SAC builtin without inventing a Wasm hash', async () => {
  const { captureFixture } = await import('./captured-execution-fixture.mjs');
  const capture = captureFixture({ account: contract });
  const stored = capture.entries.map((item) => ({ ...item, key: xdr.LedgerKey.fromXDR(item.key_xdr, 'base64') }))
    .find((item) => item.key.type === 'contractData' && item.key.contractData.key.type === 'scvLedgerKeyContractInstance');
  const server = { getNetwork: async () => ({ passphrase: Networks.TESTNET, protocolVersion: 30 }),
    getLedgerEntries: async (key) => ({ latestLedger: capture.observed_ledger, entries: [{ key,
      val: xdr.LedgerEntryData.fromXDR(stored.data_xdr, 'base64'), lastModifiedLedgerSeq: stored.last_modified_ledger,
      liveUntilLedgerSeq: stored.live_until_ledger }] }) };
  const network = new WalletNetwork({ network: WALLET_NETWORKS.testnet, server, journalRoot: mkdtempSync(join(tmpdir(), 'wallet-network-')) });
  assert.deepEqual(await network.targetIdentity(contract), { address: contract, executable: 'stellar_asset',
    protocolVersion: 30, ledger: capture.observed_ledger });
  await assert.rejects(network.targetIdentity(Keypair.random().publicKey()), /refused/);
  const original = server.getLedgerEntries;
  for (const mode of ['foreign contract', 'foreign key', 'temporary durability']) {
    server.getLedgerEntries = async (key) => {
      const response = await original(key);
      const data = response.entries[0].val.contractData;
      if (mode === 'foreign contract') data.contract = new Address(new Asset('USD', Keypair.random().publicKey()).contractId(Networks.TESTNET)).toScAddress();
      if (mode === 'foreign key') data.key = xdr.ScVal.scvSymbol('foreign');
      if (mode === 'temporary durability') data.durability = xdr.ContractDataDurability.temporary;
      return response;
    };
    await assert.rejects(network.targetIdentity(contract), /refused/, mode);
  }
  server.getLedgerEntries = original;
  server.getNetwork = async () => ({ passphrase: Networks.PUBLIC, protocolVersion: 30 });
  await assert.rejects(network.targetIdentity(contract), /refused/);
});
