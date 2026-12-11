import { createHash, randomBytes } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, readSync } from 'node:fs';
import { basename, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { Account, Address, Keypair, Operation, StrKey, TransactionBuilder, hash, rpc, scValToNative, xdr } from '@stellar/stellar-sdk';
import { PROTOCOL_VERSION } from '../shared/networks.mjs';
import { writeDurableEntry } from './durability.mjs';
import { FeePayer } from './fee-payer.mjs';
import { reviewSample, sampleCall, validateSampleAssembly } from '../shared/sample.mjs';
import { removalCall } from '../shared/revoke.mjs';
import { ruleReadbackResult } from './install.mjs';
import { targetEnvelopeXdr } from './captured-execution.mjs';
import { directAddressCredentials } from '../shared/auth-credentials.mjs';

export const MAX_FEE_STROOPS = 10_000_000;
/**
 * Testnet's code upload cap: testnet's resource fee for a ~21 KB policy Wasm passed 10 XLM in
 * October 2026. Every other transaction keeps MAX_FEE_STROOPS. An operator-funded session's is the
 * operator's setting.
 */
export const MAX_UPLOAD_FEE_STROOPS = 150_000_000;
/** Reads of what a confirmed upload or creation left, two seconds apart, before the step is refused. */
const READBACK_ATTEMPTS = 5;
/**
 * Refusals the page can explain: the endpoint serves another network, or another protocol than 30;
 * a transaction above the per-transaction fee cap or the session spend cap; an operator's fee payer,
 * or a mainnet delegate account, the owner has not funded yet; pinned code missing on the network.
 */
export const NETWORK_REASONS = Object.freeze(['network_mismatch', 'protocol_unsupported', 'fee_cap', 'spend_cap', 'payer_unfunded',
  'delegate_unfunded', 'pinned_code_missing', 'no_diagnostic_events']);
const refuse = (cause) => {
  throw Object.assign(new Error('wallet network operation refused; inspect the local journal before retrying'),
    NETWORK_REASONS.includes(cause?.reason) ? { reason: cause.reason, ...(cause.protocolVersion !== undefined ? { protocolVersion: cause.protocolVersion } : {}) } : {});
};
function readJournalEntry(path) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > 1024 * 1024) throw new Error('invalid journal entry');
    const buffer = Buffer.alloc(stat.size);
    if (readSync(fd, buffer, 0, buffer.length, 0) !== buffer.length) throw new Error('incomplete journal entry');
    return buffer.toString('utf8');
  } finally {
    closeSync(fd);
  }
}

/** Latest still-possible authorization from a prior backend using this network's work root. */
export function earlierAuthorizationExpiry(workRoot, currentSession, network, account) {
  if (!StrKey.isValidContract(account)) refuse();
  let expires = 0;
  try {
    for (const session of readdirSync(workRoot).filter((name) => name.startsWith('wallet-session-'))) {
      if (session === basename(currentSession)) continue;
      const directory = join(workRoot, session);
      if (!lstatSync(directory).isDirectory()) refuse();
      const journal = join(directory, 'journal');
      try {
        if (!lstatSync(journal).isDirectory()) refuse();
      } catch (error) {
        // A failed startup can leave a session directory before creating the journal.
        if (error?.code === 'ENOENT') continue;
        throw error;
      }
      const records = readdirSync(journal).filter((name) => /^[0-9]{4,}\.(?:live-check|install-release)\.json$/.test(name));
      if (!records.length) continue;
      try {
        const binding = JSON.parse(readJournalEntry(join(journal, '0000.session.json')));
        if (binding.networkId !== network.networkId) refuse();
      } catch (error) {
        // Sessions predating the network marker belonged to testnet. Mainnet startup rejects
        // unbound work roots and mainnet journals always include the session binding.
        if (network.name !== 'testnet' || error?.code !== 'ENOENT') throw error;
      }
      for (const name of records) {
        const record = JSON.parse(readJournalEntry(join(journal, name)));
        const affected = record.snapshot?.account;
        if (!StrKey.isValidContract(affected)) refuse();
        const expiry = ledger(record.signatureExpirationLedger);
        if (affected === account) expires = Math.max(expires, expiry);
      }
    }
  } catch {
    throw Object.assign(new Error('wallet replay journal could not be verified'), { reason: 'replay_journal_unavailable' });
  }
  return expires;
}

/**
 * The fees every earlier session in this work root may have been charged: the full fee of each
 * transaction it journaled as intended before sending, whatever happened next. An operator-funded
 * session starts its spend cap from this, so restarting the backend gives back no budget. The work root is
 * bound to one network; an entry for another, or one that does not decode, refuses startup, except
 * a session's last entry that is not JSON at all: a crash while writing it, after which whether the
 * transaction left is unknown. That one counts as the most one transaction may cost under `caps`
 * (the larger of `maxFeeStroops` and `maxUploadFeeStroops`), never as nothing.
 */
export function journaledSpend(workRoot, network, caps = null) {
  const refused = () => { throw Object.assign(new Error('wallet journal refused'), { startup: 'An earlier session journal in this '
    + 'work root could not be read for its fees; inspect it, or give this session a work root of its own.' }); };
  let total = 0n;
  for (const session of readdirSync(workRoot).filter((name) => name.startsWith('wallet-session-')).sort()) {
    const journal = join(workRoot, session, 'journal');
    let names;
    try {
      if (!lstatSync(join(workRoot, session)).isDirectory()) refused();
      const stat = lstatSync(journal);
      if (!stat.isDirectory()) refused();
      names = readdirSync(journal);
    } catch (error) { if (error?.code === 'ENOENT') continue; refused(); }
    // Serials are padded to four digits and grow past them; the last is the highest of any phase.
    const serial = (entry) => /^([0-9]{4,})\.[a-z-]+\.json$/.exec(entry)?.[1];
    const last = names.map(serial).filter(Boolean).map(BigInt).reduce((a, b) => (b > a ? b : a), -1n);
    for (const name of names.filter((entry) => /^[0-9]{4,}\.intended\.json$/.test(entry))) {
      try {
        const text = readJournalEntry(join(journal, name));
        let entry;
        try { entry = JSON.parse(text); } catch (error) {
          const truncated = error instanceof SyntaxError && BigInt(serial(name)) === last
            && names.filter((other) => serial(other) === serial(name)).length === 1;
          if (!truncated || !caps || !Number.isSafeInteger(caps.maxFeeStroops) || !Number.isSafeInteger(caps.maxUploadFeeStroops)) refused();
          total += BigInt(Math.max(caps.maxFeeStroops, caps.maxUploadFeeStroops));
          continue;
        }
        if (entry?.networkId !== network.networkId || typeof entry.envelopeXdr !== 'string') refused();
        const envelope = xdr.TransactionEnvelope.fromXDR(entry.envelopeXdr, 'base64');
        if (envelope.type !== 'envelopeTypeTx' || !Number.isSafeInteger(envelope.v1.tx.fee)) refused();
        total += BigInt(envelope.v1.tx.fee);
      } catch { refused(); }
    }
  }
  return total.toString();
}

/** Testnet's fee ceilings, unchanged: no session cap, since Friendbot pays for everything there. */
export const TESTNET_FEES = Object.freeze({ maxFeeStroops: MAX_FEE_STROOPS, maxUploadFeeStroops: MAX_UPLOAD_FEE_STROOPS, sessionSpendCapStroops: null });
/** The inclusion fee the wallet bids on every transaction it builds; the resource fee comes on top. */
export const INCLUSION_FEE_STROOPS = 1_000_000;
const isUpload = (operations) => operations.length === 1
  && operations[0].body.invokeHostFunctionOp?.hostFunction.type === 'hostFunctionTypeUploadContractWasm';
const bytes = (value) => Buffer.from(value.toXDR());
const same = (a, b) => a?.toXDR && b?.toXDR && bytes(a).equals(bytes(b));
const digest = (value) => createHash('sha256').update(value).digest('hex');
const ledger = (value) => {
  if (!Number.isSafeInteger(value) || value < 1 || value > 0xffffffff) refuse();
  return value;
};

async function boundedText(response, maximum) {
  if (!response.ok || Number(response.headers.get('content-length') ?? 0) > maximum || !response.body) refuse();
  const reader = response.body.getReader();
  const parts = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maximum) refuse();
      parts.push(Buffer.from(value));
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(parts));
  } finally { await reader.cancel().catch(() => {}); }
}

/** SDK parsing with an operator-fixed URL, no redirects, bounded bytes and a real fetch deadline. */
export function boundedRpcServer(rpcUrl, fetchImpl = fetch) {
  const url = new URL(rpcUrl);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.search) refuse();
  const server = new rpc.Server(url.href);
  server.httpClient = { post: async (requestedUrl, body) => {
    if (requestedUrl !== url.href) refuse();
    const text = JSON.stringify(body);
    if (Buffer.byteLength(text) > 4 * 1024 * 1024) refuse();
    const response = await fetchImpl(url.href, { method: 'POST', body: text,
      headers: { 'content-type': 'application/json' }, credentials: 'omit', redirect: 'error',
      signal: AbortSignal.timeout(15_000) });
    const data = JSON.parse(await boundedText(response, 16 * 1024 * 1024));
    if (data?.jsonrpc !== '2.0' || data.id !== body.id || (!Object.hasOwn(data, 'result') && !Object.hasOwn(data, 'error'))) refuse();
    return { data };
  } };
  return server;
}

function sourceAuthorization(operation, payer) {
  if (operation.sourceAccount !== null || operation.body.type !== 'invokeHostFunction') refuse();
  const invoke = operation.body.invokeHostFunctionOp;
  if (invoke.auth.length) return operation;
  const func = invoke.hostFunction;
  const creation = func.createContract ?? func.createContractV2;
  if (creation && (creation.contractIdPreimage.type !== 'contractIdPreimageFromAddress'
    || Address.fromScAddress(creation.contractIdPreimage.fromAddress.address).toString() !== payer)) refuse();
  let root;
  if (func.type === 'hostFunctionTypeInvokeContract') root = xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(func.invokeContract);
  else if (func.type === 'hostFunctionTypeCreateContract') root = xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeCreateContractHostFn(func.createContract);
  else if (func.type === 'hostFunctionTypeCreateContractV2') root = xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeCreateContractV2HostFn(func.createContractV2);
  else if (func.type === 'hostFunctionTypeUploadContractWasm') return operation;
  else refuse();
  return Operation.invokeHostFunction({ func, auth: [new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({ function: root, subInvocations: [] }),
  })] });
}

/**
 * Exact transaction comparison, on the session's `passphrase`, after allowing only fee/resource fields
 * to be populated, at most up to the session's per-transaction cap (`fees`, testnet's by default).
 */
export function checkPreparedEnvelope(assembled, expectedBytes, passphrase, fees) {
  try {
    const expected = xdr.TransactionEnvelope.fromXDR(expectedBytes);
    const actual = assembled.toEnvelope();
    const maximum = isUpload(expected.v1.tx.operations) ? fees?.maxUploadFeeStroops : fees?.maxFeeStroops;
    if (!Number.isSafeInteger(maximum)) refuse();
    if (typeof passphrase !== 'string' || assembled.networkPassphrase !== passphrase || actual.type !== 'envelopeTypeTx' || actual.v1.signatures.length) refuse();
    const tx = actual.v1.tx;
    if (!Number.isSafeInteger(tx.fee) || tx.fee < 100 || tx.fee > maximum || tx.ext.type !== 'sorobanData') refuse();
    const data = tx.ext.sorobanData;
    if (data.resourceFee < 0n || data.resourceFee > BigInt(tx.fee)) refuse();
    const footprint = data.resources.footprint;
    const keys = [...footprint.readOnly, ...footprint.readWrite];
    if (keys.length > 200 || new Set(keys.map((key) => key.toXDR('base64'))).size !== keys.length) refuse();
    if (keys.some((key) => !['contractData', 'contractCode', 'account', 'trustline'].includes(key.type))) refuse();
    const restored = data.ext.type === 'resourceExt' ? data.ext.resourceExt.archivedSorobanEntries : [];
    if (!['v0', 'resourceExt'].includes(data.ext.type) || new Set(restored).size !== restored.length) refuse();
    for (const index of restored) {
      const key = footprint.readWrite[index];
      if (!key || !Number.isSafeInteger(index) || index < 0 || !(key.type === 'contractCode'
        || key.type === 'contractData' && key.contractData.durability.name === 'persistent')) refuse();
    }
    const normalized = xdr.TransactionEnvelope.fromXDR(actual.toXDR());
    normalized.v1.tx.fee = expected.v1.tx.fee;
    normalized.v1.tx.ext = expected.v1.tx.ext;
    if (!bytes(normalized).equals(Buffer.from(expectedBytes))) refuse();
  } catch (error) { refuse(error); }
}

/**
 * `rpc.assembleTransaction`, also for an envelope without time bounds, such as the CLI's unsigned
 * installation (ledger bounds only): the SDK's builder refuses to build one. For that envelope the
 * enforced simulation's resources and fee are set on its own XDR, so every other byte, the signed
 * authorization included, stays as it was; `checkPreparedEnvelope` then compares them.
 */
export function assembleTransaction(raw, simulation) {
  if (raw.timeBounds) return rpc.assembleTransaction(raw, simulation);
  const success = rpc.parseRawSimulation(simulation);
  if (!rpc.Api.isSimulationSuccess(success) || !success.transactionData) refuse();
  const envelope = xdr.TransactionEnvelope.fromXDR(raw.toEnvelope().toXDR());
  if (envelope.type !== 'envelopeTypeTx') refuse();
  const tx = envelope.v1.tx;
  if (tx.operations.length !== 1 || tx.operations[0].body.type !== 'invokeHostFunction'
    || !tx.operations[0].body.invokeHostFunctionOp.auth.length) refuse();
  const previous = tx.ext.type === 'sorobanData' ? tx.ext.sorobanData.resourceFee : 0n;
  const classic = BigInt(tx.fee) - previous > 0n ? BigInt(tx.fee) - previous : BigInt(tx.fee);
  const data = success.transactionData.build();
  const fee = classic + data.resourceFee;
  if (fee > 0xffffffffn) refuse();
  tx.fee = Number(fee);
  tx.ext = xdr.TransactionExt.sorobanData(data);
  const assembled = TransactionBuilder.fromXDR(envelope.toXDR('base64'), raw.networkPassphrase);
  return { build: () => assembled };
}

/**
 * Whether `op` is exactly a removal from `account`: one `remove_context_rule(u32)` call on that
 * account, with one authorization entry, the account's own address credentials, for exactly that call
 * and nothing under it. Only such a transaction gets the removal stage's exemptions.
 */
function isRemoval(op, account) {
  try {
    if (!StrKey.isValidContract(account) || op.hostFunction.type !== 'hostFunctionTypeInvokeContract' || op.auth.length !== 1) return false;
    const call = op.hostFunction.invokeContract;
    const [entry] = op.auth;
    return Address.fromScAddress(call.contractAddress).toString() === account && call.functionName.toString() === 'remove_context_rule'
      && call.args.length === 1 && call.args[0].type === 'scvU32'
      && Address.fromScAddress(directAddressCredentials(entry.credentials).address).toString() === account
      && entry.rootInvocation.function.type === 'sorobanAuthorizedFunctionTypeContractFn'
      && same(entry.rootInvocation.function.contractFn, call) && entry.rootInvocation.subInvocations.length === 0;
  } catch { return false; }
}

function confirmed(receipt, sent) {
  if (receipt.status !== 'SUCCESS' || !same(receipt.envelopeXdr, sent.toEnvelope())
    || receipt.resultXdr?.result.type !== 'txSuccess' || receipt.feeBump === true) refuse();
  const result = receipt.resultXdr.result.results;
  if (result.length !== 1 || result[0].type !== 'opInner' || result[0].tr?.type !== 'invokeHostFunction'
    || result[0].tr.invokeHostFunctionResult.type !== 'invokeHostFunctionSuccess') refuse();
  const meta = receipt.resultMetaXdr;
  let returned, events;
  if (meta?.type === 'v3' && meta.v3.operations.length === 1) {
    returned = meta.v3.sorobanMeta?.returnValue;
    events = meta.v3.sorobanMeta?.events;
  } else if (meta?.type === 'v4' && meta.v4.operations.length === 1) {
    returned = meta.v4.sorobanMeta?.returnValue;
    events = meta.v4.operations[0].events;
  } else refuse();
  if (!returned || !events) refuse();
  const preimage = new xdr.InvokeHostFunctionSuccessPreImage({ returnValue: returned, events });
  if (digest(bytes(preimage)) !== Buffer.from(result[0].tr.invokeHostFunctionResult.success.value).toString('hex')) refuse();
  const observed = ledger(receipt.ledger);
  if (ledger(receipt.latestLedger) < observed || receipt.resultXdr.feeCharged < 0n
    || receipt.resultXdr.feeCharged > BigInt(sent.fee)) refuse();
  return { returned, events, observed, feeCharged: receipt.resultXdr.feeCharged.toString() };
}

/**
 * Trusted backend only. No HTTP route exposes operations, envelopes or this fee payer. `network` is
 * the session's network profile (shared/networks.mjs), chosen once at startup: each step checks
 * first that the endpoint serves it (`assertNetwork`, directly or through `latestLedger` and
 * `ledgerClock`) before the reads it depends on, every transaction is built and checked on its
 * passphrase, and the journal records it first.
 */
export class WalletNetwork {
  #server; #payer; #fees; #spent = 0n; #fetch; #journal; #assemble; #pause; #rpcUrl; #network;
  #funded = false; #removalPayer = false; #ambiguous = false; #serial = 0; #installed = 0; #delegatesFunded = new Set();
  // Creations confirmed and paid for whose instance has not read back yet, by stage, code and constructor arguments.
  #unread = new Map();
  // The ledger that included this session's upload of each code hash.
  #uploaded = new Map();
  /**
   * `feePayer` and `fees` are the session's funding model: a disposable key and testnet's ceilings
   * (testnet only), or the operator's own key and its configured caps, a session cap included
   * (operator-funded: always on mainnet, on testnet when the operator configures it).
   */
  constructor({ rpcUrl, journalRoot, network, server, fetchImpl = fetch, assemble = assembleTransaction, pause = sleep,
    feePayer = network?.friendbot ? FeePayer.disposable() : null, fees = network?.friendbot ? TESTNET_FEES : null, spentStroops = '0' }) {
    if (!network || typeof network.passphrase !== 'string' || typeof network.networkId !== 'string' || !Object.isFrozen(network)) refuse();
    // Without Friendbot, only the operator's own funded key pays; the operator's key pays only within a session cap.
    if (!(feePayer instanceof FeePayer) || (!network.friendbot && !feePayer.operator)
      || (feePayer.operator && !Number.isSafeInteger(fees?.sessionSpendCapStroops))
      || ![fees?.maxFeeStroops, fees?.maxUploadFeeStroops].every((n) => Number.isSafeInteger(n) && n >= 100)) refuse();
    this.#payer = feePayer;
    this.#fees = Object.freeze({ ...fees });
    // What earlier sessions in this work root sent (`journaledSpend`): the cap continues from it.
    if (typeof spentStroops !== 'string' || !/^(0|[1-9][0-9]{0,30})$/.test(spentStroops)) refuse();
    this.#spent = BigInt(spentStroops);
    this.#network = network;
    this.#server = server ?? boundedRpcServer(rpcUrl, fetchImpl);
    this.#rpcUrl = rpcUrl;
    this.#fetch = fetchImpl; this.#journal = journalRoot; this.#assemble = assemble; this.#pause = pause;
    // A read-only user (the harness's native source read) keeps no journal; it then cannot submit
    // either, since every submission journals its intended hash before it is sent.
    if (journalRoot !== undefined) this.#save(0, 'session', { network: network.name, networkId: network.networkId, protocolVersion: PROTOCOL_VERSION });
  }
  /** The session's network profile. */
  get profile() { return this.#network; }
  get payerAddress() { return this.#payer.address; }
  /**
   * Whether the session is operator-funded: its fee payer is the operator's own key, which the wallet
   * never funds and which moves no XLM. Always on mainnet; on testnet when the operator configures it.
   */
  get operatorFunded() { return this.#payer.operator; }
  /** The session's fee caps, shown to the owner before anything is signed. */
  get fees() { return this.#fees; }
  /** The most this session's sent transactions can have been charged: each one's full fee, whatever a receipt reports. */
  get spentStroops() { return this.#spent.toString(); }
  /** Whether a submission could start now: the payer is funded and no earlier result is uncertain. */
  get canSubmit() { return this.#funded && !this.#ambiguous; }
  /** Whether a removal could be submitted now: the payer can pay one (`fundRemoval`) and no earlier result is uncertain. */
  get canSubmitRemoval() { return (this.#funded || this.#removalPayer) && !this.#ambiguous; }
  /**
   * The endpoint must serve the session's network, at protocol 30: another network refuses as
   * `network_mismatch`, another protocol as `protocol_unsupported`, carrying the protocol it reported.
   */
  async assertNetwork() {
    const reported = await this.#server.getNetwork();
    if (reported?.passphrase !== this.#network.passphrase) refuse({ reason: 'network_mismatch' });
    if (reported.protocolVersion !== PROTOCOL_VERSION) {
      refuse({ reason: 'protocol_unsupported', protocolVersion: Number.isSafeInteger(reported.protocolVersion) ? reported.protocolVersion : null });
    }
    return reported;
  }
  async latestLedger() { await this.assertNetwork(); return ledger((await this.#server.getLatestLedger()).sequence); }
  /**
   * The latest ledger and its close time (seconds), from the header the RPC returns with it: the
   * header must describe that ledger and hash to its reported ID.
   */
  async ledgerClock() {
    try {
      await this.assertNetwork();
      const latest = await this.#server.getLatestLedger();
      const sequence = ledger(latest.sequence);
      const header = latest.headerXdr;
      if (header?.ledgerSeq !== sequence || digest(bytes(header)) !== latest.id || typeof header.scpValue?.closeTime !== 'bigint') refuse();
      return { sequence, closeTime: Number(header.scpValue.closeTime) };
    } catch (error) { refuse(error); }
  }
  async sourceCapture() {
    const key = xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: this.#payer.xdrPublicKey() }));
    const response = await this.#server.getLedgerEntries(key);
    const observed = ledger(response.latestLedger);
    if (response.entries?.length !== 1) refuse();
    const entry = response.entries[0];
    if (!same(entry.key, key) || entry.val.type !== 'account'
      || !same(entry.val.account.accountId, this.#payer.xdrPublicKey())
      || ledger(entry.lastModifiedLedgerSeq) > observed || entry.val.account.seqNum < 0n
      || entry.val.account.seqNum >= 9223372036854775807n) refuse();
    return { sourceSequence: entry.val.account.seqNum.toString(), ledger: observed };
  }
  async prepareSample({ wallet, descriptor, ownerRuleXdr, ownerReadLedger }) {
    try {
      if (!this.#funded || this.#ambiguous || descriptor.recipient !== this.payerAddress) refuse();
      await this.assertNetwork();
      const approval = reviewSample({ wallet, descriptor, ownerRuleXdr, networkId: this.#network.networkId });
      const captured = await this.sourceCapture();
      if (captured.ledger < ledger(ownerReadLedger) || captured.ledger - ownerReadLedger > 12) refuse();
      const maximum = ledger(captured.ledger + 120);
      const call = sampleCall({ wallet, recipient: this.payerAddress, networkId: this.#network.networkId });
      const tx = new TransactionBuilder(new Account(this.payerAddress, captured.sourceSequence),
        { fee: '1000000', networkPassphrase: this.#network.passphrase })
        .addOperation(Operation.invokeHostFunction({ func: xdr.HostFunction.hostFunctionTypeInvokeContract(call), auth: [] }))
        .setLedgerbounds(captured.ledger, maximum).setTimeout(0).build();
      const simulation = await this.#server.simulateTransaction(tx, undefined, 'record');
      if (rpc.Api.isSimulationError(simulation) || simulation.restorePreamble || !simulation.result
        || simulation.result.retval?.type !== 'scvVoid' || simulation.result.auth?.length !== 1
        || ledger(simulation.latestLedger) < captured.ledger) refuse();
      const entry = xdr.SorobanAuthorizationEntry.fromXDR(simulation.result.auth[0].toXDR());
      const credentials = directAddressCredentials(entry.credentials);
      if (Address.fromScAddress(credentials.address).toString() !== wallet.contractId
        || credentials.signature.type !== 'scvVoid'
        || entry.rootInvocation.function.type !== 'sorobanAuthorizedFunctionTypeContractFn'
        || !same(entry.rootInvocation.function.contractFn, call) || entry.rootInvocation.subInvocations.length) refuse();
      credentials.signatureExpirationLedger = maximum - 1;
      const envelope = tx.toEnvelope();
      envelope.v1.tx.operations[0].body.invokeHostFunctionOp.auth = [entry];
      const unsigned = TransactionBuilder.fromXDR(envelope.toXDR('base64'), this.#network.passphrase);
      const assembled = this.#assemble(unsigned, { ...simulation, result: { ...simulation.result, auth: [entry] } }).build();
      checkPreparedEnvelope(assembled, bytes(envelope), this.#network.passphrase, this.#fees);
      const final = assembled.toEnvelope();
      // Operator-funded: the owner is asked to sign only a sample the operator's account can pay for,
      // since a refusal after the signature would spend the sample's one attempt.
      if (this.#payer.operator) await this.#payerCovers(final.v1.tx.fee);
      const restored = final.v1.tx.ext.sorobanData.ext;
      const assembly = {
        envelope_xdr_base64: final.toXDR('base64'), envelope_xdr_sha256: digest(bytes(final)), network_id: this.#network.networkId,
        fee_payer: this.payerAddress, source_sequence: captured.sourceSequence, fee_stroops: final.v1.tx.fee,
        sequence_read_ledger: captured.ledger, simulation_ledger: simulation.latestLedger,
        min_ledger: captured.ledger, max_ledger: maximum,
        restoration: restored.type === 'resourceExt' && restored.resourceExt.archivedSorobanEntries.length
          ? 'automatic_within_invocation' : 'none',
        simulation_auth_mode: 'record', evidence_trust: 'rpc_reported', state_dependent: true, writes_committed: false,
      };
      const limits = { feePayer: this.payerAddress, sourceSequence: captured.sourceSequence,
        currentLedger: await this.latestLedger(), ownerReadLedger, maxFeeStroops: this.#fees.maxFeeStroops, validityLedgers: 120 };
      validateSampleAssembly({ approval, assembly, ownerRuleXdr, limits });
      return { assembly, limits };
    } catch (error) { refuse(error); }
  }
  async source() {
    const source = await this.#server.getAccount(this.payerAddress);
    if (source.accountId() !== this.payerAddress || !/^(0|[1-9][0-9]{0,18})$/.test(source.sequenceNumber())
      || BigInt(source.sequenceNumber()) >= 9223372036854775807n) refuse();
    return source;
  }
  async fundPayer() {
    await this.assertNetwork();
    if (this.#funded) return;
    if (this.#payer.operator) {
      // The operator's key is never funded by the wallet: its account must exist, funded by its owner,
      // with at least one transaction's fee to spend above its reserve. Each write is then checked
      // against its own fee before it is signed (`submitEnvelope`).
      const account = await this.payerAccount();
      if (!account.exists || BigInt(account.spendableStroops) < BigInt(this.#fees.maxFeeStroops)) refuse({ reason: 'payer_unfunded' });
      this.#funded = true;
      return;
    }
    // Friendbot exists on testnet alone; no disposable key is ever funded on another network. The
    // account reading back decides, a few times over as a lagging node catches up: Friendbot answers
    // an account it already funded with an error. One that does not read back leaves funding to the
    // next step, with a reason the page explains.
    if (!this.#network.friendbot) refuse();
    try {
      const response = await this.#fetch(`${this.#network.friendbot}/?addr=${this.payerAddress}`, {
        method: 'GET', credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(30_000),
      });
      await boundedText(response, 256 * 1024);
    } catch { /* the read-back below decides */ }
    for (let attempt = 1; ; attempt++) {
      try { await this.source(); break; } catch {
        if (attempt >= 5) refuse({ reason: 'payer_unfunded' });
        await this.#pause(2000);
      }
    }
    this.#funded = true;
  }
  /**
   * The fee payer for a removal, which never waits for an account creation or a deployment: a
   * disposable key is funded as `fundPayer` does; the operator's account must exist, and each removal's
   * own fee is checked against what it can spend before the removal is drafted and again before it is
   * signed (`#payerCovers`). It opens no other write.
   */
  async fundRemoval() {
    await this.assertNetwork();
    if (this.#funded || this.#removalPayer) return;
    if (!this.#payer.operator) return this.fundPayer();
    if (!(await this.payerAccount()).exists) refuse({ reason: 'payer_unfunded' });
    this.#removalPayer = true;
  }
  /**
   * Refuses `payer_unfunded` unless the fee payer can pay `stroops` now: operator-funded (always on
   * mainnet), the operator's account must spend it above its reserve; testnet's disposable payer, which
   * Friendbot funds, is not read. Asked before the owner consents to, or signs for, a write the payer
   * will pay for.
   */
  async payerCovers(stroops) { if (this.#payer.operator) await this.#payerCovers(stroops); }
  /** The operator's account can spend `fee` above its reserve now. */
  async #payerCovers(fee) {
    const account = await this.payerAccount();
    if (!account.exists || BigInt(account.spendableStroops) < BigInt(fee)) refuse({ reason: 'payer_unfunded' });
  }
  #save(serial, phase, value) {
    writeDurableEntry(join(this.#journal, `${String(serial).padStart(4, '0')}.${phase}.json`),
      JSON.stringify(value));
  }
  /**
   * The fee payer is the transaction's source and pays its fee; it is never a signer on an account.
   * Checked on the exact envelope before the payer signs it: no authorization entry names the payer as
   * its address or carries the payer's key in its signature payload, as a smart account's
   * `Delegated(payer)` signer would. An entry resting on the source account's own signature is the
   * payer's own deployment of a contract (it is the deployer address) or, with a disposable testnet
   * key only, its own transfer funding the sample; the operator's key authorizes nothing else.
   */
  #assertPayerNotSigner(assembled) {
    const op = assembled.toEnvelope().v1.tx.operations[0].body.invokeHostFunctionOp;
    const func = op.hostFunction;
    const key = Buffer.from(this.#payer.xdrPublicKey().ed25519.value);
    for (const entry of op.auth) {
      const credentials = entry.credentials;
      if (credentials.type === 'sorobanCredentialsSourceAccount') {
        const creation = func.createContract ?? func.createContractV2;
        const root = entry.rootInvocation.function;
        const deployment = creation && creation.contractIdPreimage.type === 'contractIdPreimageFromAddress'
          && ['sorobanAuthorizedFunctionTypeCreateContractHostFn', 'sorobanAuthorizedFunctionTypeCreateContractV2HostFn'].includes(root.type)
          && Address.fromScAddress(creation.contractIdPreimage.fromAddress.address).toString() === this.payerAddress;
        if (entry.rootInvocation.subInvocations.length || !(deployment || !this.#payer.operator)) refuse();
        continue;
      }
      const address = (credentials.address ?? credentials.addressV2);
      if (!address || Address.fromScAddress(address.address).toString() === this.payerAddress
        || bytes(address.signature).includes(key)) refuse();
    }
  }
  async submitOperation(operation, stage) {
    const source = await this.source();
    const tx = new TransactionBuilder(source, { fee: String(INCLUSION_FEE_STROOPS), networkPassphrase: this.#network.passphrase })
      .addOperation(sourceAuthorization(operation, this.payerAddress)).setTimeout(120).build();
    return this.submitEnvelope(tx.toEnvelope().toXDR('base64'), stage);
  }
  /**
   * `stage` names the step in the journal. `revoke-policy` (with `{ account }`) is a removal: exempt
   * from the session cap and needing only `fundRemoval`, given only to exactly a removal from that
   * account (`isRemoval`); anything else under that label is refused.
   */
  async submitEnvelope(envelopeXdr, stage, { account = null } = {}) {
    try {
      // A removal needs only `fundRemoval`; every other write a funded payer (`fundPayer`).
      if (!(stage === 'revoke-policy' ? this.canSubmitRemoval : this.canSubmit) || typeof stage !== 'string'
        || !/^[a-z][a-z0-9-]{0,47}$/.test(stage)) refuse();
      await this.assertNetwork();
      const original = TransactionBuilder.fromXDR(envelopeXdr, this.#network.passphrase);
      if (original.source !== this.payerAddress || original.toEnvelope().type !== 'envelopeTypeTx'
        || original.signatures.length || original.operations.length !== 1 || original.toEnvelope().v1.tx.operations[0].sourceAccount !== null
        || original.toEnvelope().v1.tx.operations[0].body.type !== 'invokeHostFunction') refuse();
      if (stage === 'revoke-policy' && !isRemoval(original.toEnvelope().v1.tx.operations[0].body.invokeHostFunctionOp, account)) refuse();
      const expected = bytes(original.toEnvelope());
      const simulation = await this.#server.simulateTransaction(original, undefined, 'enforce');
      if (rpc.Api.isSimulationError(simulation) || !simulation.result) refuse();
      ledger(simulation.latestLedger);
      const assembled = this.#assemble(original, simulation).build();
      // Both caps before signing: the most this transaction can charge, alone and with what this
      // session has already spent.
      const fee = BigInt(assembled.fee);
      const cap = isUpload(assembled.toEnvelope().v1.tx.operations) ? this.#fees.maxUploadFeeStroops : this.#fees.maxFeeStroops;
      if (fee > BigInt(cap)) refuse({ reason: 'fee_cap' });
      // The session cap never blocks a removal (only its per-transaction cap applies), and every other
      // step leaves room for what may still be needed: an installation, or any step once this session
      // has an installation, keeps room for its removal; any other step for an installation and a removal.
      const reserve = stage === 'revoke-policy' ? null : stage === 'install-policy' || this.#installed > 0 ? 1n : 2n;
      if (this.#fees.sessionSpendCapStroops !== null && reserve !== null
        && this.#spent + fee + reserve * BigInt(this.#fees.maxFeeStroops) > BigInt(this.#fees.sessionSpendCapStroops)) {
        refuse({ reason: 'spend_cap' });
      }
      checkPreparedEnvelope(assembled, expected, this.#network.passphrase, this.#fees);
      this.#assertPayerNotSigner(assembled);
      // Operator-funded: every write is signed only when the operator's account can pay this transaction's fee
      // now. `fundPayer` checked the per-transaction cap once; an upload, held to its own larger cap,
      // can cost far more, and the account can be drawn down between writes. Refused here, nothing is
      // journaled or counted and no submission is left uncertain, so the session can still write once the
      // operator funds the account (the actions let such a refused step be confirmed again).
      if (this.#payer.operator) await this.#payerCovers(fee);
      this.#payer.signTransaction(assembled);
      const txHash = Buffer.from(assembled.hash()).toString('hex');
      const serial = ++this.#serial;
      this.#save(serial, 'intended', { stage, hash: txHash, networkId: this.#network.networkId,
        envelopeXdr: assembled.toEnvelope().toXDR('base64'), status: 'submission_unknown' });
      // From this point an exception may mean a live write. Only a verified receipt
      // releases this guard; a later action cannot silently submit a replacement. The session cap
      // counts the whole fee the transaction may be charged, not the fee an RPC later reports, so a
      // receipt cannot give back budget.
      this.#ambiguous = true;
      this.#spent += fee;
      const sent = await this.#server.sendTransaction(assembled);
      if (!['PENDING', 'DUPLICATE'].includes(sent.status) || sent.hash !== txHash) refuse();
      this.#save(serial, 'submitted', { stage, hash: txHash, status: sent.status });
      const deadline = performance.now() + 90_000;
      for (let attempt = 0; attempt < 30 && performance.now() < deadline; attempt++) {
        const receipt = await this.#server.getTransaction(txHash);
        if (receipt.status === 'NOT_FOUND') { await this.#pause(2000); continue; }
        const checked = confirmed(receipt, assembled);
        const result = { hash: txHash, ledger: checked.observed, trust: 'rpc_reported' };
        this.#save(serial, 'confirmed', { ...result, stage, envelopeXdr: receipt.envelopeXdr.toXDR('base64'),
          resultXdr: receipt.resultXdr.toXDR('base64'), resultMetaXdr: receipt.resultMetaXdr.toXDR('base64') });
        this.#ambiguous = false;
        if (stage === 'install-policy') this.#installed++;
        else if (stage === 'revoke-policy' && this.#installed > 0) this.#installed--;
        return { ...result, feeChargedStroops: checked.feeCharged, returnValue: checked.returned, events: checked.events };
      }
      refuse();
    } catch (error) { refuse(error); }
  }
  async #entry(key) {
    const response = await this.#server.getLedgerEntries(key);
    const observed = ledger(response.latestLedger);
    if (response.entries?.length !== 1) refuse();
    const entry = response.entries[0];
    if (!same(entry.key, key) || ledger(entry.lastModifiedLedgerSeq) > observed || ledger(entry.liveUntilLedgerSeq) < observed) refuse();
    return { entry, ledger: observed };
  }
  async #code(wasmHash) {
    if (!/^[0-9a-f]{64}$/.test(wasmHash)) refuse();
    const key = xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({ hash: Buffer.from(wasmHash, 'hex') }));
    const { entry, ledger: observed } = await this.#entry(key);
    if (entry.val.type !== 'contractCode' || Buffer.from(entry.val.contractCode.hash.value).toString('hex') !== wasmHash
      || digest(entry.val.contractCode.code) !== wasmHash) refuse();
    return { code: Buffer.from(entry.val.contractCode.code), ledger: observed };
  }
  async requireCode(wasmHash) {
    const { ledger: observed } = await this.#code(wasmHash);
    return { hash: wasmHash, ledger: observed };
  }
  /**
   * Source-ledger provenance and archival limits for the local native worker, read from the
   * operator RPC in one bounded window. Only protocol 30 is supported; nothing is written.
   */
  async nativeSource(wasmHash) {
    try {
      const network = await this.assertNetwork();
      const latest = await this.#server.getLatestLedger();
      const header = latest.headerXdr;
      const sequence = ledger(latest.sequence);
      if (network.protocolVersion !== 30 || Number(latest.protocolVersion) !== 30 || header?.ledgerVersion !== 30
        || header.ledgerSeq !== sequence || digest(bytes(header)) !== latest.id
        || !Number.isSafeInteger(header.baseReserve) || header.baseReserve < 1 || typeof header.scpValue.closeTime !== 'bigint') refuse();
      const key = xdr.LedgerKey.configSetting(new xdr.LedgerKeyConfigSetting({
        configSettingId: xdr.ConfigSettingId.configSettingStateArchival }));
      const response = await this.#server.getLedgerEntries(key);
      const configLedger = ledger(response.latestLedger);
      const entry = response.entries?.length === 1 ? response.entries[0] : refuse();
      const settings = entry.val?.type === 'configSetting' && entry.val.configSetting.type === 'configSettingStateArchival'
        ? entry.val.configSetting.stateArchivalSettings : refuse();
      const { code, ledger: codeLedger } = await this.#code(wasmHash);
      const limits = [settings.minTemporaryTtl, settings.minPersistentTtl, settings.maxEntryTtl];
      if (!same(entry.key, key) || ledger(entry.lastModifiedLedgerSeq) > configLedger
        || limits.some((value) => !Number.isSafeInteger(value) || value < 1 || value > 0xffffffff)
        || settings.minTemporaryTtl > settings.maxEntryTtl || settings.minPersistentTtl > settings.maxEntryTtl
        || [configLedger, codeLedger].some((observed) => observed < sequence || observed - sequence > 12)) refuse();
      return { ledger: { protocol_version: 30, sequence, timestamp: header.scpValue.closeTime.toString(),
        base_reserve: header.baseReserve, min_temp_entry_ttl: settings.minTemporaryTtl,
        min_persistent_entry_ttl: settings.minPersistentTtl, max_entry_ttl: settings.maxEntryTtl },
      accountWasmBase64: code.toString('base64') };
    } catch (error) { refuse(error); }
  }
  /**
   * The unsigned record-mode envelope for one captured call, sourced from the fee payer at its
   * current sequence. Read-only: it is never signed, journaled or submitted.
   */
  async targetEnvelope(call) {
    try {
      await this.assertNetwork();
      return targetEnvelopeXdr(await this.source(), call, this.#network.passphrase);
    } catch (error) { refuse(error); }
  }
  /**
   * One enforce-mode `simulateTransaction` of an unsigned envelope, returned as the RPC's raw JSON
   * result with its XDR still base64, as the live-case validator requires (the SDK's parsed form
   * drops what a failed simulation reports). Nothing is signed by the fee payer or sent; the
   * envelope carries live authorizations, so neither it nor the RPC's error text leaves this method.
   */
  async simulateRaw(envelopeXdr) {
    try {
      await this.assertNetwork();
      const url = new URL(this.#rpcUrl);
      if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.search) refuse();
      if (typeof envelopeXdr !== 'string' || envelopeXdr.length > 256 * 1024) refuse();
      const envelope = xdr.TransactionEnvelope.fromXDR(envelopeXdr, 'base64');
      if (envelope.toXDR('base64') !== envelopeXdr || envelope.type !== 'envelopeTypeTx' || envelope.v1.signatures.length
        || envelope.v1.tx.sourceAccount.type !== 'keyTypeEd25519'
        || StrKey.encodeEd25519PublicKey(envelope.v1.tx.sourceAccount.ed25519.value) !== this.payerAddress) refuse();
      const id = randomBytes(8).toString('hex');
      const response = await this.#fetch(url.href, { method: 'POST', credentials: 'omit', redirect: 'error',
        headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(30_000),
        body: JSON.stringify({ jsonrpc: '2.0', id, method: 'simulateTransaction', params: { transaction: envelopeXdr, authMode: 'enforce' } }) });
      const data = JSON.parse(await boundedText(response, 16 * 1024 * 1024));
      if (data?.jsonrpc !== '2.0' || data.id !== id || !data.result || typeof data.result !== 'object' || Array.isArray(data.result)) refuse();
      ledger(data.result.latestLedger);
      return data.result;
    } catch (error) { refuse(error); }
  }
  /** The native SAC is a host executable, not Wasm. Keep that distinction in monitoring. */
  async targetIdentity(contractId) {
    if (contractId !== this.#network.nativeAsset) refuse();
    const net = await this.assertNetwork();
    const key = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({ contract: new Address(contractId).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(), durability: xdr.ContractDataDurability.persistent }));
    const { entry, ledger: observed } = await this.#entry(key);
    const data = entry.val?.type === 'contractData' ? entry.val.contractData : null;
    const value = data?.val;
    if (!data || !same(data.contract, key.contractData.contract) || !same(data.key, key.contractData.key)
      || data.durability?.name !== 'persistent' || value?.type !== 'scvContractInstance') refuse();
    return { address: contractId, executable: value.instance.executable.type === 'contractExecutableStellarAsset'
      ? 'stellar_asset' : value.instance.executable.type, protocolVersion: net.protocolVersion, ledger: observed };
  }
  /**
   * Whether `contractId` exists and until when its instance and code stay live, read without
   * refusing an expired entry: `{ found: false, ledger }` or `{ found: true, wasmHash,
   * instanceLiveUntil, codeLiveUntil, ledger }`. The code's bytes must hash to the instance's hash.
   */
  async contractLiveness(contractId) {
    try {
      if (!StrKey.isValidContract(contractId)) refuse();
      await this.assertNetwork();
      const key = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({ contract: new Address(contractId).toScAddress(),
        key: xdr.ScVal.scvLedgerKeyContractInstance(), durability: xdr.ContractDataDurability.persistent }));
      const response = await this.#server.getLedgerEntries(key);
      const observed = ledger(response.latestLedger);
      if (!response.entries?.length) return { found: false, ledger: observed };
      const [entry] = response.entries;
      const data = entry.val?.contractData;
      if (response.entries.length !== 1 || !same(entry.key, key) || entry.val.type !== 'contractData'
        || data.val.type !== 'scvContractInstance' || data.val.instance.executable.type !== 'contractExecutableWasm') refuse();
      const wasmHash = Buffer.from(data.val.instance.executable.wasmHash.value).toString('hex');
      const codeKey = xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({ hash: Buffer.from(wasmHash, 'hex') }));
      const code = await this.#server.getLedgerEntries(codeKey);
      const codeLedger = ledger(code.latestLedger);
      if (!code.entries?.length) return { found: true, wasmHash, instanceLiveUntil: ledger(entry.liveUntilLedgerSeq), codeLiveUntil: null, ledger: observed };
      const [codeEntry] = code.entries;
      if (code.entries.length !== 1 || !same(codeEntry.key, codeKey) || codeEntry.val.type !== 'contractCode'
        || digest(codeEntry.val.contractCode.code) !== wasmHash || codeLedger < observed || codeLedger - observed > 12) refuse();
      return { found: true, wasmHash, instanceLiveUntil: ledger(entry.liveUntilLedgerSeq),
        codeLiveUntil: ledger(codeEntry.liveUntilLedgerSeq), ledger: observed };
    } catch (error) { refuse(error); }
  }
  /**
   * What a live check's signatures could change, read together: the account instance's `NextId`
   * and `Count`, every `ContextRuleData(id)` below `NextId` (stellar-accounts 0.7.3 storage), and
   * the candidate policy's `Installed(account, ruleId)` marker. Read twice, the second time with
   * the instance again, which must not have moved in between. At most 64 rule IDs.
   */
  async liveState({ account, policy, ruleId }) {
    try {
      if (!StrKey.isValidContract(account) || !StrKey.isValidContract(policy) || account === policy
        || !Number.isSafeInteger(ruleId) || ruleId < 0 || ruleId > 0xffffffff) refuse();
      await this.assertNetwork();
      const data = (contract, key) => xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
        contract: new Address(contract).toScAddress(), key, durability: xdr.ContractDataDurability.persistent }));
      const keyed = (name, ...rest) => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(name), ...rest]);
      const instanceKey = data(account, xdr.ScVal.scvLedgerKeyContractInstance());
      const counters = (response) => {
        const entry = response.entries?.find((item) => same(item.key, instanceKey));
        const instance = entry?.val?.type === 'contractData' && entry.val.contractData.val.type === 'scvContractInstance'
          ? entry.val.contractData.val.instance : refuse();
        if (instance.executable.type !== 'contractExecutableWasm') refuse();
        const read = (name) => {
          const found = (instance.storage ?? []).filter((item) => same(item.key, keyed(name)));
          return found.length === 1 && found[0].val.type === 'scvU32' ? found[0].val.u32 : refuse();
        };
        return { nextId: read('NextId'), count: read('Count'), wasmHash: Buffer.from(instance.executable.wasmHash.value).toString('hex') };
      };
      const first = await this.#server.getLedgerEntries(instanceKey);
      const firstLedger = ledger(first.latestLedger);
      const { nextId, count } = counters(first);
      if (nextId > 64 || count > nextId) refuse();
      const ruleKeys = Array.from({ length: nextId }, (_, id) => data(account, keyed('ContextRuleData', xdr.ScVal.scvU32(id))));
      const markerKey = data(policy, keyed('Installed', new Address(account).toScVal(), xdr.ScVal.scvU32(ruleId)));
      const second = await this.#server.getLedgerEntries(instanceKey, ...ruleKeys, markerKey);
      const observed = ledger(second.latestLedger);
      const again = counters(second);
      if (observed < firstLedger || observed - firstLedger > 12 || again.nextId !== nextId || again.count !== count
        || (second.entries ?? []).some((item) => ![instanceKey, ...ruleKeys, markerKey].some((key) => same(item.key, key)))) refuse();
      const value = (key) => {
        const found = second.entries.filter((item) => same(item.key, key));
        if (found.length > 1) refuse();
        return found.length ? found[0].val.contractData.val.toXDR('base64') : null;
      };
      const marker = value(markerKey);
      if (marker !== null && marker !== xdr.ScVal.scvBool(true).toXDR('base64')) refuse();
      return { ledger: observed, account, policy, ruleId, nextId, count, accountWasmHash: again.wasmHash,
        rules: ruleKeys.map((key, id) => ({ id, xdr: value(key) })), installed: marker !== null };
    } catch (error) { refuse(error); }
  }
  /**
   * Every rule the account stores now: its instance's `NextId`, then each `ContextRuleData(id)` below
   * it (stellar-accounts 0.7.3 storage) in one request, which must report the same `NextId` and
   * `Count` as many rules as it returns. At most 64 rule IDs. Read only.
   */
  async accountRules(account) {
    try {
      if (!StrKey.isValidContract(account)) refuse();
      await this.assertNetwork();
      const data = (key) => xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
        contract: new Address(account).toScAddress(), key, durability: xdr.ContractDataDurability.persistent }));
      const keyed = (name, ...rest) => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(name), ...rest]);
      const instanceKey = data(xdr.ScVal.scvLedgerKeyContractInstance());
      const counters = (response) => {
        const entry = response.entries?.find((item) => same(item.key, instanceKey));
        const instance = entry?.val?.type === 'contractData' && entry.val.contractData.val.type === 'scvContractInstance'
          ? entry.val.contractData.val.instance : refuse();
        const read = (name) => {
          const found = (instance.storage ?? []).filter((item) => same(item.key, keyed(name)));
          return found.length === 1 && found[0].val.type === 'scvU32' ? found[0].val.u32 : refuse();
        };
        return { nextId: read('NextId'), count: read('Count') };
      };
      const first = counters(await this.#server.getLedgerEntries(instanceKey));
      if (first.nextId > 64 || first.count > first.nextId) refuse();
      const ruleKeys = Array.from({ length: first.nextId }, (_, id) => data(keyed('ContextRuleData', xdr.ScVal.scvU32(id))));
      const second = await this.#server.getLedgerEntries(instanceKey, ...ruleKeys);
      const observed = ledger(second.latestLedger);
      const again = counters(second);
      // Only the entries asked for: anything else in the answer refuses the read, as in `liveState`.
      if ((second.entries ?? []).some((item) => ![instanceKey, ...ruleKeys].some((key) => same(item.key, key)))) refuse();
      const rules = ruleKeys.map((key, id) => {
        const found = (second.entries ?? []).filter((item) => same(item.key, key));
        if (found.length > 1) refuse();
        return found.length ? { id, xdr: found[0].val.contractData.val.toXDR('base64') } : null;
      }).filter(Boolean);
      if (again.nextId !== first.nextId || again.count !== first.count || rules.length !== again.count) refuse();
      return { ledger: observed, rules };
    } catch (error) { refuse(error); }
  }
  /**
   * The generated policy's `CallCount(account, ruleId)`: how many calls this installation has used.
   * `null` when the entry does not exist (the policy is not installed for that rule). One request.
   */
  async callCount({ account, policy, ruleId }) {
    try {
      if (!StrKey.isValidContract(account) || !StrKey.isValidContract(policy) || account === policy
        || !Number.isSafeInteger(ruleId) || ruleId < 0 || ruleId > 0xffffffff) refuse();
      await this.assertNetwork();
      const key = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({ contract: new Address(policy).toScAddress(),
        key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('CallCount'), new Address(account).toScVal(), xdr.ScVal.scvU32(ruleId)]),
        durability: xdr.ContractDataDurability.persistent }));
      const response = await this.#server.getLedgerEntries(key);
      const observed = ledger(response.latestLedger);
      const entries = response.entries ?? [];
      if (entries.length > 1 || entries.some((item) => !same(item.key, key))) refuse();
      if (!entries.length) return { ledger: observed, count: null };
      const value = entries[0].val?.type === 'contractData' ? entries[0].val.contractData.val : refuse();
      if (value.type !== 'scvU32') refuse();
      return { ledger: observed, count: value.u32 };
    } catch (error) { refuse(error); }
  }
  /**
   * A classic account as the owner must fund it, read only: `{ exists: false, minimumStroops, ledger }`
   * or `{ exists: true, balanceStroops, minimumStroops, spendableStroops, ledger }`. The minimum is the
   * network's base reserve, from the latest ledger header, times two plus the account's subentries
   * plus the reserves it sponsors less those sponsored for it; what it can spend is its balance less
   * that minimum and less its selling liabilities (XLM its open offers have set aside).
   */
  async classicAccount(address) {
    try {
      if (!StrKey.isValidEd25519PublicKey(address)) refuse();
      await this.assertNetwork();
      const latest = await this.#server.getLatestLedger();
      const header = latest.headerXdr;
      if (header?.ledgerSeq !== ledger(latest.sequence) || digest(bytes(header)) !== latest.id
        || !Number.isSafeInteger(header.baseReserve) || header.baseReserve < 1) refuse();
      const key = xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: Keypair.fromPublicKey(address).xdrAccountId() }));
      const response = await this.#server.getLedgerEntries(key);
      const observed = ledger(response.latestLedger);
      const reserve = BigInt(header.baseReserve);
      if (!response.entries?.length) return { exists: false, minimumStroops: (2n * reserve).toString(), ledger: observed };
      const [entry] = response.entries;
      const account = entry.val?.type === 'account' ? entry.val.account : refuse();
      if (response.entries.length !== 1 || !same(entry.key, key) || !Number.isSafeInteger(account.numSubEntries)) refuse();
      const v1 = account.ext?.type === 'v1' ? account.ext.v1 : null;
      const v2 = v1?.ext?.type === 'v2' ? v1.ext.v2 : null;
      const selling = v1 ? BigInt(v1.liabilities.selling) : 0n;
      const entries = 2n + BigInt(account.numSubEntries) + BigInt(v2?.numSponsoring ?? 0) - BigInt(v2?.numSponsored ?? 0);
      if (entries < 0n || selling < 0n) refuse();
      const minimum = entries * reserve;
      const balance = BigInt(account.balance);
      const spendable = balance - minimum - selling;
      return { exists: true, balanceStroops: balance.toString(), minimumStroops: minimum.toString(),
        spendableStroops: (spendable > 0n ? spendable : 0n).toString(), ledger: observed };
    } catch (error) { refuse(error); }
  }
  /**
   * Whether the endpoint returns diagnostic events with a simulation, which the live check, the second
   * use and removal's verification read: one enforce-mode simulation of the native asset's `decimals()`
   * from the fee payer, nothing signed or sent. stellar-rpc 30.0.1 returns them only with
   * `--preflight-enable-debug`.
   */
  async diagnosticEvents() {
    try {
      const envelope = new TransactionBuilder(new Account(this.payerAddress, '0'), { fee: '100', networkPassphrase: this.#network.passphrase })
        .addOperation(Operation.invokeContractFunction({ contract: this.#network.nativeAsset, function: 'decimals', args: [] }))
        .setTimeout(0).build().toEnvelope().toXDR('base64');
      const result = await this.simulateRaw(envelope);
      const returned = Array.isArray(result.events) && result.events.some((text) => {
        try { return xdr.DiagnosticEvent.fromXDR(text, 'base64').event.type.name === 'diagnostic'; } catch { return false; }
      });
      return { returned, ledger: ledger(result.latestLedger) };
    } catch (error) { refuse(error); }
  }
  /** The fee payer's own account (`classicAccount`). */
  payerAccount() { return this.classicAccount(this.payerAddress); }
  /**
   * Whether code with this hash is stored on the network now, read without refusing its absence. A node
   * behind the ledger that included this session's own upload of the code is refused: it does not know
   * the upload yet, and its answer would have the code uploaded and paid for again.
   */
  async codePresent(wasmHash) {
    try {
      if (!/^[0-9a-f]{64}$/.test(wasmHash)) refuse();
      await this.assertNetwork();
      const key = xdr.LedgerKey.contractCode(new xdr.LedgerKeyContractCode({ hash: Buffer.from(wasmHash, 'hex') }));
      const response = await this.#server.getLedgerEntries(key);
      const observed = ledger(response.latestLedger);
      if (observed < (this.#uploaded.get(wasmHash) ?? 0)) refuse();
      if (!response.entries?.length) return { present: false, ledger: observed };
      const [entry] = response.entries;
      if (response.entries.length !== 1 || !same(entry.key, key) || entry.val.type !== 'contractCode'
        || digest(entry.val.contractCode.code) !== wasmHash) refuse();
      return { present: ledger(entry.liveUntilLedgerSeq) >= observed, ledger: observed };
    } catch (error) { refuse(error); }
  }
  /**
   * What uploading `wasm` from the fee payer would cost at most, from one simulation: nothing is
   * signed or sent. `{ resourceFeeStroops, feeStroops, ledger }`, the fee being the resource fee plus
   * the inclusion fee the wallet bids (`INCLUSION_FEE_STROOPS`), as the upload it submits will carry.
   */
  async uploadCost(wasm) {
    try {
      if (!Buffer.isBuffer(wasm) || wasm.length < 8 || wasm.length > 2 * 1024 * 1024) refuse();
      await this.assertNetwork();
      const tx = new TransactionBuilder(new Account(this.payerAddress, '0'), { fee: '100', networkPassphrase: this.#network.passphrase })
        .addOperation(Operation.uploadContractWasm({ wasm })).setTimeout(0).build();
      const simulation = await this.#server.simulateTransaction(tx);
      if (rpc.Api.isSimulationError(simulation) || !/^(0|[1-9][0-9]{0,18})$/.test(String(simulation.minResourceFee))) refuse();
      const resource = BigInt(simulation.minResourceFee);
      return { resourceFeeStroops: resource.toString(), feeStroops: (resource + BigInt(INCLUSION_FEE_STROOPS)).toString(),
        ledger: ledger(simulation.latestLedger) };
    } catch (error) { refuse(error); }
  }
  /**
   * The wallet's automation delegate as a classic account, which the host needs to check its
   * signature. On testnet it is created through Friendbot if it does not exist yet (a testnet write
   * that costs the fee payer nothing); on mainnet it is never created: a missing account refuses as
   * `delegate_unfunded`, and its owner funds it. Either way it is read back with its master key alone
   * able to sign. Friendbot is asked at most once per address.
   */
  async ensureDelegateAccount(address) {
    try {
      if (!StrKey.isValidEd25519PublicKey(address) || address === this.payerAddress) refuse();
      await this.assertNetwork();
      const key = xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: Keypair.fromPublicKey(address).xdrAccountId() }));
      const read = async () => {
        const response = await this.#server.getLedgerEntries(key);
        const observed = ledger(response.latestLedger);
        if (!response.entries?.length) return null;
        const [entry] = response.entries;
        const account = entry.val?.type === 'account' ? entry.val.account : refuse();
        const [master, , medium] = Buffer.from(account.thresholds.value);
        if (response.entries.length !== 1 || !same(entry.key, key) || account.signers.length || master < 1 || master < medium) refuse();
        return { ledger: observed };
      };
      const existing = await read();
      if (existing) return { ...existing, createdNow: false };
      if (!this.#network.friendbot) refuse({ reason: 'delegate_unfunded' });
      if (this.#delegatesFunded.has(address)) refuse();
      this.#delegatesFunded.add(address);
      const response = await this.#fetch(`${this.#network.friendbot}/?addr=${address}`, {
        method: 'GET', credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(30_000),
      });
      await boundedText(response, 256 * 1024);
      for (let attempt = 0; attempt < 5; attempt++) {
        const created = await read();
        if (created) return { ...created, createdNow: true };
        await this.#pause(2000);
      }
      refuse();
    } catch (error) { refuse(error); }
  }
  /**
   * Whether the exact transfer can run against current state, so that a target-side failure is not
   * mistaken for the candidate's: the recipient account exists and the account's native balance
   * covers `amount`. Read in one request.
   */
  async transferReadiness({ account, recipient, amount }) {
    try {
      if (!StrKey.isValidContract(account) || !StrKey.isValidEd25519PublicKey(recipient)
        || typeof amount !== 'string' || !/^[1-9][0-9]{0,18}$/.test(amount)) refuse();
      await this.assertNetwork();
      const sac = this.#network.nativeAsset;
      const balanceKey = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({ contract: new Address(sac).toScAddress(),
        key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Balance'), new Address(account).toScVal()]),
        durability: xdr.ContractDataDurability.persistent }));
      const recipientKey = xdr.LedgerKey.account(new xdr.LedgerKeyAccount({
        accountId: Keypair.fromPublicKey(recipient).xdrAccountId() }));
      const response = await this.#server.getLedgerEntries(balanceKey, recipientKey);
      const observed = ledger(response.latestLedger);
      const find = (key) => (response.entries ?? []).filter((entry) => same(entry.key, key));
      const [balance] = find(balanceKey);
      const [target] = find(recipientKey);
      const value = balance ? scValToNative(balance.val.contractData.val) : null;
      const funds = typeof value?.amount === 'bigint' ? value.amount : 0n;
      return { ledger: observed, recipientExists: Boolean(target), covered: funds >= BigInt(amount) };
    } catch (error) { refuse(error); }
  }
  /** The live check's replay obligation, kept in the session journal: public addresses, ledgers and reads only. */
  recordLiveObligation(record) {
    this.#save(++this.#serial, 'live-check', record);
  }
  /** The same obligation for an unsigned installation entry released to the browser for the passkey. */
  recordInstallObligation(record) {
    this.#save(++this.#serial, 'install-release', record);
  }
  /** A spent grant tried again: the simulation's verdict, public addresses and ledgers only. Nothing was sent. */
  recordRepeatedUse(record) {
    this.#save(++this.#serial, 'repeat-use', record);
  }
  /**
   * The owner's unsigned `remove_context_rule(ruleId)` for `wallet`, drafted as the sample transfer
   * is: the fee payer's record-mode simulation must record exactly the account's own authorization of
   * exactly that call. Nothing is signed or sent.
   */
  async prepareRemoval({ wallet, ruleId, ownerReadLedger }) {
    try {
      if (!this.canSubmitRemoval || !StrKey.isValidContract(wallet?.contractId)) refuse();
      await this.assertNetwork();
      const captured = await this.sourceCapture();
      if (captured.ledger < ledger(ownerReadLedger) || captured.ledger - ownerReadLedger > 12) refuse();
      const maximum = ledger(captured.ledger + 120);
      const call = removalCall(wallet.contractId, ruleId);
      const tx = new TransactionBuilder(new Account(this.payerAddress, captured.sourceSequence),
        { fee: '1000000', networkPassphrase: this.#network.passphrase })
        .addOperation(Operation.invokeHostFunction({ func: xdr.HostFunction.hostFunctionTypeInvokeContract(call), auth: [] }))
        .setLedgerbounds(captured.ledger, maximum).setTimeout(0).build();
      const simulation = await this.#server.simulateTransaction(tx, undefined, 'record');
      if (rpc.Api.isSimulationError(simulation) || simulation.restorePreamble || !simulation.result
        || simulation.result.retval?.type !== 'scvVoid' || simulation.result.auth?.length !== 1
        || ledger(simulation.latestLedger) < captured.ledger) refuse();
      const entry = xdr.SorobanAuthorizationEntry.fromXDR(simulation.result.auth[0].toXDR());
      const credentials = directAddressCredentials(entry.credentials);
      if (Address.fromScAddress(credentials.address).toString() !== wallet.contractId || credentials.signature.type !== 'scvVoid'
        || entry.rootInvocation.function.type !== 'sorobanAuthorizedFunctionTypeContractFn'
        || !same(entry.rootInvocation.function.contractFn, call) || entry.rootInvocation.subInvocations.length) refuse();
      credentials.signatureExpirationLedger = maximum - 1;
      const envelope = tx.toEnvelope();
      envelope.v1.tx.operations[0].body.invokeHostFunctionOp.auth = [entry];
      const unsigned = TransactionBuilder.fromXDR(envelope.toXDR('base64'), this.#network.passphrase);
      const assembled = this.#assemble(unsigned, { ...simulation, result: { ...simulation.result, auth: [entry] } }).build();
      checkPreparedEnvelope(assembled, bytes(envelope), this.#network.passphrase, this.#fees);
      const final = assembled.toEnvelope();
      // Operator-funded: the owner is asked to sign only a removal the operator's account can pay for.
      if (this.#payer.operator) await this.#payerCovers(final.v1.tx.fee);
      const restored = final.v1.tx.ext.sorobanData.ext;
      return { assembly: {
        envelope_xdr_base64: final.toXDR('base64'), envelope_xdr_sha256: digest(bytes(final)), network_id: this.#network.networkId,
        fee_payer: this.payerAddress, source_sequence: captured.sourceSequence, fee_stroops: final.v1.tx.fee,
        sequence_read_ledger: captured.ledger, simulation_ledger: simulation.latestLedger, min_ledger: captured.ledger, max_ledger: maximum,
        restoration: restored.type === 'resourceExt' && restored.resourceExt.archivedSorobanEntries.length
          ? 'automatic_within_invocation' : 'none',
        simulation_auth_mode: 'record', evidence_trust: 'rpc_reported', state_dependent: true, writes_committed: false,
      }, limits: { feePayer: this.payerAddress, sourceSequence: captured.sourceSequence, currentLedger: await this.latestLedger(),
        ownerReadLedger, maxFeeStroops: this.#fees.maxFeeStroops, validityLedgers: 120 } };
    } catch (error) { refuse(error); }
  }
  /**
   * `account.get_context_rule(ruleId)` in one enforce-mode simulation from the fee payer, judged from
   * the raw response (`ruleReadbackResult`): `present` with the rule, or `absent` only on the
   * account's own contract error 3000. Nothing is signed or sent.
   */
  async ruleReadback(account, ruleId) {
    try {
      if (!StrKey.isValidContract(account) || !Number.isSafeInteger(ruleId) || ruleId < 0 || ruleId > 0xffffffff) refuse();
      await this.assertNetwork();
      const source = await this.source();
      const envelope = new TransactionBuilder(new Account(source.accountId(), source.sequenceNumber()),
        { fee: '100', networkPassphrase: this.#network.passphrase })
        .addOperation(Operation.invokeContractFunction({ contract: account, function: 'get_context_rule', args: [xdr.ScVal.scvU32(ruleId)] }))
        .setTimeout(0).build().toEnvelope().toXDR('base64');
      return ruleReadbackResult(await this.simulateRaw(envelope), { account });
    } catch (error) { refuse(error); }
  }
  async requireInstance(contractId, wasmHash) {
    if (!StrKey.isValidContract(contractId)) refuse();
    const key = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
      contract: new Address(contractId).toScAddress(), key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
    }));
    const { entry, ledger: observed } = await this.#entry(key);
    const data = entry.val.contractData;
    if (entry.val.type !== 'contractData' || !same(data.contract, key.contractData.contract)
      || !same(data.key, key.contractData.key) || data.durability.name !== 'persistent'
      || data.val.type !== 'scvContractInstance' || data.val.instance.executable.type !== 'contractExecutableWasm'
      || Buffer.from(data.val.instance.executable.wasmHash.value).toString('hex') !== wasmHash) refuse();
    const code = await this.requireCode(wasmHash);
    if (code.ledger < observed || code.ledger - observed > 12) refuse();
    return { contractId, wasmHash, ledger: code.ledger, instanceLedger: observed, codeLedger: code.ledger, nonAtomic: true };
  }
  async view(contract, name, args = []) {
    const tx = new TransactionBuilder(await this.source(), { fee: '100', networkPassphrase: this.#network.passphrase })
      .addOperation(Operation.invokeContractFunction({ contract, function: name, args })).setTimeout(60).build();
    const result = await this.#server.simulateTransaction(tx, undefined, 'enforce');
    if (rpc.Api.isSimulationError(result) || !result.result || result.result.auth?.length) refuse();
    return { value: result.result.retval, ledger: ledger(result.latestLedger) };
  }
  /**
   * Creates a contract and reads its instance back from a node at or past the ledger that included it.
   * A creation confirmed but not read back is kept: refused with `confirmedUnread`, it is read back again,
   * never created anew, when the same creation is asked for again in this session.
   */
  async create(wasmHash, constructorArgs, stage) {
    const key = JSON.stringify([stage, wasmHash, constructorArgs.map((arg) => arg.toXDR('base64'))]);
    const kept = this.#unread.get(key);
    if (kept) {
      await this.#instanceAfter(kept.contractId, wasmHash, kept.receipt.ledger);
      this.#unread.delete(key);
      return kept;
    }
    await this.requireCode(wasmHash);
    const operation = Operation.createCustomContract({ address: new Address(this.payerAddress),
      wasmHash: Buffer.from(wasmHash, 'hex'), salt: randomBytes(32), constructorArgs });
    const func = operation.body.invokeHostFunctionOp.hostFunction;
    const preimage = (func.createContractV2 ?? func.createContract).contractIdPreimage;
    const id = xdr.HashIdPreimage.envelopeTypeContractId(new xdr.HashIdPreimageContractId({
      networkId: Buffer.from(this.#network.networkId, 'hex'), contractIdPreimage: preimage,
    }));
    const expected = StrKey.encodeContract(hash(id.toXDR()));
    const receipt = await this.submitOperation(operation, stage);
    if (scValToNative(receipt.returnValue) !== expected) refuse();
    const created = { contractId: expected, receipt };
    this.#unread.set(key, created);
    await this.#instanceAfter(expected, wasmHash, receipt.ledger);
    this.#unread.delete(key);
    return created;
  }
  /** A new instance, from a node at or past `receiptLedger`. */
  #instanceAfter(contractId, wasmHash, receiptLedger) {
    return this.#readBack(receiptLedger, async () => (await this.requireInstance(contractId, wasmHash)).instanceLedger);
  }
  /**
   * What a confirmed write left, read from a node at or past `receiptLedger` (`read` returns the node's
   * ledger): a lagging node that does not hold it yet is asked again, a few times. Still unread, the write
   * is refused with `confirmedUnread`.
   */
  async #readBack(receiptLedger, read) {
    for (let attempt = 1; attempt <= READBACK_ATTEMPTS; attempt++) {
      if (attempt > 1) await this.#pause(2000);
      try {
        if (await read() >= receiptLedger) return;
      } catch { /* not held yet, or not answered: asked again */ }
    }
    throw Object.assign(new Error('wallet network operation refused; inspect the local journal before retrying'), { confirmedUnread: true });
  }
  /**
   * Uploads `wasm` and reads its code back from a node at or past the ledger that included the upload.
   * Code confirmed but not read back is refused with `confirmedUnread`. Either way, this session then asks
   * only nodes at or past that upload whether the code is stored (`codePresent`): a lagging node cannot
   * have it uploaded again.
   */
  async upload(wasm, wasmHash) {
    if (!Buffer.isBuffer(wasm) || wasm.length > 2 * 1024 * 1024 || digest(wasm) !== wasmHash) refuse();
    const receipt = await this.submitOperation(Operation.uploadContractWasm({ wasm }), 'upload-policy');
    // Decoded XDR wraps Bytes: the stored hash is its `value`.
    if (receipt.returnValue.type !== 'scvBytes' || Buffer.from(receipt.returnValue.bytes.value).toString('hex') !== wasmHash) refuse();
    const included = ledger(receipt.ledger);
    this.#uploaded.set(wasmHash, Math.max(included, this.#uploaded.get(wasmHash) ?? 0));
    await this.#readBack(included, async () => (await this.requireCode(wasmHash)).ledger);
    return receipt;
  }
}
