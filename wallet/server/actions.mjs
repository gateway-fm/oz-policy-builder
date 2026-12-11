import { createECDH, createHash, randomBytes } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { Account, Address, Operation, StrKey, TransactionBuilder, scValToNative, xdr } from '@stellar/stellar-sdk';
import { ACCOUNT_WASM, WEBAUTHN_WASM, freezeCopy, ownerRule, reviewIntent } from '../shared/approval.mjs';
import { monitorInstallation } from './monitor.mjs';
import { replacementConsent } from '../shared/replacement.mjs';
import { dryRunAcceptance } from '../shared/dry-run.mjs';
import { decodeBase64Url } from '../shared/base64url.mjs';
import { SAMPLE_AMOUNT_STROOPS, reviewSample, validateSampleAssembly } from '../shared/sample.mjs';
import { validateSignedAuthorization } from '../shared/signature.mjs';
import { validateAssembly } from '../shared/assembly.mjs';
import { INSTALL_VALIDITY_LEDGERS, installConsent } from '../shared/install.mjs';
import { boundPolicies, isGrantRule, isOwnerRule, reviewRemoval, revokeConsent, ruleSummary, validateRemovalAssembly } from '../shared/revoke.mjs';
import { addedRuleId, installGate, verifyInstallation, verifyRemoval } from './install.mjs';
import { parseGrantProposal, checkProposalArtifact } from '../shared/proposal.mjs';
import { AgentHandoff } from './agent-handoff.mjs';
import { DelegateCapabilities, NATIVE_LIMITS, checkDryRunPreparation, nativeJobText, runAccountExecution } from './native-execution.mjs';
import { FRESHNESS_LEDGERS, capturedCall, capturedJobText, checkTargetCapture, runCapturedExecution } from './captured-execution.mjs';
import { HELPER_DEPLOY, LIVE_ORIGIN, clockedLedger, consentWindow, ownerEntry, prepareLive, replayRecord, replayStatus, requireNoReplay, runLive } from './live-check.mjs';
import { USE_SIGNATURE_LEDGERS, USE_SUBMIT_MIN_LEDGERS } from './live-signing.mjs';
import { LIVE_HELPER_WASM, liveShape } from '../shared/live-consent.mjs';
import { readPinnedWasm, uploadInstruction } from './pinned-code.mjs';
import { NETWORK_REASONS } from './network.mjs';
import { validateRepeatedUse } from '../shared/live-enforcement.mjs';

const refuse = () => { throw new Error('wallet action refused; refresh and review again'); };
const because = (reason) => Object.assign(new Error('wallet action refused; refresh and review again'), { reason });
/** A fee payer refusal, refused again with its reason kept (a cap, an unfunded account), and nothing else of it. */
const rethrow = (error) => { throw NETWORK_REASONS.includes(error?.reason) ? because(error.reason) : because(undefined); };
/**
 * Whether `value` (an authority verdict, a delegate list) names the fee payer: by its G address, as a
 * classic or `Delegated` signer, or by its raw Ed25519 key in hex, as an `External` signer carries it.
 */
export function payerMentioned(value, payerAddress) {
  const text = JSON.stringify(value ?? null);
  const key = Buffer.from(StrKey.decodeEd25519PublicKey(payerAddress)).toString('hex');
  return text.includes(payerAddress) || text.toLowerCase().includes(key);
}
/** Reads that did not fit their ledger window: the RPC answered too slowly, or from a lagging node. */
class SlowReads extends Error {
  constructor() { super('wallet action refused; refresh and review again'); this.reason = 'rpc_too_slow'; }
}
const HASH = /^[a-f0-9]{64}$/;
const id = () => randomBytes(32).toString('hex');
const get = (map, key) => { if (typeof key !== 'string' || !HASH.test(key) || !map.has(key)) refuse(); return map.get(key); };
const exact = (value, names) => {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length !== names.length || names.some((name) => !Object.hasOwn(value, name))) refuse();
};
const receipt = ({ hash, ledger, trust }) => ({ hash, ledger, trust });
function credential(value) {
  if (typeof value.publicKey !== 'string' || !/^04[a-f0-9]{128}$/.test(value.publicKey)) refuse();
  const publicKey = Buffer.from(value.publicKey, 'hex');
  const verifier = createECDH('prime256v1');
  try { verifier.setPublicKey(publicKey); } catch { refuse(); }
  return Buffer.concat([publicKey, decodeBase64Url(value.credentialId)]);
}
function walletIdentity(value) {
  exact(value, ['contractId', 'credentialId', 'publicKey', 'verifier']);
  if (!StrKey.isValidContract(value.contractId) || !StrKey.isValidContract(value.verifier) || value.contractId === value.verifier) refuse();
  credential(value);
  return freezeCopy(value);
}
function freshOwner(value, signer) {
  const fields = value?.type === 'scvMap' ? value.map : [];
  const names = ['context_type', 'id', 'name', 'policies', 'policy_ids', 'signer_ids', 'signers', 'valid_until'];
  if (fields.length !== names.length || fields.some((entry, index) => entry.key.type !== 'scvSymbol'
    || entry.key.sym.toString() !== names[index])) refuse();
  const native = Object.fromEntries(fields.map((entry) => [entry.key.sym.toString(), entry.val]));
  const equal = (a, b) => a.toXDR('base64') === b.toXDR('base64');
  if (native.id.type !== 'scvU32' || native.id.u32 !== 0 || native.name.type !== 'scvString'
    || !equal(native.context_type, xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Default')]))
    || !equal(native.policies, xdr.ScVal.scvVec([])) || !equal(native.signers, xdr.ScVal.scvVec([signer]))
    || !equal(native.policy_ids, xdr.ScVal.scvVec([]))
    || !equal(native.signer_ids, xdr.ScVal.scvVec([xdr.ScVal.scvU32(0)]))
    || native.valid_until.type !== 'scvVoid') refuse();
}
function missingVerification(artifact, bindingSetHash, accountLayer, targetLayer, liveLayer) {
  const layers = [
    { layer: 'reference', status: artifact ? 'passed' : 'unavailable', detail: artifact
      ? 'Constraint-derived reference cases passed; artifact reproduced separately.' : 'No candidate prepared.' },
    accountLayer ?? { layer: 'account_wasm', status: 'unavailable', detail: 'Candidate account execution has not run.' },
    targetLayer ?? { layer: 'captured_target', status: 'unavailable', detail: 'Captured target execution has not run.' },
    liveLayer ?? { layer: 'live_enforcement', status: 'unavailable', detail: 'The live-enforcement check has not run.' },
  ];
  const acceptance = dryRunAcceptance(layers);
  // Complete only when every layer passed and the executed permit/deny bar is met. Installation is gated separately, on this stored report (`installGate`).
  return freezeCopy({ runId: id(), specHash: artifact?.specHash ?? null, wasmHash: artifact?.wasmHash ?? null,
    bindingSetHash: bindingSetHash ?? null, acceptance,
    complete: acceptance.meetsMinimum && layers.every((layer) => layer.status === 'passed'), layers });
}
const accountLayer = (status, detail) => ({ layer: 'account_wasm', status, detail });
const READBACK_ATTEMPTS = 5;
const READBACK_PAUSE_MS = 2000;
const OWNER = Object.freeze({ authentication: 'webauthn_user_verified', human_approval_attested: false });
const targetLayer = (status, detail) => ({ layer: 'captured_target', status, detail });
/** How many uses the automation key signs for one installation: attempts that sent nothing, and second tries. */
const MAX_USE_SIGNATURES = 3;
const MAX_REPEAT_SIGNATURES = 3;
const nonce = () => randomBytes(8).readBigInt64BE().toString();
const contractHex = (address) => Buffer.from(StrKey.decodeContract(address)).toString('hex');

/** The fee payer's unsigned envelope for the network's native asset's `transfer`, carrying the delegate's two entries. */
function useEnvelope(net, source, { account, recipient, amount }, signed, { readLedger, expiry }) {
  const call = new xdr.InvokeContractArgs({ contractAddress: new Address(net.nativeAsset).toScAddress(), functionName: 'transfer',
    args: [new Address(account).toScVal(), new Address(recipient).toScVal(), xdr.ScVal.scvI128(new xdr.Int128Parts({ hi: 0n, lo: BigInt(amount) }))] });
  const auth = [signed.transferEntryXdr, signed.delegateEntryXdr].map((entry) => xdr.SorobanAuthorizationEntry.fromXDR(entry, 'base64'));
  // Valid only below the signatures' expiry ledger: it cannot land, and fail, after they expire.
  return new TransactionBuilder(new Account(source.accountId(), source.sequenceNumber()), { fee: '1000000', networkPassphrase: net.passphrase })
    .addOperation(Operation.invokeHostFunction({ func: xdr.HostFunction.hostFunctionTypeInvokeContract(call), auth }))
    .setLedgerbounds(readLedger, expiry).setTimeout(0).build().toEnvelope().toXDR('base64');
}

/**
 * The native asset's one `transfer` event of the confirmed payment: from the account to the recipient,
 * exactly `amount` (CAP-67 topics `[transfer, from, to, "native"]`, data the i128 amount).
 */
function transferredExactly(net, events, { account, recipient, amount }) {
  if (!Array.isArray(events)) return false;
  const transfers = events.filter((event) => event?.type?.name === 'contract' && event.contractId
    && Buffer.from(event.contractId.toXDR()).toString('hex') === contractHex(net.nativeAsset)
    && event.body?.v0?.topics?.[0]?.type === 'scvSymbol' && event.body.v0.topics[0].sym.toString() === 'transfer');
  if (transfers.length !== 1) return false;
  const { topics, data } = transfers[0].body.v0;
  const same = (a, b) => a.toXDR('base64') === b.toXDR('base64');
  return [3, 4].includes(topics.length) && same(topics[1], new Address(account).toScVal()) && same(topics[2], new Address(recipient).toScVal())
    && (topics.length === 3 || same(topics[3], xdr.ScVal.scvString('native')))
    && same(data, xdr.ScVal.scvI128(new xdr.Int128Parts({ hi: 0n, lo: BigInt(amount) })));
}

/**
 * Closed HTTP operations. Every privileged input comes from retained state or operator configuration.
 * The network is the one `network` (WalletNetwork) was started for, chosen once: every review, proposal,
 * capability and record is bound to it, and anything naming another network is refused.
 */
export function createWalletActions({ session, toolchain, network, native = null, live = null,
  delegates = new DelegateCapabilities(network?.profile ?? null), pause = sleep, handoff = new AgentHandoff({ network: network?.profile }),
  pinnedWasmDir = null, priorAuthorizationExpiry = () => 0 }) {
  const net = network?.profile;
  if (!net || typeof net.networkId !== 'string' || !Object.isFrozen(net)) refuse();
  // The session's fee caps: testnet's fixed ceilings, or the operator's configured caps.
  const fees = network.fees;
  /**
   * Operator-funded (always on mainnet; on testnet when the operator configures its own fee payer): the
   * owner funds the account and the fee payer; the wallet moves no XLM of the fee payer's and holds the
   * operator's caps. Friendbot stays the network's: on testnet it still creates a delegate's account.
   */
  const ownerFunded = !net.friendbot || network.operatorFunded === true;
  /**
   * The direct hand-off from the local agent: its `connect_wallet` accepts a testnet connection only, so
   * no other session offers or pairs it, and the agent's proposal comes in through manual import.
   */
  const agentHandoff = net.name === 'testnet';
  /** The fee payer is only a transaction source and fee payer, never a signer or delegate on an account. */
  const notPayer = (address) => { if (address === network.payerAddress) refuse(); };
  async function requireEarlierAuthorizationExpiry(account, observedLedger) {
    const expires = priorAuthorizationExpiry(account);
    if (!expires) return;
    const latest = observedLedger ?? await clockedLedger(network);
    if (!Number.isSafeInteger(latest) || latest <= expires) throw because('signatures_still_valid');
  }

  /**
   * One attempt at fee-payer writes the session makes once (an account's creation, a policy's
   * deployment); `send(write)` runs one of them. After a refusal, `unsent()` says whether the attempt
   * may be made again because nothing left: it was refused outside every write before any returned (the
   * payer, pinned code), or inside one before the fee payer signed it (the counted spend unmoved and no
   * submission uncertain: the payer cannot pay, a cap). A write that may have left, or a refusal after
   * one returned, spends the attempt.
   */
  function oneAttempt() {
    let inside = null, returned = false;
    return {
      send: async (write) => {
        inside = network.spentStroops;
        const value = await write();
        inside = null; returned = true;
        return value;
      },
      unsent: () => (inside === null ? !returned : network.spentStroops === inside && network.canSubmit === true),
    };
  }
  /** The pinned code an account needs, refused with its upload command when it is missing on the network. */
  async function requirePinned(hash) {
    const read = await network.codePresent(hash);
    if (!read.present) throw because('pinned_code_missing');
  }
  const deployments = new Map();
  const attemptedArtifacts = new Set();
  const reviews = new Map();
  /**
   * Every replay obligation, append-only: what the signatures of each live check, and of each installation
   * entry released for the passkey, could change and until when.
   */
  const liveRecords = [];
  /** This session's confirmed installations by opaque ID (event-verified, or confirmed only), with what removal needs. */
  const installations = new Map();
  /** Obligations a confirmed, verified installation closed, with its transaction hash. */
  const closedRecords = new Map();
  let installAttempts = 0;
  let installAllowance = 0;
  let lastReplacement = null;
  /** Removals of rules earlier sessions installed, by `account:ruleId`: attempted once, never again in this session. */
  const earlierRemovals = new Map();
  /** The attached wallet's rules as stored now, each marked whether it is this wallet's owner rule. */
  async function accountRules(wallet) {
    await network.requireInstance(wallet.contractId, ACCOUNT_WASM);
    await network.requireInstance(wallet.verifier, WEBAUTHN_WASM);
    const read = await network.accountRules(wallet.contractId);
    // Every policy contract the account's rules bind: a rule targeting one is not a grant this wallet installs.
    const bound = boundPolicies(read.rules);
    return { ledger: read.ledger, rules: read.rules.map(({ id, xdr: raw }) => ({ id, xdr: raw, owner: isOwnerRule(wallet, id, raw),
      grant: isGrantRule(raw, id, { account: wallet.contractId, boundPolicies: bound }), summary: ruleSummary(raw, id) })) };
  }
  // A fresh allowance follows only confirmed removal of every tracked attempt. An ambiguous
  // or unrecorded attempt consumes the session; replacement cannot turn it into a retry.
  const replaceable = () => installAttempts > installAllowance && installAttempts === installations.size
    && [...installations.values()].every((held) => held.record.status === 'installed' && held.removal?.status === 'removed');
  let accountCheckRunning = false;
  let liveRunning = false;
  let accountAttempted = false;
  /**
   * The verifier an account creation deployed before the account's own creation was refused unsent. The
   * verifier holds no credential or owner (the account's signer names both), so the next try reuses it
   * once it reads back with the pinned code from a node at or past its creation, rather than paying for
   * a second one.
   */
  let createdVerifier = null;
  let sampleAccount = null;
  let sampleSubmitted = false;
  /** Independent reads at once; every one settles before the first failure is reported. */
  async function settled(reads) {
    const results = await Promise.allSettled(reads);
    const failed = results.find((result) => result.status === 'rejected');
    if (failed) throw failed.reason;
    return results.map((result) => result.value);
  }
  async function sampleOwner(alongside = async () => null) {
    await network.assertNetwork();
    // The account and verifier code and the owner rule are read at once, not one after another; the
    // owner read must still come from at or after both code reads, so a lagging answer is asked again.
    const ownerRule = () => network.view(sampleAccount.wallet.contractId, 'get_context_rule', [xdr.ScVal.scvU32(0)]);
    const [account, verifier, early, also] = await settled([network.requireInstance(sampleAccount.wallet.contractId, ACCOUNT_WASM),
      network.requireInstance(sampleAccount.wallet.verifier, WEBAUTHN_WASM), ownerRule(), alongside()]);
    const after = Math.max(account.ledger, verifier.ledger);
    const observed = early.ledger >= after ? early : await readAfter(ownerRule, after);
    if (observed.ledger < account.ledger || observed.ledger < verifier.ledger
      || observed.ledger - account.ledger > 12 || observed.ledger - verifier.ledger > 12) refuse();
    const ownerRuleXdr = observed.value.toXDR('base64');
    const approval = reviewSample({ ...sampleAccount, ownerRuleXdr, networkId: net.networkId });
    return { ownerRuleXdr, approval, ownerReadLedger: observed.ledger, also };
  }
  // A complete review with one unused installation allowance (initially, or after verified replacement consent).
  const installable = (review) => native !== null && live !== null && review.verification?.complete === true
    && !review.installAttempted && installAttempts === installAllowance;
  /** Replay obligations no confirmed installation has closed yet. */
  const openRecords = () => liveRecords.filter((record) => !closedRecords.has(record));
  /** The owner rule the review matched, read again: it must still be byte-identical. */
  async function ownerRead(wallet, ownerRuleId, ownerRuleXdr) {
    const observed = await network.view(wallet.contractId, 'get_context_rule', [xdr.ScVal.scvU32(ownerRuleId)]);
    const raw = observed.value.toXDR('base64');
    if (raw !== ownerRuleXdr || !Number.isSafeInteger(observed.ledger)) refuse();
    return { ownerRuleXdr: raw, ledger: observed.ledger };
  }
  /**
   * What every installation step re-establishes before it releases or submits anything: the stored
   * four-layer evidence is this review's and recent at the bounded ledger clock, and no signature
   * the wallet released earlier, the live check's included, can still be used or changed anything
   * (`requireNoReplay`, which fails closed). `own` is the obligation of the entry being submitted.
   */
  async function installPreconditions(review, deployment, artifact, own = null) {
    let currentLedger;
    try { currentLedger = await clockedLedger(network); } catch { refuse(); }
    const evidence = installGate({ review, deployment, artifact, currentLedger });
    const replay = await requireNoReplay({ network, records: openRecords().filter((record) => record !== own) });
    return { evidence, replay };
  }
  /** A fresh authority answer for the retained deployment, accepted only with the approved commitment. */
  async function authorityRecheck(review, deployment, ownerRuleXdr) {
    const intent = await toolchain.authority('prepare-install-intent', deployment.request);
    const fresh = reviewIntent({ intent, expected: review.approval.expected, wallet: review.approval.wallet, ownerRuleXdr });
    if (fresh.commitment !== review.approval.commitment || fresh.ownerRuleId !== review.approval.ownerRuleId
      || fresh.observedLedger < review.approval.observedLedger
      || JSON.stringify(fresh.intent.authority.verdict.grant) !== JSON.stringify(review.approval.intent.authority.verdict.grant)) refuse();
    return fresh;
  }
  /** A read from a node at or past `ledger`: a lagging node is asked again, a few times. */
  async function readAfter(read, ledger) {
    for (let attempt = 0; attempt < READBACK_ATTEMPTS; attempt++) {
      const result = await read();
      if (result.ledger >= ledger) return result;
      await pause(READBACK_PAUSE_MS);
    }
    return refuse();
  }
  const readbackAfter = (account, ruleId, ledger) => readAfter(() => network.ruleReadback(account, ruleId), ledger);
  /** The attached account's whole rule listing from a node at or past `ledger`. */
  const listingAfter = (wallet, ledger) => readAfter(() => network.accountRules(wallet.contractId), ledger);
  const markerAfter = (account, policy, ruleId, ledger) => readAfter(() => network.liveState({ account, policy, ruleId }), ledger);
  /**
   * A removal's reads after one anchor ledger: the account's and verifier's pinned code, the owner
   * rule and the rule being removed. They are independent, so they are asked at once: one after
   * another, a slow RPC (seconds a request) cannot fit them in the 12-ledger window removal checks.
   * Each must still come from a node at or past the anchor; a lagging node is asked again. Reads
   * that still miss the window refuse as `rpc_too_slow`; the owner can prepare again. `alongside`
   * is given the anchor.
   */
  async function removalReads(record, owner, ownerRuleXdr, alongside = async () => null) {
    const anchor = await clockedLedger(network);
    const pinned = (contractId, wasmHash) => readAfter(async () => {
      const read = await network.requireInstance(contractId, wasmHash);
      if (read.contractId !== contractId || read.wasmHash !== wasmHash) refuse();
      return { ...read, ledger: Math.min(read.instanceLedger, read.codeLedger) };
    }, anchor);
    // Every read settles before the action answers, so none outlives the request that started it.
    const [account, verifier, fresh, rule, also] = await settled([
      pinned(record.account, ACCOUNT_WASM), pinned(owner.wallet.verifier, WEBAUTHN_WASM),
      readAfter(() => ownerRead(owner.wallet, owner.ownerRuleId, ownerRuleXdr), anchor),
      readAfter(() => network.ruleReadback(record.account, record.ruleId), anchor), alongside(anchor)]);
    return { pins: { anchor, ledgers: [account.instanceLedger, account.codeLedger, verifier.instanceLedger, verifier.codeLedger] },
      fresh, rule, also };
  }
  function removalReadWindow(pins, owner, rule, currentLedger, installedLedger, also = []) {
    if (!Number.isSafeInteger(currentLedger) || currentLedger < pins.anchor || currentLedger - pins.anchor > 12
      || [...pins.ledgers, owner.ledger, rule.ledger, ...also].some((ledger) => !Number.isSafeInteger(ledger)
        || ledger < Math.max(installedLedger, pins.anchor) || ledger > currentLedger || currentLedger - ledger > 12)) {
      throw new SlowReads();
    }
  }
  async function replacementState(held) {
    await network.assertNetwork();
    const anchor = await clockedLedger(network);
    const owner = await ownerRead(held.owner.wallet, held.owner.ownerRuleId, held.owner.ownerRuleXdr);
    if (owner.ledger < anchor || owner.ledger - anchor > 12) refuse();
    // All earlier installations must still be absent, including those removed in earlier cycles.
    for (const previous of installations.values()) {
      const absent = await readbackAfter(previous.record.account, previous.record.ruleId,
        Math.max(owner.ledger, previous.removal.ledger));
      if (absent.status !== 'absent' || absent.ledger - owner.ledger > 12) refuse();
    }
  }
  const importProposal = async (input) => {
      exact(input, ['proposal', 'wallet']);
      const wallet = walletIdentity(input.wallet);
      const proposal = parseGrantProposal(input.proposal, wallet.contractId, net.networkId);
      notPayer(proposal.decisions.delegate);
      await network.assertNetwork();
      await network.requireInstance(wallet.contractId, ACCOUNT_WASM);
      await network.requireInstance(wallet.verifier, WEBAUTHN_WASM);
      const record = await toolchain.record({ transactionHash: proposal.transaction_hash, accountAddress: wallet.contractId });
      const d = proposal.decisions;
      const artifact = await toolchain.generate({ recordId: record.recordId, delegateAddress: d.delegate,
        validUntilLedger: d.valid_until_ledger, maxCalls: d.max_calls, grantName: d.grant_name,
        currentLedger: await network.latestLedger(), proposal });
      return { record, artifact, proposalReview: checkProposalArtifact(proposal, artifact) };
    };
  /** Public summaries, so a lost response can be recovered from `status`. */
  const summaries = () => [...installations.values()].map(({ record, removal, removalAttempted, use, repeat }) => ({
    installationId: record.installationId, status: record.status, account: record.account, ruleId: record.ruleId,
    transactionHash: record.transactionHash, ledger: record.ledger, removalAttempted,
    removal: removal ? { status: removal.status, transactionHash: removal.transactionHash } : null,
    use: use ?? null, repeat: repeat ?? null }));
  const unremoved = (held) => !held.removal && !held.removalAttempted;
  /** An installed one-use grant the automation delegate has not tried to use yet. */
  const usable = (held) => held.record.status === 'installed' && held.grant && delegates.holds(held.grant.delegate) && !held.use && !held.useAttempted && unremoved(held)
    && held.useSignatures < MAX_USE_SIGNATURES;
  // One recorded second try per use; a try whose simulation did not answer may be repeated, a few times.
  const repeatable = (held) => held.use?.status === 'used' && unremoved(held) && !held.repeat && held.repeatSignatures < MAX_REPEAT_SIGNATURES;
  /**
   * What a use or a second try reads before the delegate signs anything: the installed rule exactly as
   * recorded, the policy's call counter for it (`expected`) and, for a real payment, that it can run.
   * The signatures will expire `USE_SIGNATURE_LEDGERS` after the ledger read here, before the grant does.
   */
  async function useReads(held, expected, { payment }) {
    const { record, grant } = held;
    await network.assertNetwork();
    const readLedger = await clockedLedger(network);
    const expiry = readLedger + USE_SIGNATURE_LEDGERS;
    if (expiry >= grant.validUntilLedger) refuse();
    // Every read from a node at or past `readLedger`; the fee payer's sequence too, so a lagging node
    // cannot hand the envelope a stale sequence that the network would refuse after it was sent.
    const [rule, counter, readiness, source] = await settled([
      readAfter(() => network.ruleReadback(record.account, record.ruleId), readLedger),
      readAfter(() => network.callCount({ account: record.account, policy: record.policy, ruleId: record.ruleId }), readLedger),
      payment ? readAfter(() => network.transferReadiness({ account: record.account, recipient: grant.recipient, amount: grant.amount }),
        readLedger) : null,
      readAfter(() => network.sourceCapture(), readLedger)]);
    if (rule.status !== 'present' || rule.xdr !== record.ruleXdr) refuse();
    if (counter.count !== expected) {
      // The policy counted a use this wallet did not make: someone holding the delegate's signatures did.
      if (payment && Number.isSafeInteger(counter.count) && counter.count > 0) {
        throw Object.assign(new Error('wallet action refused; refresh and review again'), { reason: 'grant_already_used' });
      }
      refuse();
    }
    if (payment && (!readiness.recipientExists || !readiness.covered)) refuse();
    // Signed only with enough of the window left to send well before the signatures expire.
    if ((await clockedLedger(network)) + USE_SUBMIT_MIN_LEDGERS > expiry) throw new SlowReads();
    return { readLedger, expiry, source: new Account(network.payerAddress, source.sourceSequence) };
  }
  /** The delegate's two entries for exactly the granted transfer, from a capability that signs once. */
  function signUse(held, capabilityId, { readLedger, expiry }) {
    const { record, grant } = held;
    const capability = delegates.use(capabilityId, grant.delegate, { network_id: net.networkId, account: record.account,
      recipient: grant.recipient, expected_rule_id: record.ruleId, amount: grant.amount, signature_expiration_ledger: expiry,
      read_ledger: readLedger });
    return capability.authorizeTransfer({ network_id: net.networkId, account: record.account, asset: net.nativeAsset, recipient: grant.recipient,
      amount: grant.amount, expected_rule_id: record.ruleId, nonce: nonce(), signature_expiration_ledger: expiry });
  }
  return {
    // What a session on a network the wallet funds nothing on needs from its owner first, read only:
    // the fee payer's funded account, the caps and spending so far, the pinned code on the network
    // (with each missing one's upload command and, when its reproduced Wasm is in `pinnedWasmDir`, its
    // simulated cost) and the live helper. Nothing is signed or sent.
    readiness: async (input) => {
      exact(input, []);
      const payer = await network.payerAccount();
      const pinned = [];
      for (const [name, hash] of [['account', ACCOUNT_WASM], ['verifier', WEBAUTHN_WASM]]) {
        if ((await network.codePresent(hash)).present) { pinned.push({ name, hash, present: true }); continue; }
        const wasm = readPinnedWasm(pinnedWasmDir, hash);
        const cost = wasm ? await network.uploadCost(wasm) : null;
        pinned.push({ name, hash, present: false,
          upload: { ...uploadInstruction(net, pinnedWasmDir, hash), simulatedFeeStroops: cost?.feeStroops ?? null } });
      }
      // Not configured: the deployment steps and, given the reproduced helper Wasm, its upload's simulated cost.
      const helperWasm = live ? null : readPinnedWasm(pinnedWasmDir, LIVE_HELPER_WASM);
      const helperCost = helperWasm ? await network.uploadCost(helperWasm) : null;
      let helper = { configured: false, reviewedHash: LIVE_HELPER_WASM, instruction: HELPER_DEPLOY[net.name],
        uploadSimulatedFeeStroops: helperCost?.feeStroops ?? null };
      if (live) {
        const state = await network.contractLiveness(live.helper);
        helper = { configured: true, contract: live.helper, reviewedHash: LIVE_HELPER_WASM, found: state.found,
          reviewed: state.found && state.wasmHash === LIVE_HELPER_WASM, instanceLiveUntil: state.instanceLiveUntil ?? null,
          ...(state.found ? {} : { instruction: HELPER_DEPLOY[net.name] }) };
      }
      // The live check, the second use and removal's verification read diagnostic events.
      const diagnosticEvents = await network.diagnosticEvents();
      return freezeCopy({ network: net.name, ownerFunded, diagnosticEvents,
        feePayer: { address: network.payerAddress, ...payer },
        fees: { ...fees, spentStroops: network.spentStroops }, pinned, helper });
    },
    'pair-agent': async (input) => {
      if (!agentHandoff) refuse();
      exact(input, ['wallet', 'delegate']);
      const wallet = walletIdentity(input.wallet);
      exact(input.delegate, ['address', 'capabilityId']);
      delegates.check(input.delegate.capabilityId, input.delegate.address);
      return handoff.pair({ wallet, delegate: input.delegate });
    },
    'agent-inbox': async (input) => { exact(input, []); return handoff.view(); },
    'disconnect-agent': async (input) => { exact(input, []); handoff.disconnect(); return { disconnected: true }; },
    'dismiss-agent-proposal': async (input) => { exact(input, ['deliveryId']); return handoff.dismiss(input.deliveryId); },
    'review-agent-proposal': async (input) => {
      exact(input, ['deliveryId', 'wallet', 'delegate']);
      const wallet = walletIdentity(input.wallet);
      exact(input.delegate, ['address', 'capabilityId']);
      delegates.check(input.delegate.capabilityId, input.delegate.address);
      const proposal = handoff.claim(input.deliveryId, { wallet, delegate: input.delegate });
      return importProposal({ proposal, wallet });
    },
    status: async (input) => {
      exact(input, []);
      return { networkId: net.networkId, network: net.name, accountWasm: ACCOUNT_WASM, verifierWasm: WEBAUTHN_WASM,
        maxFeeStroops: fees.maxFeeStroops, maxUploadFeeStroops: fees.maxUploadFeeStroops, maxValidityLedgers: 120,
        // Both caps and what this session has spent, shown before anything is signed.
        fees: { maxFeeStroops: fees.maxFeeStroops, maxUploadFeeStroops: fees.maxUploadFeeStroops,
          sessionSpendCapStroops: fees.sessionSpendCapStroops, spentStroops: network.spentStroops },
        feePayer: { address: network.payerAddress, ownerFunded },
        capabilities: { delegateKey: delegates.available, agentHandoff, record: true, generate: true, importProposal: true, deploy: true, sampleTransfer: true, accountCheck: native !== null,
          liveCheck: live !== null, monitoring: [...installations.values()].some((held) => held.record.status === 'installed' && !held.removal), replacement: replaceable(), install: [...reviews.values()].some(installable),
          lifecycle: [...installations.values()].some((held) => !held.removalAttempted && Number.isSafeInteger(held.record.ruleId)),
          grantUse: [...installations.values()].some(usable), grantRepeat: [...installations.values()].some(repeatable) },
        installations: summaries(), replacement: lastReplacement,
        earlierRemovals: [...earlierRemovals.values()].map(({ ruleId, status, transactionHash }) => ({ ruleId, status, transactionHash })),
        // No installation entry is released while an earlier signature the wallet released is still valid.
        installOpensAfterLedger: openRecords().length ? Math.max(...openRecords().map((r) => r.signatureExpirationLedger)) : null,
        verification: missingVerification() };
    },
    'prepare-account': async (input) => {
      exact(input, ['credentialId', 'publicKey']);
      if (handoff.view().pairingPending || handoff.view().connection) refuse();
      credential(input);
      if (accountAttempted) refuse();
      // Operator-funded, no confirmation is offered while the operator's account cannot pay one
      // transaction: the least the first write needs (`fundPayer`).
      if (ownerFunded) await network.payerCovers(fees.maxFeeStroops);
      // Operator-funded, the wallet deploys two contracts and funds nothing: the owner sends the account its XLM.
      const summary = { credentialId: input.credentialId, publicKey: input.publicKey, accountWasm: ACCOUNT_WASM,
        verifierWasm: WEBAUTHN_WASM, sampleFundingStroops: ownerFunded ? '0' : '10000000', maxFeeStroops: fees.maxFeeStroops,
        maxTotalFeeStroops: (ownerFunded ? 2 : 3) * fees.maxFeeStroops, ownerFunds: ownerFunded,
        sessionSpendCapStroops: fees.sessionSpendCapStroops, spentStroops: network.spentStroops };
      return { action: session.issue('create_account', input), summary };
    },
    'confirm-account': async (input) => {
      exact(input, ['id']);
      return session.consume(input.id, 'create_account', async (selected) => {
        if (handoff.view().pairingPending || handoff.view().connection) refuse();
        if (accountAttempted) refuse();
        accountAttempted = true;
        // Refused before anything left (no funded payer, pinned code missing, a cap), it may be confirmed again.
        const attempt = oneAttempt();
        let verifier, signer, account;
        try {
          await network.assertNetwork();
          // Pinned code is never uploaded by the wallet: a missing one refuses with its upload command (`readiness`).
          await requirePinned(ACCOUNT_WASM);
          await requirePinned(WEBAUTHN_WASM);
          await network.fundPayer();
          if (createdVerifier) {
            // Read again from a node at or past its creation, asked again while the node lags or does not
            // answer. One that still does not read back refuses this try before anything is sent: a
            // second verifier is never created and paid for.
            const kept = createdVerifier;
            await readAfter(async () => {
              try { return { ledger: (await network.requireInstance(kept.contractId, WEBAUTHN_WASM)).instanceLedger }; }
              catch { return { ledger: -1 }; }
            }, kept.receipt.ledger);
            verifier = kept;
          }
          verifier ??= await attempt.send(() => network.create(WEBAUTHN_WASM, [], 'deploy-verifier'));
          createdVerifier = verifier;
          signer = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('External'), new Address(verifier.contractId).toScVal(),
            xdr.ScVal.scvBytes(credential(selected))]);
          account = await attempt.send(() => network.create(ACCOUNT_WASM, [xdr.ScVal.scvVec([signer]), xdr.ScVal.scvMap([])], 'deploy-account'));
        } catch (error) {
          // Nothing left, or a verifier confirmed but not read back, which the network keeps and reads back
          // instead of creating again: the account may be confirmed again. An account confirmed but not read
          // back keeps this spent: its creation names the verifier and the credential, and a try naming
          // others would create and pay for a second account.
          if (attempt.unsent() || (error?.confirmedUnread === true && !verifier)) accountAttempted = false;
          throw error;
        }
        // From a node at or past the deployment: one behind it does not know the account yet, so its
        // failed call is asked again too, a few times.
        const observed = await readAfter(async () => {
          try { return await network.view(account.contractId, 'get_context_rule', [xdr.ScVal.scvU32(0)]); } catch { return { ledger: -1 }; }
        }, account.receipt.ledger);
        if (observed.ledger < account.receipt.ledger || observed.ledger - account.receipt.ledger > 12) refuse();
        freshOwner(observed.value, signer);
        // The disposable fee payer funds the sample; operator-funded, the owner funds the account.
        const funded = ownerFunded ? null : await network.submitOperation(Operation.invokeContractFunction({
          contract: net.nativeAsset, function: 'transfer', args: [
            new Address(network.payerAddress).toScVal(), new Address(account.contractId).toScVal(),
            xdr.ScVal.scvI128(new xdr.Int128Parts({ hi: 0n, lo: 10_000_000n })),
          ],
        }), 'fund-account');
        const wallet = walletIdentity({ contractId: account.contractId, verifier: verifier.contractId, ...selected });
        const descriptor = freezeCopy({ recipient: network.payerAddress, amountStroops: '1000000',
          ownerRuleXdr: observed.value.toXDR('base64') });
        reviewSample({ wallet, descriptor, ownerRuleXdr: descriptor.ownerRuleXdr, networkId: net.networkId });
        sampleAccount = { wallet, descriptor };
        return { wallet, sample: descriptor,
          receipts: [verifier.receipt, account.receipt, funded].filter(Boolean).map(receipt) };
      });
    },
    record: async (input) => {
      exact(input, ['transactionHash', 'wallet']);
      const wallet = walletIdentity(input.wallet);
      if (!HASH.test(input.transactionHash)) refuse();
      await network.assertNetwork();
      await network.requireInstance(wallet.contractId, ACCOUNT_WASM);
      await network.requireInstance(wallet.verifier, WEBAUTHN_WASM);
      return toolchain.record({ transactionHash: input.transactionHash, accountAddress: wallet.contractId });
    },
    'prepare-sample': async (input) => {
      exact(input, ['wallet']);
      const wallet = walletIdentity(input.wallet);
      if (!sampleAccount || sampleSubmitted
        || ['contractId', 'credentialId', 'publicKey', 'verifier'].some((key) => wallet[key] !== sampleAccount.wallet[key])) refuse();
      session.invalidate('sample');
      if (ownerFunded) {
        const ready = await network.transferReadiness({ account: wallet.contractId, recipient: network.payerAddress, amount: SAMPLE_AMOUNT_STROOPS });
        if (!ready.covered) throw because('account_unfunded');
      }
      const observed = await sampleOwner();
      const prepared = await network.prepareSample({ ...sampleAccount, ...observed });
      validateSampleAssembly({ ...prepared, ...observed });
      return { ...prepared, ownerRuleXdr: observed.ownerRuleXdr,
        action: session.issue('sample', { ...prepared, approval: observed.approval, ownerRuleXdr: observed.ownerRuleXdr }) };
    },
    'submit-sample': async (input) => {
      exact(input, ['id', 'signedAuthEntriesXdr']);
      return session.consume(input.id, 'sample', async (prepared) => {
        if (!sampleAccount || sampleSubmitted) refuse();
        // The fee payer is read with the owner check, after its network check; it must not predate the
        // owner read, so a lagging answer is asked again.
        const observed = await sampleOwner(() => network.sourceCapture());
        if (observed.approval.commitment !== prepared.approval.commitment) refuse();
        const source = observed.also.ledger >= observed.ownerReadLedger ? observed.also
          : await readAfter(() => network.sourceCapture(), observed.ownerReadLedger);
        const currentLedger = await network.latestLedger();
        if (source.ledger < observed.ownerReadLedger || currentLedger < source.ledger
          || currentLedger - observed.ownerReadLedger > 12 || currentLedger - source.ledger > 12) refuse();
        // Preserve the preview read order and its original freshness window. A fresh
        // owner read additionally checks that this exact credential still owns the account.
        const limits = { ...prepared.limits, sourceSequence: source.sourceSequence, currentLedger };
        const checked = validateSampleAssembly({ ...prepared, ...observed, limits });
        const signed = await validateSignedAuthorization({ approval: observed.approval, checked,
          signedAuthEntriesXdr: input.signedAuthEntriesXdr, origin: 'http://localhost:3000' });
        sampleSubmitted = true;
        session.invalidate('sample');
        const submitted = await network.submitEnvelope(signed.envelopeXdr, 'sample-transfer');
        if (submitted.returnValue.type !== 'scvVoid') refuse();
        return { transactionHash: submitted.hash, receipt: receipt(submitted) };
      });
    },
    'import-proposal': importProposal,
    generate: async (input) => {
      exact(input, ['recordId', 'delegateAddress', 'validUntilLedger', 'maxCalls', 'grantName']);
      notPayer(input.delegateAddress);
      return toolchain.generate({ ...input, currentLedger: await network.latestLedger() });
    },
    'prepare-deploy': async (input) => {
      exact(input, ['artifactId']);
      const held = toolchain.artifact(input.artifactId);
      const { response: artifact } = held;
      if (attemptedArtifacts.has(input.artifactId) || attemptedArtifacts.size >= 8) refuse();
      // Operator-funded: the upload's simulated cost is shown first, and refused before consent when either cap would be passed.
      // Code already stored (an upload that returned before its creation was refused) is not uploaded again
      // (`confirm-deploy`), so only the policy's creation is simulated, counted and asked of the payer.
      let uploadSimulatedFeeStroops = null, codeStored = null;
      if (ownerFunded) {
        codeStored = (await network.codePresent(artifact.wasmHash)).present === true;
        const cost = codeStored ? null : await network.uploadCost(Buffer.from(held.wasmBase64, 'base64'));
        const uploadFee = cost ? BigInt(cost.feeStroops) : 0n;
        uploadSimulatedFeeStroops = cost?.feeStroops ?? null;
        // A refusal names the operator setting that refused it, the simulated upload cost and the least value that lets it
        // through; with no upload to simulate, it names only the cap.
        const capped = (reason, setting, needed) => (cost ? Object.assign(because(reason),
          { limit: { setting, simulatedFeeStroops: cost.feeStroops, neededStroops: needed.toString() } }) : because(reason));
        if (uploadFee > BigInt(fees.maxUploadFeeStroops)) throw capped('fee_cap', 'maxUploadFeeStroops', uploadFee);
        // The upload unless stored, the policy's creation, and room for an installation and its removal.
        const needed = BigInt(network.spentStroops) + uploadFee + 3n * BigInt(fees.maxFeeStroops);
        if (needed > BigInt(fees.sessionSpendCapStroops)) throw capped('spend_cap', 'sessionSpendCapStroops', needed);
        // And the operator's account must be able to pay the upload, unless stored, and the policy's creation now, before consent.
        await network.payerCovers(uploadFee + BigInt(fees.maxFeeStroops));
      }
      const uploadAllowed = codeStored !== true;
      return { action: session.issue('deploy', { artifactId: input.artifactId, uploadAllowed }), summary: {
        specHash: artifact.specHash, wasmHash: artifact.wasmHash, maxFeeStroops: fees.maxFeeStroops,
        maxUploadFeeStroops: fees.maxUploadFeeStroops,
        maxTotalFeeStroops: (uploadAllowed ? fees.maxUploadFeeStroops : 0) + fees.maxFeeStroops,
        uploadSimulatedFeeStroops, codeStored, sessionSpendCapStroops: fees.sessionSpendCapStroops, spentStroops: network.spentStroops,
      } };
    },
    'confirm-deploy': async (input) => {
      exact(input, ['id']);
      return session.consume(input.id, 'deploy', async ({ artifactId, uploadAllowed }) => {
        if (attemptedArtifacts.has(artifactId)) refuse();
        attemptedArtifacts.add(artifactId);
        // Refused before anything left (no funded payer, a cap), or after an upload or a creation was
        // confirmed but not read back (the network keeps a creation and reads it back instead of creating
        // another), the artifact may be deployed again. The next try finds code this session uploaded
        // stored and does not upload it twice: a node behind that upload cannot report the code absent
        // (`codePresent`). Creation reads the code back by its hash either way.
        const attempt = oneAttempt();
        try {
          const held = toolchain.artifact(artifactId);
          const artifact = held.response;
          await network.fundPayer();
          const stored = (await network.codePresent(artifact.wasmHash)).present === true;
          if (!stored && uploadAllowed !== true) throw because('deployment_quote_stale');
          const upload = stored ? null : await attempt.send(() => network.upload(Buffer.from(held.wasmBase64, 'base64'), artifact.wasmHash));
          const deployed = await attempt.send(() => network.create(artifact.wasmHash, [], 'deploy-policy'));
          const deploymentId = id();
          const request = toolchain.bindingRequest(artifactId, deployed.contractId, `wallet-deployment:${deployed.receipt.hash}`);
          const checked = await toolchain.authority('check-policy-call-surface', request);
          if (!HASH.test(checked.binding_set_hash) || checked.spec_hash !== artifact.specHash) refuse();
          const response = freezeCopy({ deploymentId, policyAddress: deployed.contractId, wasmHash: artifact.wasmHash,
            bindingSet: request.binding_set, bindingSetHash: checked.binding_set_hash,
            receipts: [upload ? receipt(upload) : { status: 'already_stored', wasmHash: artifact.wasmHash }, receipt(deployed.receipt)] });
          deployments.set(deploymentId, { artifactId, request, response });
          return response;
        } catch (error) {
          if (attempt.unsent() || error?.confirmedUnread === true) attemptedArtifacts.delete(artifactId);
          throw error;
        }
      });
    },
    review: async (input) => {
      exact(input, ['deploymentId', 'wallet']);
      if (reviews.size >= 8) refuse();
      const wallet = walletIdentity(input.wallet);
      const deployment = get(deployments, input.deploymentId);
      const { response: artifact } = toolchain.artifact(deployment.artifactId);
      if (artifact.spec.smart_account.address !== wallet.contractId) refuse();
      const intent = await toolchain.authority('prepare-install-intent', deployment.request);
      // The fee payer must be no signer on this account, on any rule, nor the grant's delegate.
      if (payerMentioned(intent.authority?.verdict, network.payerAddress) || payerMentioned(intent.delegate_signers, network.payerAddress)) refuse();
      const expected = { account: wallet.contractId, target: artifact.spec.rules[0].context.contract,
        networkId: net.networkId, specHash: artifact.specHash, bindingSetHash: deployment.response.bindingSetHash,
        registrySnapshotRoot: artifact.spec.registry_snapshot, boundPolicies: [deployment.response.policyAddress], ruleIndex: 0 };
      const choices = intent.authority.verdict.authority_list.filter((entry) =>
        entry.requirement?.kind === 'all_of' && entry.requirement.signers?.length === 1
        && entry.requirement.signers[0].public_key === wallet.publicKey && entry.requirement.signers[0].verifier === wallet.verifier);
      if (!choices.length || choices.length > 32) refuse();
      let ownerRuleXdr;
      for (const choice of choices) {
        const observed = await network.view(wallet.contractId, 'get_context_rule', [xdr.ScVal.scvU32(choice.rule_id)]);
        if (observed.ledger < intent.authority.verdict.observed_ledger || observed.ledger - intent.authority.verdict.observed_ledger > 12) refuse();
        const raw = observed.value.toXDR('base64');
        try { ownerRule(intent, wallet, raw); ownerRuleXdr = raw; break; } catch { /* another full credential may share the public key */ }
      }
      if (!ownerRuleXdr) refuse();
      const approval = reviewIntent({ intent, expected, wallet, ownerRuleXdr });
      const reviewId = id();
      const verification = missingVerification(artifact, deployment.response.bindingSetHash);
      // The proposed chain ID for local execution; a later installation must read NextId again.
      const enumeration = intent.authority.verdict.evidence?.enumeration_evidence;
      const nextRuleId = enumeration?.method === 'bounded_next_id' && Number.isSafeInteger(enumeration.next_id)
        && enumeration.next_id >= 0 && enumeration.next_id <= 0xffffffff ? enumeration.next_id : null;
      reviews.set(reviewId, { approval, deploymentId: input.deploymentId, verification, nextRuleId });
      return freezeCopy({ reviewId, intent, expected, wallet, ownerRuleXdr, verification });
    },
    // A local automation delegate: the key stays in this process; it never becomes an owner signer.
    // Its classic testnet account is created at once through Friendbot: the authority review
    // refuses a grant whose delegate account does not exist, and the host checks its signatures
    // against that account.
    'create-delegate': async (input) => {
      exact(input, []);
      if (!native && !live || handoff.view().pairingPending || handoff.view().connection) refuse();
      // Operator-funded: no delegate key unless the operator supplied one; the grant then names the agent's own key.
      if (!delegates.available) throw because('delegate_key_unavailable');
      const created = delegates.create();
      if (!net.friendbot) {
        // Mainnet: no Friendbot, so the wallet creates no account for the delegate. Until its owner funds it,
        // every check that needs it refuses as `delegate_unfunded`.
        const account = await network.classicAccount(created.address);
        return { ...created, account: { exists: account.exists, minimumStroops: account.minimumStroops } };
      }
      // A key whose account could not be created is dropped, so a retry does not use up a slot.
      try { await network.ensureDelegateAccount(created.address); } catch { delegates.release(created.capabilityId); refuse(); }
      return created;
    },
    // Both local execution layers for one reviewed grant, from one CLI preparation (one run hash).
    // `signal` aborts when the HTTP client disconnects: every child process group is killed and
    // nothing is recorded, so the backend's locks are released without accepting partial evidence.
    'check-account': async (input, { signal } = {}) => {
      exact(input, ['reviewId', 'capabilityId']);
      if (!native || accountCheckRunning || liveRunning) refuse();
      const review = get(reviews, input.reviewId);
      const deployment = get(deployments, review.deploymentId);
      const { response: artifact } = toolchain.artifact(deployment.artifactId);
      const rule = artifact.spec.rules[0];
      const signers = rule.authorization?.signers;
      const delegate = signers?.length === 1 ? signers[0].delegated?.address : undefined;
      const signer = delegates.offline(input.capabilityId, delegate);
      const maxCalls = rule.state?.[0]?.call_count_per_installation?.max_calls;
      const target = capturedCall(artifact.spec);
      let layer, captured;
      // An unsupported shape is reported as such whatever else happens to this check.
      if (!target) {
        captured = targetLayer('unsupported', 'Captured execution supports one exact-amount native XLM transfer from the account '
          + 'to a G account; nothing was captured and the worker did not run.');
      }
      if (!Number.isSafeInteger(maxCalls) || maxCalls < 1 || maxCalls > NATIVE_LIMITS.maxCalls) {
        layer = accountLayer('unsupported', `The native worker supports call caps up to ${NATIVE_LIMITS.maxCalls}; it did not run.`);
        captured ??= targetLayer('unsupported', `The native worker supports call caps up to ${NATIVE_LIMITS.maxCalls}; it did not run.`);
      } else if (review.nextRuleId === null) {
        layer = accountLayer('unavailable', 'The reviewed authority evidence did not establish the next context rule ID.');
        captured ??= targetLayer('unavailable', 'The reviewed authority evidence did not establish the next context rule ID.');
      } else {
        accountCheckRunning = true;
        // Checked before every step: a step already running is killed (a child process) or runs
        // to its own timeout (an operator RPC read), and nothing starts after a disconnect.
        const stopped = () => { if (signal?.aborted) refuse(); };
        try {
          let prepared, source, checked;
          try {
            prepared = await toolchain.prepareDryRun({ artifactId: deployment.artifactId,
              candidate: deployment.request, candidateContextRuleId: review.nextRuleId, signal });
            stopped();
            source = await network.nativeSource(ACCOUNT_WASM);
            stopped();
          } catch {
            stopped();
            // Infrastructure, not the candidate: the CLI preparation or operator RPC read did not complete.
            layer = accountLayer('unavailable', 'CLI preparation or the operator RPC ledger read did not complete; the worker did not run.');
            captured ??= targetLayer('unavailable', 'CLI preparation or the operator RPC ledger read did not complete; the worker did not run.');
          }
          if (!layer) {
            try {
              checked = checkDryRunPreparation(prepared.output, { specHash: artifact.specHash,
                bindingSetHash: deployment.response.bindingSetHash, accountAddress: artifact.spec.smart_account.address,
                delegateAddress: delegate, policyAddress: deployment.response.policyAddress, policyCodeHash: artifact.wasmHash,
                candidateContextRuleId: review.nextRuleId, sourceLedger: source.ledger.sequence, networkId: net.networkId });
            } catch {
              layer = accountLayer('failed', 'Preparation evidence, the native worker or its report was refused; no evidence accepted.');
              captured ??= targetLayer('failed', 'The CLI preparation evidence was refused; the worker did not run.');
            }
          }
          if (!layer) {
            try {
              layer = await runAccountExecution({ executable: native.executable, run: native.run, signer, maxCalls, signal,
                jobText: nativeJobText(prepared.request, source.accountWasmBase64, source.ledger), ...checked });
            } catch {
              layer = accountLayer('failed', 'Preparation evidence, the native worker or its report was refused; no evidence accepted.');
            }
          }
          stopped();
          let capture, envelope, notBefore;
          const incomplete = () => targetLayer('unavailable',
            'capture-target or the operator RPC read did not complete; the worker did not run.');
          if (!captured) {
            try { envelope = await network.targetEnvelope(target.call); } catch { captured = incomplete(); }
            stopped();
          }
          if (!captured) {
            try { notBefore = await network.latestLedger(); } catch { captured = incomplete(); }
            stopped();
          }
          if (!captured) {
            // Only this call's rejection may carry a target code: the toolchain surfaces it from
            // capture-target's own refusal and from nothing else.
            try {
              capture = { notBefore, value: await toolchain.captureTarget(envelope, { signal }) };
            } catch (error) {
              stopped();
              // The call's own outcome in the operator RPC's record-mode simulation, before the
              // worker: the target, or the simulator, not the candidate's policy. No evidence.
              if (error?.code === 'E_TARGET_REFUSED') {
                captured = targetLayer('failed', 'The target refused the exact transfer, or the operator RPC\'s simulator failed, '
                  + 'in record-mode simulation, for example for an insufficient balance or a missing recipient; the endpoint '
                  + 'does not say which. The worker did not run.');
              } else if (error?.code === 'E_TARGET_ARCHIVED') {
                captured = targetLayer('failed', 'The exact call\'s target state is archived and needs restoration, which capture '
                  + 'does not perform; the worker did not run.');
              } else {
                captured = incomplete();
              }
            }
            stopped();
          }
          const observed = capture?.value?.observed_ledger;
          if (!captured && Number.isSafeInteger(observed)
            && (observed < capture.notBefore || observed - capture.notBefore > FRESHNESS_LEDGERS)) {
            // A lagging or slow endpoint: no current-state evidence was obtained, which says nothing about the candidate.
            captured = targetLayer('unavailable', 'The capture was not from the current ledger window; the worker did not run.');
          }
          if (!captured) {
            try {
              const checkedCapture = checkTargetCapture(capture.value, { call: target.call, accountAddress: target.accountAddress,
                recipient: target.recipient, notBefore: capture.notBefore, networkId: net.networkId });
              const validUntil = rule.valid_until?.ledger;
              // A call based on the capture lands at the next ledger or later, where such a grant no longer applies.
              if (Number.isSafeInteger(validUntil) && checkedCapture.observedLedger >= validUntil) {
                captured = targetLayer('unavailable', 'The grant expires at or before the captured ledger; the worker did not run.');
              } else {
                captured = await runCapturedExecution({ executable: native.executable, run: native.run, signer, maxCalls, signal,
                  jobText: capturedJobText(prepared.request, source.accountWasmBase64, checkedCapture),
                  expected: { networkId: net.networkId, runHash: checked.expected.runHash, accountAddress: target.accountAddress, delegateAddress: delegate,
                    policyAddress: deployment.response.policyAddress, policyCodeHash: artifact.wasmHash,
                    candidateContextRuleId: review.nextRuleId, observedLedger: checkedCapture.observedLedger,
                    captureHash: checkedCapture.captureHash, recipient: target.recipient, amount: target.amount } });
              }
            } catch {
              captured = targetLayer('failed', 'The capture, the native worker or its report was refused; no evidence accepted.');
            }
          }
          stopped();
        } finally { accountCheckRunning = false; }
      }
      const current = reviews.get(input.reviewId);
      const verification = missingVerification(artifact, deployment.response.bindingSetHash, layer, captured, current.liveLayer);
      reviews.set(input.reviewId, { ...current, accountLayer: layer, targetLayer: captured, verification });
      return freezeCopy({ reviewId: input.reviewId, verification });
    },
    // The live-enforcement layer (live-check.mjs): prepare the consent statement; nothing signable yet.
    'prepare-live': async (input) => {
      exact(input, ['reviewId', 'capabilityId']);
      if (!live || accountCheckRunning || liveRunning) refuse();
      const review = get(reviews, input.reviewId);
      const deployment = get(deployments, review.deploymentId);
      const { response: artifact } = toolchain.artifact(deployment.artifactId);
      const delegate = artifact.spec.rules?.[0]?.authorization?.signers?.[0]?.delegated?.address;
      delegates.check(input.capabilityId, delegate);
      session.invalidate('live');
      session.invalidate('live_sign');
      await requireEarlierAuthorizationExpiry(review.approval.wallet.contractId);
      // Earlier signatures still valid: a new check would add more before the replay check can run.
      if (liveRecords.length && (await clockedLedger(network)) <= Math.max(...liveRecords.map((r) => r.signatureExpirationLedger))) {
        throw Object.assign(new Error('wallet action refused; refresh and review again'), { reason: 'signatures_still_valid' });
      }
      const result = await prepareLive({ network, helper: live.helper, approval: review.approval, spec: artifact.spec,
        policyAddress: deployment.response.policyAddress, policyCodeHash: artifact.wasmHash, nextRuleId: review.nextRuleId });
      if (result.layer) {
        const current = reviews.get(input.reviewId);
        const verification = missingVerification(artifact, deployment.response.bindingSetHash, current.accountLayer, current.targetLayer,
          result.layer);
        reviews.set(input.reviewId, { ...current, liveLayer: result.layer, verification });
        return freezeCopy({ reviewId: input.reviewId, verification, live: null });
      }
      const p = result.prepared;
      const action = session.issue('live', { reviewId: input.reviewId, capabilityId: input.capabilityId, prepared: p });
      return freezeCopy({ reviewId: input.reviewId, verification: review.verification, live: { action, display: p.display,
        statementSha256: p.statementSha256, inputs: { helper: p.helper.contract, policyCodeHash: artifact.wasmHash,
          expectedRuleId: p.cases[0].expected_rule_id, currentLedger: p.currentLedger,
          signatureExpirationLedger: p.cases[0].signature_expiration_ledger } } });
    },
    // Consent to exactly the prepared statement. Only now is the replay obligation recorded and the
    // unsigned owner entry, with a fresh nonce, released for the passkey.
    'consent-live': async (input) => {
      exact(input, ['id', 'statementSha256']);
      return session.consume(input.id, 'live', async (held) => {
        if (!live || input.statementSha256 !== held.prepared.statementSha256) refuse();
        const review = get(reviews, held.reviewId);
        const consentLedger = await consentWindow({ network, prepared: held.prepared });
        await requireEarlierAuthorizationExpiry(review.approval.wallet.contractId, Math.min(consentLedger, held.prepared.snapshot.ledger));
        const record = replayRecord(held.prepared);
        network.recordLiveObligation(record);
        liveRecords.push(record);
        const ownerEntryXdr = ownerEntry({ approval: review.approval, prepared: held.prepared });
        const action = session.issue('live_sign', { ...held, ownerEntryXdr });
        return freezeCopy({ action, ownerEntryXdr, signatureExpirationLedger: record.signatureExpirationLedger });
      });
    },
    // The owner's passkey signature, then the delegate's, both simulations and their validation.
    // A disconnect stops it before the next step and records nothing.
    'run-live': async (input, { signal } = {}) => {
      exact(input, ['id', 'signedAuthEntriesXdr']);
      return session.consume(input.id, 'live_sign', async (held) => {
        if (!live || liveRunning || accountCheckRunning) refuse();
        const review = get(reviews, held.reviewId);
        const deployment = get(deployments, review.deploymentId);
        const { response: artifact } = toolchain.artifact(deployment.artifactId);
        const stopped = () => { if (signal?.aborted) refuse(); };
        liveRunning = true;
        try {
          const mintCapability = (approved) => delegates.live(held.capabilityId, held.prepared.cases[0].delegate, approved);
          const liveLayer = await runLive({ network, mintCapability, prepared: held.prepared, approval: review.approval,
            ownerEntryXdr: held.ownerEntryXdr, signedAuthEntriesXdr: input.signedAuthEntriesXdr, stopped });
          stopped();
          const current = reviews.get(held.reviewId);
          const verification = missingVerification(artifact, deployment.response.bindingSetHash, current.accountLayer, current.targetLayer,
            liveLayer);
          reviews.set(held.reviewId, { ...current, liveLayer, verification });
          return freezeCopy({ reviewId: held.reviewId, verification });
        } finally { liveRunning = false; }
      });
    },
    // After every live-check signature has expired: did anything they authorize happen?
    'check-replay': async (input) => {
      exact(input, []);
      if (!liveRecords.length) refuse();
      const open = openRecords();
      // Every obligation was closed by this session's own confirmed installation, which used the last one.
      if (!open.length) return freezeCopy({ replay: { status: 'closed', closedBy: [...new Set(closedRecords.values())] } });
      return freezeCopy({ replay: await replayStatus({ network, records: open }) });
    },
    // Installation, step 1: only for a review whose four layers all passed on recent evidence, after
    // the replay check. The CLI assembles the unsigned transaction and re-runs the authority check;
    // the wallet re-validates every field, journals the entry as a replay obligation (a passkey may
    // sign it from now on) and only then releases it with its consent display.
    assemble: async (input) => {
      exact(input, ['reviewId']);
      const review = get(reviews, input.reviewId);
      if (!installable(review) || accountCheckRunning || liveRunning || network.canSubmit !== true) refuse();
      const deployment = get(deployments, review.deploymentId);
      const { response: artifact } = toolchain.artifact(deployment.artifactId);
      await network.assertNetwork();
      // No entry is released for the passkey while the fee payer cannot pay the installation (operator-funded).
      await network.payerCovers(fees.maxFeeStroops);
      await installPreconditions(review, deployment, artifact);
      const assembly = await toolchain.authority('assemble-install-transaction', { intent_request: deployment.request,
        fee_payer: network.payerAddress, max_fee_stroops: fees.maxFeeStroops, validity_ledgers: INSTALL_VALIDITY_LEDGERS });
      // Both after the CLI's observation, and independent: asked at once, then the latest ledger.
      const [owner, source] = await Promise.all([
        ownerRead(review.approval.wallet, review.approval.ownerRuleId, review.approval.ownerRuleXdr), network.sourceCapture()]);
      const currentLedger = await network.latestLedger();
      const observed = assembly?.intent?.authority?.verdict?.observed_ledger;
      if (!Number.isSafeInteger(observed) || owner.ledger < observed || owner.ledger - observed > 12 || source.ledger < observed
        || source.ledger - observed > 12) refuse();
      const limits = { feePayer: network.payerAddress, sourceSequence: source.sourceSequence, maxFeeStroops: fees.maxFeeStroops,
        validityLedgers: INSTALL_VALIDITY_LEDGERS, currentLedger };
      const checked = validateAssembly({ approval: review.approval, assembly, ownerRuleXdr: owner.ownerRuleXdr, limits });
      const display = installConsent({ approval: review.approval, checked, spec: artifact.spec, maxFeeStroops: fees.maxFeeStroops,
        ruleId: review.nextRuleId, operatorFunded: ownerFunded });
      const snapshot = await network.liveState({ account: review.approval.wallet.contractId,
        policy: deployment.response.policyAddress, ruleId: review.nextRuleId });
      // Assembly and the subsequent reads take time. Recheck the bounded ledger clock before
      // recording any signing obligation or releasing an owner entry to the browser.
      const releaseLedger = await clockedLedger(network);
      await requireEarlierAuthorizationExpiry(review.approval.wallet.contractId, Math.min(releaseLedger, snapshot.ledger, observed));
      installGate({ review, deployment, artifact, currentLedger: releaseLedger });
      limits.currentLedger = releaseLedger;
      validateAssembly({ approval: review.approval, assembly, ownerRuleXdr: owner.ownerRuleXdr, limits });
      if (releaseLedger + 1 >= checked.maxLedger) refuse();
      const obligation = freezeCopy({ signatureExpirationLedger: checked.expirationLedger, snapshot,
        consentStatementSha256: createHash('sha256').update(JSON.stringify(display)).digest('hex') });
      session.invalidate('install');
      network.recordInstallObligation(obligation);
      liveRecords.push(obligation);
      const action = session.issue('install', { reviewId: input.reviewId, checked, display, obligation: liveRecords.length - 1 });
      return freezeCopy({ action, reviewId: input.reviewId, verification: review.verification, assembly,
        ownerRuleXdr: owner.ownerRuleXdr, limits, display });
    },
    // Installation, step 2: the owner's passkey signature of exactly the released entry. Consuming the
    // action spends the review whatever follows, unless the fee payer refuses before signing (below).
    // Everything the gate depends on is read again; the fee
    // payer then enforce-simulates, signs, journals and submits once, and the result is recorded first
    // as confirmed and counts as installed only with the account's own event and a read-back.
    submit: async (input) => {
      exact(input, ['id', 'signedAuthEntriesXdr']);
      return session.consume(input.id, 'install', async (held) => {
        const review = get(reviews, held.reviewId);
        if (!installable(review) || accountCheckRunning || liveRunning || network.canSubmit !== true) refuse();
        reviews.set(held.reviewId, { ...review, installAttempted: true });
        installAttempts++;
        const deployment = get(deployments, review.deploymentId);
        const { response: artifact } = toolchain.artifact(deployment.artifactId);
        const { approval } = review;
        const own = liveRecords[held.obligation];
        await network.assertNetwork();
        await installPreconditions(review, deployment, artifact, own);
        // The CLI recheck first: it builds and scans, so ledgers close while it runs. The reads it is
        // compared with come after it, within 12 ledgers of its observation.
        const fresh = await authorityRecheck(review, deployment, approval.ownerRuleXdr);
        const [owner, source] = await Promise.all([ownerRead(approval.wallet, approval.ownerRuleId, approval.ownerRuleXdr),
          network.sourceCapture()]);
        const currentLedger = await network.latestLedger();
        if (source.sourceSequence !== String(sourceOf(held.checked.envelopeXdr))
          || currentLedger < fresh.observedLedger || currentLedger - fresh.observedLedger > 12
          || owner.ledger < fresh.observedLedger || owner.ledger - fresh.observedLedger > 12
          || currentLedger + 1 >= held.checked.maxLedger) refuse();
        // The recheck took time: the evidence must still be recent at the ledger read after it.
        installGate({ review, deployment, artifact, currentLedger });
        const signed = await validateSignedAuthorization({ approval, checked: held.checked,
          signedAuthEntriesXdr: input.signedAuthEntriesXdr, origin: LIVE_ORIGIN });
        session.invalidate('install');
        // Refused before the fee payer signed (the counted spend unmoved, no submission uncertain: the payer
        // cannot pay, a cap), nothing left and the review keeps its attempt. The entry released for it stays
        // an open obligation, so the next is released only once this one has expired unused.
        const before = network.spentStroops;
        let submitted;
        try { submitted = await network.submitEnvelope(signed.envelopeXdr, 'install-policy'); } catch (error) {
          if (network.spentStroops === before && network.canSubmit === true) {
            reviews.set(held.reviewId, { ...get(reviews, held.reviewId), installAttempted: false });
            installAttempts--;
          }
          throw error;
        }
        const account = approval.wallet.contractId;
        const policy = deployment.response.policyAddress;
        // Confirmed: keep its identity before any verification can refuse, so it can still be seen and removed.
        const installationId = id();
        const owners = { wallet: approval.wallet, ownerRuleId: approval.ownerRuleId, ownerRuleXdr: approval.ownerRuleXdr };
        installations.set(installationId, { record: freezeCopy({ installationId, status: 'confirmed_unverified', account, policy,
          ruleId: addedRuleId(submitted, account), transactionHash: submitted.hash, ledger: submitted.ledger,
          policyCodeHash: artifact.wasmHash, ruleXdr: null }),
        owner: owners, removalAttempted: false, removal: null });
        let record;
        try {
          const event = verifyInstallation({ submitted, intent: approval.intent, ruleId: review.nextRuleId });
          const readback = await readbackAfter(account, event.ruleId, event.ledger);
          if (readback.status !== 'present' || readback.xdr !== event.ruleXdr) refuse();
          const marker = await markerAfter(account, policy, event.ruleId, event.ledger);
          if (marker.installed !== true) refuse();
          const live = review.liveLayer.evidence;
          record = freezeCopy({ installationId, status: 'installed', network: net.name, networkId: net.networkId,
            account, ruleId: event.ruleId, transactionHash: event.transactionHash, ledger: event.ledger, trust: 'rpc_reported',
            feeChargedStroops: submitted.feeChargedStroops ?? null,
            policy, policyCodeHash: artifact.wasmHash, specHash: artifact.specHash, bindingSetHash: deployment.response.bindingSetHash,
            delegate: approval.intent.delegate_signers[0].address, validUntilLedger: approval.intent.valid_until_ledger,
            authorityCommitment: approval.commitment, verificationRunId: review.verification.runId,
            layers: review.verification.layers.map((layer) => ({ layer: layer.layer, status: layer.status })),
            evidenceLedgers: { captured: review.targetLayer.evidence.observedLedger, live: live.cases.map((c) => c.simulationLedger) },
            liveCheck: { consentStatementSha256: live.consentStatementSha256, signatureExpirationLedger: live.signatureExpirationLedger },
            event: { name: 'context_rule_added', ruleId: event.ruleId, transactionHash: event.transactionHash, ledger: event.ledger },
            ruleXdr: event.ruleXdr,
            readback: { rule: 'matched', ledger: readback.ledger, policyMarker: 'installed', markerLedger: marker.ledger },
            owner: OWNER });
        } catch {
          // Confirmed but not verified: no installation record; the confirmed identity stays listed in `status`.
          refuse();
        }
        // A one-use exact native transfer is what the automation delegate can use from the page (`use-grant`).
        const shape = liveShape({ spec: artifact.spec, intent: approval.intent, wallet: approval.wallet, networkId: approval.networkId });
        const grant = shape.supported && shape.maxCalls === 1 && Number.isSafeInteger(approval.intent.valid_until_ledger)
          ? freezeCopy({ delegate: shape.delegate, recipient: shape.recipient, amount: shape.amount, maxCalls: 1,
            validUntilLedger: approval.intent.valid_until_ledger }) : null;
        installations.set(installationId, { record, owner: owners, removalAttempted: false, removal: null, monitorCandidate: deployment.request,
          grant, useAttempted: false, use: null, repeat: null, useSignatures: 0, repeatSignatures: 0 });
        // This installation used its own entry; every earlier signature had expired unused (checked above).
        for (const obligation of openRecords()) closedRecords.set(obligation, record.transactionHash);
        return freezeCopy({ receipt: receipt(submitted), installation: record });
      });
    },
    // The automation delegate uses the installed grant once, for real and alone: no owner signature is
    // asked. Its key signs exactly the granted transfer under the installed rule, once, for a short
    // window; the fee payer submits it once. Counted only with the asset's transfer event and the
    // policy's counter read at 1 at or after the payment's ledger.
    'use-grant': async (input) => {
      exact(input, ['installationId', 'capabilityId']);
      const held = get(installations, input.installationId);
      if (!usable(held) || liveRunning || accountCheckRunning || network.canSubmit !== true) refuse();
      const { record, grant } = held;
      delegates.check(input.capabilityId, grant.delegate);
      const window = await useReads(held, 0, { payment: true });
      if (!usable(held)) refuse();
      held.useSignatures++;
      const envelopeXdr = useEnvelope(net, window.source, { account: record.account, recipient: grant.recipient, amount: grant.amount },
        signUse(held, input.capabilityId, window), window);
      // Sent only with enough of the signatures' window left to land well before they expire.
      if (held.use || held.useAttempted || !unremoved(held) || network.canSubmit !== true) refuse();
      if ((await clockedLedger(network)) + USE_SUBMIT_MIN_LEDGERS > window.expiry) throw new SlowReads();
      // Spent from here: a use that may have reached the network is never attempted again. A refusal
      // that leaves the fee payer able to submit sent nothing.
      held.useAttempted = true;
      let submitted;
      try { submitted = await network.submitEnvelope(envelopeXdr, 'use-grant'); } catch (error) {
        if (network.canSubmit === true) held.useAttempted = false;
        rethrow(error);
      }
      // Confirmed: listed before any verification can refuse.
      held.use = freezeCopy({ status: 'confirmed_unverified', transactionHash: submitted.hash });
      let after;
      try {
        if (submitted.returnValue?.type !== 'scvVoid'
          || !transferredExactly(net, submitted.events, { account: record.account, recipient: grant.recipient, amount: grant.amount })) refuse();
        after = await readAfter(() => network.callCount({ account: record.account, policy: record.policy, ruleId: record.ruleId }), submitted.ledger);
        if (after.count !== 1) refuse();
      } catch { refuse(); }
      held.use = freezeCopy({ status: 'used', installationId: record.installationId, ruleId: record.ruleId, transactionHash: submitted.hash,
        ledger: submitted.ledger, trust: submitted.trust, amountStroops: grant.amount, recipient: grant.recipient, delegate: grant.delegate,
        callCount: { before: 0, after: 1, max: 1, readLedger: after.ledger }, signedBy: 'automation_delegate_only', ownerAsked: false,
        feeChargedStroops: submitted.feeChargedStroops ?? null });
      return freezeCopy({ receipt: receipt(submitted), use: held.use });
    },
    // The same transfer again after a verified use, under fresh signatures, simulated in enforce mode and
    // never submitted. Recorded as a refusal only when it is the policy's own call cap
    // (`validateRepeatedUse`); a permit is recorded as the cap not holding.
    'try-grant-again': async (input) => {
      exact(input, ['installationId', 'capabilityId']);
      const held = get(installations, input.installationId);
      if (!repeatable(held) || liveRunning || accountCheckRunning) refuse();
      const { record, grant } = held;
      delegates.check(input.capabilityId, grant.delegate);
      const window = await useReads(held, 1, { payment: false });
      if (!repeatable(held)) refuse();
      held.repeatSignatures++;
      const envelopeXdr = useEnvelope(net, window.source, { account: record.account, recipient: grant.recipient, amount: grant.amount },
        signUse(held, input.capabilityId, window), window);
      const simulation = await network.simulateRaw(envelopeXdr);
      // Judged only on an answer from a node at or past the payment, where the counter already reads 1.
      const verdict = validateRepeatedUse({ intent: { network_id: net.networkId, account: record.account, policy: record.policy,
        delegate: grant.delegate, recipient: grant.recipient, amount: grant.amount, rule_id: record.ruleId,
        signature_expiration_ledger: window.expiry, min_ledger: held.use.ledger }, envelopeXdr, simulation });
      const judged = freezeCopy({ ...verdict, usedBy: held.use.transactionHash, account: record.account, policy: record.policy,
        ruleId: record.ruleId, signatureExpirationLedger: window.expiry });
      // A refusal by the cap, or a permit of exactly this envelope, is the verdict; any other answer
      // says nothing about the cap, and the try may be made again.
      if (verdict.outcome === 'deny' || verdict.reason === 'permitted') held.repeat = judged;
      network.recordRepeatedUse({ outcome: verdict.outcome, reason: verdict.reason, code: verdict.code ?? null,
        simulationLedger: verdict.simulation_ledger ?? null, signatureExpirationLedger: window.expiry, usedBy: held.use.transactionHash,
        account: record.account, policy: record.policy, ruleId: record.ruleId, submitted: false });
      return freezeCopy({ repeat: judged });
    },
    'monitor-grant': async (input) => {
      exact(input, ['installationId']);
      const held = get(installations, input.installationId);
      if (held.removal || held.record.status !== 'installed') refuse();
      const observation = await monitorInstallation({ network, toolchain, record: held.record, owner: held.owner, candidate: held.monitorCandidate });
      held.lastMonitor = observation;
      return observation;
    },
    // Revoke first, then explicitly acknowledge the fresh budget. No add_context_rule is released
    // here. Every prior review/deployment/action is discarded; artifact IDs already attempted for deployment stay spent.
    'prepare-replacement': async (input) => {
      exact(input, ['installationId']);
      if (!replaceable() || accountCheckRunning || liveRunning) refuse();
      const held = get(installations, input.installationId);
      if (input.installationId !== [...installations.keys()].at(-1)) refuse();
      const display = replacementConsent({ installation: held.record, removal: held.removal });
      await replacementState(held);
      session.invalidate('replacement');
      const action = session.issue('replacement', { installationId: input.installationId, attempts: installAttempts, display });
      return freezeCopy({ action, display });
    },
    'confirm-replacement': async (input) => {
      exact(input, ['id', 'consent']);
      if (input.consent !== 'previously_used_authority_plus_new_cap') refuse();
      return session.consume(input.id, 'replacement', async ({ installationId, attempts, display }) => {
        if (!replaceable() || attempts !== installAttempts || accountCheckRunning || liveRunning) refuse();
        const held = get(installations, installationId);
        if (JSON.stringify(display) !== JSON.stringify(replacementConsent({ installation: held.record, removal: held.removal }))) refuse();
        await replacementState(held);
        // An earlier released but unsigned install entry may still be signed later. Re-establish
        // its expiry and unchanged snapshot rather than treating UI cancellation as revocation.
        const open = openRecords();
        if (open.length) await requireNoReplay({ network, records: open });
        for (const kind of ['create_account', 'record', 'generate', 'deploy', 'install', 'submit', 'restore', 'revoke', 'reconfigure', 'sample',
          'live', 'live_sign', 'replacement']) session.invalidate(kind);
        reviews.clear(); deployments.clear();
        installAllowance = installAttempts;
        lastReplacement = freezeCopy({ replacementReady: true, actionId: input.id, display });
        return lastReplacement;
      });
    },
    // The attached wallet's rules as the account stores them now: what an earlier session may have
    // installed, for removal. Read only.
    'account-rules': async (input) => {
      exact(input, ['wallet']);
      const wallet = walletIdentity(input.wallet);
      return freezeCopy(await accountRules(wallet));
    },
    // Removal of a rule an earlier backend session installed, which this one holds no record of. The
    // rule is bound by its exact current bytes, read again before release and before submission. Only a
    // grant-shaped rule is removed (`isGrantRule`): never the owner rule, a rule naming the owner's
    // passkey, or a recovery or admin rule. Whether another rule binds its target as a policy is decided
    // from the account's whole rule listing, read again inside the removal's window each time.
    // Otherwise as `prepare-revoke`.
    'prepare-earlier-revoke': async (input) => {
      exact(input, ['wallet', 'ruleId']);
      const wallet = walletIdentity(input.wallet);
      const ruleId = input.ruleId;
      if (!Number.isSafeInteger(ruleId) || ruleId < 1 || ruleId > 0xffffffff || earlierRemovals.has(`${wallet.contractId}:${ruleId}`)
        || [...installations.values()].some((held) => held.record.account === wallet.contractId && held.record.ruleId === ruleId)) refuse();
      const listed = await accountRules(wallet);
      const owner = listed.rules.find((rule) => rule.owner);
      const target = listed.rules.find((rule) => rule.id === ruleId);
      if (!owner || !target || target.owner || !target.grant) refuse();
      // A restarted backend has funded nothing yet: the removal's own fee payer is checked (operator-funded:
      // the operator's account, then this removal's fee against its balance) or funded (the disposable
      // testnet key: Friendbot) here, so removal never waits for a deployment.
      await network.fundRemoval();
      session.invalidate('revoke');
      const record = { account: wallet.contractId, ruleId, ledger: 0 };
      const ownerRef = { wallet, ownerRuleId: owner.id, ownerRuleXdr: owner.xdr };
      const { pins, fresh, rule, also: rules } = await removalReads(record, ownerRef, owner.xdr, (anchor) => listingAfter(wallet, anchor));
      if (rule.status !== 'present' || rule.xdr !== target.xdr) refuse();
      const approval = reviewRemoval({ ...ownerRef, ownerRuleXdr: fresh.ownerRuleXdr, networkId: net.networkId,
        installation: { account: wallet.contractId, ruleId, transactionHash: null, ruleXdr: rule.xdr }, listedRules: rules.rules });
      const prepared = await network.prepareRemoval({ wallet, ruleId, ownerReadLedger: fresh.ledger });
      const checked = validateRemovalAssembly({ approval, assembly: prepared.assembly, ownerRuleXdr: fresh.ownerRuleXdr, limits: prepared.limits });
      const releaseLedger = await clockedLedger(network);
      removalReadWindow(pins, fresh, rule, releaseLedger, 0, [rules.ledger]);
      if (releaseLedger + 1 >= checked.maxLedger) refuse();
      const display = revokeConsent({ approval, checked, maxFeeStroops: fees.maxFeeStroops });
      const action = session.issue('revoke', { earlier: { wallet, ownerRuleId: owner.id }, approval, checked, ruleXdr: rule.xdr });
      return freezeCopy({ action, assembly: prepared.assembly, ownerRuleXdr: fresh.ownerRuleXdr, limits: prepared.limits, display,
        ruleXdr: rule.xdr });
    },
    'confirm-earlier-revoke': async (input) => {
      exact(input, ['id', 'signedAuthEntriesXdr']);
      return session.consume(input.id, 'revoke', async ({ earlier, approval, checked, ruleXdr }) => {
        if (!earlier) refuse();
        await network.fundRemoval();
        if (network.canSubmitRemoval !== true) refuse();
        const { account, ruleId } = approval.installation;
        const key = `${account}:${ruleId}`;
        if (earlierRemovals.has(key)) refuse();
        const record = { account, ruleId, ledger: 0 };
        const ownerRef = { wallet: earlier.wallet, ownerRuleId: earlier.ownerRuleId };
        const { pins, fresh, rule, also: [source, rules] } = await removalReads(record, ownerRef, approval.ownerRuleXdr,
          (anchor) => settled([network.sourceCapture(), listingAfter(earlier.wallet, anchor)]));
        const currentLedger = await network.latestLedger();
        removalReadWindow(pins, fresh, rule, currentLedger, 0, [rules.ledger]);
        if (rule.status !== 'present' || rule.xdr !== ruleXdr || source.sourceSequence !== String(sourceOf(checked.envelopeXdr))
          || currentLedger + 1 >= checked.maxLedger || currentLedger < fresh.ledger || currentLedger - fresh.ledger > 12) refuse();
        // Still a grant against the rules listed now: the same approval, reviewed again from the fresh listing.
        if (reviewRemoval({ wallet: approval.wallet, ownerRuleId: approval.ownerRuleId, ownerRuleXdr: approval.ownerRuleXdr,
          networkId: approval.networkId, installation: approval.installation, listedRules: rules.rules }).commitment !== approval.commitment) refuse();
        const signed = await validateSignedAuthorization({ approval, checked, signedAuthEntriesXdr: input.signedAuthEntriesXdr,
          origin: LIVE_ORIGIN });
        session.invalidate('revoke');
        // Spent from here, as for an in-session removal: one that may have reached the network is never prepared again.
        earlierRemovals.set(key, { ruleId, status: 'attempted', transactionHash: null });
        let submitted;
        try { submitted = await network.submitEnvelope(signed.envelopeXdr, 'revoke-policy', { account }); } catch (error) {
          if (network.canSubmitRemoval === true) earlierRemovals.delete(key);
          rethrow(error);
        }
        earlierRemovals.set(key, { ruleId, status: 'confirmed_unverified', transactionHash: submitted.hash });
        let removal;
        try {
          const event = verifyRemoval({ submitted, account, ruleId });
          const readback = await readbackAfter(account, ruleId, event.ledger);
          if (readback.status !== 'absent') refuse();
          removal = freezeCopy({ status: 'removed', ruleId, transactionHash: event.transactionHash, ledger: event.ledger,
            event: 'verified', ruleReadback: 'absent', readbackLedger: readback.ledger, fromEarlierSession: true,
            policyCleanup: 'not_checked', cleanupLedger: null, owner: OWNER });
        } catch { refuse(); }
        earlierRemovals.set(key, { ruleId, status: 'removed', transactionHash: removal.transactionHash });
        return freezeCopy({ receipt: receipt(submitted), removal });
      });
    },
    // Revocation, step 1: the recorded rule must still be on the account (exactly as installed, for a
    // verified installation), and the owner rule unchanged; the fee payer's record-mode simulation
    // drafts the unsigned removal, which is validated before it is released.
    'prepare-revoke': async (input) => {
      exact(input, ['installationId']);
      const held = get(installations, input.installationId);
      const { record, owner } = held;
      if (held.removalAttempted || !Number.isSafeInteger(record.ruleId)) refuse();
      await network.fundRemoval();
      session.invalidate('revoke');
      // The anchor's ledger clock checks the network first.
      const { pins, fresh, rule } = await removalReads(record, owner, owner.ownerRuleXdr);
      if (rule.status !== 'present') refuse();
      let configurationChange = null;
      if (record.ruleXdr === null) {
        if (!xdr.ScVal.fromXDR(rule.xdr, 'base64').map.some((e) => e.key.sym?.toString() === 'id' && e.val.u32 === record.ruleId)) refuse();
      } else if (rule.xdr !== record.ruleXdr) {
        const monitor = held.lastMonitor, now = await clockedLedger(network);
        if (monitor?.status !== 'drift' || !monitor.reasons.includes('recorded_rule_changed_or_missing')
          || now < monitor.currentLedger || now - monitor.currentLedger > 12 || rule.ledger < monitor.currentLedger
          || createHash('sha256').update(rule.xdr).digest('hex') !== monitor.observedRuleHash) refuse();
        configurationChange = { recordedRuleXdr: record.ruleXdr, observedRuleXdr: rule.xdr };
      }
      const approval = reviewRemoval({ ...owner, ownerRuleXdr: fresh.ownerRuleXdr, configurationChange, networkId: net.networkId,
        installation: { account: record.account, ruleId: record.ruleId, transactionHash: record.transactionHash } });
      const prepared = await network.prepareRemoval({ wallet: owner.wallet, ruleId: record.ruleId, ownerReadLedger: fresh.ledger });
      const checked = validateRemovalAssembly({ approval, assembly: prepared.assembly, ownerRuleXdr: fresh.ownerRuleXdr, limits: prepared.limits });
      const releaseLedger = await clockedLedger(network);
      removalReadWindow(pins, fresh, rule, releaseLedger, record.ledger);
      if (releaseLedger + 1 >= checked.maxLedger) refuse();
      const display = revokeConsent({ approval, checked, maxFeeStroops: fees.maxFeeStroops });
      const action = session.issue('revoke', { installationId: input.installationId, approval, checked, ruleXdr: rule.xdr });
      return freezeCopy({ action, installation: record, assembly: prepared.assembly, ownerRuleXdr: fresh.ownerRuleXdr,
        limits: prepared.limits, display, ...(configurationChange ? { configurationChange } : {}) });
    },
    // Revocation, step 2: the owner's passkey signature of exactly the released removal, submitted once.
    // Success needs the account's `context_rule_removed` and the rule reading back absent (#3000) at or
    // after the removal's ledger; whether the policy dropped its installation state is reported separately.
    'confirm-revoke': async (input) => {
      exact(input, ['id', 'signedAuthEntriesXdr']);
      return session.consume(input.id, 'revoke', async ({ installationId, approval, checked, ruleXdr }) => {
        const held = get(installations, installationId);
        if (held.removalAttempted || network.canSubmitRemoval !== true) refuse();
        const { record, owner } = held;
        // The fee payer's sequence is only compared with the signed envelope: read with the others,
        // after the anchor's network check.
        const { pins, fresh, rule, also: source } = await removalReads(record, owner, approval.ownerRuleXdr,
          () => network.sourceCapture());
        const currentLedger = await network.latestLedger();
        removalReadWindow(pins, fresh, rule, currentLedger, record.ledger);
        if (rule.status !== 'present' || rule.xdr !== ruleXdr || source.sourceSequence !== String(sourceOf(checked.envelopeXdr))
          || currentLedger + 1 >= checked.maxLedger || currentLedger < fresh.ledger || currentLedger - fresh.ledger > 12) refuse();
        const signed = await validateSignedAuthorization({ approval, checked, signedAuthEntriesXdr: input.signedAuthEntriesXdr,
          origin: LIVE_ORIGIN });
        session.invalidate('revoke');
        // Spent from here: a removal that may have reached the network is never prepared again. A
        // refusal that leaves the fee payer able to submit sent nothing, so removal stays available.
        held.removalAttempted = true;
        let submitted;
        try { submitted = await network.submitEnvelope(signed.envelopeXdr, 'revoke-policy', { account: record.account }); } catch (error) {
          if (network.canSubmitRemoval === true) held.removalAttempted = false;
          rethrow(error);
        }
        // Confirmed: keep its identity before any verification can refuse.
        held.removal = { status: 'confirmed_unverified', ruleId: record.ruleId, transactionHash: submitted.hash, ledger: submitted.ledger };
        let removal;
        try {
          const event = verifyRemoval({ submitted, account: record.account, ruleId: record.ruleId });
          const readback = await readbackAfter(record.account, record.ruleId, event.ledger);
          if (readback.status !== 'absent') refuse();
          let cleanup = { policyCleanup: 'not_checked', cleanupLedger: null };
          const change = approval.configurationChange;
          const policiesChanged = change && JSON.stringify(scValToNative(xdr.ScVal.fromXDR(change.recordedRuleXdr, 'base64')).policies)
            !== JSON.stringify(scValToNative(xdr.ScVal.fromXDR(change.observedRuleXdr, 'base64')).policies);
          if (policiesChanged) cleanup.cleanupReason = 'policy_configuration_changed';
          else try {
            const policy = await network.requireInstance(record.policy, record.policyCodeHash);
            const marker = await markerAfter(record.account, record.policy, record.ruleId, event.ledger);
            if ([policy.instanceLedger, policy.codeLedger, marker.ledger].some((ledger) => !Number.isSafeInteger(ledger)
              || ledger < event.ledger || ledger > marker.ledger || marker.ledger - ledger > 12)) refuse();
            cleanup = { policyCleanup: marker.installed ? 'still_installed' : 'not_installed', cleanupLedger: marker.ledger };
          } catch { /* not_checked: cleanup needs the expected code and its own fresh observation */ }
          removal = freezeCopy({ status: 'removed', ruleId: record.ruleId, transactionHash: event.transactionHash, ledger: event.ledger,
            event: 'verified', ruleReadback: 'absent', readbackLedger: readback.ledger, ...cleanup, owner: OWNER });
        } catch { refuse(); }
        held.removal = removal;
        return freezeCopy({ receipt: receipt(submitted), removal });
      });
    },
  };
}

/** The sequence an unsigned envelope's source account had when it was drafted (its own sequence minus one). */
function sourceOf(envelopeXdr) {
  const envelope = xdr.TransactionEnvelope.fromXDR(envelopeXdr, 'base64');
  return envelope.v1.tx.seqNum - 1n;
}
