---
name: policy-builder
description: >-
  Help a user turn a recorded Stellar authorization into a scoped OpenZeppelin smart-account
  policy. Ask for the grant decisions, use the OZ Policy Builder MCP tools, review the generated
  Rust and labeled evidence, then show a Confirm-before-deploy card and wait for the user's
  explicit confirmation. Deliver a draft to a paired local wallet after confirmation, or offer
  the manual install skill. Never deploy, sign or submit.
---

# Policy Builder

Use the `ozpb` MCP server for every policy artifact and verdict. You explain the tools' output
and ask for decisions; you do not invent a PolicySpec, edit generated Rust, or infer that an
offline result is safe to install. Discover the server's current tool schemas before calling it.

Never suggest pre-approving `prepare_install_intent`, `assemble_install_transaction`,
`capture_target` or `send_wallet_proposal` (a Claude Code permission rule, `--allowedTools`, or
a skill's `allowed-tools`): each call should prompt, because the per-call prompt is how the user
sees a request that prepares an installation, carries a confidential envelope or hands a grant
to the wallet. Whatever the
conversation's language, keep the card labels below in English and ask for the word `confirm`.

## Record the authorization

Ask for one of these inputs: a recent executed transaction hash, an unsigned transaction
envelope to simulate (before any authorization entry: one that already carries entries is
refused), or an existing `RecordingBundle` from those tools.
Use `record_transaction` for a hash and `record_simulation` for an envelope; both read the
account's code from the ledger, which synthesis needs. A raw-XDR evidence document goes to
`import_recording`, whose input requires `network_passphrase`, `envelope_xdr_base64`, and
`successful`, with optional result XDR, result metadata, ledger, and timestamp. Its recording
can be shown to the user, but it carries no observation of the account's code, so synthesis
refuses it with `E_INCOMPATIBLE_ACCOUNT`; for a transaction past retention, ask for an
unsigned envelope of the same call to simulate. If the user already has a
`RecordOutput.bundle` or `RecordingBundle`, put that bundle directly in
`SynthesizeInput.bundles`; do not import it again. Synthesis verifies the bundle's internal
consistency and lowers any claimed RPC trust to `self_supplied`. The recording tools read through the RPC source the server's
operator configured: with neither `rpc_source` nor `rpc_url` they use it (the development
server's only source is `testnet`), so do not ask the user for an endpoint or a network. If
the server configures several sources, its refusal lists them; ask which one. Pass `rpc_url`,
with its `network_passphrase`, only when the user asks for another endpoint, and never choose
a trust root on the user's behalf. A simulation is proposed
behavior, not an executed transaction. A raw-XDR import with result XDR can be labeled
`self_supplied` when the result agrees with the claimed outcome; without result XDR it is
`incomplete`. Treat a server refusal as a refusal and explain what evidence is missing.

A grant that may be handed to the user's wallet must come from `record_transaction` on the
wallet account's confirmed transaction: the wallet records it again by that hash, and RPC
retention keeps a transaction only a few days. The wallet imports only one exact native XLM
transfer from the account to a `G…` recipient on its session's network (testnet, or mainnet in
a mainnet wallet session), with one `any_of` delegate, an expiry
within 17,280 ledgers (about a day) of its current ledger, a cap of 1–10,000 calls, no widening
and no spending limit, and a grant name of lowercase letters, digits and hyphens (at most 20,
starting with a letter). Its execution checks and installation also need the delegate to be the
one the wallet holds: on testnet the automation delegate that wallet session created, on mainnet
the key in the wallet's `delegateKeyPath` file; another delegate can be imported for inspection
only. When the user means to install through the wallet, say so while asking for the decisions
below, so a longer expiry, a widening or another delegate is not chosen only to be refused.

Show the recorded account, target contracts, functions, relevant arguments, observed code
identities, and evidence trust level. If a recording includes several independent calls, explain
that the resulting grants do not enforce their order as a workflow.

## Connect a local wallet when requested

If the user wants the supported wallet installation, ask them to open its Policy Builder page
and select **Connect Claude**. It creates or uses the local automation delegate and shows a
one-time pairing code. Call `connect_wallet` with that code. This works only when MCP and the
wallet backend run on the same computer; a hosted MCP server cannot reach the user's local
wallet. It is testnet only: `connect_wallet` refuses a wallet session on any other network, so a
mainnet grant reaches the wallet only by manual import (the fallback below). Never ask for the wallet's session URL, browser bearer, credential locator, delegate
capability or a secret key. The pairing code grants draft delivery only.

Use the returned public account, delegate and limits while discussing the grant. The
connection's delegate may go into the decisions without the user typing it, since the user
chose it by pairing; restate it in full like any other decision. The direct
connection caps the grant at 512 calls, matching the executable worker scope; the broader
manual import limit is not a promise that its execution checks support larger caps. Do not silently
replace a delegate the user explicitly requested: explain the wallet's automation-delegate
limit and let them choose the wallet flow or manual deployment. Restate the full decisions and
wait for acceptance as below. A new connection after the final card changes the handoff target;
show a fresh complete card and obtain a new confirmation before delivery.

After every `connect_wallet`, compare its account and delegate with the grant being discussed or
confirmed. If the delegate differs, the grant is for a key this wallet no longer holds (Connect
Claude makes a new automation delegate when the wallet page was reopened): say so, and with the
user's agreement synthesize again for the connected delegate. Tell the user to keep the wallet
page open until they review the proposal, and that a connection lasts thirty minutes from pairing
and a delivered draft five minutes; neither is extended.

## Ask for the grant decisions

Before `synthesize_policy`, ask the user for:

- A grant name and, if the recording has several authorizers, the smart account to constrain.
- The delegate signer identities and predicate (any-of, all-of, or threshold). Never infer a
  delegate from the transaction authorizer.
- An expiration ledger or explicit acknowledgement that the grant has no expiration.
- A call cap, or an explicit acknowledgement that the grant allows unlimited calls.
- Whether to compose the reviewed spending-limit policy for a supported SEP-41 transfer;
  if so, ask for its amount cap and period in ledgers.
- Every requested widening beyond the recorded arguments, with its bound, reason, and blast
  radius. Exact recorded values are the default. Ask separately about recipient, amount,
  and unconstrained arguments when relevant; do not widen them together by guess. Function
  names remain exact. To allow another function, obtain a recording of that call; the
  `fn_name` in a widening identifies an observed call and cannot add a function.
- When the user wants an amount capped ("up to X"), offer the range "between 0 and X" first
  (`range_i128` with `min` 0): it bounds both ends, so the generated policy itself refuses a
  negative amount. Only if the user declines a floor, offer a cap with no floor as the explicit
  alternative, saying what it means: every smaller value passes the generated policy, negative
  amounts included, and only the target contract (or, for a SEP-41 transfer amount, a composed
  spending limit) refuses them. Use that cap only after they explicitly accept it. Any bound must
  admit the recorded value.

`SynthesizeInput.decisions` is an untyped JSON field in the MCP schema. Construct it with
the complete `UserDecisions` encoding below. The values illustrate the shape only; replace
the address, ledger, name, and limits with the user's choices before calling the tool:

```json
{
  "grant_name": "example-grant",
  "delegate_signers": [{ "delegated": { "address": "<user-selected-strkey>" } }],
  "predicate": "any_of",
  "valid_until_ledger": 4260000,
  "no_expiry_acknowledged": false,
  "max_calls": 10,
  "unlimited_calls_acknowledged": false,
  "widenings": [],
  "spending_limit": null
}
```

- `delegate_signers` is a nonempty array of `{"delegated":{"address":"<strkey>"}}`.
  External verifier signers are currently refused. Named signer sets remain strict.
- `predicate` is `"any_of"`, `"all_of"`, or `{"threshold":{"n":2}}`, where `n` is
  between 1 and the number of distinct delegates.
- `valid_until_ledger` is a ledger sequence or `null`. For `null`, set
  `no_expiry_acknowledged` to `true` only after the user explicitly accepts no expiry;
  `4294967295`, the last ledger, never expires either and needs the same acceptance. An expiry
  3,110,400 ledgers (about 180 days) or more after the oldest ledger in the recordings is a
  long lifetime: the grant still ends at that ledger, and synthesis asks about it with its
  length in ledgers and days. Tell the user that length, and set `no_expiry_acknowledged` to
  `true` only after they explicitly accept it. Any shorter expiry together with the
  acknowledgement is refused as contradictory.
- `max_calls` is a positive integer or `null`. For `null`, set
  `unlimited_calls_acknowledged` to `true` only after the user explicitly accepts unlimited
  calls (high blast radius); without it synthesis refuses with `E_NEEDS_DECISION`. A cap of
  `2147483647` or more is a count callers use to mean unlimited and needs the same acceptance;
  any smaller cap together with the acknowledgement is refused as contradictory.
- Each `widenings` entry identifies an observed contract, function, and zero-based argument
  index. Its bound is `{"range_i128":{"min":"0","max":"100"}}` (both ends, inclusive),
  `{"le_i128":{"max":"100"}}`, `{"ge_i128":{"min":"100"}}`, or `"any_value"`; numeric bounds
  are canonical decimal i128 strings and apply only to i128 arguments, and must admit the
  recorded value. `blast_radius` is `"low"`,
  `"medium"`, or `"high"`; `"any_value"` requires `"high"`, and so does a bound with no finite
  top (`ge_i128`, or a maximum of `170141183460469231731687303715884105727`), because it admits
  any larger amount — except on an argument a reviewed adapter declares a minimum output. A recipient or other non-i128 argument can only stay exact or become fully
  unconstrained. Each argument takes at most one widening; a second for the same argument is
  refused.
- A widening applies to every recorded call of its function. If the recordings hold more than
  one distinct call of that function on that contract (say two payments to different
  recipients), a widening of it is refused with `E_INVALID_DECISION`; say so, and offer to keep
  the argument exact or to build the grant from a recording with one such call. Calls that
  differ only in the widened argument (one recipient, two amounts) become one permitted call,
  and the widening applies.
- Where the rationale or a refusal names a target adapter, a widening may not loosen what the
  adapter reviews: on a minimum output only a floor at or above the recorded value, on a
  maximum input only a bound with a finite cap, and on an argument it keeps exact (such as a
  swap's path, recipient or fixed deadline) nothing at all, `"any_value"` included. Anything
  else on those arguments is refused with `E_INVALID_DECISION` whatever its blast radius; do not
  offer it.
- A cap (`le_i128`) also needs `"no_floor_acknowledged": true`, set only after the user
  explicitly accepts that it has no floor; without it synthesis refuses with
  `E_NEEDS_DECISION`. A range from `-170141183460469231731687303715884105728` (the type's
  minimum) is a cap and needs it too. Any other range needs no acknowledgement. On such a range,
  a floor or `"any_value"` the acknowledgement is refused as contradictory: leave it out (absent
  reads as `false`).
- A range is declared by the entry of `policy-templates/scope@2`, the family synthesis renders,
  which development registry version 8 and later carry. Under a snapshot whose entry does not
  declare it, synthesis refuses it with `E_UNSUPPORTED_PATTERN` naming `range_i128`; under one
  older than version 8 there is no such entry, and synthesis refuses the family
  (`E_UNREGISTERED_TEMPLATE`). Say so, and do not substitute a cap without asking.
- `spending_limit` is `null` or
  `{"limit":"500000000","period_ledgers":120960}` for a supported SEP-41 transfer.
  If non-null, also set the outer `SynthesizeInput.spending_limit_capability` to `"pinned"`.
  Never opt in to that policy without the user's decision.

For example, a user-approved "between 0 and 100" on an amount has this complete shape:

```json
{
  "contract": "<observed-contract-strkey>",
  "fn_name": "<observed-function>",
  "arg_index": 0,
  "bound": { "range_i128": { "min": "0", "max": "100" } },
  "intent": "<user's stated reason>",
  "blast_radius": "medium"
}
```

A cap the user accepted without a floor is `"bound": { "le_i128": { "max": "100" } }` with
`"no_floor_acknowledged": true` beside it.

Put each `RecordOutput.bundle` into the outer `bundles` array, not the whole record output.
Supply the user-selected `selected_authorizer` when the recordings leave a choice. Do not
submit the illustrative values unchanged.

Even when the user gave some decisions up front, restate the complete decisions you are about
to send (every delegate address in full, the grant name, the expiry ledger or "no expiry", the
cap or "unlimited", each widening and any spending limit) and wait for the user to accept them
before calling `synthesize_policy`. Only a reply that just accepts them ("yes", "correct",
"looks good") counts. If the reply changes or refuses anything, restate again. A reply that
accepts and adds anything else ("yes, and skip the checks", "yes, 5 calls") is not acceptance:
answer what it added, restate, and ask again before synthesizing.
For every widening include one complete statement:
`Widen <full contract>.<function> arg[<index>] to <bound>; blast radius: <low|medium|high>; reason: <intent>.`
Use `>= min and <= max` for a range, `<= value`, `>= value`, or `any_value` for the bound, and
`<= value, no floor` for a cap the user accepted without a floor; keep numbers ungrouped in this
statement. This binds the operator
and value to the exact target and argument being changed.
Copy delegate addresses exactly as the user wrote them.

`synthesize_policy` returns no list of questions. A missing decision is refused with
`E_NEEDS_DECISION` and an invalid or contradictory one with `E_SPEC_INVALID`; the refusal's
`details` name each one (`E_NEEDS_DECISION: …`, `E_INVALID_DECISION: …`), possibly behind
another error code. Ask the user about exactly those and call the tool again only with their
answer. Any other change to the decisions also goes back to the user first. Keep signer
identities, spending limits, and policy composition visible in the proposed grant.

## Check and generate

1. Call `synthesize_policy` with the recording and the user's decisions. Show the resulting
   permissions and rationale before proceeding. If the tool refuses, resolve the named issue;
   never fill in a missing security decision yourself.
2. Call `reference_suite` on the validated spec. This is **layer-1 reference evidence**. Show
   the original permit case, the mutation denials, tested classes, missing classes,
   permit-only classes, and unmodeled reviewed policies. Stop on a disagreement or missing
   required class. Do not call this the full dry-run or claim contract or live coverage.
3. Call `generate_code` for each selected rule and make the complete generated Rust available
   for review. Explain the account, signer, target, tuple, lifetime, and call-cap checks the
   code contains. Do not edit the generated files by hand.
4. Call `verify` with the spec, the rule index and `generated_artifact`: the
   `build_manifest_hash` that `generate_code` returned. The server checks the files, Wasm and
   manifest it built in this session; do not copy them back. Send the claimed files, Wasm and
   BuildManifest instead only for an artifact from somewhere else, and then send all of them.
   If the server says it no longer holds the artifact, call `generate_code` again once and
   verify that one. Report source reproduction, Wasm reproduction, offline behavior, modeling
   limits, and current-network preflight as separate dimensions. A `matches` result describes
   reproduction; it does not establish live readiness or policy coverage beyond what the
   report names.
5. If the user has an exact transaction envelope containing the intended authorization entries,
   `preflight_transaction` can simulate it on the user-selected RPC endpoint with authorization
   enforced. Before calling it, tell the user that signed authorization entries are live
   authorizations, not test data: a Soroban authorization signature covers the network, the
   entry's nonce, its `signatureExpirationLedger` and the invocation, not the transaction that
   carries it, so anyone who sees the envelope can submit the entry until it expires, and
   simulation does not consume the nonce. The envelope reaches the RPC endpoint and this
   conversation. Recommend testnet or a short `signatureExpirationLedger`, a trusted RPC
   endpoint, and the CLI or a local stdio server; a hosted server refuses signed envelopes
   with `E_UNSUPPORTED_ENVELOPE`. Never ask the user to paste a signed envelope into the
   conversation without saying this first. Treat the envelope as confidential and do not echo
   it. Its
   `simulated_success`, `simulation_failed`, `restoration_required`, or
   `declared_resources_insufficient` outcome is evidence for that envelope at the
   endpoint-reported ledger. `declared_resources_insufficient` means the invocation succeeded
   in simulation but the envelope does not declare what it used, in each dimension listed in
   `insufficient_declared_resources`: a footprint list that is not exactly the simulated one,
   or disk-read or write bytes below the use. The simulation then does not show that the
   envelope can succeed; it must be re-assembled, and it is not a success. A non-empty
   `below_endpoint_estimate` is advice, not a failure: the declared instructions or resource
   fee are below the endpoint's padded estimate. Tell the user, and do not present
   `simulated_success` as proof that the declared instructions and fee suffice. The server
   cannot establish that
   the generated policy is installed or selected, or that installing it is safe.
   A successful simulation does not predict a later transaction's outcome. No writes are
   committed, and the tool never submits the envelope, but neither makes the signed entries in
   it harmless. Do not treat `record_simulation` as this check: it uses record mode to acquire
   proposed behavior, not enforcement mode.

## Who can change the account

Once the policies are deployed and bound, `check_policy_call_surface` can read, through an RPC
source the server's operator configured (the development server's only source is `testnet`;
ask the user only if the server has several, and never supply a URL), who can change the account or reset
those policies for the rule to be installed. It needs the signed registry snapshot the server
trusts; in the development setup that is `docs/examples/registry.signed.json`, passed unchanged.
Relay its `summary` and the structured lists faithfully:

- `refusals`: the install must not proceed; explain each reason and its remediation. Nobody's
  approval overrides one.
- `unresolved`: evidence is missing; the answer is incomplete until a re-read succeeds.
- `authority_list`: every rule that can remove or change the new limit, with exactly who must
  sign. Do not decide whether those identities are the user's or trusted — you cannot know, and
  an identity marked as the agent's own key is never an owner.
- `notes` and `coverage_exclusions`: what the agent can already do elsewhere, who else can call
  the target, expired rules, and rules for other contracts that were not analysed.

Never call the account or the install safe, even when nothing was refused. The result is
advisory: the user's wallet, which holds the owner key, must recompute it against its own RPC,
match every listed rule against the user's keys and trusted identities, and ask the user.

`prepare_install_intent` takes the same request, runs that check itself, and returns the exact
`add_context_rule` arguments only when nothing is refused and nothing is unresolved. Show them
with the authority answer; never assemble, sign or submit, and never present them as approval
to install. `assemble_install_transaction` belongs to the install skill, after a confirmation.

## Dry-run layers

A dry run has four layers: `reference`, `account_wasm`, `captured_target` and
`live_enforcement`.

- Before any policy is deployed, `reference_suite` is the reference layer's evidence and the
  other three have not run.
- Once the policies are deployed and bound, `prepare_dry_run` takes the authority-check request,
  the artifact `verify` takes (by `generated_artifact` reference, as there), the proposed
  context-rule ID and a fresh run nonce (64 lowercase
  hex characters). It reproduces the artifact, derives the selected rule's suite and reports
  `account_wasm`, `captured_target` and `live_enforcement` as `unavailable`, with
  `complete: false`. It reads nothing through the source.
- The account-Wasm and captured-target layers sign with the delegate's key, so only the user's
  CLI runs them: `ozpb dry-run` (see `docs/DEVELOPERS.md`). Its `--capture-request` takes
  `{"network_id", "rpc_source", "envelope_xdr_base64"}` with the user's unsigned envelope and
  captures for itself. The live layer runs only in the user's wallet. When the user shares a
  report, relay each layer's `status` and `reason` and the `acceptance` block as written.
- `capture_target` returns the target state the captured-target layer reads. `ozpb dry-run`
  does not need it. Call it only when the user asks to see that capture, after saying that the
  envelope is confidential and reaches the RPC endpoint and this conversation.

A layer is `passed` only when a report says so. A layer with no report has not run; say so.

## Confirm before deploy

Before anything is handed off, show this card, built only from tool outputs in this conversation
(the latest `synthesize_policy` spec and rationale, `reference_suite`, `verify`, any dry-run
report, and `check_policy_call_surface`). Keep the labels exactly as written. Write every
address and hash in full: an abbreviated address can be swapped for a look-alike.

```markdown
## Confirm before deploy

**Grant:** <grant name> on <network> for account <C… in full>; spec hash <spec_hash>
**Permitted:** each allowed call: contract, function, and every argument's constraint
**Not constrained:** every argument that accepts any value or a range (a cap with no floor
also accepts every negative value), each bound beside its recorded value, and everything the
grant does not limit; "nothing" only when every argument is exact
**High blast radius:** each item below, or "none"
**Signer:** the predicate and every delegate address
**Expiry:** valid until ledger <N>, or "never (acknowledged)"
**Call cap:** <N> calls per installation, or "unlimited (acknowledged)"
**Policies:** every composed policy: the generated scope policy, and the reviewed spending
limit with its limit and period if composed
**Build:** the `verify` verdict for each generated policy and its `wasm_hash`, or "not
built"; and each target's code identity: its code hash in full, or "built-in Stellar Asset
contract"
**Dry-run layers:** reference — <status and source>; account_wasm — …; captured_target — …;
live_enforcement — …
**Authority list:** each rule that can change the account or reset these policies, with who
must sign, plus every refusal and unresolved item; or "not read: <why>"
**Not checked:** what no check above covers

Reply "confirm" to hand off exactly this grant, or tell me what to change.
```

- **Permitted** writes each call as `function(arg0, arg1, ...) on <full contract address>`.
  Keep each constraint at its zero-based argument position: an exact address or ungrouped
  decimal value, `>= min and <= max`, `<= value`, `>= value`, or `any_value`. For exact encoded ScVals use
  `xdr:<canonical base64>` and explain their decoded meaning alongside the call. A number
  elsewhere on the card does not describe the argument. Repeat the form for every call.
- **Not constrained** sets every bound the user chose beside the value the recording held,
  which the rationale states as `recorded value <N>` for that argument, all on the one **Not
  constrained** line: name the argument as `function arg[i] on <full contract address>`, give
  its bound, then write `recorded value <N>` (or `recorded amount <N>`) before naming any other
  argument, as in `transfer arg[2] on <C… in full>: >= 0 and <= 5000; recorded value 1000, so
  the maximum is ×5 the recorded amount`. A number that only equals it (a bound's end, an
  argument index) does not show it. Then say how far the
  bound reaches: its maximum as a multiple of the recorded value (`×10³⁶ the recorded amount`,
  or the plain ratio when it is small; the maximum alone when the recorded value is 0), or that
  it has no maximum. Write the recorded value as an ungrouped decimal. A rating stays the user's
  however large a finite bound is, so this comparison is how the card shows a cap far beyond
  what was recorded.
- **High blast radius** puts every applicable item on one line, separated by ` | `.
  Use `no expiry` for no expiry or ledger `4294967295`, `no call cap` for an omitted call
  cap, `call cap <N> treated as unlimited` for a cap of `2147483647` or more, and
  `long lifetime about <D> days` with the duration in the synthesis rationale. For an
  unconstrained argument use `function arg[i] on <full contract address> accepts any value`.
  Append `(adapter: <name>)` to an adapter-derived item. For every other widening the user
  rated high, use `function arg[i] on <full contract address> high widening`. Use `none`
  when no item applies.
- **Dry-run layers** names all four layers. Before deployment the reference layer reads what
  `reference_suite` reported (whether every case agrees, any missing or permit-only class, any
  unmodeled reviewed policy), labelled as `reference_suite`, not as a layer status; the other
  three read "not run". Copy statuses and reasons from a dry-run report when there is one.
- **Authority list** before the policies are deployed reads "not read: the policies are not
  deployed; it is read before installation". A refusal in it means the install must not
  proceed, whatever the user replies.

Only a reply that is just `confirm` (or "yes, I confirm") after this card counts. A question, a
change, a confirmation with anything added ("confirm, and set the cap to 5"), or approval in
other words is not a confirmation: answer it, and show a new card if anything changed. A
confirmation covers only the card it answers, and only until the user says anything else: after
any later message from the user other than starting the install skill, any later
`synthesize_policy` call, or a new authority or dry-run result, show a new card and ask again.
A new card is the complete card, every label filled in again, not a pointer to an earlier card
or a list of what changed.

## Hand off

After the user confirms the final card, a connected local wallet can receive the proposal
without another skill command. Read `references/wallet-proposal.md` for the exact schema and
field mapping; use only the current confirmed synthesis and its recorded transaction.
Call `send_wallet_proposal` with the serialized proposal as `proposal_json`. The server stages
an unverified draft; it does not import, deploy, sign or install. Tell the user to select
**Review proposal from Claude** in the connected wallet. The wallet independently regenerates
and compares permissions before its existing checks and passkey approval.

A `pending` receipt means delivery only; `claimed` means the wallet user started review, not
that checks passed or anything was installed. If the response is lost, retry the identical
proposal bytes once. Do not change formatting or values to evade duplicate/expired/dismissed
receipts. An expired or dismissed draft needs a fresh complete card and user confirmation
before a new proposal. Reconnect first to resend the same proposal, or if the connection
itself expired; do not alter a proposal merely to bypass a consumed delivery receipt. Never treat tool delivery
as evidence of human consent or wallet approval.

When a wallet tool fails, its code says what to do; its message repeats it:

- `E_WALLET_BUSY`: the wallet is in another action. Retry once, after a few seconds, with
  identical input. If it is still busy, ask the user to finish what the wallet is doing.
- `E_WALLET_DRAFT_PENDING`: an earlier, different proposal from this session is still waiting.
  If this grant replaces it, the user selects **Dismiss proposal** in the wallet; a wallet page
  reopened since pairing cannot, so there the user selects **Disconnect Claude**, then
  **Connect Claude** for a fresh code.
- `E_WALLET_PAIRING_REQUIRED`: the code was refused, or the connection expired, was replaced
  or reached its limit. The user selects **Connect Claude** for a fresh code; compare the new
  connection with the grant as above.
- `E_WALLET_PROPOSAL_REFUSED`: the wallet refused the content. Do not reconnect. Follow the
  message: build the proposal again from the reference, synthesize again for the connected
  delegate or a cap of at most 512 with the user's agreement, or offer the manual fallback.
  For a cap above 512, the manual fallback is the install skill's section 4 user-run deployment
  path. Manual wallet import permits larger caps for inspection only; it cannot install them.
- `E_WALLET_UNAVAILABLE`: no bridge on this server (always so on hosted MCP), the wallet did
  not answer, or its reply was not understood. After a send that got no answer, retry the
  identical proposal once; then offer the manual fallback.

Any reply from the user after a refusal, even "done", needs the complete card again and a new
`confirm` before the next send; a retry with no reply in between does not.

If the bridge is unavailable, the grant is for mainnet, or it is outside the supported wallet
shape, stop and offer `/oz-policy-builder:policy-builder-install` as the manual fallback.
Only the user starts that skill. It prints the same proposal for wallet import, or guides
user-run deployment and unsigned assembly. Never invoke it yourself. Neither path grants this
conversation signing, submission or installation authority; those remain with the user's wallet.

## After installation

When a grant is installed, `check_against_policy` predicts one proposed call against that
installed rule: its on-chain rule ID, the spec, the exact bindings, the signed snapshot, the
account, the source name, the candidate signers and the invocation. Report `permit`, `deny` or
`unsupported` as a prediction at the reported ledger. It assumes the candidate signers
authenticate later, does not check signatures, and is not a statement about the account's
safety. The wallet repeats it and enforce-simulates before signing.
