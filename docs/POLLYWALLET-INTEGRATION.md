# Pollywallet Policy Builder integration

The integration adds a Policy Builder route to a pinned Pollywallet checkout. Pollywallet
owns the passkey interaction; the local wallet backend owns its RPC connection, registry
roots, retained artifacts and fee payer: a disposable key on testnet, the operator's own funded
key on mainnet. MCP output cannot select a command, RPC endpoint, file path or signing identity.

Pollywallet is the wallet named in the public architecture. Its pinned upstream default
account differs from the account recognized by this toolkit. The integration therefore
creates or attaches a recognized account explicitly. It does not relabel an unknown account,
migrate an existing wallet, or broaden account/verifier recognition.

This integration supports recognized account creation, a fixed owner-authorized sample
transfer from that new account, confirmed-transaction recording, artifact generation and
reproduction, artifact deployment, live authority review and, when the operator configures
the [native worker](NATIVE-EXECUTION.md), local account-Wasm and captured-target execution of
the reviewed grant. When the operator names the deployed [atomic live helper](ATOMIC-LIVE-HELPER.md),
the owner can also consent to a [live-enforcement check](#live-enforcement-check): two
enforce-mode simulations on the session's network, never submitted. When all four layers passed on recent
evidence and the live check's signatures expired unused, the owner can [install](#installation)
the reviewed grant with one passkey-signed transaction, watch the automation delegate
[use it](#using-the-grant) once with no passkey and the same payment then refused by the policy's
call cap, and [revoke](#revocation) it with another passkey-signed transaction. [Revoke-first replacement](#revoke-first-replacement) is available for verified
session-local grants, and [on-demand monitoring](#on-demand-installed-grant-monitoring) is
available within the scope below. A virtual authenticator's signature is automation evidence,
not a human acceptance decision.

## Another wallet: the typed install surface

A wallet other than Pollywallet installs a grant through two toolkit operations,
`prepare_install_intent` and `assemble_install_transaction`: MCP tools, or the
`ozpb prepare-install-intent` and `ozpb assemble-install-transaction` commands, which print the
same JSON. [`wallet/shared/install-wire.d.mts`](../wallet/shared/install-wire.d.mts) types their
requests and responses for TypeScript. It holds types only, imported with `import type`, and can
be copied into another project as it is. It is written by hand from the JSON Schemas in
[`wire-contract.json`](wire-contract.json), the contract CI holds the server to, and
`wallet/tests/install-wire.test.mjs` fails when a field's name, whether it is required, or its
type differs from those schemas. The types say what arrives, not that it can be trusted: what a
wallet checks for itself is in [the extension guide](EXTENDING.md#a-new-wallet-integration), and
this integration's own checks are `wallet/shared`.

## Apply to the supported upstream revision

Use a dedicated clean checkout of
[`kalepail/pollywallet`](https://github.com/kalepail/pollywallet/tree/853b102983699726f918b68d8e42edbba74e65b9):

```sh
git clone https://github.com/kalepail/pollywallet.git /absolute/path/pollywallet
git -C /absolute/path/pollywallet checkout --detach 853b102983699726f918b68d8e42edbba74e65b9
python3 scripts/apply-pollywallet.py --revision HEAD /absolute/path/pollywallet
```

Run the apply command from a committed toolkit checkout containing this integration. It reads
only that immutable Git tree, refuses a different or dirty upstream revision, refuses source
symlinks and unlisted patch paths, and retains license attribution. Untracked toolkit files
and working-copy edits do not become integration inputs.

Install the two existing lockfiles separately:

```sh
cd /absolute/path/pollywallet
pnpm install --frozen-lockfile --ignore-scripts
npm --prefix src/policy-builder ci --ignore-scripts --no-audit --no-fund
pnpm build
pnpm exec vitest run src/lib/__tests__/policy-builder-bridge.test.ts
```

The applied outer wallet pins SDK 16.4.1 with its lockfile; the nested validator package pins SDK 17.4.0.
Only serialized XDR crosses that boundary. Do not deduplicate the Stellar SDK packages or
replace the reviewed dependency locks independently. The browser uses the upstream `buffer`
polyfill, so URL-safe base64 is encoded explicitly rather than relying on Node-only encodings.
The package-scoped `#wallet-stellar-sdk` import and explicit Vite alias keep the development
optimizer from reusing the upstream SDK 16 bundle for SDK 17 validators.

The Vite development server binds to `127.0.0.1:3000`, with a same-origin proxy for
`/api/policy-builder` to the testnet backend on `127.0.0.1:4317`. The production preview server
(`vite preview`) binds to the same address and proxies to the mainnet backend on
`127.0.0.1:4318` instead, for a build made for mainnet only; see [Mainnet sessions](#mainnet-sessions). Open the UI through
`http://localhost:3000`: Chrome requires the `localhost` domain for WebAuthn registration
and rejects the numeric IP as a relying-party domain.

A browser resolves `localhost` to `[::1]` too and tries it first, so both page servers also hold
`[::1]:3000`: a plugin registered first in `vite.config.ts`
(`src/policy-builder/client/loopback-guard.mjs`) binds it before Vite listens, once per process (a
restart keeps it), and hands each connection to the server that is listening: in a restart, the new
one once it listens, and the old one still if the restart fails. The backend never prints its
session launch URL. It writes it, mode `0600`, to `.ozpb-wallet-launch/<network>.url` in the
operator's home directory (the directory `0700`; a directory or file that is a symbolic link,
another user's, open to group or others, or under a directory another user can write is refused)
and removes it as soon as it is told to stop (Ctrl+C or `SIGTERM`), while it may still finish
requests. A backend that is killed, or whose terminal closes, leaves the file: the page server may
then print that ended session's URL, until the next backend's URL replaces it. The page server
prints the URL in its own terminal, once, and only while it holds both `127.0.0.1:3000` and
`[::1]:3000` (on a host without an IPv6 loopback, `127.0.0.1:3000` alone); a restarted backend's
newer URL is printed when it appears.
Start the backend and the page server in either order. A page server that refuses to start
because another process holds `[::1]:3000` or `127.0.0.1:3000` names the address: open no URL from
elsewhere, find that process (`lsof -nP -iTCP:3000 -sTCP:LISTEN`), stop it and start the page
server again. On Linux, Vite may warn that port 3000 "is in use on a wildcard address"; that is the
page server's own `[::1]` listener. A page-server restart or stop ends the session: close the tab
and restart the backend. Processes of the operator's own OS user are trusted, as for the key files:
they can read the launch file.

Open the session URL the page server prints. Its bearer credential is read once from the fragment,
removed from browser history, and held only in memory. A page reload requires a fresh launch
URL; the credential is not stored in local storage or sent in a query string.

This route is a local operator workflow. Building it does not deploy a Cloudflare service,
call the upstream shared relayer, publish an image, or establish a hosted endpoint.
The overlay disables upstream AI and sandbox service bindings, container startup, remote
bindings and the development inspector. Those unrelated upstream cloud features are
unavailable in this dedicated checkout. In particular, ordinary `pnpm dev` must not require
Cloudflare credentials or launch the upstream compiler container.

## Start the local backend

Build the toolkit CLI and prepare a signed registry snapshot and its trusted roots as
described in the registry documentation. Use Node 22.12 or newer and install the wallet
lockfile with `npm --prefix wallet ci --ignore-scripts --no-audit --no-fund`.
Create an operator-owned directory with mode `0700` for retained session state, then write
an operator JSON file using absolute canonical paths:

```json
{
  "network": "testnet",
  "executable": "/absolute/path/oz-policy-builder/target/debug/ozpb",
  "workRoot": "/absolute/path/wallet-state",
  "rpcUrl": "https://soroban-testnet.stellar.org",
  "registrySnapshotPath": "/absolute/path/registry.signed.json",
  "registryRootsPath": "/absolute/path/registry-roots.json",
  "registryMinimumVersion": 6,
  "buildJobs": 2,
  "buildTimeoutSecs": 600
}
```

`network` is `testnet` (the default when it is left out) or `mainnet`, and nothing else; see
[Network selection](#network-selection). `rpcUrl` is used by the backend and the CLI alike. Any standard Stellar RPC endpoint works, but the
sample transfer, installation and removal must finish their reads within 12 ledgers (about a
minute), so the endpoint has to answer in about a second a request or better. On 10 November 2026
SDF's public testnet endpoint answered in 8–9 s a request and the sample was refused at
submission, while Gateway's public testnet endpoint (`https://rpc.testnet.stellar.gateway.fm`, no
key needed) answered in 0.2–0.5 s and the whole flow, removal included, completed. A refusal for
this reason says `rpc_too_slow` where the backend can tell.

Set the minimum registry version to the operator's accepted rollback floor. Optional
`stellarBinary`, `cargoHome`, `rustupHome`, and `buildCacheDir` fields select existing local
toolchain paths; the cache directory also requires mode `0700`. The CLI finds every build tool
the configuration does not name through the backend's `PATH`: `stellar` when `stellarBinary` is
not set, and always `cargo`, `rustc` and the tools they run in turn, such as the host linker. The
backend neither checks nor copies those. They build the policy the owner reviews and deploys, so
they are part of the operator's trusted environment, as the OS account the backend runs as is:
whoever can change one of them, or the `PATH`, can change what is built. On mainnet, set
`stellarBinary` to a private copy of the Stellar CLI, so the session builds with the one checked
and copied at startup. Optional `nativeExecutable` names the operator-built
`ozpb-execution-runtime` binary; without it both local execution checks are unavailable.
Optional `liveHelper` names the contract ID of the deployed atomic live helper
(see [Testnet deployment](ATOMIC-LIVE-HELPER.md#testnet-deployment)); without it the
live-enforcement layer is unavailable. The backend never trusts that ID: it reads the helper's code
back and requires the reviewed hash before every check. The CLI and optional Stellar and native binaries must be executable regular files. Configuration, registry and executable paths cannot
be symlinks or writable by other users. Each containing directory must belong to the operator or root and deny group and other writes. Root-owned sticky temporary directories can contain an operator-owned child. These checks cover Unix owners and mode bits. When access-control lists are enabled, check that they give no other user write or delete-child access to these paths. Install private copies under the operator’s home if a shared package-manager directory has broader permissions: Homebrew's `bin` entries, for one, are links into its group-writable prefix. A refusal at startup names the link and the path it resolves to, or the directory that refused the path. At startup the wallet records its process ID in the session directory (`backend.pid`), copies the CLI and any configured Stellar and native programs into a private directory for that session (`programs` in its session directory), and removes the copies when it stops. A backend that was killed leaves them; the next backend removes them from the work root's other sessions once it holds its port and no process with the recorded ID runs (a backend told to stop gives up its port at once but runs until its requests end), and keeps the sessions themselves. A session without that record counts as stopped. Restart after upgrading a binary. The wallet records through its private named RPC source file, keeping endpoint credentials out of process arguments. Keep the work root on a filesystem that allows program execution and supports directory fsync so the wallet can persist journal entries before releasing authorizations or sending transactions. Stop the previous backend and let in-flight submissions finish before restarting against the same work root. Recovery reads earlier sessions when the backend starts. Arbitrary environment overrides are refused, builds
run offline, and HTTP requests cannot select these settings.

From the toolkit checkout:

```sh
node wallet/server/main.mjs --config /absolute/path/operator.json
```

In the applied Pollywallet checkout, run `pnpm dev`, then open the one-time session URL it
prints; the backend prints none (see above). The equivalent backend entrypoint in that checkout is
`node src/policy-builder/server/main.mjs --config /absolute/path/operator.json`.
Startup reads `getNetwork` once and refuses, with the reason on standard error, an endpoint that
serves another network than `network` or a protocol other than 30. It does not fund an account,
execute the CLI or submit a transaction. The backend
listens only on `127.0.0.1:4317` for testnet and `127.0.0.1:4318` for mainnet; the approved browser origin is exactly
`http://localhost:3000`; the numeric-IP browser origin is refused.

Each backend launch creates a separate private session directory. Its fee payer is, on testnet,
an in-memory disposable key Friendbot funds unless the operator names its own key
(`feePayerKeyPath`), and, on mainnet, the operator's own key read from `feePayerKeyPath`, which the
operator funds ([Mainnet sessions](#mainnet-sessions)). Retain the
session journal: an intended transaction hash is recorded before submission, and an uncertain
result blocks subsequent writes in that session. Inspect that hash before starting another
attempt. The fee payer key is not saved, printed or returned to the browser. Fresh account
confirmation separately discloses the sample balance the fee payer sends the new account and the
most its transactions may cost in fees: with the disposable testnet key a fixed one-testnet-XLM sample
(`sampleFundingStroops: "10000000"`) and at most three testnet XLM across its three transactions
(`maxTotalFeeStroops: 30000000`); with the operator's own key, as on mainnet, no sample funding
(`sampleFundingStroops: "0"`: the owner funds the account) and at most twice `maxFeeStroops` across
its two transactions.
On SIGINT or SIGTERM the listener stops accepting new requests; an already admitted request
can finish and write its receipt before shutdown. Keep the journal when interrupting a session.

## Network selection

The operator configuration's `network` chooses the session's network once, at startup; no request
and no page can change it. Everything that depends on it is derived from that network's
passphrase in [`wallet/shared/networks.mjs`](../wallet/shared/networks.mjs): its network ID, its
native asset's contract, the unit shown to the owner, the explorer links. The backend binds to it
as follows:

- **The endpoint.** Every RPC read first checks that `getNetwork` reports the session's passphrase
  and protocol 30. Another network is refused as `network_mismatch`; another protocol as
  `protocol_unsupported`. Protocol 30 is the only one this wallet supports on either network, and
  both run it: mainnet reported protocol 30 (`getNetwork` and `getVersionInfo` on a mainnet
  endpoint, 25 November 2026). An endpoint reporting any other protocol is refused, at startup and
  on every read.
- **The journal.** The session journal's first entry, `0000.session.json`, records the network
  name and ID, before any obligation or submission.
- **The work root.** The first session writes `ozpb-wallet-network.json` into `workRoot`. A later
  session for the other network refuses to start there. Sessions retained before that marker
  existed were testnet sessions, so a mainnet session refuses a work root that holds them. Give
  each network its own work root.
- **Reviews and signatures.** Proposals, owner reviews, sample and removal approvals, live cases,
  the delegate's capabilities and installation records all name the network ID, and one for the
  other network is refused: a testnet proposal in a mainnet session, a testnet approval or
  assembly, a capability for the other network's native asset.
- **The page.** The launch URL names the network
  (`http://localhost:3000/policy-builder#session=…&network=mainnet`), and the page keeps it until it
  is closed: a backend whose status reports another network is refused, and every statement and
  amount on the page is derived for that network. A mainnet page shows a mainnet warning on every
  screen.

Friendbot exists on testnet alone. On mainnet the backend never funds its fee payer or a
delegate account; see [Mainnet sessions](#mainnet-sessions).

## Mainnet sessions

A mainnet session spends real XLM, and every signature in it is valid on the public network.
Keep every amount minimal. [Installing on mainnet](MAINNET-INSTALL.md) is the owner's runbook:
prerequisites, every write with its simulated fee, and the caps against them. The account's owner is a passkey whose relying party is `localhost`:
the account can be used only from a browser at `http://localhost:3000` on the machine that holds
the passkey, and any other page served on a `localhost` port can ask for the same passkey (see the
table below), so do not keep more in it than the session needs.

Mainnet runs protocol 30 (a mainnet endpoint reported it on 25 November 2026). The backend refuses
to start against an endpoint that reports any other protocol (`protocol_unsupported`).

**A production build, never the development server.** The upstream app is a testnet prototype,
and a mainnet session runs only from a production build made for mainnet. In the applied
checkout:

```sh
VITE_OZPB_NETWORK=mainnet pnpm build
VITE_OZPB_NETWORK=mainnet pnpm exec vite preview
```

`vite preview` prints the mainnet session URL as the development server prints the testnet one,
from the launch file of the network its build recorded.

The mainnet backend listens on `127.0.0.1:4318`, which only the preview server proxies to, and only
for a build made for mainnet: every build writes the network it was made for into its client output
(`ozpb-build-network.txt`, from the same resolved env its `import.meta.env` is made from), and the
preview proxy forwards only when that record says exactly `mainnet`, whatever the shell running
`vite preview` sets. The development server proxies to the testnet port alone, and the page itself
refuses a mainnet launch URL unless it was built by `vite build` with `VITE_OZPB_NETWORK=mainnet`
(and a testnet one in a mainnet build). Run with `NODE_ENV=production`, the development server
reports `import.meta.env.DEV` false and `PROD` true too, so the page also requires the marker only a
build defines (`import.meta.env.OZPB_PRODUCTION_BUILD`, from the same plugin that writes the
network record), which the development server never has. A mainnet build serves the Policy Builder alone: it shows no upstream navigation,
refuses every other route, and the upstream server functions that sign, relay, deploy or store
refuse before they do anything. What the overlay takes from upstream, and what a mainnet session
does with each:

| Inherited from upstream | In a mainnet session |
| --- | --- |
| A public `DEPLOYER_SEED_PHRASE` (`src/lib/constants.ts`) from which upstream derives its deployer key and each wallet's deterministic address, so anyone can sign as that deployer and deploy first at a user's predicted address | Replaced: the Policy Builder deploys every contract from the operator's fee payer with a random salt, authorized by that key alone. Upstream's wallet creation and the routes using the seed are refused. The constant still ships in the bundle, since `passkey.ts` imports `constants.ts`; it is public anyway and nothing in the build signs with it |
| Unauthenticated server functions: `signAndSubmitDeploy` signs any entries with the deployer key and relays them through Channels, `submitPolicyTransaction` relays with the operator's Channels key, `deployPolicyWasm` drives the sandbox, `savePolicy` writes shared KV | Refused: each handler refuses first in a mainnet build. The AI and sandbox bindings were already removed from this checkout |
| Keys in `localStorage`: `pollywallet:wallet` (credential ID, account, public key) and `pollywallet:ephemeral-signers` (delegate secret keys in plain text) | Not used: only upstream routes write them, and those are refused. The Policy Builder keeps its bearer credential in memory and stores nothing in the browser |
| Testnet constants: passphrase, RPC, Horizon, Friendbot, Channels URL, verifier, token and explorer addresses | Replaced: the Policy Builder derives every network value from its launch network, and signs with the account's own verifier and the session's passphrase, never upstream's testnet defaults |
| Friendbot funding and testnet transfers on `/`, and passkey-signed transactions on `/`, `/rules` and `/policies` | Refused: those routes are not served |
| Passkeys created without an `rp.id`, so their relying party is `localhost` on every port; upstream's sign-in asks without naming a credential | Not contained by the build. A mainnet build serves no upstream page, but any page on any `localhost` port (another local app, the testnet development server) can ask the browser for the owner passkey and get a signature over a challenge it chose. The wallet checks the origin of every assertion it receives; nothing here relies on the on-chain verifier to. During a mainnet session run nothing else on `localhost`, approve a passkey prompt only for a statement the Policy Builder shows, and keep the account's funds minimal |
| No content security policy or security headers | Unchanged: the preview server is loopback-only and serves this build to the operator's own browser |

**Configuration.** A mainnet operator file takes the fields above and its own. One that can carry
an installation through, as the [mainnet install runbook](MAINNET-INSTALL.md) lays it out:

```json
{
  "network": "mainnet",
  "executable": "/absolute/path/oz-policy-builder/target/release/ozpb",
  "workRoot": "/absolute/path/wallet-state-mainnet",
  "rpcUrl": "https://mainnet.sorobanrpc.com",
  "registrySnapshotPath": "/absolute/path/mainnet-registry/v0001.signed.json",
  "registryRootsPath": "/absolute/path/mainnet-registry-roots.json",
  "registryMinimumVersion": 1,
  "registryPublishedPath": "/absolute/path/mainnet-registry",
  "buildJobs": 2,
  "buildTimeoutSecs": 600,
  "nativeExecutable": "/absolute/path/ozpb-execution-runtime",
  "stellarBinary": "/absolute/path/private-bin/stellar",
  "feePayerKeyPath": "/absolute/path/fee-payer.key",
  "delegateKeyPath": "/absolute/path/delegate.key",
  "maxFeeStroops": 10000000,
  "maxUploadFeeStroops": 200000000,
  "sessionSpendCapStroops": 250000000,
  "pinnedWasmDir": "/absolute/path/pinned-wasm",
  "liveHelper": "<the C… contract ID of the live helper you deployed>"
}
```

Each of these but `stellarBinary` is needed for an installation: without `nativeExecutable` the
account-Wasm and captured-target layers, without `delegateKeyPath` every layer that signs as the
delegate, and without `liveHelper` the live layer stay unavailable, so the four-layer gate cannot
pass. `stellarBinary` is recommended: without it the policy is built with whatever `stellar` the
backend's `PATH` finds, unchecked ([Start the local backend](#start-the-local-backend)). Leave
`liveHelper` out until you have deployed the helper (**The live helper** below): the backend
refuses anything but a contract ID there. The caps shown let the policy upload through at the
runbook's simulated figures, with a margin: the default upload cap (12 XLM) refuses an upload that
simulated at 18.78 XLM, and the session cap must cover the steps before it, the upload, and an
installation and a removal
([the caps against these figures](MAINNET-INSTALL.md#the-caps-against-these-figures)). Set both
from the simulated cost the deployment preview shows on your endpoint, plus what this work root
has already spent, within the ceilings below. The endpoint must return diagnostic events
(**Readiness** below); `mainnet.sorobanrpc.com` did when probed on 19 November 2026.

A testnet configuration takes `delegateKeyPath`, the three caps and `pinnedWasmDir` only with
`feePayerKeyPath`, and then runs this section's funding and custody model on testnet, to rehearse
the mainnet install ([rehearse on testnet](MAINNET-INSTALL.md#rehearse-on-testnet)); without it they
are refused. `registryMinimumVersion` is the floor of the
registry the session trusts: 6 is the development registry's, for testnet; the mainnet registry is
its own chain starting at version 1 ([mainnet registry](../registry/mainnet/README.md)), so a
mainnet operator sets the version of its own registry it has pinned (1 for the genesis, raised as
it advances its checkpoint), at least 1.

**Registry trust.** A mainnet session uses only the operator's production trust files:
`registrySnapshotPath` names the signed production snapshot, and `registryRootsPath` its root
policy, whose `threshold` and `keys` must not name the development registry root (the key every
committed example is signed with, which anyone can derive) and which must carry the persisted
`checkpoint` the CLI checks rollback and equivocation against: its `version` and `log_index` (u64,
as decimal strings the way the CLI writes them, or JSON integers) and its `root`, with the version
at or above `registryMinimumVersion`. Anything else is refused at startup with the reason. The CLI refuses the
development root off testnet too, before it reads anything: its standard error begins
`Error: E_REGISTRY_ROOT_POLICY: `. The wallet reads only that leading code from any CLI call, never
the message, and the page then shows `registry_root_refused`; nothing is generated, reviewed or
signed. Testnet sessions keep the development registry.

**The fee payer.** `feePayerKeyPath` names a file holding one Stellar secret seed (`S…`), owned by
the user running the backend, with mode `0600`; a symlink, another owner or any access for group
or others is refused at startup, with the reason and never the content. The account is yours: fund
it yourself with the minimum reserve plus the session cap. The backend reads it, never funds it,
and refuses to sign while it cannot pay (`payer_unfunded`): before the first write but a removal its
account must be able to spend at least the per-transaction cap, and before each write, a removal and
a policy upload included, that transaction's own fee, read again just before it is signed. It is
asked before the owner commits too: the account preview is refused while the account cannot spend
the per-transaction cap, the policy deployment preview while it cannot pay the simulated upload and
the policy's creation, and no entry is released for the passkey while it cannot pay for it: the
sample transfer's while the account cannot pay that transfer's fee, an installation's while it
cannot spend the per-transaction cap. Such a refusal, like a cap's, signs, journals and counts
nothing and leaves no submission uncertain, so the session can still write: an account creation, a
policy deployment or an installation refused before anything was signed can be confirmed again once
the account is funded (the installation once the entry released for it has expired). Nothing
already done is paid for twice: a deployment whose upload was confirmed does not upload the code
again, and its new preview finds the code stored and leaves the upload out of the session cap and
the account check. If that code becomes unavailable before confirmation, the wallet requires a
new upload preview and consent. An account creation whose verifier had been created reuses it once it reads
back with the pinned code from a node at or past its creation (the verifier holds no credential; the
account's signer names it); until then the try is refused before anything is sent, and no second
verifier is created. Uploaded
code and a created contract are read back from a node at or past the ledger that included them, asked
again a few times while the node lags. A deployment whose upload still does not read back can be
confirmed again and does not upload the code twice. A verifier or policy that still does not read back is kept
for the session: confirming the account creation or the deployment again reads that contract back
instead of creating another, and the code the deployment uploaded is looked up only from a node at
or past that upload, so a lagging node cannot have it uploaded again. An account that does not read
back leaves account creation spent for the session, since another try could name another passkey
and create a second account: inspect the journal's confirmed `deploy-account` entry before
creating one in a new session. The sample transfer is
attempted once per session, whatever the cause. The key is held only in the backend's memory; it is not printed, logged, returned to the browser or written to the journal.
It is only the source and fee payer of the backend's transactions, never a signer on an account:
before it signs an envelope the backend refuses one whose authorization entries name it, carry
its key in a signature payload (a `Delegated` signer) or rest on its signature for anything but
its own contract deployment, and a review whose authority list names it, or a grant whose delegate
it is, is refused. On mainnet it moves no XLM: account creation deploys the verifier and the
account and does not fund the account.

**Caps.** Every transaction is held, before it is signed, to `maxFeeStroops` (default 1 XLM) or,
for a policy Wasm upload, `maxUploadFeeStroops` (default 12 XLM), and to `sessionSpendCapStroops`
(default 15 XLM) together with what has already been spent from this work root, counted as the
whole fee each sent transaction may be charged, whatever a receipt later reports, so that an RPC
cannot give back budget. Fees actually charged are usually lower. A new session starts from the fees
its work root's earlier session journals recorded as intended, so restarting the backend gives no
budget back. A session's last journal entry that is not JSON at all is what a crash while writing
it leaves, and whether that transaction left is then unknown: it is counted as the most one
transaction may cost under this configuration (the larger of `maxFeeStroops` and
`maxUploadFeeStroops`), never as nothing. Any other entry that cannot be read for its fees refuses
startup; look its transaction up by the fee payer's history, and to start again from zero use a new
work root. A removal (`revoke-policy`) is exempt from the session cap, though not from the
per-transaction cap, and needs only its own fee from the payer; both exemptions go only to exactly a
removal (one `remove_context_rule` call on the account being changed, authorized by that account and
nothing else); any other transaction under that label is refused. Every other transaction must leave
room under the session cap for one installation and one removal, or only for the removal when it is an installation or this session
already has one, so the cap never stops a grant from being taken back. Either cap refuses before signing
(`fee_cap`, `spend_cap`). The defaults are conservative and each cap stays under its ceiling
(1 XLM, 50 XLM and 50 XLM), with the upload cap at most the session cap. A policy upload on mainnet
can cost more than the default upload cap (18.78 XLM, simulated on protocol 30 on 25 November 2026),
so the operator sets
`maxUploadFeeStroops` and `sessionSpendCapStroops` from the simulated figures
([mainnet install runbook](MAINNET-INSTALL.md#the-caps-against-these-figures)). The page shows both caps and
the amount spent before every consent, and the policy deployment preview shows the upload's
simulated cost (its resource fee plus the wallet's 0.1 XLM inclusion bid); a preview whose
simulated cost would pass a cap is refused before consent, and that refusal names the setting,
the simulated cost and the least value that lets the upload through.

**Readiness.** `Check mainnet readiness` reads, without signing or sending anything, the fee payer's
balance, the caps, whether the pinned account and verifier code is on mainnet, whether the live
helper is configured, and whether the endpoint returns diagnostic events with a simulation. The
live check, the second use and removal's verification read those events, and stellar-rpc 30.0.1
returns them only when the endpoint runs with `--preflight-enable-debug`; without them those steps
refuse as `no_diagnostic_events`. The wallet never uploads pinned code itself: account creation refuses as
`pinned_code_missing` while either is missing, and the readiness panel shows the exact command,
`stellar contract upload --wasm <pinnedWasmDir>/<hash>.wasm --rpc-url <your mainnet RPC endpoint> --network-passphrase 'Public Global Stellar Network ; September 2015' --source <your funded mainnet key>`,
with its simulated cost once the reproduced Wasm is at that path (reproduce the account Wasm with
`OZPB_VERIFIED_ACCOUNT_WASM_OUT` and `scripts/verify-pinned-upstream.sh`). The generated policy is
uploaded only by the deployment you confirm.

**Your account and the sample transfer.** Send your new account at least 0.1 XLM before the
sample transfer; until then preparing it refuses as `account_unfunded`. The sample transfer sends
0.1 XLM of the account's to the fee payer: the operator's own account, so the XLM stays with the
operator.

**The delegate.** On mainnet the grant's delegate is the agent's own key, the one its proposal
names, and the wallet generates no delegate key: there is no in-memory automation key on mainnet.
The consents say so: on mainnet the live check's and the installation's statements name the
delegate as the agent's own key, held by the agent and by this backend from the operator's file, and
state plainly that the agent holds it too: with the owner's passkey signature, which every live
simulation request carries to the operator's RPC endpoint, the agent could submit the installation
itself before the live check's expiry ledger and then use the grant without this wallet. The live
evidence names the holder by the funding model (`agent_key_from_operator_file`, label
`delegate_is_agent_key_from_operator_file`; testnet with the wallet's disposable fee payer keeps
`wallet_in_memory_automation_key`).
**Installation on mainnet requires the delegate's key in a `0600` file** (`delegateKeyPath`: one
secret seed, checked like the fee payer's and never its key). The account-Wasm, captured-target and
live checks, three of the four layers, sign as the delegate, and the one use of the grant is the
delegate's transaction. The live check's delegate signature is a real mainnet authorization until
its expiry ledger, 12 ledgers after the latest ledger the operator's RPC endpoint reports when the
check is prepared: with the owner's signature it is a submittable transfer, so installation waits
until that ledger has passed. With the file, the
wallet holds that key as its one delegate: **Create local automation delegate** returns it, a
proposal that names it can be checked and installed, and the use step runs. Without it the
delegate step refuses as `delegate_key_unavailable`, those checks stay unavailable, so the
four-layer gate cannot pass and installation stays closed, and the use step says it is skipped.
The wallet creates no account for the delegate either: section 2 shows the minimum reserve (two
base reserves, read from the latest ledger), which you send it from your own wallet before the
review; until then the checks that need it refuse as `delegate_unfunded`.

**The live helper.** The live-enforcement check, and so installation, needs the atomic live helper
on mainnet; `liveHelper` stays unset until you deploy it. The layer then reports the deployment
steps: build `contracts/atomic-live-helper` with `stellar contract build --locked`, check that the
Wasm's SHA-256 is the reviewed helper hash, run
`stellar contract deploy --wasm ozpb_atomic_live_helper.wasm --rpc-url <your mainnet RPC endpoint> --network-passphrase 'Public Global Stellar Network ; September 2015' --source <your funded mainnet key>`
and name the contract ID in `liveHelper`. stellar-cli has no built-in mainnet RPC (`--network mainnet`
fails asking for an RPC provider), so both commands name an endpoint; the page shows a placeholder
for it, never the backend's `rpcUrl`, which may carry an API key. With the reproduced helper Wasm at
`<pinnedWasmDir>/<hash>.wasm`, the readiness panel also shows its upload's simulated cost. The
check stays simulation only on mainnet: nothing it signs is submitted.

## Receiving a proposal directly from Claude

The direct hand-off is for testnet sessions only: the agent's `connect_wallet` accepts a testnet
connection alone, so a session on any other network reports `agentHandoff: false`, refuses
`pair-agent`, and its page shows, in place of **Connect Claude**, how to bring the proposal in by
[import](#importing-an-agent-proposal). On mainnet that is the way in: after confirming the grant,
start the `policy-builder-install` skill, which prints the proposal as JSON, and paste or upload it.

On testnet, use **Connect Claude** on the Policy Builder page to pair the local agent session with this
wallet. After the final permission card is confirmed, Claude can deliver an unverified draft
without a separate install-skill command or copying proposal JSON. The wallet shows a
notification; select **Review proposal from Claude** to enter the same independent regeneration
and permission-comparison path described below. Its result appears in section 2, **The grant**;
the folded **Record and generate here, without Claude** controls are not needed on this path.
Delivery alone starts no RPC, build, deployment or signing, and retains the current review and
grant recovery controls. This is a same-machine,
local-stdio integration; remote hosted MCP has no access to the user's loopback wallet.
Keep the page open from **Connect Claude** until you review the proposal: a reopened page
shows the earlier connection and offers **Disconnect Claude**, but cannot review its draft.
See [Direct local handoff](AGENT-WALLET-HANDOFF.md) for pairing, expiry, retry, refusal and
disconnect semantics. Paste/file import remains the fallback.

## Importing an agent proposal

After attaching the account, open **Import a grant proposal** under **2. The grant**.
Paste an `ozpb-grant-proposal/v1` document or choose a JSON file up to 16 KiB, then select
**Import and verify proposal**. The accepted grant is one exact native XLM transfer from this
account to a G-address recipient on the session's network: one strict `any_of` delegated signer, an expiry
within 17,280 ledgers of the current ledger, and a cap of 1–10,000 calls. Widenings, spending
limits, unlimited grants, proposals for another network and other call shapes are refused.

The backend records the confirmed transaction again through its configured RPC and synthesizes
from a fresh wallet-owned decisions document. Before compiling or retaining an artifact, it
compares the account, rule context and target code hash, ordered calls and argument constraints,
complete signer predicate, expiry, call cap and policy kinds with the proposal. Every difference
is refused. The browser repeats this comparison against the returned specification. Duplicate
JSON keys, lossy numeric literals, unknown fields and malformed or oversized input are refused.
The transaction must still be available in the RPC node's retention window.

Both specification hashes are displayed. Equality is not required: acquisition provenance may
change while the permissions stay equal. Import clears previous proposal previews and evidence,
but retains an existing installation's recovery and removal controls. It performs no deployment,
owner signing or submission. Continue through the separate deployment, four-layer checks,
installation consent and passkey steps below.

To complete account and live execution checks, the grant's delegate must be the automation
delegate held by this backend session: with the disposable testnet fee payer a key it creates,
with the operator's own (mainnet, or its testnet rehearsal) the key in `delegateKeyPath`. Create
that delegate first (operator-funded, **Create local automation delegate** returns the configured key) and provide its public address to the agent. A proposal naming an
external delegate can be inspected and regenerated, but those checks remain unavailable and
installation stays blocked; importing never changes the delegate.

The import boundary has unit and action/controller tests plus a browser check against a synthetic
backend. With the applied checkout's Vite server running, run
`OZPB_BROWSER_CHANNEL=chrome node scripts/test-wallet-proposal-browser.mjs http://localhost:3000`
from the toolkit checkout (using the Playwright dependency documented under [Verification](#verification)). This covers paste/file input,
changed-grant refusal, failed-retry invalidation and size limits. It does not attest to a live
RPC acquisition, generated-Wasm build or passkey-approved installation of an imported proposal.

The separate [26 October 2026 testnet run](evidence/wallet-proposal-import-testnet-2026-10-26.json)
exercised a real CLI-to-wallet handoff: independent recording and synthesis, JSON file import,
wallet-owned recording and regeneration, reproduced generated Wasm, all four verification layers,
installation and revocation. The agent-side and wallet hashes differed; the permissions matched.
The replay check cleared after signature expiry, the installed rule read back identical, and
revocation left the rule absent and the policy marker unset. This used an automated virtual
passkey and a backend-held delegate: no human clarification or protected approval is attested,
and no delegated transaction was submitted under the installed rule.

## Review and consent

1. Create a passkey using Pollywallet's existing authenticator helper, then separately review
   and confirm recognized account deployment. Alternatively attach the public locator of an
   existing recognized account. Retain that locator to reconnect; it contains no private key.
   The backend creates one account per session, so once it has, the page does not offer a new
   passkey again; attaching a locator remains available. An expired account preview is shown
   again for the same passkey.
2. For an account created in this session, prepare the fixed sample transfer, review its
   sender, recipient and fee, then separately approve it with the owner passkey. It transfers
   exactly 0.1 testnet XLM back to the local fee payer, which pays at most one testnet XLM in
   transaction fees. Recording remains a separate action after confirmation. An attached
   wallet must supply its own confirmed authorized transaction. Select the restricted
   delegate, grant name, expiry and call limit; the backend retains the resulting
   specification and generated artifact under opaque identifiers.
3. Inspect the immutable specification, generated files, Wasm hash, build manifest and
   verification limits. Deployment confirmation concerns that exact artifact and the testnet
   fee ceiling; it does not grant account authority. The policy's Wasm upload may cost the fee
   payer up to 15 testnet XLM. Every other transaction, installation and revocation included,
   stays at 1 testnet XLM. The upload ceiling was 10 XLM until testnet's resource fee for a
   policy Wasm of about 21 KB passed it (101,422,794 stroops on 22 October 2026). Testnet only.
4. Refresh the live authority and exact installation grant. The browser independently checks
   the recognized owner rule, full credential identifier, policy address and retained bindings.
   The selected owner rule comes from that evidence; rule zero is not assumed.
5. Optionally run the local execution checks described below: account-Wasm, then captured
   target. They sign nothing with the owner passkey and do not change the installation gate's
   other required layers.
6. Optionally prepare the [live-enforcement check](#live-enforcement-check), read its consent
   statement, and consent with the owner passkey. It is the only step in which the automation
   delegate signs for testnet, and its signatures, the owner's included, are simulated and never
   submitted.
7. Only when the required verification report is complete does the route offer
   [installation](#installation). It checks the fresh unsigned envelope against the immutable
   display and shows its own consent statement before asking Pollywallet for a passkey signature.
   It then independently checks the signed XDR, origin, challenge, user verification, full signer
   identity and exact owner rule before submission. [Revocation](#revocation) works the same way.

Account and policy deployment confirmations are distinct from owner authorization. A cancelled
or refused signing attempt consumes the prepared review. Sample preparation is available only
for the exact wallet created in this backend session and checks its retained full owner-zero
getter, including the fresh constructor's empty `policy_ids` and `signer_ids: [0]`.
A new preparation invalidates the old action. Cancellation before submission permits another
preparation.

Every prepared review shows the seconds it stays open, and the browser stops offering it before
the backend would refuse it: the action's 120 seconds, counted from before the request, or sooner
where approval checks a ledger bound again, less five seconds for the submission to arrive. The
sample's owner read may be at most 12 ledgers old; live consent needs 8 ledgers of signature
validity left, and the run 3. The browser counts a testnet ledger as five seconds (200 consecutive
ledgers measured on 10 November 2026), so a sample review stays open for about 50 seconds. A
window closes on the wall clock too, because ledgers keep closing while a sleeping computer's
monotonic clock may not. An expired review asks no passkey, and one that ends while the passkey is
open is not sent: its signature never leaves the browser. The review can then be prepared again,
except where the backend has already released an entry for it: an expired installation review,
or a live check whose run window ended during the passkey, keeps that entry valid until its
ledger, and the next one is released only after that ledger has passed.
After any sample submission attempt, the client disables further attempts, including when a
response is lost. Backend enforcement, fresh code/owner/sequence checks and the journal still
apply before the fee payer signs or sends anything. The confirmed hash is offered for a
separate recording action.

Sample authorization preserves either direct `Address` or `AddressV2` credentials exactly.
For `AddressV2`, the SDK constructs the address-bound preimage described in Stellar's
[authorization migration guide](https://stellar.github.io/js-stellar-sdk/migration/protocol-27-soroban-auth/).
The browser and backend reject a changed credential discriminator and do not downgrade V2
to the legacy payload. Source-account credentials and delegation wrappers are unsupported
for this owner-passkey flow.

## Account-Wasm execution

With `nativeExecutable` or `liveHelper` configured, the route can create a local automation
delegate. The backend generates an Ed25519 key in process memory and returns only its public
address and an opaque capability ID; at most eight exist per backend, and they disappear when it
stops. It also creates the key's classic testnet account through Friendbot, a testnet write that
costs the fee payer nothing: the authority review refuses a grant whose delegate account does not
exist, and the host checks the delegate's signatures against that account. If that account cannot
be created, the key is dropped and its slot freed, so the step can be retried. Use that address as the grant's restricted delegate. The owner passkey never stands in for
it, and a grant naming any other delegate address cannot run these checks. The key never signs
supplied bytes. It signs through three capabilities only. The offline capability signs
authorization preimages in the derived offline execution network and refuses testnet. The
[live capability](#live-enforcement-check) builds and signs the two testnet transfers of one
consented live check. The [use capability](#using-the-grant) builds and signs one use of an
installed one-call grant on testnet. The two testnet capabilities refuse every other network.

`Run local execution checks` runs this layer and then the
[captured-target layer](#captured-target-execution) from one CLI preparation, so both report the
same run hash. The account-Wasm layer uses only state the backend retained for the reviewed
deployment:

1. `ozpb prepare-dry-run` binds the exact artifact claims, binding set, signed registry, the
   next context rule ID from the reviewed authority evidence and a fresh run nonce. Its run
   hash, suite hash and per-case reference expectations become the independent expectations.
   Without a bounded next-ID enumeration in that evidence, the layer stays `unavailable`.
2. The operator RPC supplies one coherent protocol-30 ledger header, the archival TTL limits
   and the pinned account Wasm bytes, within twelve ledgers of each other.
3. The worker runs once with `--prepare`; the wallet checks that frame against step 1 and the
   offline signing domain, then runs the identical job interactively. Every repeated frame
   must equal the retained one. The wallet signs only the offline-domain `__check_auth`
   preimages of IDs in the derived case, control and sequence inventory, each at most once,
   in the runner's exact request-ID and nonce order, through the offline capability, which
   refuses a preimage for any other network. The order of the IDs themselves is not enforced.
4. The final report is accepted only after the wallet recomputes agreement for every case
   from the CLI's expectations and the reported observations, checks all five cryptographic
   controls and the stateful call-cap sequence, and requires a zero worker exit that leaves no
   process in the worker's group; any refusal kills the group members it can signal.

Native case results are checked against the ordered synthetic case ledgers emitted by
`prepare-dry-run` as `reference_case_ledgers`. These are boundary-test ledgers,
not the RPC snapshot ledger. The wallet rejects missing metadata or a result at a
different ledger; deploy the updated CLI and wallet together. Historical Rust reports
without the metadata remain readable. This check does not add per-case signature
expiration authorization to the offline signer.

The wallet retains every checked account/captured case: its label, mutation class, expected and
observed outcome, refusal role/code and whether state stayed unchanged. The route shows these
under each layer. Account denials must match the mutation class's predicted policy/account error,
and each boundary case must start from its declared counter seed; worker verdicts alone are
insufficient. Shared positive/negative vectors exercise this attribution contract in Rust and JS.

The report also has an explicit `acceptance` block, matching the CLI's offline permit/deny bar:
the reference passes, every executed offline layer permits its original and passes, and at least
one layer reverts five derived denials with the predicted refusal and unchanged state. Denials
from different layers are not summed. This bar can pass while live enforcement is unavailable;
it does not make the four-layer report complete. The browser and backend require the bar in
addition to all four passed layers before installation; the backend recomputes it from retained
case observations at its installation gate. The browser independently recomputes the same bar
from the displayed per-case observations and rejects any mismatch with the supplied summary.

A passing result marks only the `account_wasm` layer. It is local execution in fresh synthetic
state: no target contract, captured network state or live enforcement runs, and it proves no
ownership of the real wallet. Every other outcome carries no evidence:

- `unsupported`: the grant is outside the worker's scope, for example a call cap above 512;
  nothing runs.
- `unavailable`: the next rule ID was not established, or CLI preparation or the operator
  RPC read did not complete; the worker does not run.
- `failed`: the preparation evidence, the worker or its report was refused.

## Captured-target execution

The second layer runs the reviewed grant's exact call against target state the operator RPC
reports now, through the worker's [captured-target mode](CAPTURED-TARGET-EXECUTION.md). It is
supported for the grant this route generates from the fixed sample transfer: one rule whose only
call is the testnet native SAC's `transfer(SELF, G recipient, exact amount)`.

1. The backend builds an unsigned envelope for that call, sourced from its fee payer at the
   current sequence, and runs `ozpb capture-target` through the operator RPC. The envelope is
   confidential input: it reaches the CLI only in a private request file, and neither that file
   nor the capture, which repeats the call, is kept once the CLI exits. The envelope is never
   signed, journaled or submitted, and no response, worker job or evidence contains it.
2. The capture is accepted only for this account's exact call on testnet, from the pinned
   account code, with exactly the SAC instance, the sender's balance and the recipient account
   as target entries and a header that hashes to itself and describes the captured ledger.
3. The worker runs once with `--prepare-captured` on the same preparation, at the capture's
   ledger and archival settings. The wallet checks that frame against the preparation, the offline
   signing domain and its own `ozpb:v1:target-capture` hash of the capture, which the binding's
   state hash, and so the signing domain, must also commit to. The run hash must be the CLI's;
   the source ledger, account, delegate, policy and its code, rule IDs, case IDs and signature
   expiry must be the ones expected. The captured job and suite hashes cover the capture job and
   the three planned cases, which the wallet cannot recompute: unlike the account layer, whose
   suite hash is the CLI's, they are taken from this trusted local preparation and must repeat
   exactly in the execution. The identical job then runs with `--captured`; the wallet signs
   only the original and adjacent-amount cases.
4. The report is accepted only after the wallet recomputes every case. The original must move
   exactly the amount from the sender's SAC balance to the recipient, advance the call counter
   from 0 to 1, create exactly the account's and the delegate's nonces and write nothing else. The
   adjacent amount and the unsigned call must be refused by the generated policy, with codes 6
   and 1 attributed to it, and leave state unchanged. No case may read a key outside the capture
   or report an unexpected change. A refusal by the target itself fails the layer rather than
   passing as a policy decision.

A passing result marks only the `captured_target` layer. It is offline and counterfactual over
`rpc_reported` state: it makes no owner-authority, fee, reserve or live-network claim. Every
other outcome carries no evidence:

- `unsupported`: the grant is not that single exact-amount native transfer, or its call cap is
  above 512; nothing is captured.
- `unavailable`: the next rule ID was not established; CLI preparation, the operator RPC, the
  envelope or `capture-target` did not complete; the captured ledger is older than the backend's
  read immediately before the capture or more than twelve ledgers newer; or the grant expires at
  or before the captured ledger. The worker does not run.
- `failed`: `capture-target` reports that the record-mode simulation failed
  (`E_TARGET_REFUSED`: the target refused the exact transfer, for example for an insufficient
  balance or a missing recipient, or the endpoint's simulator failed, which its withheld text
  does not distinguish), or that the call's state is archived (`E_TARGET_ARCHIVED`: a
  restoration preamble, a simulation that restored archived entries, or a footprint entry
  archived at or expiring at the captured ledger), so the worker does not run; or the
  preparation evidence, a capture for another call, network or account code, the worker or its
  report was refused. The backend reads only that code from the CLI's error output, never its
  text, and only from `capture-target`'s own refusal.

A passing layer records the captured ledger as `evidence.observedLedger`, and stored evidence
does not age by itself. The [installation gate](#installation) requires that ledger to lie at
most 360 ledgers before the installation's own ledger reads, and not after them.

A new review starts again without local execution evidence. Each worker run has a 120-second
deadline, `capture-target` 120 seconds, and the backend serves one request at a time. If the
browser disconnects during the checks, the backend records no evidence for that attempt and
accepts requests again once the running step stops; it checks for the disconnect before every
step, so nothing new starts. It kills the process group of a running `ozpb` call or native
worker at once. Two things are not stopped that way. A policy build that CLI preparation
started runs in its own process group until it finishes or reaches the build deadline
(`buildTimeoutSecs`). An operator RPC step the backend itself has started completes first: it
makes at most four requests (the ledger and account-code read), each bounded by 15 seconds.

`bash scripts/test-wallet-native-execution.sh` runs both layers against the actual CLI and
worker with the runtime test's public delegate seed. For the captured layer, the actual
`capture-target` reads the [recorded testnet responses](../crates/source-rpc/tests/captured-testnet/target-capture/)
through the wallet toolchain, served offline by a loopback endpoint. Like the testnet harness, the
script needs `OZPB_REGISTRY_SNAPSHOT_ROOT` set to the root of `docs/examples/registry.signed.json`;
`OZPB_ACCOUNT_WASM` may reuse a pinned account artifact.

## Live-enforcement check

The fourth layer shows the reviewed candidate deciding a real call on testnet: an enforce-mode
simulation of the [atomic live helper](ATOMIC-LIVE-HELPER.md), which installs the candidate rule
through the account's own `add_context_rule` and then makes the grant's exact transfer under it.
It needs `liveHelper` and a backend-created [automation delegate](#account-wasm-execution) as
the grant's delegate. Nothing is submitted, but the signatures are real: the owner's passkey
signature alone is a submittable installation, and with it the delegate's are a submittable
transfer, until they expire ([why](ATOMIC-LIVE-HELPER.md#signatures-are-real-and-usable-without-the-helper)).
So the check runs only after the owner consents to exactly what is signed.

It supports the grant this route generates from the sample transfer: one rule on the testnet
native asset, one Ed25519 delegate, a call cap, and one exact-amount `transfer` to a G account
of at most 1,000,000 stroops, so that the adjacent denial stays within the helper's bound. Two
cases run: the exact transfer (`target:original:0`), which the candidate must permit, and one
stroop more (`target:argument-denial:0`), which it must refuse with `NoTupleMatched` (3905). This
is two named cases, not the derived deny suite. The codes are those of template family
`policy-templates/scope@2`; the runs recorded below, against `policy-templates/scope@1`
candidates, show that family's 6 and 7 for the same refusals.

1. **Prepare.** The backend reads, through the operator RPC: the helper's instance and code,
   which must run the reviewed helper Wasm and stay live past the signatures' expiry; the
   deployed candidate's code, which must be the reviewed Wasm; that the recipient exists and the
   account's balance covers the amount; and the account's `NextId` and `Count`, every rule below
   `NextId`, and the candidate's installation marker for the next rule ID, which must be the one
   the review established. It reads back the delegate's classic testnet account, which must be
   signable by its master key alone, and creates it through Friendbot if it is missing. It then
   fixes the expiry ledger N, 12 ledgers (about one minute) after the latest ledger the operator
   RPC reports, the endpoint the signatures are later sent to (**Ledger clock** below), and
   returns the consent statement. The window is short because installation waits until it has
   passed: the owner has about 20 seconds to consent, and the passkey and both simulations the
   rest, which a fast RPC (under a second a request) allows.
   Nothing is signed, and nothing signable has been released.
2. **Consent.** The browser derives the statement itself from the reviewed grant and the
   backend's inputs (helper, candidate hash, rule ID, ledgers) and shows it: both exact calls,
   the owner's installation and each delegate transfer, the expiry N, the labels and this
   warning: until ledger N the signatures are real and submittable; the owner's alone installs
   the rule, which gives the delegate the grant's authority until it expires (on testnet the
   backend's own key; on mainnet the agent's, which the agent holds too, as the statement says);
   none of them names the helper; all of them reach the operator's RPC endpoint inside the
   simulation requests; that same endpoint reported the latest ledger N is counted from, and the
   wallet checks when that ledger closed but not its number; the check's result is that
   endpoint's simulation answer: the wallet checks that each answer is about exactly these
   signatures, but cannot tell an answer the endpoint computed from one it wrote; and the replay
   check after N compares the account with the state read before they existed. Consent returns
   the statement's SHA-256. The backend accepts it only for the statement it prepared and only
   while at least 8 ledgers remain before N. Only then does it journal the replay obligation
   (below) and release the unsigned owner entry with a fresh nonce. The browser checks that entry
   is exactly the reviewed installation before the passkey sees it.
3. **Run.** The backend verifies the owner's passkey signature of that entry as for any owner
   signature (origin, challenge, user verification, full credential, owner rule). Only then does
   it mint the delegate's live capability for exactly the consented check. That capability takes
   a structure, never bytes: account, asset, recipient, amount, rule, nonce and expiry. It
   accepts only the session's network, only the two consented amounts, each once, and only expiry N. It builds
   the account's transfer entry (no sub-invocations, checked under exactly the candidate rule)
   and the delegate's own `__check_auth` entry itself, and signs the latter. For each case, with
   at least 3 ledgers left before N, the backend builds an unsigned envelope from its fee payer
   with the helper call and the three entries. It sends that envelope to `simulateTransaction`
   in enforce mode and keeps the raw result, with its XDR still base64. Nothing is signed by the
   fee payer or sent. Each raw response must pass `validateLiveCase`.

Outcomes:

- `passed`: the exact transfer validated as a `permit` and the adjacent amount as a `deny` with
  code 6 from the candidate policy's contract ID.
- `failed`: a response the validator refused, a permitted adjacent amount, a denial with another
  code or from another contract, a helper refusal (7001–7009), or a deployed candidate that is not
  the reviewed Wasm. None counts as passing evidence.
- `unavailable`: no helper configured; the helper missing, not the reviewed Wasm, or its
  instance or code archived or ending before N
  ([extend or redeploy it](ATOMIC-LIVE-HELPER.md#keeping-the-helper-live)); the candidate missing
  on testnet; no established next rule ID, a moved `NextId`, or the candidate already installed
  for it; a delegate account that could not be created or read back; an RPC read or simulation
  that did not complete; a recipient or balance the transfer cannot run against; a grant expiring
  before the check; too few ledgers left; or a response needing restoration while the other case
  came out as expected. None of these is about the candidate.
- `unsupported`: any other grant shape, including a policy without a call cap, which the helper
  cannot observe.

A passing layer carries public evidence only: the helper, the candidate and their hashes, the
expected rule ID, the expiry ledger, the statement hash, each case's outcome, simulation ledger
and envelope hash. It also carries the owner's `webauthn_user_verified` with
`human_approval_attested: false`, and the labels `state_dependent`, `simulation_only`,
`signatures_valid_until_ledger:N` and `delegate_is_wallet_in_memory_automation_key` (with the
operator's own fee payer, as on mainnet, `delegate_is_agent_key_from_operator_file`). It is
evidence about testnet state at the simulation ledgers. Stored evidence does not age by itself; the
[installation gate](#installation) bounds the simulation ledgers as it bounds the captured one.

**Whose verdict it is.** `validateLiveCase` ties each response to the envelope the wallet sent,
which refuses a response swapped between the cases or spliced from two. It cannot tell whether the
endpoint ran the simulation: the response, its diagnostic events included, is data the operator's
RPC endpoint returns, so an endpoint that writes one for the envelope decides the outcome. The
layer records that endpoint's answer; the operator chooses the endpoint.

**Replay check.** The prepared reads of `NextId`, `Count`, the rules and the installation
marker are the state before any signature existed. At consent, before the owner entry is
released, they are recorded with N and journaled in the session directory. While any recorded
signature is still valid, `Check that the live-check signatures were not used` reports `waiting`,
and a new live check is refused. After N, it re-reads the same state. The ledger it judges by is
that of the read itself, never a separate request, which a lagging node could answer. It reports
`unchanged`, or `changed` with what moved and an alert not to install. The check runs when the
owner asks for it. A record outlives an aborted run. After restart the backend checks retained
journal expiries before releasing new signatures, and a new review checks the account state. `requireNoReplay` in
[`wallet/server/live-check.mjs`](../wallet/server/live-check.mjs) is the guard the installation
flow must call before it signs anything; it refuses unless the check reports `unchanged`, and
without any record. [Installation](#installation) calls it before it releases an entry for the
passkey and again before the fee payer submits.

**Ledger clock.** The operator RPC's latest ledger fixes N, decides whether consent and each
simulation still fit before N, and decides whether N has passed for the replay check. Each of those
reads takes the header the RPC returns with the latest ledger, which must describe that ledger and
hash to its reported ID. Its close time must be a whole number of seconds within 60 seconds of the
backend machine's clock, or the step is refused and preparation reports `unavailable`. That catches
a stalled node, a node serving state from before a testnet reset, and a backend host whose own
clock is wrong. It does not check the ledger sequence: the RPC is trusted for the sequence without
a bound. A header with a current close time and an invented sequence passes, and could put N far
past the real ledger. It is the endpoint the signatures are sent to, and they stay valid until the
network reaches N. The operator chooses that endpoint.

A passed live layer stays passed in the report even if a later replay check reports `changed`: the
replay check speaks about the account, not the candidate. Installation therefore refuses unless
`requireNoReplay` reports `unchanged`, whatever the layer says.

The browser clears the displayed replay result when the wallet, recording or grant changes,
when authority is reviewed again, and when a new live consent starts, even if that consent fails.
A refreshed authority review also invalidates any pending live consent preview before signing.

If the browser disconnects during the run, the backend checks for that before each step: it
signs and simulates nothing further, and records no layer. Signatures already created stay valid
until N, and the replay obligation stays recorded. The backend serves one live check at a time
and runs no local execution check alongside it.

## Installation

Installation needs the native worker and the live helper, so that all four layers can run. It is
offered for one review at a time, with one installation allowance. Verified revoke-first
replacement can open the next allowance. Status reports `install: true` only while some review
has a complete report and this allowance has not been spent,
and `installOpensAfterLedger` while an earlier released signature is still valid. Nothing is
released or spent while the fee payer cannot submit, for example after an uncertain result.
Starting another recording or generation for the same wallet clears proposal consent and
verification state while retaining an earlier installation and its recovery identity. Confirmed
grants remain revocable, and a lost submission response can still be reconciled by a status
refresh. Switching wallet identity clears that lifecycle state.

`Prepare installation` (`assemble`) and the passkey approval (`submit`) are two steps. A backend
refusal to prepare keeps the browser's review, since nothing was released; an answer the browser
itself refuses consumes it.

**Gate.** Before anything is released, and again before the fee payer submits, the backend
re-establishes the same conditions:

- The stored report for this exact review has the four layers, `reference`, `account_wasm`,
  `captured_target` and `live_enforcement`, all `passed`, about this artifact, deployment and
  binding set.
- The account and captured layers ran with this policy, its code hash, the grant's delegate and
  the rule ID the review established, from one CLI preparation (same run hash). The live layer
  names this account, policy, code hash and rule ID.
- The captured ledger and both live simulation ledgers lie at most 360 ledgers (about 30 minutes)
  before the latest ledger, read through the [ledger clock](#live-enforcement-check), and not
  after it.
- `requireNoReplay` reports `unchanged` for every replay obligation still open: the live check's,
  and those of earlier installation entries. While a signature is still valid it answers
  `waiting`, which refuses too. Without any obligation it refuses.

**Prepare.**

1. `ozpb assemble-install-transaction` re-runs the authority check for the retained deployment
   request and returns the unsigned `add_context_rule` transaction from the local fee payer. Its
   validity is 60 ledgers from the CLI's sequence read, and its fee ceiling is 1 testnet XLM.
2. The backend reads the owner rule again, which must be byte-identical to the reviewed one, and
   reads the fee payer's sequence. Both reads must lie within 12 ledgers of the CLI's authority
   read.
3. `validateAssembly` checks every field against the review, as the browser does again: the
   authority commitment, owner rule and grant, network, fee payer, sequence, fee, ledger bounds,
   the exact `add_context_rule` arguments, one address-bound owner entry with no
   sub-invocations, and the declared resources. Testnet records `AddressV2` credentials; either
   direct arm is kept as recorded.
4. The backend reads the account state the live check's replay obligation reads, then rechecks
   the four-layer evidence and assembly authority freshness against a fresh bounded ledger clock.
   It journals the entry's expiry with that state as a new obligation only after these checks,
   before the entry leaves the backend. From then on a
   passkey may have signed it. Until it expires, no other installation entry is released. After it
   expires, the replay check compares the account with that state. The comparison uses the
   running session's records. After restart, recovered expiries block new signing until a fresh
   account review can proceed. See [After a restart](#after-a-restart).
5. The browser derives the consent statement itself from the review and the validated assembly and
   requires it to equal the backend's. The statement shows the exact `add_context_rule` call, what
   installing grants (delegate, target, allowed calls, call cap, expiry, rule ID), the
   transaction's ledger window and the signature's expiry, and the fee prepared and at most. The
   delegate's key is the backend's automation key.

**Submit.**

1. Consuming the prepared action spends the review, whatever follows: a refused attempt is never
   re-released for the same review. The one exception is a refusal by the fee payer before it
   signed (step 4: it cannot pay, a cap): nothing left, so the review keeps its attempt, and its next
   entry is released once this one has expired unused.
2. The gate runs again. A fresh `prepare-install-intent` must return the approved commitment and
   grant. Then the owner rule must read back unchanged and the fee payer's sequence unmoved, both
   within 12 ledgers of that authority read, and the transaction's ledger window must still be
   open.
3. The owner's signature is checked as for every owner signature: exact entry, origin, challenge,
   user verification, full credential and owner rule.
4. The fee payer enforce-simulates the signed transaction. Only fee and resource fields may change,
   and the fee stays at most 1 testnet XLM. The CLI's transaction has no time bounds, which the
   SDK's assembly cannot rebuild, so the simulated resources are set on its own XDR. The payer then
   signs, journals the intended hash, submits once and waits for the receipt. An uncertain
   result blocks every later write in the session, as for every other submission.
5. A confirmed transaction is listed in `status` at once, as `confirmed_unverified`, with its hash
   and ledger. It becomes an InstallationRecord only when all of the following hold:
   - `add_context_rule` returned exactly the reviewed rule with the expected ID;
   - the account emitted exactly one `context_rule_added` for that ID, whose data repeats the
     returned rule;
   - the rule reads back identical from a node at or past the transaction's ledger;
   - the policy's installation marker for the rule is set, read from such a node too.

   A lagging node is asked again, up to five times.

The record binds the transaction hash, ledger, account and rule ID to the policy and its code
hash, the spec and binding-set hashes, the authority commitment, the report's run ID and layers,
the evidence ledgers and the live check's consent hash. It also carries the owner's
`webauthn_user_verified` with `human_approval_attested: false`. Once it exists, it closes every
open replay obligation, so the replay check then reports `closed`. A confirmed installation whose
verification failed stays listed, and leaves the obligations open. It can still be revoked when its
own event named one rule ID.

When a `submit` response fails or is lost, the backend may still be working on the request and
answers every other request with "busy" until it is done. The browser therefore asks for the status
again every three seconds, for up to two minutes. Once the status lists a confirmed installation
of the expected rule for this wallet, the browser adopts it, so that it can be revoked. If the
backend is still busy after that, `Refresh backend status` asks again, and so does any later
status read.

### After a restart

The backend checks previous sessions in the configured work root before releasing a live-check or
installation authorization. The same account must reach a ledger strictly past every earlier
authorization's expiry. A malformed or unreadable authorization journal blocks new signing for
the work root. Keep that work root across restarts for the same accounts, including when replacing
the fee payer. The next attempt uses a fresh account review and the ordinary authority checks.

A restarted backend does not have the earlier session's in-memory installation records. It can
still remove a rule through **Remove a grant an earlier session installed**. The wallet reads the
current rules and binds the review to the selected rule's exact bytes. On-chain removal takes the
rule ID. Changes between the last check and ledger inclusion are possible, so keep account
management serialized while removing a grant.

An installation that needs a separate restoration transaction is refused. Restore the archived
entries, then review again.

### Removing an earlier session's grant

`prepare-earlier-revoke` takes the attached wallet and a rule ID. The backend reads the account's
rules (`NextId`, then every `ContextRuleData` below it, in one request that must agree with
`Count`, and must hold no entry it did not ask for), finds this wallet's owner rule among them, and
removes only a rule shaped as a grant: a `CallContract` context, one other contract's calls, limited
by at least one policy, as every grant this wallet installs is. It refuses the owner rule itself, any
rule naming the owner's passkey, a `Default`-context rule or one with no policy (which may be the
owner's recovery or admin access), a rule on the account's own calls (a guardian or recovery rule)
or on a policy contract that any of the account's rules binds, and a rule this session installed
(use **Prepare revocation** for that). The page lists every rule but offers removal only for
grant-shaped ones, and the browser checks the shape again before the passkey. A restarted backend
has funded nothing yet, so the removal checks its own fee payer first: with the operator's own key
(mainnet, or its testnet rehearsal), that the operator's account exists, and then that it can
spend this removal's own fee, when the removal is
drafted and again before it is signed (not the per-transaction cap; a check for a removal opens no
other write); with the disposable testnet key, funding it through Friendbot and reading the account
back a few times, so a failed request or a lagging node leaves funding to the next try. Removing a
grant never waits for an account creation or a deployment, and a payer that cannot pay is refused
as `payer_unfunded`, which the page explains. It then reads the pinned account and verifier code, the owner rule and the rule within one
ledger window, exactly as for an in-session removal, with the account's whole rule listing in the
same window, against which the rule must still be a grant; and binds the removal approval to the rule's
current bytes in place of an installation transaction. The consent statement, which the browser
derives itself, shows the rule as stored now and says that this session did not install it; the
browser takes the policies other rules bind from the listed rules' bytes, not from the backend's
`grant` mark, and either side refuses a listing holding a rule it cannot decode.
`confirm-earlier-revoke` reads everything again, the listing included, and refuses if the rule's
bytes changed or another rule now binds its target as a policy, checks the owner's signature, and
submits once. Success needs the account's `context_rule_removed` and the rule
reading back absent, as below; policy cleanup is reported `not_checked`. Each rule is removed at
most once per session, and `status` lists these removals as `earlierRemovals`.

On mainnet a removal is never stopped by the session spend cap; only the per-transaction cap
applies to it. Every other transaction keeps room under the session cap for one installation and
one removal, and an installation, or any step once this session has one, for its removal, so the
cap can always pay to take a grant back.

## Using the grant

Once a one-call exact native transfer is installed and verified, section 8 of the page shows what
the grant is for: the automation delegate acting alone. Neither step asks for the owner's passkey.

`Pay with the automation key` (`use-grant`) makes the granted payment once, for real:

1. The backend reads, each from a node at or past one ledger: the installed rule, which must read
   back exactly as recorded; the policy's `CallCount(account, rule)`, which must be 0; that the
   recipient exists and the account's balance covers the amount; and the fee payer's sequence. A
   counter already above 0 means someone else used the grant with the delegate's signatures:
   refused as `grant_already_used`, with nothing signed. Reads that leave fewer than 15 ledgers of
   the signatures' window are refused as `rpc_too_slow` before anything is signed.
2. The delegate's use capability builds and signs both of its entries for exactly
   `transfer(account, recipient, amount)` on the testnet native asset, checked under exactly
   `[rule]` and signed by `Delegated(delegate)`, as the live check builds them. Their signatures
   expire 30 ledgers after the ledger read in step 1 (`USE_SIGNATURE_LEDGERS`), before the grant
   does. The capability signs once.
3. The fee payer's envelope is valid only below that expiry ledger, so it cannot land, and fail,
   after the signatures expire. It is sent only while at least 15 of those ledgers remain
   (`USE_SUBMIT_MIN_LEDGERS`); otherwise nothing is sent and the step can be tried again.
4. The fee payer enforce-simulates, signs and submits once, as for every submission. The use is
   recorded `used` only with the native asset's one `transfer` event from the account to the
   recipient for exactly the amount, and the policy's counter read at 1 from a node at or past the
   payment's ledger. A confirmed payment that fails those checks stays listed in `status` as
   `confirmed_unverified`.

A use that may have reached the network is never attempted again. A send whose result is uncertain
leaves the fee payer unable to submit anything else in this session, revocation included, as for
any submission. A refusal that leaves the fee payer able to submit sent no transaction, and the use
can be tried again. Its signed entries did reach the operator's RPC inside the enforce-mode
simulation and stay valid until they expire; the policy's one use bounds what they can do, and
whoever spends it first makes every later use `grant_already_used`. The delegate signs at most
three uses per installation.

`Try the same payment again` (`try-grant-again`), after a verified use, signs the same transfer
under fresh signatures with the same bounds, reads the counter at 1 first, and only simulates it in
enforce mode. It is never submitted. Only an answer from a node at or past the payment's ledger is
judged. The result counts as the call cap refusing only when the response is the generated
policy's own `CallCountExceeded` (3906). That code must come from the account's authentication of
exactly this envelope's entry, in the structured events and, where the RPC prints the event log
into the error (stellar-rpc 30.0.0; 30.0.1 returns the host error alone), in that log too, with
the same attribution rules as a [live denial](#live-enforcement-check). A permit of exactly this envelope
(its entries echoed, a successful record of this transfer and this entry's check) is recorded as
the cap not holding (`permitted`). Either is the verdict, recorded once per use. Any other answer
settles nothing and the try may be made again, three signatures at most. Those signatures stay
valid for up to 30 ledgers and reach the operator's RPC inside the simulation request. While the
use is spent the policy refuses them; after a `permitted` verdict they could move funds until they
expire, so the page asks for revocation at once.

The journal records the payment like every submission (stage `use-grant`) and the second try's
verdict as a `repeat-use` entry: public addresses, ledgers and the verdict only.

## Revocation

`Prepare revocation` (`prepare-revoke`) is offered for an installation from this session:

1. The backend checks fresh account and owner-verifier code observations against their pins
   and reads the owner rule, which must be unchanged. Removal of the owner rule is forbidden.
2. It reads the installed rule, which must be present. Ordinarily it must match the recorded
   bytes; after fresh detected rule drift, the separate monitoring flow below may instead
   bind removal to the exact current bytes, with explicit saved-versus-current consent.
3. The fee payer's record-mode simulation drafts `remove_context_rule(rule_id)`. It must record
   exactly the account's own authorization of exactly that call, as for the sample transfer.
4. Browser and backend validate the draft (`validateRemovalAssembly`) against a removal approval
   bound to the wallet's owner rule and the installation's account, rule ID and transaction. The
   browser shows its own consent statement.

Every read in steps 1–3 and the ledger read after the draft must fall within 12 ledgers of an
anchor ledger read first. The code, owner-rule and rule reads are independent, so they are made
at the same time after the anchor; one after another they could not fit the window on a slow RPC
(testnet answered in 0.5 to 8.6 s a request on 10 November 2026). A read from a node behind the
anchor is asked again. Reads that still miss the window are refused as `rpc_too_slow` before
anything is released, and removal can be prepared again.

`confirm-revoke` repeats those reads, checks the owner's signature and submits once, as
installation does. A removal that was refused before anything was sent can be prepared again:

- a refused check or signature;
- a fee-payer refusal that leaves it able to submit, such as a failed enforce-mode simulation.

Once a removal may have reached the network, the installation is never offered for removal again
in this session. That covers a send whose result is uncertain and a confirmed removal.
`status` reports `removalAttempted` for each installation. The confirmed
removal's identity is kept before anything is verified. It is reported `removed` only when both
of these hold:

- the account emitted exactly one `context_rule_removed` for the rule, with the empty data map the
  pinned account emits;
- `get_context_rule` for that ID, simulated from a node at or past the removal's ledger, fails with
  the account's own contract error 3000 (no such rule).

A rule that still reads back, or any other answer, refuses success. Policy cleanup is reported
separately, from the policy's installation marker: `not_installed`, `still_installed`, or
`not_checked`. The pinned account removes a rule's policies on a best effort basis.

## When the wallet refuses

A refused action names at most one reason from a closed set, and nothing from the request or the
error. A cap refusal at the policy deployment preview also names, in a fixed shape, the operator
setting that refused it (`maxUploadFeeStroops` or `sessionSpendCapStroops`), the upload's
simulated cost and the least value that lets it through, all in stroops. The page explains it
and says what to do; anything else is shown as a plain refusal. After a
sample or installation submission was attempted, the browser passes on no reason: that attempt
cannot be repeated in the session, whatever the cause. The exception is an installation the fee
payer refused before signing: the backend then offers installation again, and the browser keeps the
review and passes the reason on.

| Reason | Meaning |
| --- | --- |
| `busy` | The backend is still serving an earlier request; try again shortly. |
| `rpc_too_slow` | The RPC answered too slowly for the reads to fit their ledger window; the backend stopped before submitting anything. |
| `evidence_stale` | The captured or live evidence is older than the installation allows (360 ledgers); run the checks again. |
| `signatures_still_valid` | Signatures the wallet released earlier, by a live check or an installation entry, have not expired yet; wait for their ledger. |
| `account_changed` | The replay check found the account changed while released signatures were valid. |
| `review_expired` | The prepared action is no longer available, in the backend or in this browser: it expired or was already used. |
| `grant_already_used` | The policy counted a use of the installed grant that this page did not make; nothing was signed or sent. Revoke the grant. |
| `network_mismatch` | The operator's RPC endpoint serves another network than the session's; nothing was signed or sent. |
| `protocol_unsupported` | The operator's RPC endpoint reports a protocol other than 30; nothing was signed or sent. |
| `fee_cap` | The transaction could cost more than its cap (per transaction, or for a policy upload `maxUploadFeeStroops`); nothing was signed or sent. |
| `spend_cap` | The transaction could take the work root's spending past `sessionSpendCapStroops`; nothing was signed or sent. |
| `payer_unfunded` | The fee payer cannot pay: the operator's own key's account (always on mainnet) does not exist or cannot spend the fee; the disposable testnet key, Friendbot did not fund it yet. |
| `delegate_unfunded` | Mainnet: the automation delegate has no account; fund it with the minimum shown. |
| `delegate_key_unavailable` | Operator-funded (always on mainnet): the operator configured no delegate key file (`delegateKeyPath`), so the wallet holds no delegate key. **Create local automation delegate** refuses, the checks that sign as the delegate and the one use of the grant stay unavailable, and installation stays closed. Configure the delegate's key file and restart the backend. |
| `pinned_code_missing` | The pinned account or verifier code is not on the session's network (checked before an account is created, on every network); upload it with the readiness command. |
| `account_unfunded` | With the operator's own fee payer (always on mainnet): the account's balance does not cover the sample transfer. |
| `no_diagnostic_events` | The endpoint returned no diagnostic events, which the step reads (stellar-rpc 30.0.1 returns them only with `--preflight-enable-debug`); nothing was sent. |
| `registry_root_refused` | The CLI's error began `E_REGISTRY_ROOT_POLICY`: it refused the registry's root policy (the development root off testnet, for one). Configure the production trust files. |

The installation section shows the last ledger at which this review's evidence is still accepted
(`installDeadline`), from the captured and live evidence the browser already holds. Submission
checks the evidence again after the backend's authority recheck, so the installation should start
a little earlier.

## Report layers

The four report layers are `reference`, `account_wasm`, `captured_target` and
`live_enforcement`. The UI distinguishes the first three local checks from full acceptance.
Missing, unsupported, failed, duplicated or mismatched evidence keeps acceptance closed.
An installation preflight is not counted as behavioral live-enforcement evidence. Backend
capabilities keep installation unavailable until a review's report is complete, and lifecycle
actions until an installation exists.

The `live_enforcement` layer comes only from the consented [live-enforcement
check](#live-enforcement-check), and each of its two responses must pass the validators in
[`wallet/shared/live-enforcement.mjs`](../wallet/shared/live-enforcement.mjs). They tie each
response to the envelope the wallet simulated; the response is still the operator's RPC
endpoint's answer, so the layer is that endpoint's report about the candidate. The report is
`complete` only when all four layers passed. A complete report alone does not install anything:
[installation](#installation) adds its own evidence-age bound, replay check and authority
recheck.

Authentication with a virtual authenticator is automation evidence. The signature result
explicitly reports `human_approval_attested: false`; it does not establish a human acceptance
decision. This local design also does not protect against an agent or process with arbitrary
control of the operator's OS account or browser profile.

## Verification

The [20 October 2026 sample run](evidence/pollywallet-sample-2026-10-20.json) created and
funded a pinned testnet account, approved the fixed 0.1 XLM transfer using `AddressV2`,
confirmed it at ledger 5294119, and recorded the transaction through the CLI. It used the
actual browser integration with a virtual authenticator. This is sample-flow evidence;
the run did not install a generated grant or complete four-layer/lifecycle acceptance.

The [22 October 2026 live-check run](evidence/wallet-live-enforcement-testnet-2026-10-22.json)
went through this route end to end on testnet: a fresh account and its sample transfer, recording,
an automation delegate, generation, deployment and review of a one-call grant, then the
[live-enforcement check](#live-enforcement-check). The exact transfer validated as a permit and one
stroop more as `NoTupleMatched` (6) from the candidate policy. The layer passed against the deployed
helper, simulation only. After the signatures expired, the replay check found the account
unchanged. The owner was a virtual authenticator, so this is automation evidence with
`human_approval_attested: false`. No native worker was configured, so the report was not complete,
and nothing was installed.

The [22 October 2026 install-and-revoke run](evidence/wallet-install-revoke-testnet-2026-10-22.json)
took a fresh account through all four layers. The replay check reported the account unchanged
once the live-check signatures expired. The owner's passkey then [installed](#installation) the
one-call grant as rule 1, which the account's `context_rule_added`, a matching read-back and the
policy's marker confirmed. It then [revoked](#revocation) it: one `context_rule_removed`, the rule
absent (#3000), policy cleanup `not_installed`. The owner was a virtual authenticator, so this is
automation evidence with `human_approval_attested: false`. No delegated call was made under the
installed rule. [Section 15 of the testnet evidence](TESTNET-EVIDENCE-TRANCHE-2.md#15-wallet-installation-and-revocation-22-october-2026)
records the run and four earlier attempts that day that stopped before installing anything.

Toolkit tests exercise session authentication, one-shot state, transport limits, exact XDR
and signature checks, and the client controller's refusal paths. The installation and
revocation tests drive all four layers with a fake worker and RPC, then the gate, the replay
obligations, the authority recheck, single submission, and the event and read-back checks
against receipts in the shapes testnet returns. The grant-use tests take that installation through
one use by the delegate (single submission, the transfer event, the counter from 0 to 1) and the
second try, judged against synthesized enforce-mode responses: the call cap's refusal, a permit,
another policy code, and responses bound to another envelope. They are fixture evidence, not a testnet run.
`wallet/tests/mainnet-recorded.test.mjs` replays responses recorded read-only from a mainnet
endpoint on 25 November 2026 (`wallet/tests/fixtures/mainnet-rpc-2026-11-25.json`, its provenance
naming the endpoint, ledgers and the one change made to them) through the backend's own RPC client:
the passphrase and protocol 30, the ledger header hashing to its ID, the pinned account and verifier
Wasm hashing to their pins, an unfunded operator account and its 1 XLM minimum, and diagnostic
events returned with a simulation; the same answers refuse a testnet session, and altered ones are
refused. The mainnet tests elsewhere use hand-written stubs. The apply-script tests cover
immutable inputs, dirty/different upstream checkouts, symlinks, missing lock metadata, and
binary/rename patches that omit ordinary text headers.

The upstream bridge test uses the actual Pollywallet SDK 16 passkey helper and nested SDK 17
validator with a generated test key. It checks the full credential, a nonzero installation
owner rule, and the exact fixed sample-transfer envelope with owner rule zero, using both
legacy and V2 credentials. It marks the
result as automated authentication.

With the applied checkout's development server running, the browser regression uses the
existing Playwright lockfile and a temporary virtual authenticator:

```sh
npm --prefix testnet-harness/browser ci --ignore-scripts --no-audit --no-fund
OZPB_BROWSER_CHANNEL=chrome node scripts/test-pollywallet-browser.mjs /absolute/path/pollywallet
```

Run this from the toolkit checkout. It calls the actual upstream registration and signing
helpers at the supported `localhost` origin, independently verifies installation and
sample-transfer signatures, and submits no transaction. It removes its temporary browser
module afterward. Omit
`OZPB_BROWSER_CHANNEL` to use the installed Playwright Chromium instead of local Chrome.

`OZPB_BROWSER_CHANNEL=chrome node scripts/test-wallet-page-browser.mjs http://localhost:3000`
drives the route's new-account path against controlled backend dependencies and a virtual
authenticator: the sample transfer follows the account, a spent passkey or open review is not
offered again, the review window is shown, and a review past its window asks no passkey and is
prepared again before a single submission. It makes no chain or signing claim.

At the pinned upstream revision, `pnpm exec tsc --noEmit` already reports five errors in
`src/hooks/useWallet.ts` and `src/lib/tx-analyzer.ts`. The unchanged upstream checkout produces
the same diagnostics. Generate the route tree with `pnpm build` before comparing type checks;
this integration does not edit the generated route tree or suppress those upstream errors.

## Revoke-first replacement

After a session's latest installed grant is removed with a verified account event and absent-rule
readback, the route can prepare a replacement. The browser and backend independently derive
the acknowledgement from the previous installation and removal transaction. It explicitly
discloses that a new installation has a fresh counter: authority already used under the old
grant is additional to the new cap, rather than carried forward as a remaining allowance.

Preparation and confirmation each re-read the unchanged owner and every previously removed
rule, within a bounded ledger window. A revived rule, stale read, changed owner, unverified
removal or untracked installation attempt refuses replacement. Confirmation adds no authority
and signs/submits no transaction. It discards old candidate reviews, deployments and pending
actions; artifact IDs already attempted for deployment remain spent, and removal history remains visible in backend status. Earlier artifacts that were never deployed still need a fresh deployment, review and all checks.

Record or import a new grant, generate/deploy a fresh artifact, review it, rerun all four layers
and the replay checks, then approve the new installation with the owner passkey. The existing
live-check admission guard still waits until earlier released signatures expire, including a
previous installation entry. This can require waiting before the new live check. A cancelled
or refused replacement preserves the removed grant and the spent installation guard. There
is no add-before-remove path, automatic retry or rollover of old policy state. A lost confirmation
response is recovered from an action-bound acknowledgement retained in backend status; the
browser accepts it only for its pending action and independently derived removed-grant display. This flow is
session-local; it does not import lifecycle records from a prior backend process.

A lost `confirm-revoke` response is a separate limitation: status reports the removal
transaction and prevents resubmission, but does not reconstruct the full verified removal
record in the browser. The replacement button therefore stays closed in that browser.
Do not retry removal or treat its summary alone as replacement consent; recover and verify
the transaction outside this route. Automatic browser recovery of this case remains pending.

## Generated source support

This integration supports the fixed `policy-templates/scope@2` generator and reproduces its
source/Wasm itself. Proposal import regenerates a permission description; it does not execute
or install source code supplied in the proposal. Custom policy source is unavailable in this
wallet. A custom-source review, risk acknowledgement and installation flow is not implemented.

## On-demand installed-grant monitoring

`Check installed grant now` performs fresh, bounded, non-atomic RPC reads while this page is
open. It compares the exact recorded rule, account/policy/owner-verifier code and installation
marker, and rechecks modeled authority against the InstallationRecord commitment. The
supported native-token target has a Stellar Asset host executable, not a Wasm hash; monitoring
checks its canonical native-testnet address, executable kind and protocol 30 explicitly.

The ordinary install authority check correctly sees an already installed stateful rule as
an overlapping grant. The separate `ozpb check-installed-grant` command instead validates
the entire real scan first, requires the exact saved rule identity/ID vectors and the last
allocated rule ID, and projects only that rule out of the authority model. It preserves shared
closure entries and candidate-required classic/verifier observations. Its projected commitment
must equal the preinstallation commitment; no new baseline is learned. Actual scan digests
and ledger evidence remain separate from the counterfactual projection. This command returns
a distinct monitoring observation and cannot prepare an installation. Given the installation's
commitment (`--recorded-authority-commitment`) and a ledger floor (`--min-ledger`), it makes that
comparison itself and exits with a status for cron
([watching an installed grant](INCIDENT-RESPONSE.md#watching-an-installed-grant));
the wallet passes no commitment and compares the observation itself.

With `registryPublishedPath` naming the operator's published registry log (its directory, or its
head file), the same check also runs `ozpb registry monitor` against it and the checkpoint in the
pinned roots, watching the account's and the owner verifier's Wasm (`--wasm-hash`) and the
installed policy's template family, its spec's `template_family` (`--template`): a generated policy
has no registry entry of its own, so its family is what a revocation reaches it through. The result
is shown apart from the grant's: `current` (exit 0), `newer_version` (3), `not_yet_valid` (7),
`expires_soon` (4), `expired` (5) or `revoked` (6), each with what to do as
[the governance guide](REGISTRY-GOVERNANCE.md#monitoring) tabulates it, and `log_unverifiable`
(exit 1 with a registry verification fault leading the CLI's error: `E_REGISTRY_SIGNATURE`,
`E_REGISTRY_TRANSPARENCY`, `E_REGISTRY_ROLLBACK`, `E_REGISTRY_PARSE`, `E_REGISTRY_SCHEMA` or
`E_REGISTRY_NETWORK`; or a report that contradicts its exit status, says `revoked` without listing a
revocation or lists one under another status, or whose revocations name nothing the wallet
watched), which is an incident. Each revoked item names what it revokes as the
CLI does, `watched: { code }` or `watched: { template_family }`, with its `capability`, `reason` and
`effectiveVersion`, and the page lists them. A run that reached no verdict (the CLI missing, a
timeout, a refused root policy, an unreadable published path, a watch item the published head
neither registers nor revokes, or any other failure) is `monitor_unavailable`: the log is not being
watched until the configuration is fixed and the monitor runs again. A revoked template family is
handled by revoking the grant; a revoked account or verifier is not fixed that way: follow
[revocation and emergency removal](REGISTRY-GOVERNANCE.md#revocation-and-emergency-removal).
Without that path the registry part reports `not_configured`.

An `unchanged` result means the exact recorded grant and modeled authority matched within
the displayed ledger window. It does not cover unmodeled storage, signer/policy allocation
counters, storage reference counts, unrelated rule names, TTL continuity, policy-counter
integrity or changes between observations. Expiry alone is `inactive`: the modeled-authority
comparison continues after expiry, and simultaneous authority/code/rule drift remains `drift`.
Later allocations or a changed rule/authority/code are `drift`; incomplete, archived, stale or failed reads are
`unavailable`. Legitimate later rule allocations conservatively count as drift. This is
detection only, with no background process, signature, submission or safety verdict.

After fresh detected rule-configuration drift, revocation may remove that current rule only
after separately showing the saved and current configuration. The browser and backend derive
the same consent, including hashes of both configurations. Preparation requires the backend's
own fresh monitor result; submission rechecks the exact current bytes. Account and owner
verifier pins and the unchanged owner are checked before both steps, and removal of the owner
rule is forbidden. Changed account/verifier code or owner identity requires a trusted recovery
interface. Verified rule removal remains separate from best-effort policy cleanup. If the current policy
configuration differs from the recorded one, cleanup is reported `not_checked`; an observation
of the old policy is never attributed to the newly removed policy. Otherwise cleanup requires
the expected policy code and fresh instance/code/marker observations.

### Protocol-30 builtin identity

The current native-SAC monitoring model explicitly recognizes protocol 30 and its reviewed
plain-address transfer shape. It is not an automatic acceptance of future builtin changes:
other protocol versions still report target identity drift. Muxed contract recipients are not
added to the supported grant shape. Rebuild/restart an older protocol-29 backend before using
it on current testnet, and obtain fresh checks; prior observations are not current evidence.
