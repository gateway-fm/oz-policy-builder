# Pollywallet integration attribution

The integration patch targets [kalepail/pollywallet](https://github.com/kalepail/pollywallet)
commit `853b102983699726f918b68d8e42edbba74e65b9`, licensed under Apache-2.0.
The original checkout retains its LICENSE. The patch adds a route/navigation entry, an
explicit verifier option to its existing passkey helper, and local Vite proxy/dependency
configuration. It also pins the outer wallet SDK to 16.4.1 with its frozen lockfile so protocol-30 ledger headers decode during funding. Existing passkey callers retain their verifier default. This dedicated local
checkout disables upstream AI, sandbox service bindings, container startup, remote bindings
and the development inspector; Policy Builder uses its own local backend. Both page servers
bind `127.0.0.1:3000` only, and a plugin registered first (`src/policy-builder/client/loopback-guard.mjs`)
also holds `[::1]:3000` for the same process and prints the backend's session URL only while both
addresses are held. It also adds a
`vite preview` proxy to the mainnet backend, which forwards only for a build that recorded it was
made for mainnet (`src/policy-builder/client/preview-gate.mjs`), and, for a build made with `VITE_OZPB_NETWORK=mainnet`,
hides the upstream navigation, refuses the upstream routes and makes the upstream server functions
that sign, relay, deploy or store refuse first (`src/routes/__root.tsx`, `src/lib/relayer.ts`,
`src/lib/policy-deploy.ts`, `src/lib/policy-store.ts`).

The new Policy Builder integration files are part of gateway-fm/oz-policy-builder under
Apache-2.0 OR MIT; their license texts and NOTICE accompany the nested package.
No upstream deployment, registry endorsement, or account-code compatibility is implied.
