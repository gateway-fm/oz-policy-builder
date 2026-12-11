// Test-only preload for the backend command (`node --import` this file, then wallet/server/main.mjs):
// the operator's home is OZPB_TEST_HOME, the RPC endpoint answers `getNetwork` for testnet at
// protocol 30, and the testnet listener takes OZPB_TEST_PORT, or a free port, instead of 4317.
// Nothing else changes.
import os from 'node:os';
import net from 'node:net';
import { syncBuiltinESMExports } from 'node:module';
import { Networks } from '@stellar/stellar-sdk';

const home = process.env.OZPB_TEST_HOME;
const userInfo = os.userInfo;
os.userInfo = (options) => ({ ...userInfo(options), homedir: home });
syncBuiltinESMExports();

const listen = net.Server.prototype.listen;
const testPort = Number(process.env.OZPB_TEST_PORT ?? 0);
net.Server.prototype.listen = function (port, ...rest) { return listen.call(this, port === 4317 ? testPort : port, ...rest); };

globalThis.fetch = async (_url, { body }) => {
  const request = JSON.parse(body);
  if (request.method !== 'getNetwork') return new Response('{}', { status: 500 });
  return new Response(JSON.stringify({ jsonrpc: '2.0', id: request.id,
    result: { friendbotUrl: 'https://friendbot.stellar.org/', passphrase: Networks.TESTNET, protocolVersion: 30 } }),
  { headers: { 'content-type': 'application/json' } });
};
