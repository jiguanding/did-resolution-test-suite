// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  Interface,
  ZeroAddress,
  encodeBytes32String,
  hexlify,
  toBeHex,
  toUtf8Bytes,
  getAddress,
  zeroPadValue,
} from 'ethers';
// Test data only. The production worker does not import a DID resolver.
import { EthereumDIDRegistry, deployments } from 'ethr-did-resolver';
import { handle } from '../src/worker.mjs';

const iface = new Interface(EthereumDIDRegistry.abi);
const registry = deployments.find((d) => d.chainId === 1).registry;
const id = '0x' + '11'.repeat(20);
const who = '0x' + '22'.repeat(20);
const third = '0x' + '33'.repeat(20);
const time = 1767225600;
const at = (n) => '?versionTime=' + new Date((time + n) * 1000).toISOString().replace('.000Z', 'Z');
const hash = (n) => toBeHex(n, 32);
const did = 'did:ethr:' + id;
const path = 'https://resolver.example/1.0/identifiers/';
const owner = (address) => ['DIDOwnerChanged', address];
const signer = (address, expiry, type = 'sigAuth') => [
  'DIDDelegateChanged',
  encodeBytes32String(type),
  address,
  time + expiry,
];
const attr = (name, value, expiry) => [
  'DIDAttributeChanged',
  encodeBytes32String(name),
  hexlify(toUtf8Bytes(value)),
  time + expiry,
];

async function resolve(changes, query, edit = () => {}) {
  const calls = {};
  const res = await handle(new Request(path + did + query), async (url, init) => {
    assert.equal(url, 'https://eth.drpc.org/');
    assert.equal(init.redirect, 'manual');
    const rpc = JSON.parse(init.body);
    const { method, params } = rpc;
    const count = (calls[method] = 1 + (calls[method] ?? 0));
    const frame = { jsonrpc: '2.0', id: rpc.id };
    if (method === 'eth_call') frame.result = hash(42);
    else if (method === 'eth_blockNumber') frame.result = '0x30';
    else if (method === 'eth_getBlockByNumber') {
      frame.result = {
        number: params[0],
        timestamp: '0x' + (time + (Number(params[0]) - 42) * 12).toString(16),
        hash: hash(Number(params[0])),
      };
    } else if (method === 'eth_getLogs') {
      assert.deepEqual(params[0].topics, [null, zeroPadValue(id, 32)]);
      assert.equal(params[0].fromBlock, '0x2a');
      frame.result = changes
        .map(([event, ...args], i) => ({
          ...iface.encodeEventLog(event, [id, ...args, i ? 42 : 0]),
          address: registry,
          blockHash: hash(42),
          blockNumber: '0x2a',
          transactionIndex: '0x0',
          transactionHash: hash(425),
          logIndex: '0x' + i.toString(16),
          removed: false,
        }))
        .reverse();
    } else throw Error('unexpected RPC');
    edit(frame, method, count);
    return Response.json(frame);
  });
  return { code: res.status, ...(await res.json()) };
}

test('order multiple updates by log position, retain the last owner', async () => {
  const d = await resolve([owner(who), owner(third)], at(0));
  assert.equal(d.code, 200);
  assert.equal(d.didDocument.verificationMethod[0].blockchainAccountId, 'eip155:1:' + third);
  assert.equal(d.didDocumentMetadata.updated, '2026-01-01T00:00:00Z');
});
test('the block between updates supplies the expiry clock', async () => {
  const d = await resolve([signer(who, 8)], '?versionId=43');
  assert.equal(d.code, 200);
  assert.deepEqual(d.didDocument.authentication, [did + '#controller']);
  assert.equal(d.didDocumentMetadata.versionId, '42');
});
test('a future block cannot attest a current state', async () => {
  const d = await resolve([owner(who)], '?versionId=99');
  assert.equal(d.code, 404);
  assert.equal(d.didDocument, null);
});
test('delegate expiry, revocation and stable fragment numbers', async () => {
  const events = [signer(who, 40), signer(third, 20, 'veriKey'), signer(who, -1), signer(id, 10)];
  const a = await resolve(events, at(10));
  assert.deepEqual(a.didDocument.authentication, [did + '#controller', did + '#delegate-4']);
  assert.deepEqual(a.didDocument.assertionMethod, [did + '#controller', did + '#delegate-2']);
  const b = await resolve(events, at(11));
  assert.deepEqual(b.didDocument.authentication, [did + '#controller']);
  assert.deepEqual(b.didDocument.assertionMethod, a.didDocument.assertionMethod);
});
test('services are data, never additional lookups', async () => {
  const a = await resolve([attr('did/svc/Hub', 'https://example.net/relay', 10)], at(1));
  assert.deepEqual(a.didDocument.service, [
    { id: did + '#service-1', type: 'Hub', serviceEndpoint: 'https://example.net/relay' },
  ]);
});
test('unsupported active public key attributes do not give a partial document', async () => {
  const a = await resolve([attr('did/pub/other', 'unused', 10)], at(0));
  assert.equal(a.code, 501);
  assert.equal(a.didDocument, null);
});
test('deactivation after an unsupported public key is still conclusive', async () => {
  const a = await resolve([attr('did/pub/other', 'unused', 10), owner(ZeroAddress)], at(0));
  assert.equal(a.code, 410);
  assert.equal(a.didDocumentMetadata.deactivated, true);
});
for (const [reason, op, adjust] of [
  [
    'mixed block hashes',
    'eth_getLogs',
    (z) => {
      z.result[0].blockHash = hash(41);
    },
  ],
  [
    'removed log',
    'eth_getLogs',
    (z) => {
      z.result[0].removed = true;
    },
  ],
  [
    'repeated index',
    'eth_getLogs',
    (z) => {
      z.result[0].logIndex = '0x0';
    },
  ],
  [
    'incomplete event chain',
    'eth_getLogs',
    (z) => {
      z.result.pop();
    },
  ],
  [
    'unrelated response',
    'eth_call',
    (z) => {
      z.id++;
    },
  ],
  [
    'changed pointer',
    'eth_call',
    (z, n) => {
      if (n === 2) z.result = hash(43);
    },
  ],
  [
    'changed block',
    'eth_getBlockByNumber',
    (z, n) => {
      if (n === 2) z.result.hash = hash(125);
    },
  ],
])
  test('no inferred default owner on ' + reason, async () => {
    const a = await resolve([owner(who), owner(third)], at(0), (z, m, n) => {
      if (m === op) adjust(z, n);
    });
    assert.equal(a.code, 500);
    assert.equal(a.didDocument, null);
  });
test('compressed public identifiers expose the controller key as an EC JWK', async () => {
  const key = '0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
  const lookup = 'did:ethr:mainnet:' + key;
  const r = await handle(new Request(path + lookup), async (url, init) => {
    const rpc = JSON.parse(init.body);
    assert.equal(rpc.method, 'eth_call');
    const expected = getAddress('0x7e5f4552091a69125d5dfcb7b8c2659029395bdf');
    assert.equal(iface.decodeFunctionData('changed', rpc.params[0].data)[0], expected);
    return Response.json({ jsonrpc: '2.0', id: rpc.id, result: hash(0) });
  });
  const d = (await r.json()).didDocument;
  assert.equal(d.verificationMethod[1].id, lookup + '#controllerKey');
  assert.equal(d.verificationMethod[1].publicKeyJwk.crv, 'secp256k1');
  assert.equal(
    d.verificationMethod[1].publicKeyJwk.x,
    Buffer.from(key.slice(4), 'hex').toString('base64url'),
  );
  assert.equal(d.verificationMethod[1].publicKeyJwk.d, undefined);
});

for (const [name, status, count] of [
  ['unavailable gateway', 503, 2],
  ['overloaded provider', 429, 1],
  ['unsolicited redirect', 302, 1],
])
  test(name + ' bounds reads', async () => {
    let calls = 0;
    const r = await handle(new Request(path + did), async () => {
      calls++;
      return new Response(null, { status });
    });
    assert.equal(calls, count);
    assert.equal(r.status, 500);
    assert.equal((await r.json()).didDocument, null);
  });
test('a transient failure requires a fresh registry result', async () => {
  let calls = 0;
  const r = await handle(new Request(path + did), async (u, init) => {
    if (++calls === 1) throw new Error('transport failed');
    return Response.json({ id: JSON.parse(init.body).id, jsonrpc: '2.0', result: hash(0) });
  });
  assert.equal(r.status, 200);
  assert.equal(calls, 2);
  assert.equal((await r.json()).didDocument.id, did);
});
for (const [code, message, expectedCalls] of [
  [-32000, 'execution timeout', 2],
  [-32603, 'upstream context deadline exceeded', 2],
  [-32005, 'limit reached', 1],
  [-32602, 'invalid parameters', 1],
])
  test('handle RPC ' + message, async () => {
    let n = 0;
    const r = await handle(new Request(path + did), async (u, init) => {
      n++;
      return Response.json({ id: JSON.parse(init.body).id, jsonrpc: '2.0', error: { code, message } });
    });
    assert.equal(n, expectedCalls);
    assert.equal(r.status, 500);
  });
test('all event reads stay on the origin that answered the initial lookup', async () => {
  const seen = [];
  const r = await handle(new Request(path + did), async (url, init) => {
    const rpc = JSON.parse(init.body);
    seen.push([url, rpc.method]);
    if (seen.length === 1 || rpc.method !== 'eth_call') return new Response(null, { status: 503 });
    return Response.json({ id: rpc.id, jsonrpc: '2.0', result: hash(42) });
  });
  assert.equal(r.status, 500);
  assert.deepEqual(seen[0], ['https://eth.drpc.org/', 'eth_call']);
  assert.deepEqual(seen[1], ['https://ethereum-rpc.publicnode.com', 'eth_call']);
  assert.ok(seen.length >= 4);
  assert.ok(seen.slice(1).every(([url]) => url === 'https://ethereum-rpc.publicnode.com'));
});
test('a gateway with a retry-after instruction is left alone', async () => {
  let count = 0;
  const r = await handle(new Request(path + did), async () => {
    count++;
    return new Response(null, { status: 503, headers: { 'retry-after': '15' } });
  });
  assert.equal(r.status, 500);
  assert.equal(count, 1);
});
