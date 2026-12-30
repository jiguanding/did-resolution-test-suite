// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { Interface, ZeroAddress, toBeHex, toQuantity } from 'ethers';
import { EthereumDIDRegistry, deployments } from 'ethr-did-resolver';
import { handle } from '../src/worker.mjs';

const registry = deployments.find((d) => d.chainId === 1).registry;
const iface = new Interface(EthereumDIDRegistry.abi);
const identity = '0x' + '11'.repeat(20);
const holder = '0x' + '22'.repeat(20);
const t = Date.parse('2026-01-05T00:00:00Z') / 1000;
const iso = (seconds) => new Date(seconds * 1000).toISOString().replace('.000Z', 'Z');
const url = 'https://resolver.example/1.0/identifiers/did:ethr:' + identity;
const digest = (i) => toBeHex(i, 32);
const events = new Map([
  [100, [holder, 0]],
  [101, [ZeroAddress, 100]],
]);

// Exercise the real decoder and registry history reader. The transport alone
// is replaced. No transaction or account is created.
function chain({ missing = false } = {}) {
  return async (endpoint, init) => {
    const { id, method, params } = JSON.parse(init.body);
    assert.equal(endpoint, 'https://ethereum-rpc.publicnode.com');
    let result;
    if (method === 'eth_blockNumber') result = '0x70';
    else if (method === 'eth_call') {
      assert.equal(params[0].to.toLowerCase(), registry.toLowerCase());
      assert.equal(params[0].data, iface.encodeFunctionData('changed', [identity]));
      result = digest(101);
    } else if (method === 'eth_getBlockByNumber') {
      const number = Number(params[0]);
      result = {
        hash: digest(number),
        parentHash: digest(number - 1),
        number: params[0],
        timestamp: toQuantity(t + (number - 100) * 12),
        gasLimit: '0x100000',
        gasUsed: '0x0',
        miner: ZeroAddress,
        difficulty: '0x0',
        extraData: '0x',
        transactions: [],
        nonce: '0x0000000000000000',
      };
    } else if (method === 'eth_getLogs') {
      const number = Number(params[0].fromBlock);
      assert.equal(params[0].toBlock, params[0].fromBlock);
      const [owner, previous] = events.get(number);
      const ev = iface.encodeEventLog('DIDOwnerChanged', [identity, owner, previous]);
      result = missing
        ? []
        : [
            {
              ...ev,
              address: registry,
              blockNumber: toQuantity(number),
              blockHash: digest(number),
              transactionHash: digest(number + 100),
              transactionIndex: '0x0',
              logIndex: '0x0',
              removed: false,
            },
          ];
    } else throw new Error('unexpected read ' + method);
    return Response.json({ jsonrpc: '2.0', id, result });
  };
}

for (const [offset, owner, version, next] of [
  [-1, identity, undefined, '100'],
  [0, holder, '100', '101'],
  [1, holder, '100', '101'],
  [11, holder, '100', '101'],
  [12, null, '101', undefined],
  [13, null, '101', undefined],
])
  test('versionTime at rotation ' + (offset >= 0 ? '+' : '') + offset + ' seconds', async () => {
    const u = new URL(url);
    u.searchParams.set('versionTime', iso(t + offset));
    const response = await handle(new Request(u), chain());
    const body = await response.json();
    assert.equal(response.status, owner ? 200 : 410, JSON.stringify(body));
    assert.equal(body.didDocumentMetadata.versionId, version);
    assert.equal(body.didDocumentMetadata.nextVersionId, next);
    if (owner) {
      assert.equal(body.didDocument.verificationMethod[0].blockchainAccountId, 'eip155:1:' + owner);
      assert.equal(body.didDocumentMetadata.deactivated, undefined);
    } else {
      assert.equal(body.didDocument, null);
      assert.equal(body.didDocumentMetadata.deactivated, true);
      assert.equal(body.didResolutionMetadata.error, undefined);
    }
  });

test('block 100 selects the prior owner even after deactivation', async () => {
  const r = await handle(new Request(url + '?versionId=100'), chain());
  assert.equal(r.status, 200);
  assert.equal((await r.json()).didDocumentMetadata.versionId, '100');
});
test('a missing history block cannot supply a default controller', async () => {
  const r = await handle(new Request(url), chain({ missing: true }));
  assert.equal(r.status, 500);
  const data = await r.json();
  assert.equal(data.didDocument, null);
  assert.equal(data.didResolutionMetadata.error.type, 'https://www.w3.org/ns/did#INTERNAL_ERROR');
});
