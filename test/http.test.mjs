// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { base58, base64urlnopad } from '@scure/base';
import { p256, p384, p521 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { handle, negotiate } from '../src/worker.mjs';

const base = 'https://resolver.example/1.0/identifiers/';
const full = 'application/did-resolution',
  doc = 'application/did';
const ed = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const chain = 'did:ethr:0x' + '12'.repeat(20);
async function read(path, accept = full) {
  let reads = 0;
  const r = await handle(new Request(base + path, { headers: { accept } }), () => {
    reads++;
    throw Error('no network expected');
  });
  assert.equal(reads, 0);
  return r;
}
test('a documented Ed25519 key expands locally, with an identical encoded route', async () => {
  const r = await read(ed);
  const envelope = await r.json();
  const d = envelope.didDocument;
  assert.equal(d.id, ed);
  assert.equal(d.verificationMethod[0].controller, ed);
  assert.equal(d.authentication[0], ed + '#' + ed.split(':')[2]);
  assert.equal(d.assertionMethod[0], d.authentication[0]);
  assert.deepEqual(await (await read(encodeURIComponent(ed))).json(), envelope);
  const bare = await read(ed, doc);
  assert.equal(bare.headers.get('content-type'), envelope.didResolutionMetadata.contentType);
  assert.deepEqual(await bare.json(), d);
});

for (const [prefix, curve] of [
  [0x80, p256],
  [0x81, p384],
  [0x82, p521],
  [0xe7, secp256k1],
]) {
  test(curve.Point.BASE.toHex().length + ' hex digits, codec ' + prefix, async () => {
    const bytes = Uint8Array.of(prefix, prefix === 0xe7 ? 1 : 0x24, ...curve.Point.BASE.toBytes(true));
    const mb = 'z' + base58.encode(bytes);
    const did = 'did:key:' + mb;
    const d = await (await read(did, doc)).json();
    assert.deepEqual(d.verificationMethod, [
      { id: did + '#' + mb, controller: did, type: 'Multikey', publicKeyMultibase: mb },
    ]);
    assert.equal((await read('did:key:z' + base58.encode(bytes.slice(1)))).status, 400);
  });
}
for (const [prefix, n] of [
  [0x90, 1312],
  [0x91, 1952],
  [0x92, 2592],
]) {
  test('fixed fragment and unpadded public encoding, byte width ' + n, async () => {
    // Formatting fixtures only. No private material and no signature operation.
    const bytes = Uint8Array.of(prefix, 0x24, ...new Uint8Array(n).fill(0x31));
    const did = 'did:key:u' + base64urlnopad.encode(bytes);
    const d = await (await read(did, doc)).json();
    assert.equal(d.verificationMethod[0].id, did + '#vm');
    assert.equal(d.verificationMethod[0].publicKeyMultibase, did.slice(8));
    assert.equal((await read('did:key:u' + base64urlnopad.encode(bytes.slice(0, -1)))).status, 400);
  });
}
test('media negotiation respects preference and explicit refusal', () => {
  assert.equal(negotiate(null), full);
  assert.equal(negotiate('application/did,application/did-resolution;q=0.5'), doc);
  assert.equal(negotiate('application/did-resolution;q=0,*/*'), doc);
  assert.equal(negotiate('text/html'), null);
});
for (const [path, status, error, accept] of [
  ['did:key:z0', 400, 'INVALID_DID'],
  ['did:example', 400, 'INVALID_DID'],
  ['not-a-did', 400, 'INVALID_DID'],
  ['did:other:abc', 501, 'METHOD_NOT_SUPPORTED'],
  [ed + '?colour=blue', 501, 'FEATURE_NOT_SUPPORTED'],
  [chain + '?versionTime=2026-02-30T00:00:00Z', 400, 'INVALID_OPTIONS'],
  [chain + '?versionTime=2026-01-01T00:00:00.500Z', 400, 'INVALID_OPTIONS'],
  [chain + '?versionId=1&versionId=2', 400, 'INVALID_OPTIONS'],
  [chain + '?versionId=1&versionTime=2026-01-01T00:00:00Z', 400, 'INVALID_OPTIONS'],
  [ed, 406, 'REPRESENTATION_NOT_SUPPORTED', 'image/png'],
])
  test('error ' + error + ' / ' + path.slice(-36), async () => {
    const r = await read(path, accept);
    assert.equal(r.status, status);
    assert.deepEqual(await r.json(), {
      didResolutionMetadata: { error: { type: 'https://www.w3.org/ns/did#' + error } },
      didDocument: null,
      didDocumentMetadata: {},
    });
  });
