// SPDX-License-Identifier: Apache-2.0
// Optional interoperability check. Only public keys from the published
// verification corpus go to the HTTP resolver.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const root =
  'https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/';
const source = root + 'gen-val/json-files/ML-DSA-sigVer-FIPS204/prompt.json';
const digest = 'c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb';
const bytes = process.argv[2]
  ? readFileSync(process.argv[2])
  : Buffer.from(await (await fetch(source)).arrayBuffer());
assert.equal(createHash('sha256').update(bytes).digest('hex'), digest);
const groups = JSON.parse(bytes).testGroups;
const endpoint = 'https://oovix-did-resolver.pages.dev/1.0/identifiers/';
for (const [i, set] of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'].entries()) {
  const group = groups.find(
    (g) => g.parameterSet === set && g.signatureInterface === 'external' && g.preHash === 'pure',
  );
  const test = group.tests[0];
  const key = Buffer.from(test.pk, 'hex');
  const mb = 'u' + Buffer.concat([Buffer.from([0x90 + i, 0x24]), key]).toString('base64url');
  const did = 'did:key:' + mb;
  const res = await fetch(endpoint + encodeURIComponent(did), {
    headers: { Accept: 'application/did-resolution' },
  });
  assert.equal(res.status, 200);
  const { didDocument: doc } = await res.json();
  assert.equal(doc.id, did);
  const vm = doc.verificationMethod[0];
  assert.equal(vm.id, did + '#vm');
  assert.equal(vm.publicKeyMultibase, mb);
  assert.deepEqual(Buffer.from(vm.publicKeyMultibase.slice(1), 'base64url').subarray(2), key);
  console.log(
    set,
    'tgId',
    group.tgId,
    'tcId',
    test.tcId,
    'publicKeyBytes',
    key.length,
    'fragment #vm',
    'round-trip OK',
  );
}
