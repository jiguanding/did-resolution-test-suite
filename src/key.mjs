// SPDX-License-Identifier: Apache-2.0
import { base58, base64urlnopad } from '@scure/base';
import { p256, p384, p521 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ed25519 } from '@noble/curves/ed25519.js';

// The two-byte prefixes below are the unsigned varint encodings. P-521 is
// retained for interoperability with existing did:key implementations.
const formats = new Map([
  [0xe701, ['z', 33, secp256k1]],
  [0xed01, ['z', 32, ed25519]],
  [0x8024, ['z', 33, p256]],
  [0x8124, ['z', 49, p384]],
  [0x8224, ['z', 67, p521]],
  [0x9024, ['u', 1312]], // ML-DSA-44
  [0x9124, ['u', 1952]], // ML-DSA-65
  [0x9224, ['u', 2592]], // ML-DSA-87
]);
const codecs = new Map([
  ['z', base58],
  ['u', base64urlnopad],
]);

export function keyDocument(did) {
  const match = /^did:key:(?:1:)?([uz][a-zA-Z0-9_-]+)$/.exec(did);
  if (!match) return null;
  const [, mb] = match;
  const codec = codecs.get(mb[0]);
  if (mb.length > (mb[0] === 'z' ? 96 : 3460)) return null;
  let bytes;
  try {
    bytes = codec.decode(mb.slice(1));
  } catch {
    return null;
  }
  const fmt = formats.get(bytes[0] * 256 + bytes[1]);
  if (!fmt || bytes.length !== fmt[1] + 2 || mb[0] !== fmt[0]) return null;
  if (codec.encode(bytes) !== mb.slice(1)) return null;
  if (fmt[2] && !fmt[2].utils.isValidPublicKey(bytes.subarray(2))) return null;
  const vm = did + '#' + (mb[0] === 'u' ? 'vm' : mb);
  return {
    '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'],
    id: did,
    verificationMethod: [{ id: vm, type: 'Multikey', controller: did, publicKeyMultibase: mb }],
    authentication: [vm],
    assertionMethod: [vm],
    capabilityInvocation: [vm],
    capabilityDelegation: [vm],
  };
}
