// SPDX-License-Identifier: Apache-2.0
import {
  Interface,
  SigningKey,
  ZeroAddress,
  computeAddress,
  decodeBytes32String,
  getAddress,
  getBytes,
  toQuantity,
  toUtf8String,
  zeroPadValue,
} from 'ethers';
import { base64urlnopad } from '@scure/base';

const primary = 'https://eth.drpc.org/';
const secondary = 'https://ethereum-rpc.publicnode.com';
const registry = '0xdca7ef03e98e0dc2b855be647c39abe984fcf21b';
const abi = new Interface([
  'function changed(address) view returns (uint256)',
  'event DIDOwnerChanged(address indexed identity,address owner,uint256 previousChange)',
  'event DIDDelegateChanged(address indexed identity,bytes32 delegateType,address delegate,uint256 validTo,uint256 previousChange)',
  'event DIDAttributeChanged(address indexed identity,bytes32 name,bytes value,uint256 validTo,uint256 previousChange)',
]);

function check(condition) {
  if (!condition) throw Error('Unavailable or inconsistent registry data');
}

function number(value) {
  check(typeof value === 'string' && /^0x(?:0|[1-9a-f][a-f0-9]*)$/i.test(value));
  const n = Number(value);
  check(Number.isSafeInteger(n));
  return n;
}

function reader(transport) {
  const deadline = Date.now() + 10500;
  let count = 0;
  let node = primary;
  return async (method, params) => {
    // One retry for a failed transport or a transient gateway response.
    // Reject rate limits, malformed records and permanent RPC errors without retry.
    for (let attempt = 0; attempt < 2; attempt++) {
      // Only switch on retry of the opening changed() call. Once a
      // response has been read, every remaining read stays on that origin.
      if (attempt && count === 1) node = secondary;
      const id = ++count;
      const left = deadline - Date.now();
      check(id <= 30 && left > 0);
      let response;
      try {
        response = await transport(node, {
          method: 'POST',
          redirect: 'manual',
          headers: { 'content-type': 'application/json' },
          signal: AbortSignal.timeout(Math.min(attempt ? 4400 : 2500, left)),
          body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
        });
      } catch (err) {
        if (!attempt) continue;
        throw err;
      }
      if (
        !attempt &&
        [500, 502, 503, 504, 520, 522, 524].includes(response.status) &&
        !response.headers.has('retry-after')
      ) {
        await response.body?.cancel();
        continue;
      }
      check(response.ok);
      const v = await response.json();
      check(v?.jsonrpc === '2.0' && v.id === id);
      if (
        !attempt &&
        v.error &&
        v.result == null &&
        [-32000, -32603, -32002].includes(v.error.code) &&
        /timed? ?out|deadline exceeded|temporarily unavailable/i.test(v.error.message) &&
        !response.headers.has('retry-after')
      )
        continue;
      check(!v.error && v.result != null);
      return v.result;
    }
    throw Error('No registry response');
  };
}

async function block(read, height) {
  const b = await read('eth_getBlockByNumber', [toQuantity(height), false]);
  check(number(b.number) === height && /^0x[\da-f]{64}$/i.test(b.hash));
  return { height, hash: b.hash, time: number(b.timestamp) };
}

// The first event for this identity in each block points to an earlier
// block. Later events in that same block point back to the block itself.
async function history(read, identity) {
  const data = abi.encodeFunctionData('changed', [identity]);
  async function latest() {
    const result = await read('eth_call', [{ to: registry, data }, 'latest']);
    check(/^0x[\da-f]{64}$/i.test(result));
    const height = Number(BigInt(result));
    check(Number.isSafeInteger(height));
    return height;
  }
  const first = await latest();
  const entries = [];
  for (let at = first; at > 0;) {
    const tag = toQuantity(at);
    const [b, logs] = await Promise.all([
      block(read, at),
      read('eth_getLogs', [
        {
          address: registry,
          fromBlock: tag,
          toBlock: tag,
          topics: [null, zeroPadValue(identity, 32).toLowerCase()],
        },
      ]),
    ]);
    check(Array.isArray(logs) && logs.length > 0 && logs.length <= 512);
    if (entries.length) check(b.time < entries.at(-1).time);
    let previousIndex = -1;
    let previousTx = -1;
    b.events = logs
      .sort((a, b) => number(a.logIndex) - number(b.logIndex))
      .map((log, i) => {
        const index = number(log.logIndex);
        const tx = number(log.transactionIndex);
        check(!log.removed && index > previousIndex && tx >= previousTx);
        check(log.address.toLowerCase() === registry && number(log.blockNumber) === at);
        check(log.blockHash === b.hash && /^0x[\da-f]{64}$/i.test(log.transactionHash));
        previousIndex = index;
        previousTx = tx;
        const event = abi.parseLog(log);
        check(event?.args.identity === identity);
        check(i ? event.args.previousChange === BigInt(at) : event.args.previousChange < BigInt(at));
        return event;
      });
    entries.push(b);
    at = Number(b.events[0].args.previousChange);
  }
  if (first) {
    const [last, tip] = await Promise.all([latest(), block(read, first)]);
    check(last === first && tip.hash === entries[0].hash);
  }
  return entries.reverse();
}

function method(did, fragment, address) {
  return {
    id: did + '#' + fragment,
    controller: did,
    type: 'EcdsaSecp256k1RecoveryMethod2020',
    blockchainAccountId: 'eip155:1:' + address,
  };
}

function initial(did, owner, publicKey) {
  const contexts = [
    'https://www.w3.org/ns/did/v1',
    'https://w3id.org/security/suites/secp256k1recovery-2020/v2',
  ];
  const methods = [method(did, 'controller', owner)];
  if (publicKey) {
    const point = getBytes(SigningKey.computePublicKey(publicKey, false));
    const encode = (bytes) => base64urlnopad.encode(bytes);
    contexts.push('https://w3id.org/security/v2', {
      publicKeyJwk: { '@id': 'https://w3id.org/security#publicKeyJwk', '@type': '@json' },
    });
    methods.push({
      id: did + '#controllerKey',
      type: 'EcdsaSecp256k1VerificationKey2019',
      controller: did,
      publicKeyJwk: {
        kty: 'EC',
        crv: 'secp256k1',
        x: encode(point.slice(1, 33)),
        y: encode(point.slice(33)),
      },
    });
  }
  const refs = methods.map((m) => m.id);
  return {
    '@context': contexts,
    id: did,
    verificationMethod: methods,
    authentication: [...refs],
    assertionMethod: [...refs],
  };
}

function materialize(did, identity, key, records, at, metadata) {
  let owner = identity;
  let keys = 0,
    services = 0;
  const active = new Map();
  for (const { events } of records) {
    for (const { name, args } of events) {
      if (name === 'DIDOwnerChanged') {
        owner = args.owner;
        if (owner === ZeroAddress) return { doc: null, metadata: { ...metadata, deactivated: true } };
        continue;
      }
      const delegate = name === 'DIDDelegateChanged';
      const type = decodeBytes32String(delegate ? args.delegateType : args.name);
      const tag = JSON.stringify([name, type, delegate ? args.delegate : args.value]);
      const service = !delegate && type.startsWith('did/svc/');
      if (!delegate && !service && !type.startsWith('did/pub/')) {
        if (type.startsWith('did/')) return { error: 'FEATURE_NOT_SUPPORTED' };
        continue;
      }
      const n = service ? ++services : ++keys;
      active.delete(tag);
      if (args.validTo >= BigInt(at)) active.set(tag, { delegate, service, type, args, n });
    }
  }
  const doc = initial(did, owner, owner === identity ? key : null);
  for (const { delegate, service, type, args, n } of active.values()) {
    if (delegate) {
      if (!['sigAuth', 'veriKey'].includes(type)) continue;
      const vm = method(did, 'delegate-' + n, args.delegate);
      doc.verificationMethod.push(vm);
      doc[type === 'sigAuth' ? 'authentication' : 'assertionMethod'].push(vm.id);
    } else if (service && /^did\/svc\/\w+$/.test(type)) {
      const value = toUtf8String(args.value);
      // Only URI-valued services are supported. No service URL is fetched.
      if (!/^[a-z][a-z0-9+.-]*:\S+$/i.test(value)) return { error: 'FEATURE_NOT_SUPPORTED' };
      (doc.service ??= []).push({
        id: did + '#service-' + n,
        type: type.slice(8),
        serviceEndpoint: value,
      });
    } else {
      // In particular, do not silently discard an active did/pub/... attribute.
      return { error: 'FEATURE_NOT_SUPPORTED' };
    }
  }
  return { doc, metadata };
}

const timeString = (t) => new Date(t * 1000).toISOString().replace('.000Z', 'Z');

export async function resolveEthr(did, options, transport = fetch) {
  const match = /^did:ethr:(?:(?:mainnet|0x1):)?(0x(?:[\da-fA-F]{40}|0[23][\da-fA-F]{64}))$/.exec(did);
  if (!match) return { error: 'INVALID_DID' };
  const key = match[1].length > 42 ? match[1] : null;
  let identity;
  try {
    identity = key ? computeAddress(key) : getAddress(match[1]);
  } catch {
    return { error: 'INVALID_DID' };
  }
  const read = reader(transport);
  const rows = await history(read, identity);
  const height = options.has('versionId') ? Number(options.get('versionId')) : Infinity;
  let at = Math.floor(Date.now() / 1000);
  if (Number.isFinite(height)) {
    if (height > number(await read('eth_blockNumber', []))) return { error: 'NOT_FOUND' };
    at = (rows.find((r) => r.height === height) ?? (await block(read, height))).time;
  } else if (options.has('versionTime')) {
    at = Date.parse(options.get('versionTime')) / 1000;
  }
  // did:ethr specifies an inclusive boundary for versionTime.
  const selected = rows.filter((r) => r.height <= height && r.time <= at);
  const current = selected.at(-1);
  const following = rows[selected.length];
  const metadata = {};
  if (current)
    Object.assign(metadata, { versionId: String(current.height), updated: timeString(current.time) });
  if (following)
    Object.assign(metadata, {
      nextVersionId: String(following.height),
      nextUpdate: timeString(following.time),
    });
  return materialize(did, identity, key, selected, at, metadata);
}
