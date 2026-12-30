// SPDX-License-Identifier: Apache-2.0
import { keyDocument } from './key.mjs';
import { resolveEthr } from './ethr.mjs';

const PREFIX = '/1.0/identifiers/';
const FULL = 'application/did-resolution';
const DOC = 'application/did';
const status = {
  INVALID_DID: 400,
  INVALID_OPTIONS: 400,
  NOT_FOUND: 404,
  REPRESENTATION_NOT_SUPPORTED: 406,
  INVALID_DID_DOCUMENT: 500,
  INTERNAL_ERROR: 500,
  METHOD_NOT_SUPPORTED: 501,
  FEATURE_NOT_SUPPORTED: 501,
};
const headers = {
  'access-control-allow-origin': '*',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  vary: 'Accept',
};

function respond(value, type, code) {
  return new Response(JSON.stringify(value), {
    status: code,
    headers: { ...headers, 'content-type': type },
  });
}
function fail(code) {
  return respond(
    {
      didResolutionMetadata: { error: { type: 'https://www.w3.org/ns/did#' + code } },
      didDocument: null,
      didDocumentMetadata: {},
    },
    FULL,
    status[code],
  );
}

// Specific media ranges take precedence over wildcards, including q=0.
export function negotiate(accept) {
  const items = (accept || '*/*')
    .toLowerCase()
    .split(',')
    .map((part, index) => {
      const [type, ...args] = part
        .trim()
        .split(';')
        .map((s) => s.trim());
      const weight = args.find((s) => s.startsWith('q='));
      const q = weight === undefined ? 1 : Number(weight.slice(2));
      return { type, index, q: q >= 0 && q <= 1 ? q : 0 };
    });
  function score(type) {
    for (const pattern of [type, 'application/*', '*/*']) {
      const item = items.find((i) => i.type === pattern);
      if (item) return item;
    }
    return { q: 0, index: Infinity };
  }
  const a = score(FULL),
    b = score(DOC);
  if (!a.q && !b.q) return null;
  return b.q > a.q || (b.q === a.q && b.index < a.index) ? DOC : FULL;
}

function timeOK(value) {
  const match = /^(\d{4}-\d\d-\d\d)T([01]\d|2[0-3]):[0-5]\d:[0-5]\dZ$/.exec(value);
  if (!match || !Number.isFinite(Date.parse(value))) return false;
  return new Date(value).toISOString().startsWith(match[1] + 'T');
}

export async function handle(request, transport = fetch) {
  const url = new URL(request.url);
  if (request.method !== 'GET') {
    return new Response(null, { status: 405, headers: { ...headers, allow: 'GET' } });
  }
  if (url.pathname === '/') {
    return respond(
      {
        name: 'Oovix DID Resolver',
        operator: 'Oovix Inc.',
        version: '0.1.0',
        source: 'https://github.com/jiguanding/did-resolution-test-suite/tree/oovix-implementation',
        endpoint: PREFIX + '{url-encoded DID}',
        methods: ['did:key', 'did:ethr (Ethereum mainnet)'],
        media: [FULL, DOC],
        scope:
          'Experimental resolution of public identifiers. No credentials, keys or tokens should be submitted.',
        privacy:
          'The resolver code has no persistent storage. Cloudflare handles HTTPS. Only ethr lookups send public registry queries to dRPC or, if the initial read is unavailable, PublicNode.',
      },
      'application/json',
      200,
    );
  }
  if (!url.pathname.startsWith(PREFIX)) return new Response(null, { status: 404, headers });
  let did;
  try {
    did = decodeURIComponent(url.pathname.slice(PREFIX.length));
  } catch {
    return fail('INVALID_DID');
  }
  const match = /^did:([a-z0-9]+):((?:[a-zA-Z0-9._:-]|%[0-9a-fA-F]{2})+)$/.exec(did);
  if (!match || did.endsWith(':') || did.length > 4096) return fail('INVALID_DID');
  const method = match[1];
  if (method !== 'key' && method !== 'ethr') return fail('METHOD_NOT_SUPPORTED');
  const opts = url.searchParams;
  for (const [key, value] of opts) {
    if (method !== 'ethr' || !['versionTime', 'versionId'].includes(key))
      return fail('FEATURE_NOT_SUPPORTED');
    if (opts.size > 1 || !value) return fail('INVALID_OPTIONS');
    if (key === 'versionTime' && !timeOK(value)) return fail('INVALID_OPTIONS');
    if (key === 'versionId' && !/^(0|[1-9]\d{0,9})$/.test(value)) return fail('INVALID_OPTIONS');
  }
  const representation = negotiate(request.headers.get('accept'));
  if (!representation) return fail('REPRESENTATION_NOT_SUPPORTED');
  try {
    const result =
      method === 'key'
        ? { doc: keyDocument(did), metadata: {} }
        : await resolveEthr(did, opts, transport);
    if (result.error) return fail(result.error);
    const deactivated = result.metadata.deactivated === true;
    if (!result.doc && !deactivated) return fail('INVALID_DID');
    if (representation === DOC && !deactivated) return respond(result.doc, DOC, 200);
    return respond(
      {
        didResolutionMetadata: deactivated ? {} : { contentType: DOC },
        didDocument: result.doc,
        didDocumentMetadata: result.metadata,
      },
      FULL,
      deactivated ? 410 : 200,
    );
  } catch {
    return fail('INTERNAL_ERROR');
  }
}
export default { fetch: (request) => handle(request) };
