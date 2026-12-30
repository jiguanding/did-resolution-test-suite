# Oovix DID Resolver

An HTTPS implementation by Guanding Ji, Oovix Inc., for interoperability testing of the [DID Resolution Candidate Recommendation Draft](https://www.w3.org/TR/2026/CRD-did-resolution-1.0-20261130/).

[Service description](https://oovix-did-resolver.pages.dev/) · [Resolver descriptor](Oovix.json) · [Measured results](test-run.json) · [Upstream suite](https://github.com/w3c/did-resolution-test-suite)

This branch contains the implementation. The proposed change to the W3C test suite consists solely of the resolver descriptor. The results below were obtained by the submitter. Inclusion, interoperability and conformance are for the working group to assess.

## Run it

Use Node 22.24.0 and npm, with Git and a POSIX shell for the final command.

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm test
npm run build
./check-w3c.sh
```

The 52 local tests run without a network connection after installation. The last command needs the network. It checks out [9e4cc78](https://github.com/w3c/did-resolution-test-suite/tree/9e4cc7872106644afbf2fd752d74b2ce8ff1485a) in a temporary directory. It restricts the resolver inventory to this endpoint and leaves the shared DID corpus and assertions unchanged. The suite tests the running service, so availability of the registry and the network can affect results.

On 30 December 2026, three consecutive isolated runs each recorded 25 passing, one pending, zero failing. A clean checkout using the script above gave the same counts. [Section 4 (3)](https://github.com/w3c/did-resolution-test-suite/blob/9e4cc7872106644afbf2fd752d74b2ce8ff1485a/tests/sections/4-did-resolution.spec.js#L35-L37) is skipped by the suite because HTTPS supplies the options structure even when it is empty. The two shared method files each have one valid identifier. Neither exercises a deactivation or a historical update. Earlier deployment trials encountered transient endpoint and RPC failures. A request now permits one bounded retry on transient reads.

```sh
curl -fsS -H 'Accept: application/did-resolution' \
  'https://oovix-did-resolver.pages.dev/1.0/identifiers/did:ethr:0xb9c5714089478a327f09197987f16f9e5d936e8a'
```

The worker supports GET with `application/did-resolution` (envelope) and `application/did` (document). It accepts a DID in the path, including a percent-encoded DID. It does not dereference a DID URL. Deployment requires only the generated `site/_worker.js` in Cloudflare Pages advanced mode.

## Method coverage and limits

- [did:key](https://w3c-ccg.github.io/did-key-spec/) expands locally to a Multikey document. It supports Ed25519, secp256k1, P-256, P-384 and the P-521 encoding used in the shared test corpus. ML-DSA-44, -65 and -87 support covers public encoding, width and the `#vm` fragment. It does not check signatures or prove control. No key agreement material is synthesized.
- [did:ethr](https://github.com/decentralized-identity/ethr-did-resolver/blob/2cb65b278f8741db5a80fb8dfbef9b2d6188af55/doc/did-method-spec.md) reads [ERC-1056](https://eips.ethereum.org/EIPS/eip-1056) on Ethereum mainnet. The implementation supports address and compressed public key identifiers, controller rotation, deactivation, sigAuth and veriKey delegates, and URI-valued services. Active public-key attributes and unsupported service encodings return FEATURE_NOT_SUPPORTED. The worker does not use a remote DID resolver. The ethr-did-resolver package supplies registry ABI and deployment data for test fixtures only.
- `versionId` selects a block height. `versionTime` takes a UTC timestamp at whole-second precision. They are mutually exclusive. The time boundary is inclusive per the ethr method. The November CRD says “before” and [DID Resolution PR 419](https://github.com/w3c/did-resolution/pull/419) discusses equality. [History tests](test/history.test.mjs) show the selected state immediately before, at and after both rotation and deactivation. They use a simulated transport. [Registry tests](test/registry.test.mjs) cover multiple changes in the same block, stable delegate fragments and provider failures.
- The reader checks the linked change blocks, log positions, block hashes and the latest change pointer. Read budgets are 30 requests and 10.5 seconds, with at most 512 matching logs per change block. A missing or inconsistent history fails resolution. These checks depend on the RPC provider and do not establish finality or independently validate the chain.
- Only public identifiers should be queried. Cloudflare handles HTTPS. For ethr, dRPC receives public chain reads. PublicNode may receive them on a transient failure of the opening lookup. Once the first read succeeds, the origin is fixed. The application has no persistent storage, analytics, wallet or private-key input. Hosting and RPC providers may keep their own network logs.

### Extra public-key check

`node verify-public-keys.mjs` fetches a digest-pinned NIST ACVP verification prompt and sends three of its published public keys to the resolver. The optional first argument is the local path to that same JSON file. See [measured key round trips](public-keys.txt). This is a separate encoding check outside the W3C suite.

Code under [Apache-2.0](LICENSE). See [third-party notices](THIRD-PARTY-NOTICES.txt). AI assistance was used in implementation, testing and documentation.
