# Universal Resolver driver: did:jmdt

Resolves `did:jmdt` identifiers (and legacy `did:jmdn` identifiers) for the
[Universal Resolver](https://github.com/decentralized-identity/universal-resolver).

Method specification: [The did:jmdt method](https://docs.jmdt.io/docs/did-jmdt-method)
(December 2026, describes JMDN v3.0.0-beta.7).

## How it resolves

1. Checks the identifier against the spec's syntax:
   `did:jmdt:<issuer>:0x<40 hex>`, issuer in lowercase letters and digits
   (`metamask`, `superj`). `did:jmdn:0x<40 hex>` is accepted as a legacy form.
2. Calls `jmdt_getDID` on a JMDN node's JSON-RPC endpoint
   (`https://mainnetrpc.jmdt.io` by default). It is the spec's Read operation
   (the same account read as `DIDService.GetDID`), served on the public RPC
   port with no token. Added in jmdn PR 348; see `docs/rpc-jmdt.md` in jmdn.
3. Checks that the record the node returns is this DID: same method and issuer,
   same address (the address is compared case-insensitively, as the spec says).
4. Builds the DID document the spec proposes: one
   `EcdsaSecp256k1RecoveryMethod2020` verification method whose
   `blockchainAccountId` is the account address in CAIP-10 form
   (`eip155:7000700:<address>` on mainnet), used for `authentication` and
   `assertionMethod`. `created`, `updated` and `accountType` go in
   `didDocumentMetadata`. Balance and nonce are not exposed.

Errors follow DID Resolution: `invalidDid` (400), `notFound` (404),
`methodNotSupported` (501), `internalError` (500).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `JMDT_RPC_URL` | `https://mainnetrpc.jmdt.io` | JSON-RPC endpoint of a JMDN node that offers `jmdt_getDID` |
| `JMDT_CHAIN_ID` | `7000700` | EIP-155 chain ID used in `blockchainAccountId` (mainnet) |
| `JMDT_DID_TIMEOUT` | `10s` | Per-lookup timeout |
| `PORT` | `8080` | HTTP port |

## Run

```bash
docker build -t ghcr.io/jupitermetalabs/uni-resolver-driver-did-jmdt:0.1.0 .
docker run -p 8080:8080 ghcr.io/jupitermetalabs/uni-resolver-driver-did-jmdt:0.1.0
# or point at another node: -e JMDT_RPC_URL=https://testnetrpc.jmdt.io
curl http://localhost:8080/1.0/identifiers/did:jmdt:metamask:0x930Bb547D78d08114732977e80763B2E145f0E39
```

Endpoints: `GET /1.0/identifiers/{did}`, `GET /1.0/properties`, `GET /health`.

## Test

```bash
go test ./...
```

The tests run the driver against an in-process JSON-RPC server that answers
`jmdt_getDID` the way jmdn does (case-insensitive match, `null` for a missing
DID, `-32000` for a read failure, `-32601` on a node without the method).

## Known limits

- Until jmdn PR 348 is released and deployed on the node behind `JMDT_RPC_URL`,
  every lookup answers `internalError` ("the JMDN node does not support DID
  lookups yet").
- JMDN itself only writes `did:jmdt:metamask:` records. `did:jmdt:superj:`
  identifiers resolve only if the node holds a record with that exact DID.
