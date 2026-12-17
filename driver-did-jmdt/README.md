# Universal Resolver driver: did:jmdt

Resolves `did:jmdt` identifiers (and legacy `did:jmdn` identifiers) for the
[Universal Resolver](https://github.com/decentralized-identity/universal-resolver).

Method specification: [The did:jmdt method](https://docs.jmdt.io/docs/did-jmdt-method)
(December 2026, describes JMDN v3.0.0-beta.7).

## How it resolves

1. Checks the identifier against the spec's syntax:
   `did:jmdt:<issuer>:0x<40 hex>`, issuer in lowercase letters and digits
   (`metamask`, `superj`). `did:jmdn:0x<40 hex>` is accepted as a legacy form.
2. Calls `DIDService.GetDID` on a JMDN node over gRPC (the spec's Read operation).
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
| `JMDT_DID_GRPC_ENDPOINT` | (required) | `host:port` of a JMDN node's DID gRPC listener (`ports.did`, default 15052) |
| `JMDT_DID_GRPC_TLS` | `true` | Use TLS. `jmdn_default.yaml` sets `did_service.tls: true` |
| `JMDT_DID_GRPC_CA_FILE` | system roots | PEM bundle to verify the node's certificate |
| `JMDT_DID_GRPC_TOKEN` | empty | Sent as `authorization: Bearer <token>` when the node's `did_service` policy is `token` or `hybrid` |
| `JMDT_CHAIN_ID` | `7000700` | EIP-155 chain ID used in `blockchainAccountId` (mainnet) |
| `JMDT_DID_TIMEOUT` | `10s` | Per-lookup timeout |
| `PORT` | `8080` | HTTP port |

## Run

```bash
docker build -t ghcr.io/jupitermetalabs/uni-resolver-driver-did-jmdt:0.1.0 .
docker run -p 8080:8080 -e JMDT_DID_GRPC_ENDPOINT=<node>:15052 \
  ghcr.io/jupitermetalabs/uni-resolver-driver-did-jmdt:0.1.0
curl http://localhost:8080/1.0/identifiers/did:jmdt:metamask:0x930Bb547D78d08114732977e80763B2E145f0E39
```

Endpoints: `GET /1.0/identifiers/{did}`, `GET /1.0/properties`, `GET /health`.

## Test

```bash
go test ./...
```

The tests run the driver against an in-process gRPC server that answers
`GetDID` the way JMDN v3 does.

## gRPC stubs

`proto/DID.proto` is JMDN's `DID/proto/DID.proto` with only `go_package`
changed. Regenerate with:

```bash
protoc -I proto --go_out=proto --go_opt=paths=source_relative \
  --go-grpc_out=proto --go-grpc_opt=paths=source_relative proto/DID.proto
```

## Known limits

- JMDN answers `exists=false` for any lookup failure, so a node-side error can
  show up as `notFound`.
- JMDN itself only writes `did:jmdt:metamask:` records. `did:jmdt:superj:`
  identifiers resolve only if the node holds a record with that exact DID.
