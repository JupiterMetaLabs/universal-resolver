package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pb "github.com/JupiterMetaLabs/universal-resolver/driver-did-jmdt/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// fakeNode mimics JMDN v3's DIDService.GetDID: the account table is matched
// with LOWER(did_address) = LOWER($1) OR LOWER(address) = LOWER($1), and any
// miss answers exists=false.
type fakeNode struct {
	pb.UnimplementedDIDServiceServer
	accounts  []*pb.DIDInfo
	wantToken string
	fail      bool
}

func (f *fakeNode) GetDID(ctx context.Context, req *pb.GetDIDRequest) (*pb.DIDResponse, error) {
	if f.fail {
		return nil, status.Error(codes.Unavailable, "db down")
	}
	if f.wantToken != "" {
		md, _ := metadata.FromIncomingContext(ctx)
		if got := md.Get("authorization"); len(got) == 0 || got[0] != "Bearer "+f.wantToken {
			return nil, status.Error(codes.Unauthenticated, "Authorization token required")
		}
	}
	for _, a := range f.accounts {
		if strings.EqualFold(a.Did, req.Did) || strings.EqualFold(a.PublicKey, req.Did) {
			return &pb.DIDResponse{Exists: true, DidInfo: a}, nil
		}
	}
	return &pb.DIDResponse{Exists: false, DidInfo: &pb.DIDInfo{Did: req.Did}}, nil
}

const (
	addrChecksum = "0x930Bb547D78d08114732977e80763B2E145f0E39"
	legacyAddr   = "0x146aaf60d86692f5a7cf4764761de61aaec5b4b5"
)

func newTestServer(t *testing.T, f *fakeNode, token string) *httptest.Server {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	pb.RegisterDIDServiceServer(gs, f)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	s := &Server{node: NewGRPCNode(conn, token), chainID: "7000700", timeout: 5 * time.Second}
	hs := httptest.NewServer(s.Routes())
	t.Cleanup(hs.Close)
	return hs
}

func defaultFake() *fakeNode {
	return &fakeNode{accounts: []*pb.DIDInfo{
		{Did: "did:jmdt:metamask:" + addrChecksum, PublicKey: addrChecksum, CreatedAt: 1765800000, UpdatedAt: 1765900000, AccountType: "eoa"},
		{Did: "did:jmdn:" + legacyAddr, PublicKey: checksumAddress(legacyAddr), CreatedAt: 1762319781, UpdatedAt: 1762319781},
	}}
}

type result struct {
	DidDocument           map[string]any `json:"didDocument"`
	DidResolutionMetadata map[string]any `json:"didResolutionMetadata"`
	DidDocumentMetadata   map[string]any `json:"didDocumentMetadata"`
}

func resolve(t *testing.T, hs *httptest.Server, did string) (int, result) {
	t.Helper()
	resp, err := http.Get(hs.URL + "/1.0/identifiers/" + did)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != resolutionMediaType {
		t.Fatalf("content type %q", ct)
	}
	var r result
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, r
}

func TestResolveFound(t *testing.T) {
	hs := newTestServer(t, defaultFake(), "")
	for _, did := range []string{
		"did:jmdt:metamask:" + addrChecksum,
		"did:jmdt:metamask:" + strings.ToLower(addrChecksum),
	} {
		code, r := resolve(t, hs, did)
		if code != 200 {
			t.Fatalf("%s: status %d %v", did, code, r.DidResolutionMetadata)
		}
		if r.DidDocument["id"] != did {
			t.Errorf("id %v, want %s", r.DidDocument["id"], did)
		}
		vm := r.DidDocument["verificationMethod"].([]any)[0].(map[string]any)
		if vm["type"] != "EcdsaSecp256k1RecoveryMethod2020" {
			t.Errorf("vm type %v", vm["type"])
		}
		if vm["blockchainAccountId"] != "eip155:7000700:"+addrChecksum {
			t.Errorf("blockchainAccountId %v", vm["blockchainAccountId"])
		}
		if r.DidDocumentMetadata["created"] != "2025-12-15T12:00:00Z" {
			t.Errorf("created %v", r.DidDocumentMetadata["created"])
		}
	}
}

func TestResolveLegacy(t *testing.T) {
	hs := newTestServer(t, defaultFake(), "")
	code, r := resolve(t, hs, "did:jmdn:"+legacyAddr)
	if code != 200 {
		t.Fatalf("status %d %v", code, r.DidResolutionMetadata)
	}
}

func TestResolveErrors(t *testing.T) {
	hs := newTestServer(t, defaultFake(), "")
	cases := []struct {
		did  string
		code int
		err  string
	}{
		{"did:jmdt:superj:" + addrChecksum, 404, "notFound"}, // node stores the metamask issuer for this address
		{"did:jmdt:metamask:0x0000000000000000000000000000000000000001", 404, "notFound"},
		{"did:jmdt:MetaMask:" + addrChecksum, 400, "invalidDid"}, // issuer must be lowercase
		{"did:jmdt:metamask:0x1234", 400, "invalidDid"},
		{"did:jmdt:" + addrChecksum, 400, "invalidDid"}, // issuer missing
		{"did:ethr:" + addrChecksum, 501, "methodNotSupported"},
	}
	for _, c := range cases {
		code, r := resolve(t, hs, c.did)
		if code != c.code || r.DidResolutionMetadata["error"] != c.err {
			t.Errorf("%s: got %d %v, want %d %s", c.did, code, r.DidResolutionMetadata["error"], c.code, c.err)
		}
		if r.DidDocument != nil {
			t.Errorf("%s: unexpected document", c.did)
		}
	}
}

func TestToken(t *testing.T) {
	f := defaultFake()
	f.wantToken = "s3cret"
	if code, _ := resolve(t, newTestServer(t, f, "s3cret"), "did:jmdt:metamask:"+addrChecksum); code != 200 {
		t.Fatalf("with token: %d", code)
	}
	if code, r := resolve(t, newTestServer(t, f, ""), "did:jmdt:metamask:"+addrChecksum); code != 500 || r.DidResolutionMetadata["error"] != "internalError" {
		t.Fatalf("without token: %d %v", code, r.DidResolutionMetadata)
	}
}

func TestNodeDown(t *testing.T) {
	f := defaultFake()
	f.fail = true
	if code, r := resolve(t, newTestServer(t, f, ""), "did:jmdt:metamask:"+addrChecksum); code != 500 || r.DidResolutionMetadata["error"] != "internalError" {
		t.Fatalf("got %d %v", code, r.DidResolutionMetadata)
	}
}

func TestChecksum(t *testing.T) {
	// EIP-55 test vectors.
	for _, a := range []string{
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
		"0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
		"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
		"0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
	} {
		if got := checksumAddress(strings.ToLower(a)); got != a {
			t.Errorf("checksum %s = %s", a, got)
		}
	}
}
