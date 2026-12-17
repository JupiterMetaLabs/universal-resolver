package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeAccount is one row of the fake node's account table.
type fakeAccount struct {
	DID, Address, AccountType, Created, Updated string
}

// fakeNode mimics jmdn's jmdt_getDID: the account table is matched with
// LOWER(did_address) = LOWER($1), the stored DID is returned as stored, a miss
// is null, and a read failure is a -32000 error.
type fakeNode struct {
	accounts []fakeAccount
	fail     bool // answer -32000, as a node whose database is down
	old      bool // answer -32601, as a node without jmdt_getDID
	status   int  // answer this HTTP status instead
	gotBody  string
}

func (f *fakeNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.gotBody = string(b)
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	var req struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
		Params []any  `json:"params"`
	}
	_ = json.Unmarshal(b, &req)
	reply := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	switch {
	case f.old || req.Method != "jmdt_getDID":
		reply["error"] = map[string]any{"code": -32601, "message": "method not found"}
	case f.fail:
		reply["error"] = map[string]any{"code": -32000, "message": "internal error (ref abc)"}
	default:
		did, _ := req.Params[0].(string)
		reply["result"] = nil
		for _, a := range f.accounts {
			if strings.EqualFold(a.DID, did) {
				rec := map[string]any{"did": a.DID, "address": a.Address, "accountType": a.AccountType}
				if a.Created != "" {
					rec["created"] = a.Created
				}
				if a.Updated != "" {
					rec["updated"] = a.Updated
				}
				reply["result"] = rec
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

const (
	addrChecksum = "0x930Bb547D78d08114732977e80763B2E145f0E39"
	legacyAddr   = "0x146aaf60d86692f5a7cf4764761de61aaec5b4b5"
)

func newTestServer(t *testing.T, f *fakeNode) *httptest.Server {
	t.Helper()
	ns := httptest.NewServer(f)
	t.Cleanup(ns.Close)
	node, err := NewRPCNode(ns.URL, ns.Client())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{node: node, chainID: "7000700", timeout: 5 * time.Second}
	hs := httptest.NewServer(s.Routes())
	t.Cleanup(hs.Close)
	return hs
}

func defaultFake() *fakeNode {
	return &fakeNode{accounts: []fakeAccount{
		{DID: "did:jmdt:metamask:" + addrChecksum, Address: addrChecksum, AccountType: "did", Created: "2025-12-15T12:00:00Z", Updated: "2025-12-16T15:46:40Z"},
		{DID: "did:jmdn:" + legacyAddr, Address: checksumAddress(legacyAddr), AccountType: "did", Created: "2025-11-05T05:16:21Z", Updated: "2025-11-05T05:16:21Z"},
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
	hs := newTestServer(t, defaultFake())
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
	hs := newTestServer(t, defaultFake())
	code, r := resolve(t, hs, "did:jmdn:"+legacyAddr)
	if code != 200 {
		t.Fatalf("status %d %v", code, r.DidResolutionMetadata)
	}
}

func TestResolveErrors(t *testing.T) {
	hs := newTestServer(t, defaultFake())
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

func TestRequestShape(t *testing.T) {
	f := defaultFake()
	did := "did:jmdt:metamask:" + strings.ToLower(addrChecksum)
	if code, _ := resolve(t, newTestServer(t, f), did); code != 200 {
		t.Fatalf("status %d", code)
	}
	var req map[string]any
	if err := json.Unmarshal([]byte(f.gotBody), &req); err != nil {
		t.Fatal(err)
	}
	params, _ := req["params"].([]any)
	if req["jsonrpc"] != "2.0" || req["method"] != "jmdt_getDID" || len(params) != 1 || params[0] != did {
		t.Fatalf("request %s", f.gotBody)
	}
}

func TestMetadata(t *testing.T) {
	code, r := resolve(t, newTestServer(t, defaultFake()), "did:jmdt:metamask:"+addrChecksum)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	md := r.DidDocumentMetadata
	if md["created"] != "2025-12-15T12:00:00Z" || md["updated"] != "2025-12-16T15:46:40Z" || md["accountType"] != "did" {
		t.Fatalf("metadata %v", md)
	}
	// Same created and updated: no "updated".
	code, r = resolve(t, newTestServer(t, defaultFake()), "did:jmdn:"+legacyAddr)
	if code != 200 || r.DidDocumentMetadata["updated"] != nil {
		t.Fatalf("legacy: %d %v", code, r.DidDocumentMetadata)
	}
}

func TestNodeFailures(t *testing.T) {
	for name, f := range map[string]*fakeNode{
		"read error":     {fail: true},
		"no jmdt_getDID": {old: true},
		"http 502":       {status: http.StatusBadGateway},
	} {
		code, r := resolve(t, newTestServer(t, f), "did:jmdt:metamask:"+addrChecksum)
		if code != 500 || r.DidResolutionMetadata["error"] != "internalError" {
			t.Errorf("%s: got %d %v", name, code, r.DidResolutionMetadata)
		}
	}
	_, r := resolve(t, newTestServer(t, &fakeNode{old: true}), "did:jmdt:metamask:"+addrChecksum)
	if msg, _ := r.DidResolutionMetadata["errorMessage"].(string); !strings.Contains(msg, "does not support DID lookups") {
		t.Errorf("old node message %q", msg)
	}
}

func TestNodeDown(t *testing.T) {
	ns := httptest.NewServer(defaultFake())
	url := ns.URL
	ns.Close()
	node, err := NewRPCNode(url, &http.Client{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer((&Server{node: node, chainID: "7000700", timeout: 2 * time.Second}).Routes())
	defer hs.Close()
	if code, r := resolve(t, hs, "did:jmdt:metamask:"+addrChecksum); code != 500 || r.DidResolutionMetadata["error"] != "internalError" {
		t.Fatalf("got %d %v", code, r.DidResolutionMetadata)
	}
}

func TestBadEndpoint(t *testing.T) {
	for _, u := range []string{"", "mainnetrpc.jmdt.io", "ftp://x", "https://"} {
		if _, err := NewRPCNode(u, nil); err == nil {
			t.Errorf("%q accepted", u)
		}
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
