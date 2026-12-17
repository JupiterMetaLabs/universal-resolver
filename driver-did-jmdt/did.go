package main

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/sha3"
)

// Syntax from the did:jmdt method specification, section 2:
//
//	did-jmdt = "did:jmdt:" issuer ":" address
//	issuer   = 1*( %x61-7A / DIGIT )   ; lowercase letters and digits
//	address  = "0x" 40HEXDIG
//
// Legacy identifiers written by the genesis seed have the form
// did:jmdn:<address> and are resolved the same way.
var (
	jmdtRe = regexp.MustCompile(`^did:jmdt:([a-z0-9]+):(0x[0-9a-fA-F]{40})$`)
	jmdnRe = regexp.MustCompile(`^did:jmdn:(0x[0-9a-fA-F]{40})$`)
)

// ParsedDID is a syntactically valid did:jmdt (or legacy did:jmdn) identifier.
type ParsedDID struct {
	Raw     string // the identifier exactly as requested
	Method  string // "jmdt" or "jmdn"
	Issuer  string // empty for legacy did:jmdn
	Address string // EIP-55 checksummed
}

// errMethodNotSupported and errInvalidDID map to the DID Resolution error codes.
type resolutionError struct {
	code    string
	message string
}

func (e *resolutionError) Error() string { return e.code + ": " + e.message }

func parseDID(did string) (*ParsedDID, error) {
	if !strings.HasPrefix(did, "did:jmdt:") && !strings.HasPrefix(did, "did:jmdn:") {
		return nil, &resolutionError{"methodNotSupported", "this driver resolves did:jmdt (and legacy did:jmdn) only"}
	}
	if m := jmdtRe.FindStringSubmatch(did); m != nil {
		return &ParsedDID{Raw: did, Method: "jmdt", Issuer: m[1], Address: checksumAddress(m[2])}, nil
	}
	if m := jmdnRe.FindStringSubmatch(did); m != nil {
		return &ParsedDID{Raw: did, Method: "jmdn", Address: checksumAddress(m[1])}, nil
	}
	return nil, &resolutionError{"invalidDid", "expected did:jmdt:<issuer>:0x<40 hex> with a lowercase issuer"}
}

// sameDID compares two identifiers the way the spec says: the address part is
// case-insensitive, everything else is exact.
func sameDID(a, b string) bool {
	pa, errA := parseDID(a)
	pb, errB := parseDID(b)
	if errA != nil || errB != nil {
		return false
	}
	return pa.Method == pb.Method && pa.Issuer == pb.Issuer && strings.EqualFold(pa.Address, pb.Address)
}

// checksumAddress returns the EIP-55 form of a 0x-prefixed hex address.
func checksumAddress(addr string) string {
	lower := strings.ToLower(strings.TrimPrefix(addr, "0x"))
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(lower))
	hash := hex.EncodeToString(h.Sum(nil))
	out := make([]byte, len(lower))
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		if c >= 'a' && c <= 'f' && hash[i] >= '8' {
			c -= 'a' - 'A'
		}
		out[i] = c
	}
	return "0x" + string(out)
}

// AccountRecord is what a JMDN node returns from DIDService.GetDID.
type AccountRecord struct {
	DID         string
	Address     string // GetDID's public_key field carries the account address
	CreatedAt   int64
	UpdatedAt   int64
	AccountType string
}

// buildDocument follows the method spec's proposed resolver (section 3, Read):
// one verification method, the account's secp256k1 key expressed as its
// address in CAIP-10 form.
func buildDocument(p *ParsedDID, chainID string) map[string]any {
	vmID := p.Raw + "#controller"
	return map[string]any{
		"@context": []string{
			"https://www.w3.org/ns/did/v1",
			"https://w3id.org/security/suites/secp256k1recovery-2020/v2",
		},
		"id": p.Raw,
		"verificationMethod": []map[string]any{{
			"id":                  vmID,
			"type":                "EcdsaSecp256k1RecoveryMethod2020",
			"controller":          p.Raw,
			"blockchainAccountId": fmt.Sprintf("eip155:%s:%s", chainID, p.Address),
		}},
		"authentication":  []string{vmID},
		"assertionMethod": []string{vmID},
	}
}

func buildDocumentMetadata(rec *AccountRecord) map[string]any {
	md := map[string]any{}
	if rec.CreatedAt > 0 {
		md["created"] = unixToXSD(rec.CreatedAt)
	}
	if rec.UpdatedAt > 0 && rec.UpdatedAt != rec.CreatedAt {
		md["updated"] = unixToXSD(rec.UpdatedAt)
	}
	if rec.AccountType != "" {
		md["accountType"] = rec.AccountType
	}
	return md
}

// unixToXSD accepts seconds or milliseconds since the epoch.
func unixToXSD(ts int64) string {
	if ts > 1e12 {
		return time.UnixMilli(ts).UTC().Format(time.RFC3339)
	}
	return time.Unix(ts, 0).UTC().Format(time.RFC3339)
}
