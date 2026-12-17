// Command driver-did-jmdt is a Universal Resolver driver for the did:jmdt
// DID method. It resolves an identifier by calling DIDService.GetDID on a
// JMDN node and builds a DID document as the method specification proposes.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const resolutionMediaType = `application/ld+json;profile="https://w3id.org/did-resolution"`

type Server struct {
	node    Node
	chainID string
	timeout time.Duration
}

func main() {
	cfg := NodeConfig{
		Endpoint: os.Getenv("JMDT_DID_GRPC_ENDPOINT"),
		TLS:      envBool("JMDT_DID_GRPC_TLS", true),
		CAFile:   os.Getenv("JMDT_DID_GRPC_CA_FILE"),
		Token:    os.Getenv("JMDT_DID_GRPC_TOKEN"),
	}
	node, conn, err := DialNode(cfg)
	if err != nil {
		log.Fatalf("driver-did-jmdt: %v", err)
	}
	defer conn.Close()

	s := &Server{
		node:    node,
		chainID: envOr("JMDT_CHAIN_ID", "7000700"),
		timeout: envDuration("JMDT_DID_TIMEOUT", 10*time.Second),
	}
	addr := ":" + envOr("PORT", "8080")
	log.Printf("driver-did-jmdt listening on %s, node %s (tls=%v)", addr, cfg.Endpoint, cfg.TLS)
	srv := &http.Server{Addr: addr, Handler: s.Routes(), ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /1.0/identifiers/{did...}", s.handleResolve)
	mux.HandleFunc("GET /1.0/properties", s.handleProperties)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return mux
}

func (s *Server) handleResolve(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("did")
	did, err := url.PathUnescape(raw)
	if err != nil {
		writeResult(w, http.StatusBadRequest, raw, nil, nil, "invalidDid", "identifier is not valid percent-encoding")
		return
	}

	p, err := parseDID(did)
	if err != nil {
		var re *resolutionError
		if errors.As(err, &re) {
			status := http.StatusBadRequest
			if re.code == "methodNotSupported" {
				status = http.StatusNotImplemented
			}
			writeResult(w, status, did, nil, nil, re.code, re.message)
			return
		}
		writeResult(w, http.StatusInternalServerError, did, nil, nil, "internalError", err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.timeout)
	defer cancel()
	rec, err := s.node.GetDID(ctx, p.Raw)
	switch {
	case errors.Is(err, errNotFound):
		writeResult(w, http.StatusNotFound, did, nil, nil, "notFound", "no account on JMDT carries this DID")
		return
	case err != nil:
		log.Printf("GetDID %s: %v", did, err)
		writeResult(w, http.StatusInternalServerError, did, nil, nil, "internalError", "JMDN node lookup failed")
		return
	}

	// The node matches its stored DID case-insensitively. Check the record
	// really is this DID (same method and issuer, same address) before
	// answering for it.
	if !sameDID(rec.DID, p.Raw) || (rec.Address != "" && !strings.EqualFold(rec.Address, p.Address)) {
		writeResult(w, http.StatusNotFound, did, nil, nil, "notFound", "no account on JMDT carries this DID")
		return
	}

	writeResult(w, http.StatusOK, did, buildDocument(p, s.chainID), buildDocumentMetadata(rec), "", "")
}

func (s *Server) handleProperties(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"chainId": s.chainID})
}

func writeResult(w http.ResponseWriter, status int, did string, doc, docMeta map[string]any, errCode, errMsg string) {
	resMeta := map[string]any{"contentType": "application/did+ld+json"}
	if errCode != "" {
		resMeta = map[string]any{"error": errCode, "errorMessage": errMsg}
	}
	resMeta["did"] = map[string]any{"didString": did, "method": methodOf(did)}
	if docMeta == nil {
		docMeta = map[string]any{}
	}
	body := map[string]any{
		"@context":              "https://w3id.org/did-resolution/v1",
		"didDocument":           doc,
		"didResolutionMetadata": resMeta,
		"didDocumentMetadata":   docMeta,
	}
	w.Header().Set("Content-Type", resolutionMediaType)
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(body)
}

func methodOf(did string) string {
	parts := strings.SplitN(did, ":", 3)
	if len(parts) >= 2 {
		return parts[1]
	}
	return ""
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	if v, err := strconv.ParseBool(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func envDuration(k string, def time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}
