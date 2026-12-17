package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

var errNotFound = errors.New("not found")

// errMethodMissing means the node answered -32601: it runs a jmdn release
// without jmdt_getDID.
var errMethodMissing = errors.New("the JMDN node does not offer jmdt_getDID")

// maxRPCResponse bounds how much of a node's answer is read.
const maxRPCResponse = 1 << 20

// Node looks up a DID on a JMDN node.
type Node interface {
	GetDID(ctx context.Context, did string) (*AccountRecord, error)
}

// RPCNode calls jmdt_getDID on a JMDN node's public JSON-RPC endpoint
// (docs/rpc-jmdt.md in jmdn). The call is one indexed account read on the node.
type RPCNode struct {
	url    string
	client *http.Client
}

// NewRPCNode checks the endpoint and returns a client for it.
func NewRPCNode(endpoint string, client *http.Client) (*RPCNode, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("JMDT_RPC_URL %q is not an http(s) URL", endpoint)
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &RPCNode{url: endpoint, client: client}, nil
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  []any  `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

// didRecordJSON is the jmdt_getDID result.
type didRecordJSON struct {
	DID         string `json:"did"`
	Address     string `json:"address"`
	AccountType string `json:"accountType"`
	Created     string `json:"created"`
	Updated     string `json:"updated"`
}

func (n *RPCNode) GetDID(ctx context.Context, did string) (*AccountRecord, error) {
	body, err := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: 1, Method: "jmdt_getDID", Params: []any{did}})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "uni-resolver-driver-did-jmdt")

	resp, err := n.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCResponse))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("node answered HTTP %d", resp.StatusCode)
	}

	var rr rpcResponse
	if err := json.Unmarshal(raw, &rr); err != nil {
		return nil, fmt.Errorf("node answer is not JSON-RPC: %w", err)
	}
	if rr.Error != nil {
		if rr.Error.Code == -32601 {
			return nil, errMethodMissing
		}
		return nil, fmt.Errorf("node error %d: %s", rr.Error.Code, rr.Error.Message)
	}
	// jmdt_getDID answers null for a DID no account has; a failed read is an
	// error, never null.
	if len(rr.Result) == 0 || string(rr.Result) == "null" {
		return nil, errNotFound
	}
	var rec didRecordJSON
	if err := json.Unmarshal(rr.Result, &rec); err != nil {
		return nil, fmt.Errorf("jmdt_getDID result: %w", err)
	}
	return &AccountRecord{
		DID:         rec.DID,
		Address:     rec.Address,
		AccountType: rec.AccountType,
		Created:     rec.Created,
		Updated:     rec.Updated,
	}, nil
}
