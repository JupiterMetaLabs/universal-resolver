package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	pb "github.com/JupiterMetaLabs/universal-resolver/driver-did-jmdt/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

var errNotFound = errors.New("not found")

// Node looks up a DID on a JMDN node.
type Node interface {
	GetDID(ctx context.Context, did string) (*AccountRecord, error)
}

// GRPCNode calls a JMDN node's DIDService.GetDID (spec section 3, Read).
type GRPCNode struct {
	client pb.DIDServiceClient
	token  string
}

type NodeConfig struct {
	Endpoint string // host:port of the node's DID gRPC listener (ports.did, default 15052)
	TLS      bool
	CAFile   string // optional PEM bundle; system roots are used when empty
	Token    string // optional; sent as "authorization: Bearer <token>" (did_service auth_type token/hybrid)
}

func DialNode(cfg NodeConfig) (*GRPCNode, *grpc.ClientConn, error) {
	if cfg.Endpoint == "" {
		return nil, nil, errors.New("JMDT_DID_GRPC_ENDPOINT is not set")
	}
	var creds credentials.TransportCredentials
	if cfg.TLS {
		tc := &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.CAFile != "" {
			pem, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, nil, fmt.Errorf("read CA file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, nil, errors.New("CA file holds no PEM certificates")
			}
			tc.RootCAs = pool
		}
		creds = credentials.NewTLS(tc)
	} else {
		creds = insecure.NewCredentials()
	}
	conn, err := grpc.NewClient(cfg.Endpoint, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, nil, err
	}
	return NewGRPCNode(conn, cfg.Token), conn, nil
}

func NewGRPCNode(conn grpc.ClientConnInterface, token string) *GRPCNode {
	return &GRPCNode{client: pb.NewDIDServiceClient(conn), token: token}
}

func (n *GRPCNode) GetDID(ctx context.Context, did string) (*AccountRecord, error) {
	if n.token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+n.token)
	}
	resp, err := n.client.GetDID(ctx, &pb.GetDIDRequest{Did: did})
	if err != nil {
		return nil, err
	}
	// JMDN v3 answers exists=false for any lookup failure, so "not found" here
	// can also hide a node-side error. There is no way to tell them apart.
	if !resp.GetExists() || resp.GetDidInfo() == nil {
		return nil, errNotFound
	}
	info := resp.GetDidInfo()
	return &AccountRecord{
		DID:         info.GetDid(),
		Address:     info.GetPublicKey(),
		CreatedAt:   info.GetCreatedAt(),
		UpdatedAt:   info.GetUpdatedAt(),
		AccountType: info.GetAccountType(),
	}, nil
}
