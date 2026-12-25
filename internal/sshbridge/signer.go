package sshbridge

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"
)

// SignRequester asks the connected PWA to sign an SSH authentication payload locally.
type SignRequester func(ctx context.Context, keyID, algorithm string, data []byte) (format string, sigBlob []byte, err error)

// RemoteSigner implements ssh.AlgorithmSigner by delegating every cryptographic signature
// back to the PWA over WebSocket so private keys never leave the user's device.
type RemoteSigner struct {
	ctx       context.Context
	keyID     string
	pubKey    ssh.PublicKey
	requester SignRequester
}

var _ ssh.AlgorithmSigner = (*RemoteSigner)(nil)

// NewRemoteSigner parses a client-offered SSH wire-format public key and wraps it as an ssh.AlgorithmSigner.
func NewRemoteSigner(ctx context.Context, offer PublicKeyOffer, requester SignRequester) (*RemoteSigner, error) {
	pubBytes, err := base64.StdEncoding.DecodeString(offer.PublicKeyB64)
	if err != nil {
		return nil, fmt.Errorf("decode public key %q: %w", offer.ID, err)
	}
	pubKey, err := ssh.ParsePublicKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key %q: %w", offer.ID, err)
	}
	return &RemoteSigner{
		ctx:       ctx,
		keyID:     offer.ID,
		pubKey:    pubKey,
		requester: requester,
	}, nil
}

// PublicKey returns the SSH public key offered by the PWA.
func (r *RemoteSigner) PublicKey() ssh.PublicKey {
	return r.pubKey
}

// Sign implements ssh.Signer using the key's default algorithm.
func (r *RemoteSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return r.SignWithAlgorithm(rand, data, "")
}

// SignWithAlgorithm implements ssh.AlgorithmSigner so modern OpenSSH servers can negotiate
// rsa-sha2-256 / rsa-sha2-512 in addition to ssh-ed25519 and ecdsa-sha2-*.
func (r *RemoteSigner) SignWithAlgorithm(_ io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	alg := algorithm
	if alg == "" {
		if r.pubKey.Type() == ssh.KeyAlgoRSA {
			alg = ssh.KeyAlgoRSASHA256
		} else {
			alg = r.pubKey.Type()
		}
	}
	format, blob, err := r.requester(r.ctx, r.keyID, alg, data)
	if err != nil {
		return nil, err
	}
	if len(blob) == 0 {
		return nil, errors.New("empty signature returned by client")
	}
	if format == "" {
		format = alg
	}
	return &ssh.Signature{
		Format: format,
		Blob:   blob,
	}, nil
}
