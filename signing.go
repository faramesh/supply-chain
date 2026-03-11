package supplychain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"time"
)

// Signature represents a binary or artifact signature.
type Signature struct {
	// ArtifactDigest is the SHA-256 hex digest of the signed artifact.
	ArtifactDigest string `json:"artifact_digest"`

	// SignatureBytes is the raw ECDSA signature (ASN.1 DER encoded).
	SignatureBytes []byte `json:"signature_bytes"`

	// SignedAt is when the signature was created.
	SignedAt time.Time `json:"signed_at"`

	// KeyID is a short identifier for the signing key (first 8 hex chars of key hash).
	KeyID string `json:"key_id"`

	// Signer identifies who/what created the signature.
	Signer string `json:"signer"`
}

// SignBinary signs a binary file with an ECDSA P-256 private key.
// Returns a Signature that can be serialized for distribution.
func SignBinary(binaryPath string, privKey *ecdsa.PrivateKey, signer string) (*Signature, error) {
	digest, err := FileDigest(binaryPath)
	if err != nil {
		return nil, fmt.Errorf("computing digest: %w", err)
	}

	hash := sha256.Sum256([]byte(digest))
	r, s, err := ecdsa.Sign(rand.Reader, privKey, hash[:])
	if err != nil {
		return nil, fmt.Errorf("signing: %w", err)
	}

	// Encode as simple r||s concatenation (64 bytes for P-256).
	sigBytes := append(r.Bytes(), s.Bytes()...)

	keyHash := sha256.Sum256(elliptic.Marshal(privKey.Curve, privKey.PublicKey.X, privKey.PublicKey.Y))

	return &Signature{
		ArtifactDigest: digest,
		SignatureBytes: sigBytes,
		SignedAt:       time.Now().UTC(),
		KeyID:          fmt.Sprintf("%x", keyHash[:4]),
		Signer:         signer,
	}, nil
}

// VerifySignature verifies a binary's signature against a public key.
func VerifySignature(binaryPath string, sig *Signature, pubKey *ecdsa.PublicKey) error {
	digest, err := FileDigest(binaryPath)
	if err != nil {
		return fmt.Errorf("computing digest: %w", err)
	}

	if digest != sig.ArtifactDigest {
		return fmt.Errorf("digest mismatch: binary=%s, signature=%s", digest, sig.ArtifactDigest)
	}

	hash := sha256.Sum256([]byte(digest))

	// Decode r||s from signature bytes.
	keySize := pubKey.Curve.Params().BitSize / 8
	if len(sig.SignatureBytes) < keySize*2 {
		return fmt.Errorf("signature too short")
	}
	r := new(big.Int).SetBytes(sig.SignatureBytes[:keySize])
	s := new(big.Int).SetBytes(sig.SignatureBytes[keySize:])

	if !ecdsa.Verify(pubKey, hash[:], r, s) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

// GenerateKeyPair creates a new ECDSA P-256 key pair for signing.
func GenerateKeyPair() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// MarshalPrivateKeyPEM encodes a private key as PEM.
func MarshalPrivateKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

// MarshalPublicKeyPEM encodes a public key as PEM.
func MarshalPublicKeyPEM(key *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// FileDigest computes the SHA-256 hex digest of a file.
func FileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
