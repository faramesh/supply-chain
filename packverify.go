package supplychain

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// PackManifest is the metadata of a Hub policy pack.
type PackManifest struct {
	Name        string `json:"name" yaml:"name"`
	Version     string `json:"version" yaml:"version"`
	Description string `json:"description" yaml:"description"`
	Author      string `json:"author" yaml:"author"`
}

// PackSignature is the signature envelope for a Hub policy pack.
type PackSignature struct {
	PackName   string `json:"pack_name"`
	PackDigest string `json:"pack_digest"` // SHA-256 of all pack files concatenated
	Signature  []byte `json:"signature"`
	KeyID      string `json:"key_id"`
	SignedAt   string `json:"signed_at"`
}

// ComputePackDigest computes a SHA-256 digest of all files in a pack directory.
// Files are read in sorted order for determinism.
func ComputePackDigest(packDir string) (string, error) {
	entries, err := os.ReadDir(packDir)
	if err != nil {
		return "", fmt.Errorf("reading pack directory: %w", err)
	}

	h := sha256.New()
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(packDir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("reading %s: %w", entry.Name(), err)
		}
		h.Write([]byte(entry.Name()))
		h.Write(data)
	}

	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// VerifyPack verifies a Hub policy pack's signature.
func VerifyPack(packDir string, sigPath string, pubKey *ecdsa.PublicKey) error {
	// Read the signature file.
	sigData, err := os.ReadFile(sigPath)
	if err != nil {
		return fmt.Errorf("reading signature: %w", err)
	}

	var packSig PackSignature
	if err := json.Unmarshal(sigData, &packSig); err != nil {
		return fmt.Errorf("parsing signature: %w", err)
	}

	// Compute digest of current pack files.
	digest, err := ComputePackDigest(packDir)
	if err != nil {
		return err
	}

	if digest != packSig.PackDigest {
		return fmt.Errorf("pack tampered: computed digest %s != signed digest %s", digest, packSig.PackDigest)
	}

	// Verify the cryptographic signature.
	hash := sha256.Sum256([]byte(packSig.PackDigest))
	if !ecdsa.VerifyASN1(pubKey, hash[:], packSig.Signature) {
		return fmt.Errorf("pack signature verification failed")
	}

	return nil
}
