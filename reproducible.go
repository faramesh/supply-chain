package supplychain

import (
	"crypto/sha256"
	"fmt"
	"runtime"
	"time"
)

// BuildAttestation records the conditions under which a binary was built,
// enabling reproducible build verification.
type BuildAttestation struct {
	// ModulePath is the Go module path (e.g. "github.com/faramesh/faramesh-core").
	ModulePath string `json:"module_path"`

	// Version is the module version or git tag.
	Version string `json:"version"`

	// GoVersion is the Go compiler version used.
	GoVersion string `json:"go_version"`

	// OS is the target operating system.
	OS string `json:"os"`

	// Arch is the target CPU architecture.
	Arch string `json:"arch"`

	// BinaryDigest is the SHA-256 hex digest of the produced binary.
	BinaryDigest string `json:"binary_digest"`

	// BuildFlags are the exact flags used to build.
	BuildFlags []string `json:"build_flags"`

	// BuildTimestamp is when the build completed.
	BuildTimestamp time.Time `json:"build_timestamp"`

	// Reproducible indicates whether the build used reproducible settings.
	Reproducible bool `json:"reproducible"`
}

// ReproducibleBuildFlags returns the Go build flags needed for a reproducible build.
func ReproducibleBuildFlags(version string) []string {
	return []string{
		"-trimpath",
		fmt.Sprintf("-ldflags=-s -w -X main.Version=%s", version),
		"-buildvcs=false",
	}
}

// ReproducibleEnv returns the environment variables needed for a reproducible build.
func ReproducibleEnv() []string {
	return []string{
		"CGO_ENABLED=0",
		"GOFLAGS=-trimpath",
		"GONOSUMCHECK=",
	}
}

// NewBuildAttestation creates a build attestation for a binary.
func NewBuildAttestation(modulePath, version, binaryPath string, flags []string) (*BuildAttestation, error) {
	digest, err := FileDigest(binaryPath)
	if err != nil {
		return nil, fmt.Errorf("computing binary digest: %w", err)
	}

	return &BuildAttestation{
		ModulePath:     modulePath,
		Version:        version,
		GoVersion:      runtime.Version(),
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		BinaryDigest:   digest,
		BuildFlags:     flags,
		BuildTimestamp:  time.Now().UTC(),
		Reproducible:   isReproducible(flags),
	}, nil
}

// VerifyBuild checks that a binary matches its build attestation.
func VerifyBuild(binaryPath string, attestation *BuildAttestation) error {
	digest, err := FileDigest(binaryPath)
	if err != nil {
		return fmt.Errorf("computing binary digest: %w", err)
	}

	if digest != attestation.BinaryDigest {
		return fmt.Errorf("binary digest mismatch: computed=%s, attested=%s", digest, attestation.BinaryDigest)
	}

	return nil
}

// AttestationDigest computes a SHA-256 digest of the attestation itself
// for signing/verification purposes.
func AttestationDigest(a *BuildAttestation) string {
	content := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%v",
		a.ModulePath, a.Version, a.GoVersion, a.OS, a.Arch, a.BinaryDigest, a.BuildFlags)
	hash := sha256.Sum256([]byte(content))
	return fmt.Sprintf("%x", hash)
}

func isReproducible(flags []string) bool {
	hasTrimpath := false
	for _, f := range flags {
		if f == "-trimpath" {
			hasTrimpath = true
		}
	}
	return hasTrimpath
}
