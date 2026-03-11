package supplychain

import (
	"context"
	"encoding/json"
	"fmt"

	cloud "github.com/faramesh/cloud-sdk"
)

// CloudVerifier wraps supply chain tools with Faramesh Cloud integration.
// Community features (sign, SBOM, verify) work without auth.
// Advanced features require the appropriate cloud plan.
type CloudVerifier struct {
	cloud *cloud.Client
	mesh  *cloud.Mesh
}

// NewCloudVerifier creates a supply chain verifier with cloud integration.
func NewCloudVerifier(cloudOpts ...cloud.ClientOption) (*CloudVerifier, error) {
	cc := cloud.NewClient(cloudOpts...)

	mesh, err := cloud.NewMesh(cloud.ToolSupplyChain)
	if err != nil {
		return nil, fmt.Errorf("supply-chain: mesh init: %w", err)
	}

	cv := &CloudVerifier{
		cloud: cc,
		mesh:  mesh,
	}

	mesh.Handle("sc.sbom", cv.handleMeshSBOM)
	mesh.Handle("sc.digest", cv.handleMeshDigest)

	return cv, nil
}

// CloudAttest submits attestation to Faramesh Cloud transparency log.
// Requires Pro plan.
func (cv *CloudVerifier) CloudAttest(ctx context.Context, artifact CloudArtifact) (*CloudAttestation, error) {
	if err := cv.cloud.RequireFeature(ctx, cloud.FeatureSupplyChainCloudAttest); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("supply-chain: cloud attestation requires cloud connection")
}

// OrgTrustPolicy retrieves organization trust policy for supply chain.
// Requires Team plan.
func (cv *CloudVerifier) OrgTrustPolicy(ctx context.Context) (*TrustPolicy, error) {
	if err := cv.cloud.RequireFeature(ctx, cloud.FeatureSupplyChainOrgTrust); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("supply-chain: org trust policy requires cloud connection")
}

// ComplianceReport generates a supply chain compliance report.
// Requires Enterprise plan.
func (cv *CloudVerifier) ComplianceReport(ctx context.Context) (*ComplianceResult, error) {
	if err := cv.cloud.RequireFeature(ctx, cloud.FeatureSupplyChainCompliance); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("supply-chain: compliance reports require cloud connection")
}

// RegisterMesh registers Supply Chain in the local tool mesh.
func (cv *CloudVerifier) RegisterMesh(version string) error {
	return cv.mesh.Register(cloud.MeshRegistration{
		Version:      version,
		Capabilities: []string{"sc.sbom", "sc.digest"},
	})
}

// StartMesh starts listening for inter-tool mesh messages.
func (cv *CloudVerifier) StartMesh(ctx context.Context) error {
	return cv.mesh.Listen(ctx)
}

// Close shuts down and deregisters from mesh.
func (cv *CloudVerifier) Close() error {
	return cv.mesh.Close()
}

// Cloud returns the underlying cloud client.
func (cv *CloudVerifier) Cloud() *cloud.Client {
	return cv.cloud
}

// CloudArtifact represents a supply chain artifact for cloud attestation.
type CloudArtifact struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
	Type   string `json:"type"`
}

// CloudAttestation is a cloud-backed supply chain attestation.
type CloudAttestation struct {
	ArtifactDigest string `json:"artifact_digest"`
	Timestamp      string `json:"timestamp"`
	LogEntry       string `json:"log_entry"`
}

// TrustPolicy defines organization-wide supply chain trust requirements.
type TrustPolicy struct {
	RequireSignature   bool     `json:"require_signature"`
	RequireSBOM        bool     `json:"require_sbom"`
	TrustedSigners     []string `json:"trusted_signers"`
	MinReproducibility float64  `json:"min_reproducibility"`
}

// ComplianceResult is a supply chain compliance audit report.
type ComplianceResult struct {
	Framework string `json:"framework"`
	Status    string `json:"status"`
	Findings  int    `json:"findings"`
	Compliant bool   `json:"compliant"`
}

func (cv *CloudVerifier) handleMeshSBOM(_ context.Context, msg cloud.MeshMessage) (json.RawMessage, error) {
	var req struct {
		BinaryPath string `json:"binary_path"`
	}
	if err := json.Unmarshal(msg.Payload, &req); err != nil {
		return nil, err
	}
	sbom, err := GenerateSBOM(req.BinaryPath)
	if err != nil {
		return nil, err
	}
	return json.Marshal(sbom)
}

func (cv *CloudVerifier) handleMeshDigest(_ context.Context, msg cloud.MeshMessage) (json.RawMessage, error) {
	var req struct {
		PackDir string `json:"pack_dir"`
	}
	if err := json.Unmarshal(msg.Payload, &req); err != nil {
		return nil, err
	}
	digest, err := ComputePackDigest(req.PackDir)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]string{"digest": digest})
}
