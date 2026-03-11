package supplychain

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
	"time"
)

// SBOMFormat identifies the SBOM output format.
type SBOMFormat string

const (
	FormatCycloneDX SBOMFormat = "CycloneDX"
)

// SBOM is a CycloneDX-compatible Software Bill of Materials.
type SBOM struct {
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Version     int         `json:"version"`
	Metadata    SBOMMeta    `json:"metadata"`
	Components  []Component `json:"components"`
}

// SBOMMeta contains SBOM provenance metadata.
type SBOMMeta struct {
	Timestamp string     `json:"timestamp"`
	Tools     []SBOMTool `json:"tools"`
	Component *Component `json:"component,omitempty"`
}

// SBOMTool identifies the tool that generated the SBOM.
type SBOMTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Component is a CycloneDX component (dependency).
type Component struct {
	Type    string `json:"type"`    // "library", "application"
	Name    string `json:"name"`    // module path
	Version string `json:"version"` // module version
	Purl    string `json:"purl"`    // package URL
	Hashes  []Hash `json:"hashes,omitempty"`
}

// Hash is a CycloneDX hash entry.
type Hash struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}

// GenerateSBOM generates a CycloneDX SBOM from the current binary's build info.
// If binaryPath is provided, includes a hash of the binary.
func GenerateSBOM(binaryPath string) (*SBOM, error) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return nil, fmt.Errorf("no build info available (binary not built with module support)")
	}

	sbom := &SBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.4",
		Version:     1,
		Metadata: SBOMMeta{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []SBOMTool{
				{Vendor: "Faramesh", Name: "supply-chain", Version: "0.1.0"},
			},
			Component: &Component{
				Type:    "application",
				Name:    info.Main.Path,
				Version: info.Main.Version,
			},
		},
	}

	for _, dep := range info.Deps {
		if dep.Replace != nil {
			dep = dep.Replace
		}
		comp := Component{
			Type:    "library",
			Name:    dep.Path,
			Version: dep.Version,
			Purl:    fmt.Sprintf("pkg:golang/%s@%s", dep.Path, dep.Version),
		}
		if dep.Sum != "" {
			comp.Hashes = []Hash{
				{Algorithm: "SHA-256", Content: dep.Sum},
			}
		}
		sbom.Components = append(sbom.Components, comp)
	}

	// Add binary hash if path provided.
	if binaryPath != "" {
		digest, err := FileDigest(binaryPath)
		if err == nil && sbom.Metadata.Component != nil {
			sbom.Metadata.Component.Hashes = []Hash{
				{Algorithm: "SHA-256", Content: digest},
			}
		}
	}

	return sbom, nil
}

// GenerateSBOMFromModFile generates a CycloneDX SBOM by parsing a go.mod file.
func GenerateSBOMFromModFile(modFilePath, moduleName, moduleVersion string) (*SBOM, error) {
	data, err := os.ReadFile(modFilePath)
	if err != nil {
		return nil, fmt.Errorf("reading go.mod: %w", err)
	}

	sbom := &SBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.4",
		Version:     1,
		Metadata: SBOMMeta{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []SBOMTool{
				{Vendor: "Faramesh", Name: "supply-chain", Version: "0.1.0"},
			},
			Component: &Component{
				Type:    "application",
				Name:    moduleName,
				Version: moduleVersion,
			},
		},
	}

	// Simple line-based parser for go.mod require block.
	deps := parseGoModRequires(string(data))
	for _, dep := range deps {
		sbom.Components = append(sbom.Components, Component{
			Type:    "library",
			Name:    dep.path,
			Version: dep.version,
			Purl:    fmt.Sprintf("pkg:golang/%s@%s", dep.path, dep.version),
		})
	}

	return sbom, nil
}

type modDep struct {
	path    string
	version string
}

func parseGoModRequires(content string) []modDep {
	var deps []modDep
	inRequireBlock := false
	for _, line := range splitLines(content) {
		trimmed := trimSpace(line)
		if trimmed == "require (" {
			inRequireBlock = true
			continue
		}
		if trimmed == ")" {
			inRequireBlock = false
			continue
		}
		if inRequireBlock {
			parts := splitFields(trimmed)
			if len(parts) >= 2 && !hasPrefix(parts[0], "//") {
				deps = append(deps, modDep{path: parts[0], version: parts[1]})
			}
		}
	}
	return deps
}

// WriteSBOM writes an SBOM to a file in JSON format.
func WriteSBOM(sbom *SBOM, outputPath string) error {
	data, err := json.MarshalIndent(sbom, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling SBOM: %w", err)
	}
	return os.WriteFile(outputPath, data, 0o644)
}

// simple string helpers to avoid importing strings (keep deps minimal).
func splitLines(s string) []string {
	var lines []string
	start := 0
	for i, c := range s {
		if c == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

func trimSpace(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
		i++
	}
	j := len(s)
	for j > i && (s[j-1] == ' ' || s[j-1] == '\t' || s[j-1] == '\r') {
		j--
	}
	return s[i:j]
}

func splitFields(s string) []string {
	var fields []string
	start := -1
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			if start >= 0 {
				fields = append(fields, s[start:i])
				start = -1
			}
		} else {
			if start < 0 {
				start = i
			}
		}
	}
	if start >= 0 {
		fields = append(fields, s[start:])
	}
	return fields
}

func hasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}
