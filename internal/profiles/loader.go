package profiles

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
	profilesfs "github.com/DhyaanKanoja11/Lantern/profiles"
	"gopkg.in/yaml.v3"
)

// ProfilePort describes a known container port and protocol for an application.
type ProfilePort struct {
	Port        uint16 `yaml:"port" json:"port"`
	Protocol    string `yaml:"protocol" json:"protocol"`
	Description string `yaml:"description" json:"description"`
}

// Profile represents a community-maintained self-hosted application profile.
type Profile struct {
	Version              int           `yaml:"version" json:"version"`
	ID                   string        `yaml:"id" json:"id"`
	Name                 string        `yaml:"name" json:"name"`
	Category             string        `yaml:"category" json:"category"`
	Aliases              []string      `yaml:"aliases,omitempty" json:"aliases,omitempty"`
	DocsURL              string        `yaml:"docs_url" json:"docs_url"`
	Images               []string      `yaml:"images" json:"images"`
	ComposeServiceNames  []string      `yaml:"compose_service_names,omitempty" json:"compose_service_names,omitempty"`
	Ports                []ProfilePort `yaml:"ports" json:"ports"`
	Role                 string        `yaml:"role" json:"role"`
	SuggestedExposure    string        `yaml:"suggested_exposure" json:"suggested_exposure"`
	DeploymentExceptions string        `yaml:"deployment_exceptions,omitempty" json:"deployment_exceptions,omitempty"`
	LastVerified         string        `yaml:"last_verified" json:"last_verified"`
}

// Validate checks that a Profile is well-formed.
func (p Profile) Validate() error {
	if p.Version < 1 {
		return fmt.Errorf("profile %q: version must be >= 1", p.ID)
	}
	if strings.TrimSpace(p.ID) == "" {
		return fmt.Errorf("profile id is required")
	}
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("profile %q: name is required", p.ID)
	}
	if len(p.Images) == 0 {
		return fmt.Errorf("profile %q: at least one Docker image is required", p.ID)
	}
	if strings.TrimSpace(p.DocsURL) == "" {
		return fmt.Errorf("profile %q: docs_url is required", p.ID)
	}
	switch p.SuggestedExposure {
	case "container-only", "localhost", "lan", "vpn", "public":
	default:
		return fmt.Errorf("profile %q: invalid suggested_exposure %q", p.ID, p.SuggestedExposure)
	}
	return nil
}

// LoadEmbedded loads and validates the official profiles embedded in the Lantern binary.
func LoadEmbedded() ([]Profile, error) {
	return LoadFS(profilesfs.EmbeddedFS)
}

// LoadDir recursively loads and validates all .yaml/.yml profiles under root.
func LoadDir(root string) ([]Profile, error) {
	return LoadFS(os.DirFS(root))
}

// LoadFS recursively loads and validates all .yaml/.yml profiles from an fs.FS.
func LoadFS(fsys fs.FS) ([]Profile, error) {
	var out []Profile
	seen := make(map[string]string)

	err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		data, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		var p Profile
		if err := yaml.Unmarshal(data, &p); err != nil {
			return fmt.Errorf("invalid profile %s: %w", path, err)
		}
		if err := p.Validate(); err != nil {
			return fmt.Errorf("invalid profile %s: %w", path, err)
		}
		if prev, dup := seen[p.ID]; dup {
			return fmt.Errorf("duplicate profile id %q in %s and %s", p.ID, prev, path)
		}
		seen[p.ID] = path
		out = append(out, p)
		return nil
	})
	return out, err
}

// Detect identifies an application profile from a container's Docker image.
// It never identifies an application solely by port number.
func Detect(profiles []Profile, c domain.Container) (*Profile, string) {
	img := normalizeImage(c.Image)
	if img == "" {
		return nil, "no image metadata"
	}

	var matches []Profile
	for _, p := range profiles {
		for _, candidate := range p.Images {
			if normalizeImage(candidate) == img {
				matches = append(matches, p)
				break
			}
		}
	}

	if len(matches) == 1 {
		m := matches[0]
		return &m, fmt.Sprintf("matched Docker image %q", c.Image)
	}
	if len(matches) > 1 {
		return nil, fmt.Sprintf("ambiguous image %q matched %d profiles", c.Image, len(matches))
	}
	return nil, "unknown application"
}

func normalizeImage(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "@"); idx != -1 {
		s = s[:idx]
	}
	lastSlash := strings.LastIndex(s, "/")
	if idx := strings.LastIndex(s, ":"); idx != -1 && idx > lastSlash {
		s = s[:idx]
	}
	// Strip registry hostname if present (e.g. localhost:5000/postgres -> postgres)
	if lastSlash != -1 {
		firstPart := s[:strings.Index(s, "/")]
		if strings.Contains(firstPart, ".") || strings.Contains(firstPart, ":") || firstPart == "localhost" {
			// Keep org/repo for non-docker.io registries only if it's not library/
			if firstPart == "docker.io" || firstPart == "localhost" || strings.Contains(firstPart, ":") {
				s = s[strings.Index(s, "/")+1:]
			}
		}
	}
	s = strings.TrimPrefix(s, "library/")
	return s
}
