package profilesfs

import "embed"

// EmbeddedFS bundles the official community application profiles into the Lantern binary.
//
//go:embed */*.yaml
var EmbeddedFS embed.FS
