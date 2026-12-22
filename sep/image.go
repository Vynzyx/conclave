package sep

import (
	"os"
	"path/filepath"
)

// DefaultImageRel is where ipswlab-style extraction puts the decrypted SEPOS image.
// SEP_IMAGE overrides it.
const DefaultImageRel = ".ipswlab/extracted/iPhone8,4/19H422/sep/sepos.n69u.decrypted.bin"

// DefaultImage returns the decrypted SEP firmware path used when -image is not set.
func DefaultImage() string {
	if p := os.Getenv("SEP_IMAGE"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, DefaultImageRel)
}
