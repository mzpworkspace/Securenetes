package mcp

import (
	"archive/zip"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"time"
)

// The MCP group's identity and its one-click bundle for Claude Desktop (MCPB, manifest 0.3).

//go:embed assets/logo.svg assets/logo-dark.svg assets/icon.png assets/icon-dark.png
var assets embed.FS

// Website is where every agent's "more" link points.
const Website = "https://securenetes.storive.in" // the product home (the repo is private)

func asset(name string) []byte {
	b, err := assets.ReadFile("assets/" + name)
	if err != nil {
		panic(err) // embedded at build time: cannot be missing
	}
	return b
}

// Icons is the server's icon for agents that show one (light and dark), as data URIs: no network needed.
func Icons() []map[string]any {
	svg := func(name, theme string) map[string]any {
		return map[string]any{"src": "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(asset(name)),
			"mimeType": "image/svg+xml", "sizes": []string{"any"}, "theme": theme}
	}
	return []map[string]any{svg("logo.svg", "light"), svg("logo-dark.svg", "dark")}
}

// Icon is the 512 px PNG used where a file icon is needed (plugin listings, the bundle).
func Icon() []byte { return asset("icon.png") }

// platforms maps Go's names to the bundle's.
var platforms = map[string]string{"linux": "linux", "darwin": "darwin", "windows": "win32"}

var semver = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)

// BundleVersion turns a build version (v1.2.3, dev) into the semver a bundle needs.
func BundleVersion(v string) string {
	v = strings.TrimPrefix(v, "v")
	if semver.MatchString(v) {
		return v
	}
	return "0.0.0-dev"
}

// Manifest is the bundle's manifest.json for one platform.
func Manifest(goos, version string) (map[string]any, error) {
	plat, ok := platforms[goos]
	if !ok {
		return nil, fmt.Errorf("SOLUTION: bundle for linux, darwin or windows (not %q)", goos)
	}
	exe := "server/securenetes"
	if goos == "windows" {
		exe += ".exe"
	}
	var tools []map[string]string
	for _, t := range Tools() {
		tools = append(tools, map[string]string{"name": t.Name, "description": t.Description})
	}
	return map[string]any{
		"manifest_version": "0.3",
		"name":             "securenetes",
		"display_name":     "Securenetes",
		"version":          BundleVersion(version),
		"description":      Pitch,
		"long_description": "Securenetes reads Kubernetes, CI/CD pipelines, dependencies, Linux hosts and AWS " +
			"accounts, finds the holes with the solution first, heals them in a copy and proves every heal on a " +
			"duplicate (attack, heal, attack again, health). Free and limited, with no account or licence. No tool " +
			"applies anything to real files or live systems: you run the --apply command yourself after the mirror " +
			"passed. The guard that stays on (lock, gate, live defence) comes with a Securenetes plan, inside your " +
			"infrastructure.",
		"author":     map[string]string{"name": "Mhdali Palsaniya (Ideolect)", "url": "https://github.com/mzpworkspace"},
		"repository": map[string]string{"type": "git", "url": "https://github.com/" + Repo},
		"homepage":   Website,
		"icon":       "icon.png",
		"server": map[string]any{"type": "binary", "entry_point": exe,
			"mcp_config": map[string]any{"command": "${__dirname}/" + exe, "args": []string{"mcp"}}},
		"tools":         tools,
		"keywords":      []string{"security", "kubernetes", "ci-cd", "aws", "linux", "mirror", "heal"},
		"license":       "Apache-2.0",
		"compatibility": map[string]any{"platforms": []string{plat}},
	}, nil
}

// Bundle writes the .mcpb (a zip) for one platform: manifest.json, icon.png and the binary.
func Bundle(w io.Writer, binary []byte, goos, version string) error {
	m, err := Manifest(goos, version)
	if err != nil {
		return err
	}
	if len(binary) == 0 {
		return fmt.Errorf("SOLUTION: give the securenetes binary to bundle")
	}
	man, _ := json.MarshalIndent(m, "", "  ")
	z := zip.NewWriter(w)
	when := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // fixed: the same inputs give the same bundle
	add := func(name string, mode uint32, body []byte) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: when}
		h.SetMode(fsMode(mode))
		f, err := z.CreateHeader(h)
		if err == nil {
			_, err = f.Write(body)
		}
		return err
	}
	exe := m["server"].(map[string]any)["entry_point"].(string)
	for _, e := range []struct {
		name string
		mode uint32
		body []byte
	}{{"manifest.json", 0o644, append(man, '\n')}, {"icon.png", 0o644, Icon()}, {exe, 0o755, binary}} {
		if err := add(e.name, e.mode, e.body); err != nil {
			return err
		}
	}
	return z.Close()
}

func fsMode(m uint32) fs.FileMode { return fs.FileMode(m) }

// Pitch is how every agent hears what Securenetes does, in the founder's order: the duplicate first, the attack and
// the test only there, then the same tested heal on the real system.
const Pitch = "Securenetes finds the holes in your infrastructure, builds a duplicate (mirror) of your system, " +
	"attacks and tests the heal only on the duplicate, then heals the real system with the same tested fix."
