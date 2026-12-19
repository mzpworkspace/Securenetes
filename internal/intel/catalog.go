package intel

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Growing tool catalog: packs of techniques, attack tools and heal tools as YAML. Securenetes' knowledge
// grows without code changes: drop a pack file in catalog/ (built in) or in a folder listed in
// $SECURENETES_CATALOG. A pack is refused if any tool or technique would be left without a heal plan.

//go:embed catalog/*.yaml
var builtin embed.FS

// PackInfo describes a loaded pack.
type PackInfo struct {
	Pack        string `json:"pack"`
	Domain      string `json:"domain"`
	File        string `json:"file"`
	Techniques  int    `json:"techniques"`
	AttackTools int    `json:"attack_tools"`
	HealTools   int    `json:"heal_tools"`
}

// Packs loaded so far, in load order.
var Packs []PackInfo

// CatalogError explains why a pack was refused (solution first).
type CatalogError struct{ Msg string }

func (e CatalogError) Error() string { return e.Msg }

type packFile struct {
	Pack       string `yaml:"pack"`
	Domain     string `yaml:"domain"`
	Collector  string `yaml:"collector"`
	Techniques []struct {
		ID       string `yaml:"id"`
		Name     string `yaml:"name"`
		Tactic   string `yaml:"tactic"`
		Approach string `yaml:"approach"`
		Detect   string `yaml:"detect"`
	} `yaml:"techniques"`
	HealTools   yaml.Node `yaml:"heal_tools"`
	AttackTools yaml.Node `yaml:"attack_tools"`
	Heal        yaml.Node `yaml:"heal"`
}

// ordered decodes a YAML mapping keeping its order.
func ordered(n yaml.Node) ([]string, map[string]*yaml.Node) {
	var keys []string
	m := map[string]*yaml.Node{}
	if n.Kind != yaml.MappingNode {
		return nil, m
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i].Value
		if _, ok := m[k]; !ok {
			keys = append(keys, k)
		}
		m[k] = n.Content[i+1]
	}
	return keys, m
}

func loaded(name string) bool {
	for _, p := range Packs {
		if p.Pack == name {
			return true
		}
	}
	return false
}

// LoadPack validates a pack and, only if everything checks out, adds it to the knowledge.
func LoadPack(raw []byte, file string) (PackInfo, error) {
	var doc packFile
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true) // a misspelt key ("techniqes:") must refuse the pack, never load it empty
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			err = errors.New("the file is empty")
		}
		return PackInfo{}, CatalogError{fmt.Sprintf("SOLUTION: fix the YAML in %s: %v", file, err)}
	}
	base := filepath.Base(file)
	pack := doc.Pack
	if pack == "" {
		pack = strings.TrimSuffix(base, filepath.Ext(base))
	}
	domain := doc.Domain
	if domain == "" {
		domain = "kubernetes"
	}
	gap := ""
	if doc.Collector != "" {
		gap = "needs the " + doc.Collector
	}
	var newTechs []*Technique
	seen := map[string]bool{}
	for _, t := range doc.Techniques {
		if strings.TrimSpace(t.ID) == "" || strings.TrimSpace(t.Name) == "" {
			return PackInfo{}, CatalogError{fmt.Sprintf("SOLUTION: give every technique in %s an id and a name.", base)}
		}
		if seen[t.ID] {
			return PackInfo{}, CatalogError{fmt.Sprintf("SOLUTION: technique %s is listed twice in %s; keep one.", t.ID, base)}
		}
		seen[t.ID] = true
		if ByID[t.ID] != nil {
			continue
		}
		newTechs = append(newTechs, &Technique{ID: t.ID, Name: t.Name, Tactic: t.Tactic, BlockedBy: []string{},
			Approach: t.Approach, Detect: t.Detect, Gap: gap, Hops: []string{}, Domain: domain})
	}
	toolNames, toolNodes := ordered(doc.HealTools)
	newHeal := map[string]HealTool{}
	for _, n := range toolNames {
		if _, exists := HealTools[n]; exists {
			continue
		}
		var v struct{ Layer, URL, Note string }
		if err := toolNodes[n].Decode(&v); err != nil || strings.TrimSpace(v.Layer) == "" {
			return PackInfo{}, CatalogError{fmt.Sprintf("SOLUTION: give heal tool %s in %s a layer, url and note "+
				"(a mapping, not a list).", n, base)}
		}
		newHeal[n] = HealTool{n, v.Layer, v.URL, v.Note}
	}
	knownHeal := func(n string) bool { _, a := HealTools[n]; _, b := newHeal[n]; return a || b }
	knownTech := func(id string) bool {
		if ByID[id] != nil {
			return true
		}
		for _, t := range newTechs {
			if t.ID == id {
				return true
			}
		}
		return false
	}
	healIDs, healNodes := ordered(doc.Heal)
	heal := map[string][][]string{}
	for _, tid := range healIDs {
		if !knownTech(tid) {
			return PackInfo{}, CatalogError{fmt.Sprintf("SOLUTION: add technique %s to the pack %s before healing it.", tid, base)}
		}
		var layers [][]string
		if err := healNodes[tid].Decode(&layers); err != nil || len(layers) == 0 {
			return PackInfo{}, CatalogError{fmt.Sprintf("SOLUTION: write the heal layers of %s in %s as a list of "+
				"[tool, prevent|detect|respond, auto|audit|approval, what].", tid, base)}
		}
		for _, l := range layers {
			if len(l) != 4 || !knownHeal(l[0]) || (l[1] != "prevent" && l[1] != "detect" && l[1] != "respond") {
				return PackInfo{}, CatalogError{fmt.Sprintf("SOLUTION: fix heal layer %v for %s in %s "+
					"([tool, prevent|detect|respond, auto|audit|approval, what]).", l, tid, base)}
			}
			if l[1] == "respond" && l[2] != "approval" {
				return PackInfo{}, CatalogError{fmt.Sprintf("SOLUTION: respond steps need approval (%s in %s).", tid, base)}
			}
		}
		heal[tid] = layers
	}
	for _, t := range newTechs {
		prevents := false
		for _, l := range heal[t.ID] {
			prevents = prevents || l[1] == "prevent"
		}
		if !prevents {
			return PackInfo{}, CatalogError{fmt.Sprintf("SOLUTION: give technique %s heal layers in %s, "+
				"at least one that prevents it.", t.ID, base)}
		}
	}
	attackNames, attackNodes := ordered(doc.AttackTools)
	var tools []Tool
	for _, name := range attackNames {
		var v struct {
			Tactic     string   `yaml:"tactic"`
			Techniques []string `yaml:"techniques"`
			URL        string   `yaml:"url"`
		}
		if err := attackNodes[name].Decode(&v); err != nil {
			return PackInfo{}, CatalogError{fmt.Sprintf("SOLUTION: write attack tool %s in %s as a mapping with "+
				"tactic, techniques and url: %v", name, base, err)}
		}
		var missing []string
		for _, id := range v.Techniques {
			if !knownTech(id) {
				missing = append(missing, id)
			}
		}
		if len(v.Techniques) == 0 || len(missing) > 0 {
			m := strings.Join(missing, ", ")
			if m == "" {
				m = "none given"
			}
			return PackInfo{}, CatalogError{fmt.Sprintf("SOLUTION: map tool %s in %s to known techniques (unknown: %s).",
				name, base, m)}
		}
		tools = append(tools, Tool{Name: name, Tactic: v.Tactic, Scope: domain, Techniques: v.Techniques, URL: v.URL,
			Pack: pack})
	}
	if len(newTechs) == 0 && len(tools) == 0 && len(newHeal) == 0 && len(healIDs) == 0 {
		return PackInfo{}, CatalogError{fmt.Sprintf("SOLUTION: %s adds nothing (no new technique, attack tool, heal "+
			"tool or heal layer); add its content or remove the file.", base)}
	}
	// all checks passed: apply
	for _, t := range newTechs {
		Techniques = append(Techniques, t)
		ByID[t.ID] = t
	}
	for n, h := range newHeal {
		HealTools[n] = h
	}
	for _, tid := range healIDs {
		TechHeal[tid] = append(TechHeal[tid], heal[tid]...)
	}
	for _, t := range tools {
		replaced := false
		for i := range CatalogTools {
			if CatalogTools[i].Name == t.Name {
				CatalogTools[i], replaced = t, true
			}
		}
		if !replaced {
			CatalogTools = append(CatalogTools, t)
		}
	}
	info := PackInfo{pack, domain, file, len(newTechs), len(tools), len(newHeal)}
	Packs = append(Packs, info)
	return info, nil
}

func packName(raw []byte, file string) string {
	var head struct {
		Pack string `yaml:"pack"`
	}
	_ = yaml.Unmarshal(raw, &head)
	if head.Pack != "" {
		return head.Pack
	}
	b := filepath.Base(file)
	return strings.TrimSuffix(b, filepath.Ext(b))
}

// LoadCatalogs loads the built-in packs, then every *.yaml in the $SECURENETES_CATALOG folders.
func LoadCatalogs() error {
	names, _ := fs.Glob(builtin, "catalog/*.yaml")
	sort.Strings(names)
	for _, n := range names {
		raw, _ := builtin.ReadFile(n)
		if !loaded(packName(raw, n)) {
			if _, err := LoadPack(raw, n); err != nil {
				return err
			}
		}
	}
	for _, dir := range filepath.SplitList(os.Getenv("SECURENETES_CATALOG")) {
		if dir == "" {
			continue
		}
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			return CatalogError{fmt.Sprintf("SOLUTION: point SECURENETES_CATALOG at a folder of packs; %s is not one.", dir)}
		}
		files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
		sort.Strings(files)
		for _, f := range files {
			raw, err := os.ReadFile(f)
			if err != nil {
				return CatalogError{fmt.Sprintf("SOLUTION: make %s readable or remove it: %v", f, err)}
			}
			if !loaded(packName(raw, f)) {
				if _, err := LoadPack(raw, f); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
