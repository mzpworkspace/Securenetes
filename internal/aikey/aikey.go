// Package aikey keeps the AI model keys a company connected once (`securenetes ai connect`), on its own machine
// only, so every check after that finds its model without anyone setting a variable again.
package aikey

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/mzpworkspace/securenetes/pkg/license"
)

// Service is one model company a key can be connected for.
type Service struct {
	Name  string // what the user types: claude, chatgpt, gemini, deepseek
	Label string
	Env   string         // the variable the key fills
	Shape *regexp.Regexp // what a key of this company looks like
	Get   string         // where to make one
}

// Services, in the order the hunters and agents pick them when more than one is connected.
var Services = []Service{
	{"claude", "Claude (Anthropic)", "ANTHROPIC_API_KEY", regexp.MustCompile(`^sk-ant-[A-Za-z0-9_-]{20,300}$`), "https://platform.claude.com/settings/keys"},
	{"chatgpt", "ChatGPT (OpenAI)", "OPENAI_API_KEY", regexp.MustCompile(`^sk-[A-Za-z0-9_-]{20,300}$`), "https://platform.openai.com/api-keys"},
	{"gemini", "Gemini (Google)", "GEMINI_API_KEY", regexp.MustCompile(`^[A-Za-z0-9_-]{30,200}$`), "https://aistudio.google.com/apikey"},
	{"deepseek", "DeepSeek", "DEEPSEEK_API_KEY", regexp.MustCompile(`^sk-[A-Za-z0-9_-]{20,300}$`), "https://platform.deepseek.com/api_keys"},
}

// Find is the service a name means.
func Find(name string) (Service, bool) {
	for _, s := range Services {
		if s.Name == strings.ToLower(strings.TrimSpace(name)) {
			return s, true
		}
	}
	return Service{}, false
}

// Path is where the connected keys are kept: beside the company key, readable by this user only.
func Path() string { return filepath.Join(filepath.Dir(license.KeyPath()), "ai-keys.json") }

func load() (map[string]string, error) {
	keys := map[string]string{}
	b, err := os.ReadFile(Path())
	if errors.Is(err, os.ErrNotExist) {
		return keys, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &keys); err != nil {
		return nil, errors.New("the saved AI keys are unreadable: run `securenetes ai disconnect all`, then connect again")
	}
	return keys, nil
}

func save(keys map[string]string) error {
	p := Path()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(keys, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".ai-keys.*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // gone after the rename
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), p)
}

// Connect saves a key for a service, after checking it looks like one of that company's keys.
func Connect(s Service, key string) error {
	key = strings.TrimSpace(key)
	if !s.Shape.MatchString(key) {
		return errors.New("that does not look like a " + s.Label + " API key (make one at " + s.Get + ")")
	}
	if s.Name == "chatgpt" && strings.HasPrefix(key, "sk-ant-") {
		return errors.New("that is a Claude key: run `securenetes ai connect claude`")
	}
	keys, err := load()
	if err != nil {
		return err
	}
	keys[s.Name] = key
	return save(keys)
}

// Disconnect forgets one service's key ("all" forgets every one).
func Disconnect(name string) error {
	if name == "all" {
		err := os.Remove(Path())
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	keys, err := load()
	if err != nil {
		return err
	}
	delete(keys, name)
	return save(keys)
}

// Connected names each connected service and how it is connected ("saved" or "environment"), never the key.
func Connected() (map[string]string, error) {
	keys, err := load()
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, s := range Services {
		switch {
		case strings.TrimSpace(os.Getenv(s.Env)) != "":
			out[s.Name] = "environment " + Hint(strings.TrimSpace(os.Getenv(s.Env)))
		case keys[s.Name] != "":
			out[s.Name] = "saved " + Hint(keys[s.Name])
		}
	}
	return out, nil
}

// Apply puts each saved key in this process's environment, where no variable is set already (a variable set
// for one run wins). It is how every command finds the model with nothing to set.
func Apply() {
	keys, err := load()
	if err != nil {
		return
	}
	names := make([]string, 0, len(keys))
	for n := range keys {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if s, ok := Find(n); ok && strings.TrimSpace(os.Getenv(s.Env)) == "" && s.Shape.MatchString(keys[n]) {
			_ = os.Setenv(s.Env, keys[n])
		}
	}
}

// Hint is the last four characters of a key, to tell keys apart without showing one.
func Hint(key string) string {
	if len(key) < 8 {
		return "…"
	}
	return "…" + key[len(key)-4:]
}
