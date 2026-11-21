package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/rainan16/sandboxai/internal/policy"
)

// ClaudeTokenLife: `claude setup-token` says its tokens are valid for a year.
const ClaudeTokenLife = 365 * 24 * time.Hour

// SavedClaudeToken is the long-lived token `sandboxai login claude` keeps in
// policy.ClaudeTokenPath (0600, on every run's deny list).
type SavedClaudeToken struct {
	Token   string    `json:"token"`
	Created time.Time `json:"created"`
}

// Expires is when the token runs out: a year after it was saved, which is
// when `login` made it (a pasted older token runs out sooner).
func (t SavedClaudeToken) Expires() time.Time { return t.Created.Add(ClaudeTokenLife) }

// LoadClaudeToken reads the saved token.
func LoadClaudeToken() (SavedClaudeToken, error) {
	path, err := policy.ClaudeTokenPath()
	if err != nil {
		return SavedClaudeToken{}, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return SavedClaudeToken{}, fmt.Errorf("no saved Claude token (`sandboxai login claude`): %w", err)
	}
	var t SavedClaudeToken
	if err := json.Unmarshal(b, &t); err != nil || !setupTokenRe.MatchString(t.Token) {
		return SavedClaudeToken{}, fmt.Errorf("%s is damaged: run `sandboxai login claude` again (or `sandboxai logout claude` to use the host login)", path)
	}
	return t, nil
}

// SaveClaudeToken writes the token with its creation time. The file is
// replaced by rename, so a failed write keeps the old token.
func SaveClaudeToken(t SavedClaudeToken) error {
	path, err := policy.ClaudeTokenPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".claude-token-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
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
	return os.Rename(f.Name(), path)
}

// DeleteClaudeToken removes the saved token; false if there was none.
func DeleteClaudeToken() (bool, error) {
	path, err := policy.ClaudeTokenPath()
	if err != nil {
		return false, err
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// claudeSavedToken is the route secret for the saved token.
func claudeSavedToken() (string, error) {
	t, err := LoadClaudeToken()
	if err != nil {
		return "", err
	}
	if time.Now().After(t.Expires()) {
		return "", fmt.Errorf("the saved Claude token (made %s) has expired: run `sandboxai login claude` again (or `sandboxai logout claude` to use the host login)", t.Created.Format("2006-01-02"))
	}
	return t.Token, nil
}

var (
	// 95 characters after the prefix seen; at least 80, so a token cut by a
	// line wrap (80 columns through a pipe) is not taken: the user pastes it.
	setupTokenRe = regexp.MustCompile(`^sk-ant-oat01-[A-Za-z0-9_-]{80,}$`)
	setupTokenIn = regexp.MustCompile(`sk-ant-oat01-[A-Za-z0-9_-]{80,}`)
	ansiRe       = regexp.MustCompile(`\x1b(\[[0-9;?<>=]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\))`)
)

// FindSetupToken returns the token in the output of `claude setup-token`, or
// "". The output format is not documented: escape codes are dropped and the
// last token-shaped string wins (seen with Claude Code 2.1.311: one line,
// "sk-ant-oat01-" and 95 more characters).
func FindSetupToken(out []byte) string {
	// A space, not "": a cursor code between the token and the next word must
	// not glue them into one longer "token".
	all := setupTokenIn.FindAllString(ansiRe.ReplaceAllString(string(out), " "), -1)
	if len(all) == 0 {
		return ""
	}
	return all[len(all)-1]
}

// SetupTokenTail returns how many bytes at the end of b may still grow into
// a token: a run of token characters that starts like "sk-ant-oat01-".
func SetupTokenTail(b []byte) int {
	i := len(b)
	for i > 0 && isTokenChar(b[i-1]) {
		i--
	}
	run := string(b[i:])
	if strings.HasPrefix(run, setupTokenPrefix) || strings.HasPrefix(setupTokenPrefix, run) && run != "" {
		return len(run)
	}
	return 0
}

const setupTokenPrefix = "sk-ant-oat01-"

func isTokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// MaskSetupToken hides a token in output shown on the terminal.
func MaskSetupToken(b []byte) []byte {
	return setupTokenIn.ReplaceAll(b, []byte("sk-ant-oat01-… (hidden, saved by sandboxai)"))
}
