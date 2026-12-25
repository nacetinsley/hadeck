package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const keepHistory = 50

// Store keeps everything the controller knows in plain files under one
// directory.
type Store struct {
	dir string
	mu  sync.Mutex
}

// Applied is what a location is meant to be running. Certificates are included
// so later changes to the certificate list wait for the next apply.
type Applied struct {
	Time  time.Time         `json:"time"`
	Note  string            `json:"note"`
	State State             `json:"state"`
	Certs map[string]string `json:"certs"`
}

// Version is a history entry: the whole draft as it was when applied.
type Version struct {
	ID     string    `json:"id"`
	Time   time.Time `json:"time"`
	Note   string    `json:"note"`
	Groups []string  `json:"groups"`
	State  State     `json:"state"`
}

func openStore(dir string) (*Store, error) {
	for _, d := range []string{"", "certs", "history", "applied"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	return &Store{dir: dir}, nil
}

func (s *Store) path(p ...string) string { return filepath.Join(append([]string{s.dir}, p...)...) }

// writeFile replaces a file atomically. Where a rename is impossible (a single
// file bind-mounted into a container) it falls back to writing in place.
func writeFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".hadeck-*")
	if err != nil {
		return os.WriteFile(path, data, mode)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Chmod(tmp, mode)
	}
	if err != nil {
		return err
	}
	if os.Rename(tmp, path) != nil {
		return os.WriteFile(path, data, mode)
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'), 0o600)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s is damaged: %w", path, err)
	}
	return nil
}

func (s *Store) load() (State, error) {
	st := defaultState()
	err := readJSON(s.path("state.json"), &st)
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	return st, err
}

// update applies fn to the draft and saves it if the result is valid.
func (s *Store) update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.load()
	if err != nil {
		return err
	}
	if err := fn(&st); err != nil {
		return err
	}
	if err := st.normalize(); err != nil {
		return err
	}
	return writeJSON(s.path("state.json"), st)
}

// appliedPath is where a location's applied state is kept.
func (s *Store) appliedPath(group string) (string, error) {
	if !reID.MatchString(group) {
		return "", fmt.Errorf("location ID %q is not valid", group)
	}
	return s.path("applied", group+".json"), nil
}

// applied returns nil if nothing was ever applied to the location.
func (s *Store) applied(group string) (*Applied, error) {
	path, err := s.appliedPath(group)
	if err != nil {
		return nil, err
	}
	var a Applied
	err = readJSON(path, &a)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if a.State.group(group) == nil {
		return nil, fmt.Errorf("applied/%s.json doesn't contain that location", group)
	}
	return &a, nil
}

func (s *Store) setApplied(group string, a Applied) error {
	path, err := s.appliedPath(group)
	if err != nil {
		return err
	}
	return writeJSON(path, a)
}

func (s *Store) recordVersion(v Version) error {
	if !reHistory.MatchString(v.ID) {
		return fmt.Errorf("version ID %q is not valid", v.ID)
	}
	if err := writeJSON(s.path("history", v.ID+".json"), v); err != nil {
		return err
	}
	ids := s.historyIDs()
	for len(ids) > keepHistory {
		os.Remove(s.path("history", ids[len(ids)-1]+".json"))
		ids = ids[:len(ids)-1]
	}
	return nil
}

var reHistory = regexp.MustCompile(`^[0-9]{10,20}$`)

// historyIDs lists saved versions, newest first.
func (s *Store) historyIDs() []string {
	ids := []string{}
	entries, _ := os.ReadDir(s.path("history"))
	for _, e := range entries {
		if id, ok := strings.CutSuffix(e.Name(), ".json"); ok && reHistory.MatchString(id) {
			ids = append(ids, id)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ids)))
	return ids
}

func (s *Store) history(id string) (*Version, error) {
	if !reHistory.MatchString(id) {
		return nil, errors.New("no such version")
	}
	var a Version
	if err := readJSON(s.path("history", id+".json"), &a); err != nil {
		return nil, err
	}
	return &a, nil
}

func newID() string { return strconv.FormatInt(time.Now().UnixNano(), 10) }

// Secrets never leave the controller: they are not in exports, history or API
// responses.
type Secrets struct {
	Cloudflare string `json:"cloudflare"`
	Failover   string `json:"failover"` // a Cloudflare token that backup locations get
	GitHub     string `json:"github"`
	Mail       string `json:"mail"`
	MailFor    string `json:"mailFor"` // the account that password belongs to
}

func (s *Store) secrets() Secrets {
	var x Secrets
	readJSON(s.path("secrets.json"), &x)
	return x
}

func (s *Store) editSecrets(fn func(*Secrets)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.secrets()
	fn(&x)
	return writeJSON(s.path("secrets.json"), x)
}

// ---- admin password ----

type authFile struct {
	Salt string `json:"salt"`
	Hash string `json:"hash"`
	Iter int    `json:"iter"`

	Totp     string   `json:"totp,omitempty"`     // two-factor secret; empty: off
	Recovery []string `json:"recovery,omitempty"` // hashes of unused recovery codes
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func hashPassword(pw, salt string, iter int) string {
	k, err := pbkdf2.Key(sha256.New, pw, []byte(salt), iter, 32)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(k)
}

func (s *Store) setPassword(pw string) error {
	if len(pw) < 10 {
		return errors.New("use a password of at least 10 characters")
	}
	if len(pw) > 1000 {
		return errors.New("that password is too long")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.auth() // keeps the second factor
	a.Salt, a.Iter = randomHex(16), 600000
	a.Hash = hashPassword(pw, a.Salt, a.Iter)
	if err := writeJSON(s.path("auth.json"), a); err != nil {
		return err
	}
	os.Remove(s.path("setup-code"))
	return nil
}

func (s *Store) needsSetup() bool {
	_, err := os.Stat(s.path("auth.json"))
	return errors.Is(err, fs.ErrNotExist)
}

func (s *Store) checkPassword(pw string) bool {
	var a authFile
	if len(pw) > 1000 || readJSON(s.path("auth.json"), &a) != nil || a.Iter < 1 || a.Hash == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hashPassword(pw, a.Salt, a.Iter)), []byte(a.Hash)) == 1
}

// setupCode returns the one-time code that proves whoever is choosing the first
// password can also read this machine's logs or files.
func (s *Store) setupCode() (string, error) {
	if b, err := os.ReadFile(s.path("setup-code")); err == nil && len(b) > 8 {
		return strings.TrimSpace(string(b)), nil
	}
	h := randomHex(8)
	code := h[:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:]
	return code, writeFile(s.path("setup-code"), []byte(code+"\n"), 0o600)
}
