// Package update fetches signed updates of the rules and of the program.
//
// The server publishes latest.json: a manifest and its ML-DSA-87 signature. The
// manifest gives the size and SHA-256 of every file, so nothing is used unless
// the holder of the private key approved those exact bytes.
package update

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"netclair/internal/rules"
)

const (
	schema      = 1
	maxManifest = 1 << 20
	maxRules    = 16 << 20
	maxApp      = 200 << 20
)

// The context keeps a signature from being reused for something else.
var signing = &mldsa.Options{Context: "netclair-manifest-v1"}

// Algorithm is the signature scheme of the updates. Installed copies hold the
// public key, so changing it later would cut them off.
func Algorithm() mldsa.Parameters { return mldsa.MLDSA87() }

// ParsePublicKey reads a public key in base64.
func ParsePublicKey(s string) (*mldsa.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return mldsa.NewPublicKey(Algorithm(), b)
}

// File is a downloadable file. URL may be relative to the manifest.
type File struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest describes the current release.
type Manifest struct {
	Schema int       `json:"schema"`
	Issued time.Time `json:"issued"`
	Rules  struct {
		Version int `json:"version"`
		File
	} `json:"rules"`
	App struct {
		Version string          `json:"version"`
		Builds  map[string]File `json:"builds"` // by platform, such as windows-amd64
	} `json:"app"`
}

type envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// Describe returns the entry of a file's content.
func Describe(url string, b []byte) File {
	sum := sha256.Sum256(b)
	return File{URL: url, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))}
}

// Sign returns the content of latest.json.
func Sign(key *mldsa.PrivateKey, m Manifest) ([]byte, error) {
	m.Schema = schema
	payload, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	sig, err := key.Sign(nil, payload, signing)
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope{payload, sig})
}

// Open checks the signature of latest.json and returns the manifest.
func Open(pub *mldsa.PublicKey, b []byte) (*Manifest, error) {
	var env envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, fmt.Errorf("manifeste illisible : %w", err)
	}
	if pub == nil {
		return nil, errors.New("clé publique absente")
	}
	if err := mldsa.Verify(pub, env.Payload, env.Signature, signing); err != nil {
		return nil, errors.New("signature du manifeste invalide")
	}
	var m Manifest
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		return nil, fmt.Errorf("manifeste illisible : %w", err)
	}
	if m.Schema != schema {
		return nil, fmt.Errorf("format de manifeste %d non pris en charge", m.Schema)
	}
	return &m, nil
}

func (f File) check(b []byte) error {
	sum := sha256.Sum256(b)
	if int64(len(b)) != f.Size || !strings.EqualFold(hex.EncodeToString(sum[:]), f.SHA256) {
		return fmt.Errorf("%s : contenu différent de celui qui a été signé", f.URL)
	}
	return nil
}

// Client checks for updates.
type Client struct {
	URL        string // address of latest.json; empty disables updates
	PublicKey  *mldsa.PublicKey
	AppVersion string
	Platform   string
	Dir        string // where the rules are kept
}

// Enabled reports whether the program was built with an update source.
func (c *Client) Enabled() bool { return c.URL != "" && c.PublicKey != nil }

type cache struct {
	Manifest []byte `json:"manifest"`
	Rules    []byte `json:"rules"`
}

func (c *Client) cacheFile() string { return filepath.Join(c.Dir, "rules-cache.json") }

// Rules returns the newest valid rules on this machine. The error explains why
// the downloaded ones were ignored; the returned set can always be used.
func (c *Client) Rules() (*rules.Set, error) {
	builtin := rules.Default()
	b, err := os.ReadFile(c.cacheFile())
	if errors.Is(err, os.ErrNotExist) {
		return builtin, nil
	}
	if err != nil {
		return builtin, err
	}
	var k cache
	if err := json.Unmarshal(b, &k); err != nil {
		return builtin, fmt.Errorf("règles téléchargées illisibles : %w", err)
	}
	m, err := Open(c.PublicKey, k.Manifest)
	if err != nil {
		return builtin, fmt.Errorf("règles téléchargées ignorées : %w", err)
	}
	set, err := openRules(m, k.Rules)
	if err != nil {
		return builtin, fmt.Errorf("règles téléchargées ignorées : %w", err)
	}
	if set.Version <= builtin.Version {
		return builtin, nil
	}
	return set, nil
}

func openRules(m *Manifest, b []byte) (*rules.Set, error) {
	if err := m.Rules.check(b); err != nil {
		return nil, err
	}
	set, err := rules.Parse(b)
	if err != nil {
		return nil, err
	}
	if set.Version != m.Rules.Version {
		return nil, fmt.Errorf("règles v%d annoncées v%d", set.Version, m.Rules.Version)
	}
	return set, nil
}

// Fetch downloads and checks the manifest.
func (c *Client) Fetch(ctx context.Context) (*Manifest, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := c.get(ctx, c.URL, maxManifest)
	if err != nil {
		return nil, nil, err
	}
	m, err := Open(c.PublicKey, raw)
	return m, raw, err
}

// UpdateRules installs the rules of the manifest when they are newer than the
// current version. It returns nil when there is nothing to do.
func (c *Client) UpdateRules(ctx context.Context, m *Manifest, raw []byte, current int) (*rules.Set, error) {
	if m.Rules.Version <= current {
		return nil, nil
	}
	b, err := c.download(ctx, m.Rules.File, maxRules)
	if err != nil {
		return nil, err
	}
	set, err := openRules(m, b)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(cache{raw, b})
	if err != nil {
		return nil, err
	}
	tmp := c.cacheFile() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return nil, err
	}
	return set, os.Rename(tmp, c.cacheFile())
}

// DownloadApp returns the checked bytes of a newer program, or nil when this
// one is current.
func (c *Client) DownloadApp(ctx context.Context, m *Manifest) ([]byte, error) {
	newer, err := Newer(m.App.Version, c.AppVersion)
	if err != nil || !newer {
		return nil, err
	}
	f, ok := m.App.Builds[c.Platform]
	if !ok {
		return nil, fmt.Errorf("version %s non publiée pour %s", m.App.Version, c.Platform)
	}
	return c.download(ctx, f, maxApp)
}

func (c *Client) download(ctx context.Context, f File, limit int64) ([]byte, error) {
	if f.Size <= 0 || f.Size > limit {
		return nil, fmt.Errorf("%s : taille refusée (%d octets)", f.URL, f.Size)
	}
	base, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	ref, err := base.Parse(f.URL)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	b, err := c.get(ctx, ref.String(), f.Size)
	if err != nil {
		return nil, err
	}
	return b, f.check(b)
}

// secure accepts HTTPS, and HTTP to this machine for the tests.
func secure(u *url.URL) error {
	ip := net.ParseIP(u.Hostname())
	if u.Scheme == "https" || (u.Scheme == "http" && ip != nil && ip.IsLoopback()) {
		return nil
	}
	return fmt.Errorf("adresse non sécurisée refusée : %s", u.Redacted())
}

func (c *Client) get(ctx context.Context, addr string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		return nil, err
	}
	if err := secure(req.URL); err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "NetClair")
	client := &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return errors.New("trop de redirections")
		}
		return secure(r.URL)
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s : %s", req.URL.Redacted(), resp.Status)
	}
	var b bytes.Buffer
	n, err := io.Copy(&b, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if n > limit {
		return nil, fmt.Errorf("%s : fichier trop gros", req.URL.Redacted())
	}
	return b.Bytes(), nil
}

// Newer reports whether version a is newer than b. Versions look like 1.2.3.
func Newer(a, b string) (bool, error) {
	x, err := parseVersion(a)
	if err != nil {
		return false, err
	}
	y, err := parseVersion(b)
	if err != nil {
		return false, err
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i], nil
		}
	}
	return false, nil
}

func parseVersion(s string) (v [3]int, err error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return v, fmt.Errorf("version invalide : %q", s)
	}
	for i, p := range parts {
		if v[i], err = strconv.Atoi(p); err != nil || v[i] < 0 {
			return v, fmt.Errorf("version invalide : %q", s)
		}
	}
	return v, nil
}
