package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

type CertInfo struct {
	ID         string    `json:"id"`
	Domains    []string  `json:"domains"`
	Issuer     string    `json:"issuer"`
	Expires    time.Time `json:"expires"`
	Issued     time.Time `json:"issued"`
	SelfSigned bool      `json:"selfSigned"`
	Auto       bool      `json:"auto"`
}

// Certificates issued automatically are named auto_<site>; slugs never contain
// an underscore, so uploads can't collide with them.
const autoPrefix = "auto_"

var reCertID = regexp.MustCompile(`^(auto_)?[a-z0-9][a-z0-9-]*$`)

func parseLeaf(pemBytes []byte) (*x509.Certificate, error) {
	for {
		var b *pem.Block
		b, pemBytes = pem.Decode(pemBytes)
		if b == nil {
			return nil, errors.New("no certificate found")
		}
		if b.Type == "CERTIFICATE" {
			return x509.ParseCertificate(b.Bytes)
		}
	}
}

func listCerts(dir string) []CertInfo {
	out := []CertInfo{}
	files, _ := filepath.Glob(filepath.Join(dir, "*.pem"))
	for _, f := range files {
		id := strings.TrimSuffix(filepath.Base(f), ".pem")
		if !reCertID.MatchString(id) {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		c, err := parseLeaf(b)
		if err != nil {
			continue
		}
		info := CertInfo{ID: id, Domains: c.DNSNames, Expires: c.NotAfter, Issued: c.NotBefore, Auto: strings.HasPrefix(id, autoPrefix),
			SelfSigned: bytes.Equal(c.RawIssuer, c.RawSubject), Issuer: c.Issuer.CommonName}
		if len(c.Issuer.Organization) > 0 {
			info.Issuer = c.Issuer.Organization[0]
		}
		if len(info.Domains) == 0 {
			info.Domains = []string{c.Subject.CommonName}
		}
		out = append(out, info)
	}
	return out
}

// certPrint identifies a set of certificates by content.
func certPrint(certs map[string]string) string {
	h := sha256.New()
	for _, id := range slices.Sorted(maps.Keys(certs)) {
		fmt.Fprintf(h, "%s %x\n", id, sha256.Sum256([]byte(certs[id])))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// covers reports whether a certificate name is valid for a site's domain.
func covers(name, domain string) bool {
	name = strings.ToLower(name)
	if name == domain {
		return true
	}
	suffix, ok := strings.CutPrefix(name, "*")
	head, found := strings.CutSuffix(domain, suffix)
	return ok && found && head != "" && head != "*" && !strings.Contains(head, ".")
}

// certsFor collects the certificates a location needs and no others, so a
// machine never holds keys for websites it doesn't serve.
func (s *Store) certsFor(st State, group string) (map[string]string, error) {
	out := map[string]string{}
	all := listCerts(s.path("certs"))
	for _, site := range st.sitesIn(group) {
		if site.Status == "off" || site.TLS == "off" {
			continue
		}
		for _, c := range all {
			use := site.auto() && c.ID == autoPrefix+site.ID
			for _, d := range site.Domains {
				use = use || (!site.auto() && !c.Auto && slices.ContainsFunc(c.Domains, func(n string) bool { return covers(n, d) }))
			}
			if !use || out[c.ID] != "" {
				continue
			}
			b, err := os.ReadFile(s.path("certs", c.ID+".pem"))
			if err != nil {
				return nil, err
			}
			out[c.ID] = string(b)
		}
	}
	return out, nil
}

// cleanCAs checks the certificate authorities that sign client certificates,
// and returns them as PEM without anything else that was pasted along.
func cleanCAs(text string) (string, error) {
	var out []byte
	seen := map[string]bool{}
	rest := []byte(strings.TrimSpace(text))
	if len(rest) > 200<<10 {
		return "", errors.New("the client certificate authorities are too large; keep them under 200 kB")
	}
	for len(bytes.TrimSpace(rest)) > 0 {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return "", errors.New("the client certificate authorities must be PEM certificates; each starts with -----BEGIN CERTIFICATE-----")
		}
		if strings.HasSuffix(b.Type, "PRIVATE KEY") {
			return "", errors.New("the client certificate authorities contain a private key; paste only certificates, and keep the key to yourself")
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return "", fmt.Errorf("one of the client certificate authorities can't be read: %w", err)
		}
		name := c.Subject.CommonName
		if name == "" {
			name = c.Subject.String()
		}
		if !c.IsCA && !bytes.Equal(c.RawIssuer, c.RawSubject) {
			return "", fmt.Errorf("%q is a certificate for one visitor, not an authority; paste the certificate of the authority that signed it", name)
		}
		if time.Now().After(c.NotAfter) {
			return "", fmt.Errorf("the certificate authority %q expired on %s", name, c.NotAfter.Format("2 January 2006"))
		}
		if !seen[string(b.Bytes)] {
			seen[string(b.Bytes)] = true
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes})...)
		}
	}
	return string(out), nil
}

// caFile names the file a set of client certificate authorities is kept in.
// The name follows from the content, so a config that names the file says
// exactly which authorities it trusts, and its ID changes when they do.
func caFile(pem string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(pem)))[:20] + ".pem"
}

// writeCA leaves dir holding these authorities and nothing else.
func writeCA(dir, pem string) error {
	old, _ := filepath.Glob(filepath.Join(dir, "*.pem"))
	for _, f := range old {
		if pem == "" || filepath.Base(f) != caFile(pem) {
			if err := os.Remove(f); err != nil {
				return err
			}
		}
	}
	if pem == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, caFile(pem)), []byte(pem), 0o600)
}

// readCA returns the authorities kept in dir, or "" when there are none or
// the file no longer holds what its name says.
func readCA(dir string) string {
	files, _ := filepath.Glob(filepath.Join(dir, "*.pem"))
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil && filepath.Base(f) == caFile(string(b)) {
			return string(b)
		}
	}
	return ""
}

func writeCert(dir, id string, pem []byte) error {
	if !reCertID.MatchString(id) {
		return fmt.Errorf("certificate ID %q is not valid", id)
	}
	return writeFile(filepath.Join(dir, id+".pem"), pem, 0o600)
}

// saveUploaded checks that certificate and key belong together and stores them
// as the single PEM file HAProxy expects.
func saveUploaded(dir, certPEM, keyPEM string) (string, error) {
	all := []byte(certPEM + "\n" + keyPEM)
	var certs, key []byte
	for rest := all; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		switch {
		case b.Type == "CERTIFICATE":
			certs = append(certs, pem.EncodeToMemory(b)...)
		case b.Type == "ENCRYPTED PRIVATE KEY" || b.Headers["DEK-Info"] != "":
			return "", errors.New("the private key is password-protected; remove the password first (openssl pkey -in key.pem -out plain.pem)")
		case strings.HasSuffix(b.Type, "PRIVATE KEY") && key == nil:
			key = pem.EncodeToMemory(b)
		}
	}
	if certs == nil {
		return "", errors.New("no PEM certificate found; it starts with -----BEGIN CERTIFICATE-----")
	}
	if key == nil {
		return "", errors.New("no PEM private key found; it starts with -----BEGIN PRIVATE KEY-----")
	}
	if _, err := tls.X509KeyPair(certs, key); err != nil {
		return "", fmt.Errorf("certificate and key don't match: %w. Put the site's own certificate before any intermediates", err)
	}
	leaf, err := parseLeaf(certs)
	if err != nil {
		return "", err
	}
	if time.Now().After(leaf.NotAfter) {
		return "", fmt.Errorf("this certificate expired on %s", leaf.NotAfter.Format("2 January 2006"))
	}
	names := leaf.DNSNames
	if len(names) == 0 {
		names = []string{leaf.Subject.CommonName}
	}
	uploadMu.Lock()
	defer uploadMu.Unlock()
	id := uploadID(dir, names)
	return id, writeCert(dir, id, append(certs, key...))
}

// uploadMu keeps two uploads from choosing the same file name at once.
var uploadMu sync.Mutex

// uploadID names the file for an uploaded certificate. A renewal takes the
// place of the certificate it renews: the stored one with the same first name
// whose names the new one all carries. Anything else gets a file of its own,
// because different names can shorten to the same slug.
func uploadID(dir string, names []string) string {
	has := func(n string) bool {
		return slices.ContainsFunc(names, func(m string) bool { return strings.EqualFold(m, n) })
	}
	for _, c := range listCerts(dir) {
		if !c.Auto && strings.EqualFold(c.Domains[0], names[0]) && !slices.ContainsFunc(c.Domains, func(n string) bool { return !has(n) }) {
			return c.ID
		}
	}
	base := slug(strings.Replace(names[0], "*", "wildcard", 1))
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ToLower(strings.Join(names, "\n")))))
	id := base
	for n := 8; n <= len(sum); n += 8 {
		if _, err := os.Lstat(filepath.Join(dir, id+".pem")); err != nil {
			break
		}
		id = base + "-" + sum[:n]
	}
	return id
}

func selfSigned(names []string, days int) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, days),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else {
			t.DNSNames = append(t.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})...), nil
}

func ensureSelfSigned(path string, names []string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	b, err := selfSigned(names, 3650)
	if err != nil {
		return err
	}
	return writeFile(path, b, 0o600)
}

func machineNames() []string {
	names := []string{}
	if h, err := os.Hostname(); err == nil && h != "" {
		names = append(names, h)
	}
	names = append(names, "localhost", "127.0.0.1")
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			names = append(names, n.IP.String())
		}
	}
	return names
}
