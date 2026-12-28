package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Releases are signed with a key that never is on GitHub, so that whoever gets
// into the project there still can't give machines a program to run. The
// signature covers the version and SHA256SUMS, which covers every program, and
// travels in the release file as SIGNATURE. release.sh makes it.

// The public keys whose signatures count, one per line.
//
//go:embed signing.pub
var signers string

// testSigner is one more key. Tests set it at build time.
var testSigner string

func signedText(version, sums string) []byte {
	return []byte("hadeck release " + version + "\n" + sums)
}

// signed reports whether one of the keys signed this version and checksums.
func signed(version, sums, signature string) bool {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signature))
	if err != nil {
		return false
	}
	for _, l := range strings.Split(signers+"\n"+testSigner, "\n") {
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(l))
		if err == nil && len(key) == ed25519.PublicKeySize && ed25519.Verify(key, signedText(version, sums), sig) {
			return true
		}
	}
	return false
}

// newSigningKey writes a new private key to a file, and returns the public one.
func newSigningKey(path string) (string, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // never over an existing key
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(key.Seed()) + "\n")
	if e := f.Close(); err == nil {
		err = e
	}
	return base64.StdEncoding.EncodeToString(pub), err
}

// signRelease puts a signature into a release file.
func signRelease(keyFile, path string) error {
	k, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(k)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New(keyFile + " is not a signing key")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	r, w := tar.NewReader(gz), tar.NewWriter(zw)
	add := func(h *tar.Header, content []byte) error {
		if err := w.WriteHeader(h); err != nil {
			return err
		}
		_, err := w.Write(content)
		return err
	}
	text := map[string]string{}
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		content, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		if h.Name == "SIGNATURE" {
			continue
		}
		if h.Name == "VERSION" || h.Name == "SHA256SUMS" {
			text[h.Name] = string(content)
		}
		if err := add(h, content); err != nil {
			return err
		}
	}
	version := strings.TrimSpace(text["VERSION"])
	if !reVersion.MatchString(version) || text["SHA256SUMS"] == "" {
		return errors.New(path + " is not a hadeck release file")
	}
	key := ed25519.NewKeyFromSeed(seed)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, signedText(version, text["SHA256SUMS"])))
	if !signed(version, text["SHA256SUMS"], sig) {
		return fmt.Errorf("signing.pub doesn't have the public key of %s, so hadeck would refuse this release", keyFile)
	}
	if err := add(&tar.Header{Name: "SIGNATURE", Mode: 0o644, Size: int64(len(sig) + 1)}, []byte(sig+"\n")); err != nil {
		return err
	}
	if err := errors.Join(w.Close(), zw.Close()); err != nil {
		return err
	}
	return writeFile(path, out.Bytes(), 0o644)
}
