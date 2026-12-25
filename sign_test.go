package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var testKey = func() ed25519.PrivateKey {
	pub, key, _ := ed25519.GenerateKey(nil)
	testSigner = base64.StdEncoding.EncodeToString(pub)
	return key
}()

func testSignature(version, sums string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(testKey, signedText(version, sums))) + "\n"
}

// Without a key of its own, hadeck would refuse every update.
func TestHasSigningKey(t *testing.T) {
	n := 0
	for l := range strings.SplitSeq(signers, "\n") {
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, err := base64.StdEncoding.DecodeString(l); err != nil || len(k) != ed25519.PublicKeySize {
			t.Errorf("signing.pub: %q is not a public key", l)
		}
		n++
	}
	if n == 0 {
		t.Error("signing.pub has no key; make one with ./release.sh key")
	}
}

func TestOnlySignedReleases(t *testing.T) {
	s, _ := openStore(t.TempDir())
	h, _ := newHub(s)
	const name, other = "hadeck-linux-amd64", "hadeck-linux-arm64"
	sumOf := func(c, name string) string {
		x := sha256.Sum256([]byte(c))
		return hex.EncodeToString(x[:]) + "  " + name + "\n"
	}
	type f = [2]string
	good, evil := sumOf("good", name), sumOf("evil", name)
	sig := testSignature("1.0.0", good)
	_, stranger, _ := ed25519.GenerateKey(nil)
	for what, files := range map[string][]f{
		"no signature":           {{"VERSION", "1.0.0"}, {"SHA256SUMS", good}, {name, "good"}},
		"someone else's key":     {{"VERSION", "1.0.0"}, {"SHA256SUMS", good}, {name, "good"}, {"SIGNATURE", base64.StdEncoding.EncodeToString(ed25519.Sign(stranger, signedText("1.0.0", good)))}},
		"another program":        {{"VERSION", "1.0.0"}, {"SHA256SUMS", good}, {name, "evil"}, {"SIGNATURE", sig}},
		"other checksums":        {{"VERSION", "1.0.0"}, {"SHA256SUMS", evil}, {name, "evil"}, {"SIGNATURE", sig}},
		"another version":        {{"VERSION", "2.0.0"}, {"SHA256SUMS", good}, {name, "good"}, {"SIGNATURE", sig}},
		"a program added":        {{"VERSION", "1.0.0"}, {"SHA256SUMS", good}, {name, "good"}, {other, "evil"}, {"SIGNATURE", sig}},
		"checksums listed twice": {{"VERSION", "1.0.0"}, {"SHA256SUMS", sumOf("evil", other)}, {"SHA256SUMS", good}, {name, "good"}, {other, "evil"}, {"SIGNATURE", sig}},
	} {
		if _, err := h.storeRelease(bytes.NewReader(tarred(files...))); err == nil || h.release() != nil {
			t.Errorf("%s: accepted", what)
		}
	}
	if _, err := h.storeRelease(bytes.NewReader(tarred(f{"VERSION", "1.0.0"}, f{"SHA256SUMS", good}, f{name, "good"}, f{"SIGNATURE", sig}))); err != nil {
		t.Error(err)
	}
}

func TestSigning(t *testing.T) {
	defer func(k string) { testSigner = k }(testSigner)
	s, _ := openStore(t.TempDir())
	h, _ := newHub(s)
	key, file := filepath.Join(t.TempDir(), "key"), filepath.Join(t.TempDir(), "r.tar.gz")
	pub, err := newSigningKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newSigningKey(key); err == nil {
		t.Error("an existing key was replaced")
	}
	os.WriteFile(file, releaseFile("1.2.3", "hadeck-linux-amd64", "x", ""), 0o600)
	if err := signRelease(key, file); err == nil {
		t.Error("signed with a key hadeck doesn't know")
	}
	testSigner = pub
	for range 2 { // signing again replaces the signature
		if err := signRelease(key, file); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(file)
		if r, err := h.storeRelease(bytes.NewReader(b)); err != nil || r.Version != "1.2.3" {
			t.Error(err)
		}
	}
}
