package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Two-factor sign-in with codes from a phone app (TOTP, RFC 6238). The secret
// is in auth.json with the password, so "hadeck reset-password" clears both.

const newCodeLife = 15 * time.Minute

// secondFactor is what the web server remembers between requests.
type secondFactor struct {
	offered string // a secret shown to the user but not confirmed yet
	expires time.Time
	used    int64 // time step of the last accepted code, which can't be used again
	fails   int
	until   time.Time
}

func newTotpSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return base32.StdEncoding.EncodeToString(b)
}

func totpCode(secret string, step int64) string {
	key, err := base32.StdEncoding.DecodeString(secret)
	if err != nil || len(key) == 0 {
		return ""
	}
	m := hmac.New(sha1.New, key)
	binary.Write(m, binary.BigEndian, step)
	sum := m.Sum(nil)
	at := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at:])&0x7fffffff)%1000000)
}

// totpStep returns the time step a code belongs to, or 0 if it's wrong. A clock
// may be up to one step off.
func totpStep(secret, code string, now time.Time) int64 {
	for _, d := range []int64{0, -1, 1} {
		step := now.Unix()/30 + d
		if want := totpCode(secret, step); want != "" && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return step
		}
	}
	return 0
}

func cleanCode(s string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(s))
}

// ---- storage ----

func (s *Store) auth() (a authFile) {
	readJSON(s.path("auth.json"), &a)
	return a
}

func (s *Store) editAuth(fn func(*authFile)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var a authFile
	if err := readJSON(s.path("auth.json"), &a); err != nil {
		return err
	}
	fn(&a)
	return writeJSON(s.path("auth.json"), a)
}

// useRecovery accepts each recovery code once.
func (s *Store) useRecovery(code string) (bool, error) {
	ok := false
	err := s.editAuth(func(a *authFile) {
		n := len(a.Recovery)
		a.Recovery = slices.DeleteFunc(a.Recovery, func(h string) bool { return h == hashKey(code) })
		ok = len(a.Recovery) < n
	})
	return ok && err == nil, err
}

// ---- web interface ----

// tryCode checks the second factor. Wrong codes are counted for everyone
// together: whoever gets this far already knows the password, and could try
// from many addresses.
func (s *WebServer) tryCode(code string) error {
	code = cleanCode(code)
	s.hashMu.Lock()
	defer s.hashMu.Unlock()
	f := &s.second
	if wait := time.Until(f.until); wait > 0 {
		return httpError{429, fmt.Sprintf("Too many wrong codes. Wait %d minutes, then try again.", int(wait.Minutes())+1)}
	}
	if step := totpStep(s.hub.store.auth().Totp, code, time.Now()); step > 0 {
		if step <= f.used {
			return httpError{403, "That code was already used. Wait for the next one."}
		}
		f.used, f.fails = step, 0
		return nil
	}
	if len(code) == 10 {
		ok, err := s.hub.store.useRecovery(code)
		if err != nil {
			return err
		}
		if ok {
			f.fails = 0
			log.Print("a recovery code was used")
			return nil
		}
	}
	if f.fails++; f.fails%5 == 0 {
		wait := time.Minute << min(f.fails/5-1, 6)
		f.until = time.Now().Add(min(wait, time.Hour))
		log.Printf("%d wrong sign-in codes in a row, by someone who has the password", f.fails)
	}
	return httpError{403, "That code is not right. If it keeps failing, check that the clocks of your phone and the controller are correct."}
}

// signOutOthers ends every session but a new one for this visitor.
func (s *WebServer) signOutOthers(w http.ResponseWriter) {
	s.mu.Lock()
	s.sessions = map[string]time.Time{}
	s.mu.Unlock()
	s.startSession(w)
}

func (s *WebServer) twoFactorRoutes(open func(string, func(http.ResponseWriter, *http.Request) (any, error))) {
	type form struct{ Password, Code string }
	route := func(p string, h func(http.ResponseWriter, *http.Request, form) (any, error)) {
		open(p, func(w http.ResponseWriter, r *http.Request) (any, error) {
			if !s.authed(r) {
				return nil, httpError{401, "Sign in to continue"}
			}
			var in form
			if err := body(r, &in); err != nil {
				return nil, err
			}
			return h(w, r, in)
		})
	}
	route("POST /api/twofactor/new", func(_ http.ResponseWriter, r *http.Request, in form) (any, error) {
		if s.hub.store.auth().Totp != "" {
			return nil, bad("Two-factor sign-in is already on")
		}
		if err := s.tryPassword(r, in.Password); err != nil {
			return nil, err
		}
		secret := newTotpSecret()
		s.hashMu.Lock()
		s.second.offered, s.second.expires = secret, time.Now().Add(newCodeLife)
		s.hashMu.Unlock()
		qr, err := qrCode("otpauth://totp/hadeck?secret=" + secret + "&issuer=hadeck")
		return map[string]any{"secret": secret, "qr": qr}, err
	})
	route("POST /api/twofactor/on", func(w http.ResponseWriter, r *http.Request, in form) (any, error) {
		s.hashMu.Lock()
		defer s.hashMu.Unlock()
		if s.second.offered == "" || time.Now().After(s.second.expires) {
			return nil, bad("That took too long. Start again.")
		}
		step := totpStep(s.second.offered, cleanCode(in.Code), time.Now())
		if step == 0 {
			return nil, bad("That code is not right. If it keeps failing, check that the clocks of your phone and the controller are correct.")
		}
		var codes, hashes []string
		for range 8 {
			c := randomHex(5)
			codes, hashes = append(codes, c[:5]+"-"+c[5:]), append(hashes, hashKey(c))
		}
		if err := s.hub.store.editAuth(func(a *authFile) { a.Totp, a.Recovery = s.second.offered, hashes }); err != nil {
			return nil, err
		}
		s.second = secondFactor{used: step}
		s.signOutOthers(w)
		log.Print("two-factor sign-in was turned on")
		return map[string]any{"recovery": codes}, nil
	})
	route("POST /api/twofactor/off", func(w http.ResponseWriter, r *http.Request, in form) (any, error) {
		if s.hub.store.auth().Totp == "" {
			return nil, nil
		}
		if err := s.tryPassword(r, in.Password); err != nil {
			return nil, err
		}
		if err := s.tryCode(in.Code); err != nil {
			return nil, err
		}
		if err := s.hub.store.editAuth(func(a *authFile) { a.Totp, a.Recovery = "", nil }); err != nil {
			return nil, err
		}
		s.signOutOthers(w)
		log.Print("two-factor sign-in was turned off")
		return nil, nil
	})
}
