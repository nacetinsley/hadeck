package main

import (
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"strings"
)

const cryptChars = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// HAProxy hashes the visitor's password again on every request, so the usual
// 5000 rounds would let a few hundred requests a second fill a processor. 1000
// is the fewest the format allows.
const cryptRounds = 1000

// visitorHash makes a hash HAProxy can check, with a new random salt.
func visitorHash(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	for i, b := range salt {
		salt[i] = cryptChars[b&63]
	}
	return sha512Crypt([]byte(password), salt, cryptRounds)
}

// sha512Crypt is the "$6$" password format of crypt(3), specified in
// https://www.akkadia.org/drepper/SHA-crypt.txt
func sha512Crypt(key, salt []byte, rounds int) string {
	sum := func(parts ...[]byte) []byte {
		h := sha512.New()
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	fill := func(b []byte, n int) []byte { // b repeated to n bytes
		out := make([]byte, n)
		for i := range out {
			out[i] = b[i%len(b)]
		}
		return out
	}
	alt := sum(key, salt, key)
	in := append(append(append([]byte{}, key...), salt...), fill(alt, len(key))...)
	for n := len(key); n > 0; n >>= 1 {
		if n&1 == 1 {
			in = append(in, alt...)
		} else {
			in = append(in, key...)
		}
	}
	c := sum(in)
	p := fill(sum([]byte(strings.Repeat(string(key), len(key)))), len(key))
	s := fill(sum([]byte(strings.Repeat(string(salt), 16+int(c[0])))), len(salt))
	for i := 0; i < rounds; i++ {
		var parts [][]byte
		if i&1 == 1 {
			parts = append(parts, p)
		} else {
			parts = append(parts, c)
		}
		if i%3 != 0 {
			parts = append(parts, s)
		}
		if i%7 != 0 {
			parts = append(parts, p)
		}
		if i&1 == 1 {
			parts = append(parts, c)
		} else {
			parts = append(parts, p)
		}
		c = sum(parts...)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "$6$rounds=%d$%s$", rounds, salt)
	put := func(v uint, n int) {
		for ; n > 0; n-- {
			out.WriteByte(cryptChars[v&63])
			v >>= 6
		}
	}
	for i, x := 0, [3]int{0, 21, 42}; i < 21; i++ {
		put(uint(c[x[0]])<<16|uint(c[x[1]])<<8|uint(c[x[2]]), 4)
		x = [3]int{x[1] + 1, x[2] + 1, x[0] + 1}
	}
	put(uint(c[63]), 2)
	return out.String()
}
