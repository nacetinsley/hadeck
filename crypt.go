package main

import "golang.org/x/crypto/bcrypt"

// HAProxy hashes the visitor's password again on every request, so the usual
// cost of 10 would let a few visitors fill a processor. This takes about 2 ms.
const visitorCost = 5

// visitorHash makes a hash HAProxy can check, with a new random salt.
func visitorHash(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), visitorCost)
	return string(b), err
}
