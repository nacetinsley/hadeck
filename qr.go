package main

import "errors"

const (
	qrSize = 33 // version 4
	qrData = 80 // bytes of data, at the lowest error correction level
	qrFix  = 20 // bytes of error correction
)

// qrCode draws up to 78 bytes as a QR code, one string of 0s and 1s per row. It
// only knows version 4, which is all a two-factor secret needs.
func qrCode(text string) ([]string, error) {
	if len(text) > qrData-2 {
		return nil, errors.New("too long for this QR code")
	}
	// The data: kind (bytes), length and text, shifted by half a byte.
	data := []byte{0x40 | byte(len(text)>>4), byte(len(text) << 4)}
	for i := 0; i < len(text); i++ {
		data[len(data)-1] |= text[i] >> 4
		data = append(data, text[i]<<4)
	}
	for pad := byte(0xEC); len(data) < qrData; pad ^= 0xEC ^ 0x11 {
		data = append(data, pad)
	}
	data = append(data, reedSolomon(data, qrFix)...)

	var dark, taken [qrSize][qrSize]bool
	set := func(r, c int, on bool) {
		if r >= 0 && c >= 0 && r < qrSize && c < qrSize {
			dark[r][c], taken[r][c] = on, true
		}
	}
	// Squares in three corners, each with a light border, and a smaller one.
	square := func(row, col, radius int, light int) {
		for r := -radius; r <= radius; r++ {
			for c := -radius; c <= radius; c++ {
				ring := max(r, -r, c, -c)
				set(row+r, col+c, ring != light && ring != 4)
			}
		}
	}
	square(3, 3, 4, 2)
	square(3, qrSize-4, 4, 2)
	square(qrSize-4, 3, 4, 2)
	square(26, 26, 2, 1)
	for i := 8; i < qrSize-8; i++ {
		set(6, i, i%2 == 0)
		set(i, 6, i%2 == 0)
	}
	// Error correction level L with mask 0, written twice.
	const format = 0b111011111000100
	bit := func(i int) bool { return format>>i&1 == 1 }
	for i := range 15 {
		switch { // around the top left corner
		case i < 6:
			set(i, 8, bit(i))
		case i < 8:
			set(i+1, 8, bit(i))
		case i == 8:
			set(8, 7, bit(i))
		default:
			set(8, 14-i, bit(i))
		}
		if i < 8 {
			set(8, qrSize-1-i, bit(i))
		} else {
			set(qrSize-15+i, 8, bit(i))
		}
	}
	set(qrSize-8, 8, true)

	// The data goes up and down in columns two wide, from the right.
	n, up := 0, true
	for col := qrSize - 1; col > 0; col -= 2 {
		if col == 6 {
			col--
		}
		for i := range qrSize {
			r := i
			if up {
				r = qrSize - 1 - i
			}
			for _, c := range []int{col, col - 1} {
				if taken[r][c] {
					continue
				}
				on := n < len(data)*8 && data[n/8]>>(7-n%8)&1 == 1
				dark[r][c] = on != ((r+c)%2 == 0)
				n++
			}
		}
		up = !up
	}
	out := make([]string, qrSize)
	for r := range dark {
		row := make([]byte, qrSize)
		for c, on := range dark[r] {
			row[c] = '0'
			if on {
				row[c] = '1'
			}
		}
		out[r] = string(row)
	}
	return out, nil
}

func reedSolomon(data []byte, n int) []byte {
	mul := func(a, b byte) (p byte) {
		for ; b > 0; b >>= 1 {
			if b&1 == 1 {
				p ^= a
			}
			hi := a >> 7
			a = a<<1 ^ hi*0x1D
		}
		return p
	}
	gen, root := make([]byte, n), byte(1)
	gen[n-1] = 1
	for range n {
		for i := range gen {
			gen[i] = mul(gen[i], root)
			if i+1 < n {
				gen[i] ^= gen[i+1]
			}
		}
		root = mul(root, 2)
	}
	rem := make([]byte, n)
	for _, b := range data {
		f := b ^ rem[0]
		copy(rem, rem[1:])
		rem[n-1] = 0
		for i := range rem {
			rem[i] ^= mul(gen[i], f)
		}
	}
	return rem
}
