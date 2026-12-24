// Package qr draws a QR code (ISO/IEC 18004) of a short text, for the page
// where a user adds stowhouse to an authenticator app (ADR 0120). It knows
// what that needs and no more: byte mode, error correction level M and
// versions 1 to 15, which is 412 bytes.
package qr

import (
	"errors"
	"strconv"
	"strings"
)

// ErrTooLong is the error of a text that does not fit in the largest version here.
var ErrTooLong = errors.New("qr: text too long")

// blocks are the error correction blocks of a version at level M: n1 of size
// k1 data codewords and then n2 of k1+1, each with ec codewords.
type blocks struct{ ec, n1, k1, n2 int }

// versions[v-1] is table 9 of the standard for version v at level M.
var versions = [...]blocks{
	{10, 1, 16, 0}, {16, 1, 28, 0}, {26, 1, 44, 0}, {18, 2, 32, 0}, {24, 2, 43, 0},
	{16, 4, 27, 0}, {18, 4, 31, 0}, {22, 2, 38, 2}, {22, 3, 36, 2}, {26, 4, 43, 1},
	{30, 1, 50, 4}, {22, 6, 36, 2}, {22, 8, 37, 1}, {24, 4, 40, 5}, {24, 5, 41, 5},
}

// alignment[v-1] are the centres of version v's alignment patterns.
var alignment = [...][]int{
	nil, {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34}, {6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50},
	{6, 30, 54}, {6, 32, 58}, {6, 34, 62}, {6, 26, 46, 66}, {6, 26, 48, 70},
}

func (b blocks) data() int { return b.n1*b.k1 + b.n2*(b.k1+1) }

// Code is a QR code: Size modules a side, without the quiet zone.
type Code struct {
	Size    int
	dark    []bool
	fixed   []bool // function patterns, which no mask changes
	version int
}

// Dark reports whether the module in column x and row y is dark.
func (c *Code) Dark(x, y int) bool { return c.dark[y*c.Size+x] }

// Path returns the dark modules as the data of an SVG path, one unit a
// module, moved by border units both ways.
func (c *Code) Path(border int) string {
	var b strings.Builder
	for y := range c.Size {
		for x := 0; x < c.Size; x++ {
			if !c.Dark(x, y) {
				continue
			}
			start := x
			for x+1 < c.Size && c.Dark(x+1, y) {
				x++
			}
			w := strconv.Itoa(x - start + 1)
			b.WriteString("M" + strconv.Itoa(start+border) + " " + strconv.Itoa(y+border) + "h" + w + "v1h-" + w + "z")
		}
	}
	return b.String()
}

// Encode returns the smallest code that holds text.
func Encode(text string) (*Code, error) {
	c, bits, err := lay(text)
	if err != nil {
		return nil, err
	}
	best, least := 0, -1
	for m := range masks {
		c.draw(bits, m)
		if p := c.penalty(); least < 0 || p < least {
			best, least = m, p
		}
	}
	c.draw(bits, best)
	return c, nil
}

// lay returns the code of text without its data, and the codewords.
func lay(text string) (*Code, []byte, error) {
	for i, b := range versions {
		v := i + 1
		count := 8
		if v > 9 {
			count = 16
		}
		if 4+count+8*len(text) > 8*b.data() {
			continue
		}
		c := &Code{Size: 17 + 4*v, version: v}
		c.dark, c.fixed = make([]bool, c.Size*c.Size), make([]bool, c.Size*c.Size)
		c.patterns()
		return c, b.codewords(text, count), nil
	}
	return nil, nil, ErrTooLong
}

// codewords returns text in byte mode, padded, with its error correction, in
// the order it is drawn. count is the length of the length, in bits.
func (b blocks) codewords(text string, count int) []byte {
	var w bitWriter
	w.write(0b0100, 4)
	w.write(len(text), count)
	for i := range len(text) {
		w.write(int(text[i]), 8)
	}
	w.write(0, min(4, 8*b.data()-w.n))
	w.write(0, (8-w.n%8)%8)
	for pad := 0xec; len(w.b) < b.data(); pad ^= 0xec ^ 0x11 {
		w.write(pad, 8)
	}

	gen := generator(b.ec)
	var data, ec [][]byte
	for rest, i := w.b, 0; i < b.n1+b.n2; i++ {
		k := b.k1
		if i >= b.n1 {
			k++
		}
		data, ec = append(data, rest[:k]), append(ec, remainder(rest[:k], gen))
		rest = rest[k:]
	}
	var out []byte
	for i := range b.k1 + 1 {
		for _, d := range data {
			if i < len(d) {
				out = append(out, d[i])
			}
		}
	}
	for i := range b.ec {
		for _, e := range ec {
			out = append(out, e[i])
		}
	}
	return out
}

type bitWriter struct {
	b []byte
	n int
}

func (w *bitWriter) write(v, bits int) {
	for i := bits - 1; i >= 0; i-- {
		if w.n%8 == 0 {
			w.b = append(w.b, 0)
		}
		w.b[w.n/8] |= byte(v>>i&1) << (7 - w.n%8)
		w.n++
	}
}

// mul multiplies in GF(2^8) modulo x^8+x^4+x^3+x^2+1.
func mul(a, b byte) byte {
	var p int
	for i := 7; i >= 0; i-- {
		p <<= 1
		if p > 0xff {
			p ^= 0x11d
		}
		if b>>i&1 == 1 {
			p ^= int(a)
		}
	}
	return byte(p) //nolint:gosec // Reduced to 8 bits above.
}

// generator returns the Reed-Solomon generator polynomial with n roots, from
// the second highest coefficient down; the highest is 1.
func generator(n int) []byte {
	g := make([]byte, n)
	g[n-1] = 1
	root := byte(1)
	for range n {
		for i := range g {
			g[i] = mul(g[i], root)
			if i+1 < n {
				g[i] ^= g[i+1]
			}
		}
		root = mul(root, 2)
	}
	return g
}

// remainder returns the error correction codewords of data.
func remainder(data, gen []byte) []byte {
	r := make([]byte, len(gen))
	for _, d := range data {
		f := d ^ r[0]
		copy(r, r[1:])
		r[len(r)-1] = 0
		for i := range r {
			r[i] ^= mul(gen[i], f)
		}
	}
	return r
}

func (c *Code) set(x, y int, dark bool) {
	c.dark[y*c.Size+x], c.fixed[y*c.Size+x] = dark, true
}

// patterns draws everything but the data and the format.
func (c *Code) patterns() {
	n := c.Size
	for i := range n {
		c.set(6, i, i%2 == 0)
		c.set(i, 6, i%2 == 0)
	}
	for _, p := range [][2]int{{3, 3}, {n - 4, 3}, {3, n - 4}} {
		// A finder with its separator, as far as they are inside.
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				if x, y := p[0]+dx, p[1]+dy; x >= 0 && x < n && y >= 0 && y < n {
					d := max(abs(dx), abs(dy))
					c.set(x, y, d != 2 && d != 4)
				}
			}
		}
	}
	at := alignment[c.version-1]
	for i, y := range at {
		for j, x := range at {
			if last := len(at) - 1; i == 0 && j == 0 || i == 0 && j == last || i == last && j == 0 {
				continue // A finder is there.
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					c.set(x+dx, y+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	if c.version >= 7 {
		bits := c.version<<12 | bch(c.version, 12, 0x1f25)
		for i := range 18 {
			dark := bits>>i&1 == 1
			c.set(n-11+i%3, i/3, dark)
			c.set(i/3, n-11+i%3, dark)
		}
	}
	c.format(0) // Keeps the data out of its place.
}

// format draws the format information of level M with a mask.
func (c *Code) format(mask int) {
	// Level M is 00, so the data is the mask alone.
	bits := (mask<<10 | bch(mask, 10, 0x537)) ^ 0x5412
	n := c.Size
	for i := range 15 {
		dark := bits>>i&1 == 1
		switch { // Around the top left finder.
		case i < 6:
			c.set(8, i, dark)
		case i < 8:
			c.set(8, i+1, dark)
		case i == 8:
			c.set(7, 8, dark)
		default:
			c.set(14-i, 8, dark)
		}
		if i < 8 { // And again beside the other two.
			c.set(n-1-i, 8, dark)
		} else {
			c.set(8, n-15+i, dark)
		}
	}
	c.set(8, n-8, true)
}

// bch returns the remainder of v shifted by n bits, divided by gen.
func bch(v, n, gen int) int {
	r := v
	for range n {
		r = r<<1 ^ (r>>(n-1))*gen
	}
	return r
}

// masks are the conditions under which a mask inverts a module.
var masks = [...]func(x, y int) bool{
	func(x, y int) bool { return (x+y)%2 == 0 },
	func(_, y int) bool { return y%2 == 0 },
	func(x, _ int) bool { return x%3 == 0 },
	func(x, y int) bool { return (x+y)%3 == 0 },
	func(x, y int) bool { return (x/3+y/2)%2 == 0 },
	func(x, y int) bool { return x*y%2+x*y%3 == 0 },
	func(x, y int) bool { return (x*y%2+x*y%3)%2 == 0 },
	func(x, y int) bool { return ((x+y)%2+x*y%3)%2 == 0 },
}

// draw draws the codewords under a mask, and the format that names it.
func (c *Code) draw(words []byte, mask int) {
	i := 0
	for right := c.Size - 1; right > 0; right -= 2 {
		if right == 6 {
			right-- // The timing pattern has the column.
		}
		for v := range c.Size {
			y := v
			if (right+1)&2 == 0 {
				y = c.Size - 1 - v
			}
			for x := right; x > right-2; x-- {
				if c.fixed[y*c.Size+x] {
					continue
				}
				dark := i < 8*len(words) && words[i/8]>>(7-i%8)&1 == 1
				c.dark[y*c.Size+x] = dark != masks[mask](x, y)
				i++
			}
		}
	}
	c.format(mask)
}

// penalty scores how hard the code is to read (ISO/IEC 18004, 7.8.3).
func (c *Code) penalty() int {
	n, p, dark := c.Size, 0, 0
	for _, at := range []func(i, j int) bool{c.Dark, func(i, j int) bool { return c.Dark(j, i) }} {
		for j := range n {
			run, last := 0, 0 // last is the last 11 modules, as bits.
			for i := range n {
				bit := 0
				if at(i, j) {
					bit = 1
				}
				if i > 0 && bit == last&1 {
					run++
				} else {
					run = 1
				}
				if run == 5 {
					p += 3
				} else if run > 5 {
					p++
				}
				last = (last<<1 | bit) & 0x7ff
				if i >= 10 && (last == 0b10111010000 || last == 0b00001011101) {
					p += 40
				}
			}
		}
	}
	for y := range n {
		for x := range n {
			d := c.Dark(x, y)
			if d {
				dark++
			}
			if x > 0 && y > 0 && d == c.Dark(x-1, y) && d == c.Dark(x, y-1) && d == c.Dark(x-1, y-1) {
				p += 3
			}
		}
	}
	return p + abs(20*dark-10*n*n)/(n*n)*10
}

func abs(v int) int { return max(v, -v) }
