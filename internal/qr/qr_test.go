package qr

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// picture is c as text, a line for each row.
func picture(c *Code) string {
	var b strings.Builder
	for y := range c.Size {
		for x := range c.Size {
			if c.Dark(x, y) {
				b.WriteByte('#')
			} else {
				b.WriteByte('.')
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// TestEncodePicture and TestEncodeVersions compare with what python-qrcode
// 8.3.1 draws for the same text, level and mode.
func TestEncodePicture(t *testing.T) {
	const want = `#######..#.##.#######
#.....#..#.##.#.....#
#.###.#.#...#.#.###.#
#.###.#.#.#...#.###.#
#.###.#.###.#.#.###.#
#.....#.##.#..#.....#
#######.#.#.#.#######
........##...........
#.#####..#.#..#####..
.#####.##.###...#####
#.###.#..##.###...##.
..#..#..######...####
###.####..#.#.#......
........#...##..##.##
#######...##.#...#.#.
#.....#.#.......####.
#.###.#.#.##....##..#
#.###.#.###########..
#.###.#.#...#.#..#...
#.....#...######.##..
#######.###.#..##..#.
`
	c, err := Encode("stowhouse")
	if err != nil {
		t.Fatal(err)
	}
	if got := picture(c); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// TestEncodeVersions: the longest text of every version, and shorter ones that
// need padding.
func TestEncodeVersions(t *testing.T) {
	long := strings.Repeat("otpauth://a?B=c&9%", 30)
	for _, tt := range []struct {
		length, version int
		sum             string // of the modules, "1" for a dark one
	}{
		{1, 1, "df9d08e367537cec764501c2ca997233a54a4cad0c35733d36ece4358b466812"},
		{14, 1, "5e2aab21e7ff78fc2a268da960c5d8a555d7770352ff20c1c0b2387a12f05730"},
		{15, 2, "44dc71f26c1e4937aeedb9b036cf6adbb2b776d3413ca1cde8780fb59f3d0454"},
		{26, 2, "6b8ec743565b22de48b662155e4d2f53c01e9e076bad86bdf13e0f5e5b33a7ce"},
		{42, 3, "2214e3bc0fb64c66982c487fad898df1758aaf42b94011a3aae0c413f2524d42"},
		{62, 4, "3832e2f8eddbc610b768174040f84b71965e426c72cc2a86529664cc74618dc8"},
		{84, 5, "2c62a4e72a7a3dd3ad2d7c684aea7933aea311a2e2e51506d77c5fc349b6464f"},
		{106, 6, "a995e54622d902baadc872bb3963cc07f8910b82d74f72fb4554127ae7b9a00d"},
		{122, 7, "df6b2e6d5b22ec00780a5f2d3ed7958926bca85cef83719c18016715a6a6c442"},
		{152, 8, "72f19b35437178334166267f5961220a7fc666515a4c3fb7564724a85609bc25"},
		{180, 9, "c2ef6a52311e2eee898aba04b0d6dcfcbfd4379c04b965b0f431447c718fa63c"},
		{213, 10, "b4d64d147e1cfea570307824adc2d2fbdc85f18ceddba7688eb084f0d2a40622"},
		{251, 11, "8f72ab88f4d760ebf83415a4d0b025ad13d42e418a50dc39c8f707f9c786c21c"},
		{287, 12, "a32275932a89e94967f4e8af0b11408f6d84747466847b03d9fb408ccd83d91b"},
		{331, 13, "fcdadcc10d6bd55bc039cbf112756bae7cb72570a816243910aba70cb8ba61ba"},
		{362, 14, "789898ee8d68c6ada86b48779ffec75d57b47a32068a65926498a0ad3636fa1d"},
		{412, 15, "edc799076ecb871ddefbafb00336ff480cb3b2c51df9d42d2bf78636b2a5dba0"},
	} {
		c, err := Encode(long[:tt.length])
		if err != nil {
			t.Fatal(err)
		}
		bits := strings.NewReplacer("#", "1", ".", "0", "\n", "").Replace(picture(c))
		sum := sha256.Sum256([]byte(bits))
		if c.Size != 17+4*tt.version || hex.EncodeToString(sum[:]) != tt.sum {
			t.Errorf("%d bytes: %d modules a side, want version %d; or other modules", tt.length, c.Size, tt.version)
		}
	}
	if _, err := Encode(long[:413]); !errors.Is(err, ErrTooLong) {
		t.Errorf("413 bytes: %v, want ErrTooLong", err)
	}
}

// TestPath: the path has the dark modules and no others.
func TestPath(t *testing.T) {
	c := &Code{Size: 3, dark: []bool{true, true, false, false, false, false, true, false, true}}
	if got, want := c.Path(4), "M4 4h2v1h-2zM4 6h1v1h-1zM6 6h1v1h-1z"; got != want {
		t.Errorf("Path = %q, want %q", got, want)
	}
}
