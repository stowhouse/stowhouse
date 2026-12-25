package hex

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

func TestConsult(t *testing.T) {
	got, err := consult(`%% a comment
{<<"name">>,<<"a\"b\\c"/utf8>>}.
{<<"n">>, [1, -2, 3.5e2, true, 'quoted atom', "str\x41\x{1F600}\n"]}.
{<<>>,<<104,105>>,<<"é">>, <<"é"/utf8>>}.
[].
`)
	want := []any{
		tuple{"name", `a"b\c`},
		tuple{"n", []any{int64(1), int64(-2), 350.0, atom("true"), atom("quoted atom"), "strA\U0001F600\n"}},
		tuple{"", "hi", "\uFFFD", "é"},
		[]any{},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("consult = %#v, %v", got, err)
	}
	for _, bad := range []string{
		`{<<"a">>,1}`, `{<<"a">>,1`, `{1,2,}.`, `<<"a".`, `"abc.`, `fun() -> ok end.`, `os:cmd("id").`, `#{a => 1}.`, `{a, B}.`, `<<300>>.`,
		`<<1:4>>.`, `"\x{110000}".`, `"\x{zz}".`, `[1|2].`, `99999999999999999999.`, "\xff.", `'abc.`, strings.Repeat("{", 100) + strings.Repeat("}", 100) + ".",
		"[" + strings.Repeat("1,", maxTermNodes) + "1].",
	} {
		if v, err := consult(bad); err == nil || !errors.Is(err, errMalformed) {
			t.Errorf("consult(%.40q) = %v, %v", bad, v, err)
		}
	}
}

func TestMetadata(t *testing.T) {
	for _, old := range []bool{false, true} {
		m, err := parseMetadata([]byte(fakeupstream.HexMetadata(fakeupstream.HexPackage{Name: "web", Version: "1.2.3", Licences: []string{"MIT", "Apache-2.0"}, OldRequirements: old,
			Requirements: []fakeupstream.HexRequirement{{Package: "plug", Requirement: "~> 1.0", Optional: true}, {Package: "cowboy", Requirement: ">= 2.0.0", App: "ranch_cowboy", Repository: "acme"}}})))
		want := Metadata{Name: "web", Version: "1.2.3", App: "web", Description: `What web does: "tests", ünïcode and a \ backslash.`, Licences: []string{"MIT", "Apache-2.0"},
			Links: map[string]string{"GitHub": "https://example.org/web"}, BuildTools: []string{"mix"}, Elixir: "~> 1.15",
			Requirements: []dependency{{Package: "cowboy", Requirement: ">= 2.0.0", App: "ranch_cowboy", Repository: "acme"}, {Package: "plug", Requirement: "~> 1.0", Optional: true, App: "plug", Repository: "hexpm"}}}
		if err != nil || !reflect.DeepEqual(m, want) {
			t.Fatalf("old requirements %v: %+v, %v", old, m, err)
		}
	}
	for _, bad := range []string{
		`name.`, `{<<"requirements">>,[{<<"Bad-Name">>,[{<<"requirement">>,<<"1.0.0">>}]}]}.`, `{<<"requirements">>,[{<<"a">>,<<"1.0">>}]}.`,
		`{<<"requirements">>,[{<<"a">>,[{<<"requirement">>,<<"` + strings.Repeat("1", 300) + `">>}]}]}.`,
	} {
		if m, err := parseMetadata([]byte(bad)); err == nil {
			t.Errorf("parseMetadata(%.60q) = %+v", bad, m)
		}
	}
}

func TestETF(t *testing.T) {
	v := map[string]any{
		"s": "héllo", "n": 7, "big": int64(1) << 40, "neg": int64(-5), "far": -(int64(1) << 40), "t": true, "f": false, "nil": nil,
		"l": []any{"a", int64(300)}, "e": []any{}, "ss": []string{"x"}, "m": map[string]string{"k": "v"},
	}
	b := etfEncode(v)
	_, ok := etfDecode(b)
	want := map[string]any{"s": "héllo", "n": int64(7), "t": true, "f": false, "nil": nil, "l": []any{"a", int64(300)}, "e": []any{}, "ss": []any{"x"}, "m": map[string]any{"k": "v"}}
	// Integers past 32 bits are written, as hex.pm writes none, and not
	// read back.
	if ok {
		t.Fatal("a term with a big integer was read")
	}
	delete(v, "big")
	delete(v, "far")
	delete(v, "neg")
	got, ok := etfDecode(etfEncode(v))
	m, _ := got.(map[string]any)
	if !ok || !reflect.DeepEqual(m, want) {
		t.Fatalf("round trip: %#v %v", got, ok)
	}
	if got, ok := etfDecode(etfEncode(map[string]any{"neg": -5})); !ok || got.(map[string]any)["neg"] != int64(-5) {
		t.Fatalf("a negative integer: %v %v", got, ok)
	}
	// What hex_core sends: a map of binaries, with atoms of the old tags.
	sent := []byte{131, 116, 0, 0, 0, 1, 109, 0, 0, 0, 6, 'r', 'e', 'a', 's', 'o', 'n', 100, 0, 5, 'o', 't', 'h', 'e', 'r'}
	if got, ok := etfDecode(sent); !ok || !reflect.DeepEqual(got, map[string]any{"reason": "other"}) {
		t.Fatalf("hex_core's map: %v %v", got, ok)
	}
	deep := []byte{131}
	for range 50 {
		deep = append(deep, 108, 0, 0, 0, 1)
	}
	huge := binary.BigEndian.AppendUint32([]byte{131, 108}, 1<<31)
	many := append([]byte{131, 108, 0, 0, 8, 0}, bytes.Repeat([]byte{97, 1}, 2048)...)
	for name, bad := range map[string][]byte{
		"empty": nil, "no version": {116, 0, 0, 0, 0}, "truncated": b[:len(b)/2], "trailing": append(etfEncode("x"), 0), "compressed": {131, 80, 0, 0, 0, 1, 120},
		"a function": {131, 113, 100, 0, 2, 'o', 's', 100, 0, 3, 'c', 'm', 'd', 97, 1}, "deep": deep, "a huge list": huge, "many": append(many, 106),
		"an improper list": {131, 108, 0, 0, 0, 1, 97, 1, 97, 2}, "a binary past the end": {131, 109, 0, 0, 1, 0, 'x'},
	} {
		if got, ok := etfDecode(bad); ok {
			t.Errorf("%s: read as %v", name, got)
		}
	}
}

func TestTarball(t *testing.T) {
	b, inner, outer := fakeupstream.HexTarball(t, pkgOf("web", "1.0.0", "MIT"))
	open := func(b []byte) func() (io.ReadCloser, error) {
		return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
	}
	tb, err := readTarball(open(b), true)
	if err != nil || !bytes.Equal(tb.inner[:], inner) || !bytes.Equal(tb.outer[:], outer) || tb.metadata.Name != "web" || tb.metadata.Inner != hexOf(inner) {
		t.Fatalf("readTarball: %+v, %v", tb, err)
	}
	broken := errors.New("the store broke")
	if _, err := readTarball(func() (io.ReadCloser, error) { return nil, broken }, true); !errors.Is(err, broken) || errors.Is(err, errTarball) {
		t.Errorf("an error of the store: %v", err)
	}
	if _, err := readTarball(func() (io.ReadCloser, error) {
		return io.NopCloser(io.MultiReader(bytes.NewReader(b[:700]), failing{broken})), nil
	}, true); !errors.Is(err, broken) || errors.Is(err, errTarball) {
		t.Errorf("an error of the store while reading: %v", err)
	}
	oldEntries, oldMeta := maxTarEntries, maxMetadataBytes
	t.Cleanup(func() { maxTarEntries, maxMetadataBytes = oldEntries, oldMeta })
	maxMetadataBytes = 64
	if _, err := readTarball(open(b), false); !errors.Is(err, errTarball) || !strings.Contains(err.Error(), "larger") {
		t.Errorf("a metadata.config over the bound: %v", err)
	}
	maxMetadataBytes, maxTarEntries = oldMeta, 3
	if _, err := readTarball(open(b), false); !errors.Is(err, errTarball) || !strings.Contains(err.Error(), "entries") {
		t.Errorf("entries over the bound: %v", err)
	}
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

func TestPaths(t *testing.T) {
	for p, want := range map[string]kind{
		"names": kindNames, "versions": kindVersions, "public_key": kindPublicKey, "packages/plug": kindPackage, "packages/a_b2": kindPackage,
		"tarballs/plug-1.15.0.tar": kindTarball, "tarballs/plug-1.0.0-rc.1+b.2.tar": kindTarball, "api/packages/plug": kindAPI, "api/": kindAPI,
		"": kindNone, "packages/": kindNone, "packages/Plug": kindNone, "packages/plug/x": kindNone, "packages/../names": kindNone, "packages/9a": kindNone,
		"tarballs/plug-1.0.tar": kindNone, "tarballs/plug-01.0.0.tar": kindNone, "tarballs/plug-1.0.0.tar.gz": kindNone, "tarballs/-1.0.0.tar": kindNone,
		"tarballs/plug-1.0.0/x.tar": kindNone, "keys/signing": kindNone, "installs/hex-1.x.csv": kindNone, "packages/" + strings.Repeat("a", 129): kindNone,
	} {
		if got := parsePath(p).kind; got != want {
			t.Errorf("parsePath(%q) = %d, want %d", p, got, want)
		}
	}
}

// TestETFIntegerBounds has the integers on both sides of each width the
// encoder chooses between. Those past 32 bits are only written.
func TestETFIntegerBounds(t *testing.T) {
	for _, n := range []int64{0, 255, 256, -1, math.MaxInt32, math.MinInt32} {
		got, ok := etfDecode(etfEncode(map[string]any{"n": n}))
		if !ok || got.(map[string]any)["n"] != n {
			t.Errorf("%d came back as %v, %t", n, got, ok)
		}
	}
	for n, want := range map[int64][]byte{
		math.MaxInt32 + 1: {131, 110, 8, 0, 0, 0, 0, 128, 0, 0, 0, 0},
		math.MinInt32 - 1: {131, 110, 8, 1, 1, 0, 0, 128, 0, 0, 0, 0},
		math.MaxInt64:     {131, 110, 8, 0, 255, 255, 255, 255, 255, 255, 255, 127},
		math.MinInt64:     {131, 110, 8, 1, 0, 0, 0, 0, 0, 0, 0, 128},
	} {
		if got := etfEncode(n); !bytes.Equal(got, want) {
			t.Errorf("%d is written as %v, want %v", n, got, want)
		}
	}
}
