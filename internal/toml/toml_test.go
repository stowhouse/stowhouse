package toml

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// walk returns what Walk tells a visitor about doc, one line per call:
// "[a.b]" and "[[a.b]]" for tables, "a.b = \"v\"" for a string and
// "a.b = v" for another scalar. The parts of a path are joined with "/",
// which no test puts in a key, so that a dot inside a quoted key shows.
func walk(doc string) ([]string, error) {
	var got []string
	err := Walk(doc, Visitor{
		Key: func(path []string, v string, isString bool) error {
			if isString {
				got = append(got, fmt.Sprintf("%s = %q", strings.Join(path, "/"), v))
			} else {
				got = append(got, strings.Join(path, "/")+" = "+v)
			}
			return nil
		},
		Table: func(path []string, array bool) error {
			if array {
				got = append(got, "[["+strings.Join(path, "/")+"]]")
			} else {
				got = append(got, "["+strings.Join(path, "/")+"]")
			}
			return nil
		},
	})
	return got, err
}

func TestWalk(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		doc  string
		want []string
	}{
		{"an empty document", "", nil},
		{"only blank lines and comments", "\n  # a comment\n\t\n# key = \"no\"\n", nil},
		{"keys before any table", "name = \"serde\"\nedition = 2021\n", []string{`name = "serde"`, "edition = 2021"}},
		{"no newline at the end", `a = "b"`, []string{`a = "b"`}},
		{"a comment after a value", "a = 1 # not = \"a key\"\nb = \"x\"# nor this\n", []string{"a = 1", `b = "x"`}},
		{"a # inside a string", "a = \"x # y\"\nb = 'x # y'\n", []string{`a = "x # y"`, `b = "x # y"`}},
		{"CRLF line ends", "[t]\r\na = \"b\"\r\nc = 1\r\n", []string{"[t]", `t/a = "b"`, "t/c = 1"}},
		{"white space around everything", "  [ t . u ]  \n\t a\t=\t\"b\"  \n", []string{"[t/u]", `t/u/a = "b"`}},

		{"a table prefixes its keys", "[package]\nname = \"a\"\n[dependencies]\nname = \"b\"\n",
			[]string{"[package]", `package/name = "a"`, "[dependencies]", `dependencies/name = "b"`}},
		{"a dotted table", "[target.x86.dependencies]\nlibc = \"0.2\"\n",
			[]string{"[target/x86/dependencies]", `target/x86/dependencies/libc = "0.2"`}},
		{"array tables", "[[package]]\nname = \"a\"\n[[package]]\nname = \"b\"\n",
			[]string{"[[package]]", `package/name = "a"`, "[[package]]", `package/name = "b"`}},
		{"a table after an array table", "[[bin]]\nname = \"a\"\n[lib]\nname = \"b\"\n",
			[]string{"[[bin]]", `bin/name = "a"`, "[lib]", `lib/name = "b"`}},
		{"a comment after a header", "[a] # [b]\nk = 1\n", []string{"[a]", "a/k = 1"}},

		{"dotted keys", "a.b.c = 1\n[t]\nd.e = \"f\"\n", []string{"a/b/c = 1", "[t]", `t/d/e = "f"`}},
		{"spaces around the dots", "a . b = 1\n", []string{"a/b = 1"}},
		{"bare keys of digits, dashes and underscores", "1234 = 1\na-b_C = 2\n-x = 3\n", []string{"1234 = 1", "a-b_C = 2", "-x = 3"}},
		{"quoted keys keep their dots", "\"a.b\".'c.d' = 1\n[\"x.y\".z]\nk = 2\n", []string{"a.b/c.d = 1", "[x.y/z]", "x.y/z/k = 2"}},
		{"an escape in a quoted key", `"a\tb" = 1` + "\n", []string{"a\tb = 1"}},
		{"an empty quoted key", `"" = 1` + "\n", []string{" = 1"}},
		{"a ] in a quoted table name", "[\"a]b\"]\nk = 1\n", []string{"[a]b]", "a]b/k = 1"}},

		{"other scalars are passed as written", "a = true\nb = -1_000\nc = 3.14e-2\nd = 1979-05-27T07:32:00Z\ne = +inf\nf = 0xDEAD_beef\n",
			[]string{"a = true", "b = -1_000", "c = 3.14e-2", "d = 1979-05-27T07:32:00Z", "e = +inf", "f = 0xDEAD_beef"}},

		{"an empty basic string", `a = ""` + "\n", []string{`a = ""`}},
		{"an empty literal string", `a = ''` + "\n", []string{`a = ""`}},
		{"the escapes of a basic string", `a = "\b\t\n\f\r\e\"\\"` + "\n", []string{"a = \"\\b\\t\\n\\f\\r\\x1b\\\"\\\\\""}},
		{"unicode escapes", `a = "\u00e9\U0001F600\u0000"` + "\n", []string{"a = \"é😀\\x00\""}},
		{"the largest scalar value", `a = "\U0010FFFF"` + "\n", []string{`a = "\U0010ffff"`}},
		{"a literal string has no escapes", `a = 'C:\new\"x'` + "\n", []string{`a = "C:\\new\\\"x"`}},
		{"a quote of the other kind", "a = \"it's\"\nb = 'say \"hi\"'\n", []string{`a = "it's"`, `b = "say \"hi\""`}},
		{"UTF-8 is passed through", "a = \"naïve ☃\"\n", []string{`a = "naïve ☃"`}},

		{"a multi-line basic string", "a = \"\"\"x\ny\"\"\"\n", []string{`a = "x\ny"`}},
		{"its first newline is dropped", "a = \"\"\"\nx\n\"\"\"\n", []string{`a = "x\n"`}},
		{"only the first", "a = \"\"\"\n\nx\"\"\"\n", []string{`a = "\nx"`}},
		{"its first CRLF is dropped", "a = \"\"\"\r\nx\"\"\"\r\n", []string{`a = "x"`}},
		{"one and two quotes inside", `a = """x"y""z"""` + "\n", []string{`a = "x\"y\"\"z"`}},
		{"up to two quotes before the closing ones", "a = \"\"\"x\"\"\"\"\nb = \"\"\"x\"\"\"\"\"\n", []string{`a = "x\""`, `b = "x\"\""`}},
		{"an escaped quote does not close it", `a = """x\"""y"""` + "\n", []string{`a = "x\"\"\"y"`}},
		{"a line-ending backslash", "a = \"\"\"x \\\n   \n\t y\"\"\"\n", []string{`a = "x y"`}},
		{"a line-ending backslash before spaces", "a = \"\"\"x\\  \t\r\n  y\"\"\"\n", []string{`a = "xy"`}},
		{"an empty multi-line basic string", `a = """"""` + "\n", []string{`a = ""`}},

		{"a multi-line literal string", "a = '''x\ny\\n'''\n", []string{`a = "x\ny\\n"`}},
		{"its first newline is dropped", "a = '''\nx\n'''\n", []string{`a = "x\n"`}},
		{"its first CRLF is dropped", "a = '''\r\nx'''\n", []string{`a = "x"`}},
		{"one and two quotes inside", "a = '''x'y''z'''\n", []string{`a = "x'y''z"`}},
		{"up to two quotes before the closing ones", "a = '''x''''\nb = '''x'''''\n", []string{`a = "x'"`, `b = "x''"`}},
		{"an empty multi-line literal string", "a = ''''''\n", []string{`a = ""`}},

		// What the reader is for: a key is one only where TOML has one.
		{"keys and tables inside a multi-line string are its content",
			"description = \"\"\"\n[package]\nlicense = \"MIT\"\n\"\"\"\nlicense = \"Apache-2.0\"\n",
			[]string{`description = "[package]\nlicense = \"MIT\"\n"`, `license = "Apache-2.0"`}},
		{"and inside a multi-line literal string",
			"description = '''\n[[bin]]\nname = 'x'\n'''\nname = \"y\"\n",
			[]string{`description = "[[bin]]\nname = 'x'\n"`, `name = "y"`}},

		{"an array", "a = [1, \"two\", 'three']\n", []string{"a/[] = 1", `a/[] = "two"`, `a/[] = "three"`}},
		{"an empty array is no key", "a = []\nb = [ ]\nc = 1\n", []string{"c = 1"}},
		{"a trailing comma", "a = [1, 2,]\n", []string{"a/[] = 1", "a/[] = 2"}},
		{"an array over lines, with comments", "a = [ # one\n  \"x\", # two\n\n  \"y\"\n  # three\n]\nb = 1\n",
			[]string{`a/[] = "x"`, `a/[] = "y"`, "b = 1"}},
		{"a ] and a # in a string do not end the array", "a = [\"x]\", \"#\", ']']\nb = 1\n",
			[]string{`a/[] = "x]"`, `a/[] = "#"`, `a/[] = "]"`, "b = 1"}},
		{"nested arrays", "a = [[1, 2], [\"x\"]]\n", []string{"a/[]/[] = 1", "a/[]/[] = 2", `a/[]/[] = "x"`}},
		{"a scalar directly before the closing bracket", "a = [1,2]\n", []string{"a/[] = 1", "a/[] = 2"}},

		{"an inline table", "serde = { version = \"1\", features = [\"derive\"], optional = true }\n",
			[]string{`serde/version = "1"`, `serde/features/[] = "derive"`, "serde/optional = true"}},
		{"an empty inline table is no key", "a = {}\nb = { }\nc = 1\n", []string{"c = 1"}},
		{"without spaces", "a = {b=1,c='x'}\n", []string{"a/b = 1", `a/c = "x"`}},
		{"dotted and quoted keys in an inline table", "a = { b.c = 1, \"d.e\" = 2 }\n", []string{"a/b/c = 1", "a/d.e = 2"}},
		{"nested inline tables", "a = { b = { c = \"x\" } }\n", []string{`a/b/c = "x"`}},
		{"an array of inline tables", "a = [{ n = \"x\" }, { n = \"y\" }]\n", []string{`a/[]/n = "x"`, `a/[]/n = "y"`}},
		{"a } and a , in a string do not end the table", "a = { b = \"},\", c = 1 }\n", []string{`a/b = "},"`, "a/c = 1"}},
		{"an inline table below a table", "[dependencies]\nserde = { version = \"1\" }\n",
			[]string{"[dependencies]", `dependencies/serde/version = "1"`}},

		{"a key given twice is the caller's to refuse", "a = 1\na = 2\n[t]\n[t]\n", []string{"a = 1", "a = 2", "[t]", "[t]"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := walk(tc.doc)
			if err != nil {
				t.Fatalf("Walk(%q): %v", tc.doc, err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("Walk(%q)\n got %q\nwant %q", tc.doc, got, tc.want)
			}
		})
	}
}

func TestWalkRefuses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		doc  string
		// line is where the error is said to be.
		line int
	}{
		{"a key without a value", "a\n", 1},
		{"a key without =", "a \"b\"\n", 1},
		{"= without a value", "ok = 1\na =\n", 2},
		{"= and only a comment", "a = # b\n", 1},
		{"no key", "= 1\n", 1},
		{"a key of a character no bare key has", "a/b = 1\n", 1},
		{"a key that is not ASCII", "é = 1\n", 1},
		{"an empty part of a dotted key", "a..b = 1\n", 1},
		{"a dot at the end of a key", "a. = 1\n", 1},
		{"a dot at the start of a key", ".a = 1\n", 1},
		{"two values", "a = 1 2\n", 1},
		{"two pairs on a line", "a = 1 b = 2\n", 1},
		{"text after a string", "a = \"b\" c\n", 1},

		{"an empty table header", "[]\n", 1},
		{"a header that is not closed", "\n\n[a\nb = 1\n", 3},
		{"an array table closed by one bracket", "[[a]\n", 1},
		{"a table closed by two", "[a]]\n", 1},
		{"a key after a header", "[a] b = 1\n", 1},
		{"a header with an empty part", "[a.]\n", 1},
		{"a header over two lines", "[a.\nb]\n", 1},

		{"a basic string that is not closed", "a = \"b\n", 1},
		{"a basic string at the end of the document", "a = \"b", 1},
		{"a literal string that is not closed", "a = 'b\nc = 'd'\n", 1},
		{"a literal string at the end of the document", "a = 'b", 1},
		{"a multi-line basic string that is not closed", "a = \"\"\"b\n\"\"\n", 3},
		{"a multi-line literal string that is not closed", "a = '''b\n''\n", 1},
		{"a backslash at the end of the document", `a = "b\`, 1},
		{"an escape TOML does not have", `a = "\q"` + "\n", 1},
		{"an escaped single quote", `a = "\'"` + "\n", 1},
		{"a short \\u", `a = "\u12"`, 1},
		{"a \\u that is not hex", `a = "\u12G4"` + "\n", 1},
		{"a \\u with a sign", `a = "\u+123"` + "\n", 1},
		{"a \\u of a surrogate", `a = "\uD800"` + "\n", 1},
		{"a short \\U", `a = "\U0001F60"`, 1},
		{"a \\U past Unicode", `a = "\U00110000"` + "\n", 1},
		{"a \\U past 21 bits", `a = "\UFFFFFFFF"` + "\n", 1},
		{"a line-ending backslash in a single-line string", "a = \"b\\\nc\"\n", 1},
		{"a backslash and a space within a line", "a = \"\"\"b\\ c\"\"\"\n", 1},

		{"an array that is not closed", "a = [1, 2\n", 2},
		{"an array without commas", "a = [1 2]\n", 1},
		{"an array of only a comma", "a = [,]\n", 1},
		{"an array closed as a table", "a = [1}\n", 1},
		{"an inline table that is not closed", "a = { b = 1\n", 1},
		{"an inline table over two lines", "a = { b = 1,\nc = 2 }\n", 1},
		{"an inline table without commas", "a = { b = 1 c = 2 }\n", 1},
		{"an inline table with a value alone", "a = { 1 }\n", 1},
		{"an inline table closed as an array", "a = { b = 1 ]\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := walk(tc.doc)
			if err == nil {
				t.Fatalf("Walk(%q) told %q, want an error", tc.doc, got)
			}
			if !errors.Is(err, ErrSyntax) {
				t.Errorf("Walk(%q) error %v does not wrap ErrSyntax", tc.doc, err)
			}
			if want := fmt.Sprintf("line %d:", tc.line); !strings.Contains(err.Error(), want) {
				t.Errorf("Walk(%q) error %q, want it at %s", tc.doc, err, want)
			}
		})
	}
}

// nested is "k = " and a scalar inside n arrays.
func nested(n int) string {
	return "k = " + strings.Repeat("[", n) + "1" + strings.Repeat("]", n) + "\n"
}

// nestedTables is "k = " and a scalar inside n inline tables.
func nestedTables(n int) string {
	return "k = " + strings.Repeat("{a = ", n) + "1" + strings.Repeat("}", n) + "\n"
}

// dotted is a key of n parts.
func dotted(n int) string {
	return strings.TrimSuffix(strings.Repeat("a.", n), ".")
}

func TestWalkMaxDepth(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		doc  func(n int) string
	}{
		{"arrays", nested},
		{"inline tables", nestedTables},
		{"a dotted key", func(n int) string { return dotted(n) + " = 1\n" }},
		{"a table header", func(n int) string { return "[" + dotted(n) + "]\n" }},
		{"a key of an inline table", func(n int) string { return "k = { " + dotted(n) + " = 1 }\n" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, err := walk(tc.doc(MaxDepth)); err != nil || len(got) != 1 {
				t.Errorf("at MaxDepth: told %q, error %v; want one call and no error", got, err)
			}
			if _, err := walk(tc.doc(MaxDepth + 1)); !errors.Is(err, ErrSyntax) {
				t.Errorf("one past MaxDepth: error %v, want ErrSyntax", err)
			}
			// What a hostile document would send must fail, not exhaust
			// the stack.
			if _, err := walk(tc.doc(1 << 16)); !errors.Is(err, ErrSyntax) {
				t.Errorf("far past MaxDepth: error %v, want ErrSyntax", err)
			}
		})
	}
}

// TestWalkPathsAreNotShared holds Walk to giving every call a path the
// visitor may keep: a later key must not write into an earlier one's.
func TestWalkPathsAreNotShared(t *testing.T) {
	t.Parallel()
	var paths [][]string
	err := Walk("[t.u]\na = 1\nb.c = 2\nd = [3, { e = 4 }]\n[[v]]\nf = 5\n", Visitor{
		Key:   func(path []string, _ string, _ bool) error { paths = append(paths, path); return nil },
		Table: func(path []string, _ bool) error { paths = append(paths, path); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range paths {
		got = append(got, strings.Join(p, "/"))
	}
	want := []string{"t/u", "t/u/a", "t/u/b/c", "t/u/d/[]", "t/u/d/[]/e", "v", "v/f"}
	if !slices.Equal(got, want) {
		t.Errorf("paths kept until the end of the walk\n got %q\nwant %q", got, want)
	}
}

func TestWalkVisitorError(t *testing.T) {
	t.Parallel()
	errStop := errors.New("stop")
	const doc = "a = 1\n\n[t]\nb = \"x\"\nc = [1, 2]\n\n[[u]]\nd = 3\n"
	for _, tc := range []struct {
		name string
		// stop is the call that fails: a key's path, or a header as walk
		// writes it.
		stop  string
		line  int
		calls []string
	}{
		{"the first key", "a", 1, []string{"a"}},
		{"a key of a table", "t/b", 4, []string{"a", "[t]", "t/b"}},
		{"an element of an array", "t/c/[]", 5, []string{"a", "[t]", "t/b", "t/c/[]"}},
		{"a table", "[t]", 3, []string{"a", "[t]"}},
		{"an array table", "[[u]]", 7, []string{"a", "[t]", "t/b", "t/c/[]", "t/c/[]", "[[u]]"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var calls []string
			told := func(call string) error {
				calls = append(calls, call)
				if call == tc.stop {
					return errStop
				}
				return nil
			}
			err := Walk(doc, Visitor{
				Key: func(path []string, _ string, _ bool) error { return told(strings.Join(path, "/")) },
				Table: func(path []string, array bool) error {
					if array {
						return told("[[" + strings.Join(path, "/") + "]]")
					}
					return told("[" + strings.Join(path, "/") + "]")
				},
			})
			if !errors.Is(err, errStop) {
				t.Fatalf("Walk error %v, want the visitor's", err)
			}
			if want := fmt.Sprintf("line %d:", tc.line); !strings.Contains(err.Error(), want) {
				t.Errorf("Walk error %q, want it at %s", err, want)
			}
			if !slices.Equal(calls, tc.calls) {
				t.Errorf("calls %q, want the walk to end after %q", calls, tc.calls)
			}
		})
	}
}

func TestWalkWithoutTableVisitor(t *testing.T) {
	t.Parallel()
	var got []string
	err := Walk("[a]\nb = 1\n[[c]]\nd = 2\n", Visitor{Key: func(path []string, v string, _ bool) error {
		got = append(got, strings.Join(path, "/")+"="+v)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a/b=1", "c/d=2"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// FuzzWalk checks what Walk promises of any input: it ends, an error wraps
// ErrSyntax, no path is empty or longer than the bounds allow, and a
// document it follows is followed the same way again.
func FuzzWalk(f *testing.F) {
	for _, s := range []string{
		"",
		"[package]\nname = \"serde\"\nversion = \"1.0.210\"\nlicense = \"MIT OR Apache-2.0\"\n",
		"[[package]]\nname = \"a\"\ndependencies = [\n \"b\",\n \"c 1.0\",\n]\n",
		"serde = { version = \"1\", features = [\"derive\"] }\n",
		"a.\"b.c\".'d' = \"\"\"\nx\\\n  y\"\"\"\"\n",
		"a = '''\n[b]\n'''''\n",
		"a = \"\\u00e9\\U0001F600\\e\"\r\n",
		"a = [[1, 2], [{ b = 1 }]] # c\n",
		nested(MaxDepth + 1),
		nestedTables(MaxDepth + 1),
		"a = \"b",
		"[a",
		"a = \"\\",
		"a = '''",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, doc string) {
		check := func(path []string) {
			// A header or key has at most MaxDepth parts; each level of
			// nesting adds a "[]" or the parts of a key.
			if len(path) == 0 || len(path) > MaxDepth*(MaxDepth+2) {
				t.Fatalf("Walk(%q) told a path of %d parts", doc, len(path))
			}
		}
		var first []string
		err := Walk(doc, Visitor{
			Key: func(path []string, v string, isString bool) error {
				check(path)
				if !isString && v == "" {
					t.Fatalf("Walk(%q) told an empty scalar at %q", doc, path)
				}
				first = append(first, fmt.Sprintf("%q=%q/%t", path, v, isString))
				return nil
			},
			Table: func(path []string, array bool) error {
				check(path)
				first = append(first, fmt.Sprintf("%q/%t", path, array))
				return nil
			},
		})
		if err != nil {
			if !errors.Is(err, ErrSyntax) {
				t.Fatalf("Walk(%q) error %v does not wrap ErrSyntax", doc, err)
			}
			return
		}
		var again []string
		err = Walk(doc, Visitor{
			Key: func(path []string, v string, isString bool) error {
				again = append(again, fmt.Sprintf("%q=%q/%t", path, v, isString))
				return nil
			},
			Table: func(path []string, array bool) error {
				again = append(again, fmt.Sprintf("%q/%t", path, array))
				return nil
			},
		})
		if err != nil || !slices.Equal(first, again) {
			t.Fatalf("Walk(%q) is not deterministic: %v", doc, err)
		}
	})
}
