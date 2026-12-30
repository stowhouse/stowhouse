package apk

import (
	"archive/tar"
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/gzip"

	"github.com/stowhouse/stowhouse/internal/apksign"
)

// The bounds on an index an upstream sends. The largest of Alpine's,
// community of edge, has 2.5 MB compressed, 10 MB of text and 28,000
// packages.
const (
	maxIndexBytes   = 32 << 20 // compressed
	maxIndexText    = 64 << 20
	maxRecords      = 200_000
	maxRecordBytes  = 1 << 20
	maxRecordLines  = 256
	maxDescription  = 160 // apk 3 ignores a longer one
	maxIndexEntries = 16
	maxExamples     = 5
	// maxStandIns bounds the packages that one says it provides, and
	// maxAllStandIns those of all in an index. Alpine's have a handful: most
	// of what is provided there is a library or a command.
	maxStandIns    = 256
	maxAllStandIns = 500_000

	// maxDeflateRatio is the most a byte of a deflate stream stands for: two
	// bits for each 258 bytes.
	maxDeflateRatio = 258 * 4

	// maxSignatureText and maxSignatures bound the first gzip member of an
	// index or package, which has the signatures.
	maxSignatureText = 1 << 20
	maxSignatures    = 16
	maxSignatureLen  = apksign.MaxBits / 8
)

const (
	signPrefix      = ".SIGN."
	apkIndexName    = "APKINDEX"
	descriptionName = "DESCRIPTION"
)

const checksumSize = 20

// checksum is the SHA-1 of a package's control segment, by which an index
// and a client identify the package ("Q1" and base64 in an index).
type checksum [checksumSize]byte

func (c checksum) hex() string { return hex.EncodeToString(c[:]) }

// String is c as an index states it.
func (c checksum) String() string { return "Q1" + base64.StdEncoding.EncodeToString(c[:]) }

func parseChecksum(s string) (c checksum, ok bool) {
	b64, ok := strings.CutPrefix(s, "Q1")
	if !ok {
		return c, false
	}
	// apk 3 can write the SHA-256 too ("Q2"), which apk 2 does not read.
	b, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || len(b) != checksumSize {
		return c, false
	}
	return checksum(b), true
}

// record is a package as an index lists it.
type record struct {
	// raw is its lines, each with its line feed.
	raw           string
	name, version string
	sum           checksum
	size          int64
	built         time.Time // zero if it does not say
	licence       string
	// noarch says the upstream keeps the file in the noarch directory.
	noarch bool
	// standIns are the names of other packages it says it provides.
	standIns []string
}

// index is what an APKINDEX lists.
type index struct {
	description string
	records     []record
	// byName has the positions in records of each package's.
	byName map[string][]int32
	// dropped counts the records left out because they cannot be used, and
	// examples has why, for the first of them.
	dropped  int
	examples []string
}

// find returns the record of a version of a package, or nil.
func (x *index) find(name, version string) *record {
	for _, i := range x.byName[name] {
		if x.records[i].version == version {
			return &x.records[i]
		}
	}
	return nil
}

// signedParts splits an index into its signatures and the bytes they are
// over: everything after the first gzip member.
func signedParts(doc []byte) (sigs []apksign.Signature, content []byte, err error) {
	src := bytes.NewReader(doc)
	zr, err := gzip.NewReader(src)
	if err != nil {
		if bytes.HasPrefix(doc, []byte("ADB")) {
			return nil, nil, fmt.Errorf("%w: it is an index of apk v3 (ADB), which is not supported", errMalformed)
		}
		return nil, nil, fmt.Errorf("%w: %w", errMalformed, err)
	}
	zr.Multistream(false)
	sigs, err = readSignatures(zr)
	switch {
	case err != nil:
		return nil, nil, err
	case len(sigs) == 0:
		return nil, nil, fmt.Errorf("%w: it is not signed", errMalformed)
	}
	return sigs, doc[len(doc)-src.Len():], nil
}

// withoutSignature returns what follows the signatures of doc, or all of it
// when it has none.
func withoutSignature(doc []byte) ([]byte, error) {
	src := bytes.NewReader(doc)
	zr, err := gzip.NewReader(src)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errMalformed, err)
	}
	zr.Multistream(false)
	switch sigs, err := readSignatures(zr); {
	case err != nil:
		return nil, err
	case len(sigs) == 0:
		return doc, nil
	}
	return doc[len(doc)-src.Len():], nil
}

// readSignatures reads the first gzip member of an index: a tar file of
// nothing but signatures. Those of an unknown kind are left out.
func readSignatures(r io.Reader) ([]apksign.Signature, error) {
	bad := func(why string) ([]apksign.Signature, error) {
		return nil, fmt.Errorf("%w: its signatures: %s", errMalformed, why)
	}
	var sigs []apksign.Signature
	lr := &io.LimitedReader{R: r, N: maxSignatureText}
	tr := tar.NewReader(lr)
	for n := 0; ; n++ {
		h, err := tr.Next()
		switch {
		case errors.Is(err, io.EOF):
			// The member's own end, too.
			if _, err := io.Copy(io.Discard, lr); err != nil {
				return bad(err.Error())
			}
			if lr.N <= 0 {
				return bad("too large")
			}
			return sigs, nil
		case err != nil:
			return bad(err.Error())
		case n == 0 && !strings.HasPrefix(h.Name, signPrefix):
			return nil, nil
		case n == maxSignatures:
			return bad(fmt.Sprintf("more than %d", maxSignatures))
		case !strings.HasPrefix(h.Name, signPrefix):
			return bad(fmt.Sprintf("a file %.100q beside them", h.Name))
		}
		kind, _, _ := strings.Cut(h.Name[len(signPrefix):], ".")
		hash, ok := map[string]crypto.Hash{"RSA": crypto.SHA1, "RSA256": crypto.SHA256, "RSA512": crypto.SHA512}[kind]
		if !ok || h.Size > maxSignatureLen {
			continue
		}
		sig, err := io.ReadAll(io.LimitReader(tr, maxSignatureLen))
		if err != nil {
			return bad(err.Error())
		}
		sigs = append(sigs, apksign.Signature{Hash: hash, Sig: sig})
	}
}

// openIndex returns the packages of doc, the APKINDEX.tar.gz of arch, once
// one of keys is found to have signed it.
func openIndex(doc []byte, keys *apksign.Keyring, arch string) (*index, error) {
	sigs, content, err := signedParts(doc)
	if err != nil {
		return nil, err
	}
	if err := keys.Verify(content, sigs); err != nil {
		return nil, fmt.Errorf("%w: %w", errMalformed, err)
	}
	return readContent(content, arch)
}

// readContent reads an index without its signatures: one gzip member, a tar
// file with an APKINDEX and maybe a DESCRIPTION. apk 3 takes no more than
// the one.
func readContent(content []byte, arch string) (*index, error) {
	bad := func(format string, args ...any) (*index, error) {
		return nil, fmt.Errorf("%w: "+format, append([]any{errMalformed}, args...)...)
	}
	src := bytes.NewReader(content)
	zr, err := gzip.NewReader(src)
	if err != nil {
		return bad("%w", err)
	}
	zr.Multistream(false)
	lr := &io.LimitedReader{R: zr, N: maxIndexText}
	tr := tar.NewReader(lr)
	x := &index{}
	text, found := "", false
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		switch {
		case lr.N <= 0:
			return bad("larger than %d bytes", maxIndexText)
		case err != nil:
			return bad("%w", err)
		case n == maxIndexEntries:
			return bad("more than %d files in it", maxIndexEntries)
		}
		switch h.Name {
		case descriptionName:
			if h.Size > maxDescription {
				continue
			}
			b, err := io.ReadAll(tr)
			if err != nil {
				return bad("%w", err)
			}
			x.description = strings.ToValidUTF8(strings.TrimSpace(string(b)), "")
		case apkIndexName:
			if found {
				return bad("two files %s in it", apkIndexName)
			}
			found = true
			if h.Size > maxIndexText {
				return bad("larger than %d bytes", maxIndexText)
			}
			var b strings.Builder
			// No larger than what is there can decompress to, whatever the
			// header says.
			b.Grow(int(min(h.Size, int64(len(content))*maxDeflateRatio)))
			if _, err := io.Copy(&b, tr); err != nil && lr.N > 0 { //nolint:gosec // lr bounds it.
				return bad("%w", err)
			}
			text = b.String()
		}
	}
	if _, err := io.Copy(io.Discard, lr); err != nil {
		return bad("%w", err)
	}
	switch {
	case lr.N <= 0:
		return bad("larger than %d bytes", maxIndexText)
	case !found:
		return bad("no file %s in it", apkIndexName)
	case src.Len() > 0:
		return bad("something follows it")
	}
	if err := x.parse(text, arch); err != nil {
		return nil, err
	}
	return x, nil
}

// parse reads the records of text. A line that apk would fail the whole
// index for fails it here too.
func (x *index) parse(text, arch string) error {
	x.byName = map[string][]int32{}
	x.records = make([]record, 0, min(strings.Count(text, "\n\n")+1, maxRecords))
	listed := map[[2]string]bool{}
	standIns := 0
	for n := 0; text != ""; {
		// A blank line ends a record.
		if text[0] == '\n' {
			text = text[1:]
			continue
		}
		end, next := len(text), ""
		if i := strings.Index(text, "\n\n"); i >= 0 {
			end, next = i+1, text[i+2:]
		}
		raw := text[:end]
		text = next
		if n++; n > maxRecords {
			return fmt.Errorf("%w: more than %d packages", errMalformed, maxRecords)
		}
		if len(raw) > maxRecordBytes {
			return fmt.Errorf("%w: a package's record is larger than %d bytes", errMalformed, maxRecordBytes)
		}
		rec, why, err := parseRecord(raw, arch)
		if err != nil {
			return err
		}
		id := [2]string{rec.name, rec.version}
		if why == "" && listed[id] {
			why = "it is listed twice"
		}
		if why != "" {
			x.dropped++
			if len(x.examples) < maxExamples {
				x.examples = append(x.examples, fmt.Sprintf("%.100s-%.50s: %s", rec.name, rec.version, why))
			}
			continue
		}
		if standIns += len(rec.standIns); standIns > maxAllStandIns {
			return fmt.Errorf("%w: its packages provide more than %d others", errMalformed, maxAllStandIns)
		}
		listed[id] = true
		x.add(rec)
	}
	return nil
}

func (x *index) add(rec record) {
	x.byName[rec.name] = append(x.byName[rec.name], int32(len(x.records))) //nolint:gosec // At most maxRecords.
	x.records = append(x.records, rec)
}

// parseRecord parses the lines of one record of the index of arch. why says
// why the package cannot be served, while others of the index can.
func parseRecord(raw, arch string) (rec record, why string, err error) {
	if !strings.HasSuffix(raw, "\n") {
		raw += "\n"
	}
	rec.raw = raw
	refuse := func(msg string) {
		if why == "" {
			why = msg
		}
	}
	var seen [256]bool
	at, lines := 0, 0
	for at < len(raw) {
		n := strings.IndexByte(raw[at:], '\n')
		line := raw[at : at+n]
		start := at
		at += n + 1
		if lines++; lines > maxRecordLines {
			return rec, "", fmt.Errorf("%w: a package's record has more than %d lines", errMalformed, maxRecordLines)
		}
		if len(line) < 2 || line[1] != ':' {
			return rec, "", fmt.Errorf("%w: a line %.50q, which is no field", errMalformed, line)
		}
		field, value := line[0], line[2:]
		if seen[field] {
			// Clients use the last, or both.
			refuse(fmt.Sprintf("two lines %q", field))
		}
		seen[field] = true
		if strings.ContainsAny(value, "\x00\r") {
			refuse("a control character")
		}
		switch field {
		case 'C':
			var ok bool
			if rec.sum, ok = parseChecksum(value); !ok {
				refuse("a checksum of an unknown kind")
			}
		case 'P':
			rec.name = value
		case 'V':
			rec.version = value
		case 'A':
			switch value {
			case arch:
			case noarch:
				rec.noarch = true
				rec.raw = raw[:start] + "A:" + arch + "\n" + raw[at:]
			default:
				refuse(fmt.Sprintf("it is for %.32q, in the index of %s", value, arch))
			}
		case 'S':
			if rec.size, err = strconv.ParseInt(value, 10, 64); err != nil || rec.size <= 0 {
				refuse("a size that is no number")
			}
		case 't':
			// The builder's to say; one that is no time says nothing.
			if t, err := strconv.ParseInt(value, 10, 64); err == nil && t > 0 && t < 1<<40 {
				rec.built = time.Unix(t, 0).UTC()
			}
		case 'L':
			rec.licence = strings.TrimSpace(value)
		case 'p':
			if rec.standIns = providedNames(value); len(rec.standIns) > maxStandIns {
				refuse(fmt.Sprintf("it provides more than %d other packages", maxStandIns))
			}
		}
	}
	if !validName(rec.name) || !validVersion(rec.version) {
		refuse("a name or version no package can have")
	}
	if !seen['C'] || !seen['S'] {
		refuse("no checksum or size")
	}
	rec.standIns = slices.DeleteFunc(rec.standIns, func(n string) bool { return n == rec.name })
	return rec, why, nil
}

// providedNames returns the names in a list of what a package provides that
// may be those of other packages, and not of a library, a command or the
// like ("so:libc.so.6", "cmd:sh").
func providedNames(list string) []string {
	var out []string
	for item := range strings.FieldsSeq(list) {
		if i := strings.IndexAny(item, "<>=~@"); i >= 0 {
			item = item[:i]
		}
		if validName(item) {
			if out = append(out, item); len(out) > maxStandIns {
				break
			}
		}
	}
	return out
}

// writeIndex returns the APKINDEX.tar.gz of records, signed by signers, or
// without a signature when there are none. The same records make the same
// bytes, on every replica.
func writeIndex(description string, records []*record, signers *apksign.Signers) ([]byte, error) {
	size := 0
	for _, r := range records {
		size += len(r.raw) + 1
	}
	var content bytes.Buffer
	if err := gzipTar(&content, func(tw *tar.Writer) error {
		if err := writeFile(tw, descriptionName, int64(len(description)), func(w io.Writer) error {
			_, err := io.WriteString(w, description)
			return err
		}); err != nil {
			return err
		}
		if err := writeFile(tw, apkIndexName, int64(size), func(w io.Writer) error {
			for _, r := range records {
				if _, err := io.WriteString(w, r.raw); err != nil {
					return err
				}
				if _, err := io.WriteString(w, "\n"); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		return tw.Close()
	}); err != nil {
		return nil, fmt.Errorf("apk: writing an index: %w", err)
	}
	if signers == nil {
		return content.Bytes(), nil
	}
	sum := sha256.Sum256(content.Bytes())
	var out bytes.Buffer
	out.Grow(content.Len() + 2048)
	// The tar file goes on in the next gzip member, so this one is not
	// ended.
	if err := gzipTar(&out, func(tw *tar.Writer) error {
		for _, k := range signers.All() {
			sig, err := k.Sign(sum)
			if err != nil {
				return err
			}
			if err := writeFile(tw, signPrefix+"RSA256."+k.KeyName(), int64(len(sig)), func(w io.Writer) error {
				_, err := w.Write(sig)
				return err
			}); err != nil {
				return err
			}
		}
		return tw.Flush()
	}); err != nil {
		return nil, fmt.Errorf("apk: signing an index: %w", err)
	}
	out.Write(content.Bytes())
	return out.Bytes(), nil
}

func gzipTar(w io.Writer, fill func(tw *tar.Writer) error) error {
	zw := gzip.NewWriter(w)
	if err := fill(tar.NewWriter(zw)); err != nil {
		return err
	}
	return zw.Close()
}

func writeFile(tw *tar.Writer, name string, size int64, fill func(w io.Writer) error) error {
	h := &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: size, ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}
	if err := tw.WriteHeader(h); err != nil {
		return err
	}
	return fill(tw)
}
