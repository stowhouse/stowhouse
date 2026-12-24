package blob

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzParseDigest checks that ParseDigest never panics, that every error
// wraps ErrInvalidDigest, and that an accepted string is canonical: it
// round-trips exactly through String and ParseHex agrees with it.
func FuzzParseDigest(f *testing.F) {
	f.Add("sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
	f.Add("sha256:" + strings.Repeat("0", 64))
	f.Add("sha256:2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824")
	f.Add("sha512:abc")
	f.Add("sha256:")
	f.Add(":")
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseDigest(s)
		if err != nil {
			if !errors.Is(err, ErrInvalidDigest) {
				t.Fatalf("error %v does not wrap ErrInvalidDigest", err)
			}
			return
		}
		if d.IsZero() {
			t.Fatal("accepted the zero digest")
		}
		if d.String() != s {
			t.Fatalf("String() = %q, input %q", d.String(), s)
		}
		h, err := ParseHex(strings.TrimPrefix(s, Algorithm+":"))
		if err != nil || h != d {
			t.Fatalf("ParseHex disagrees: %v, %v", h, err)
		}
	})
}

// FuzzS3Responses checks the parsers of S3 response bodies, which come from
// a remote service and may be anything: they never panic, an S3Error always
// has a code, no line break or NUL survives into a field that gets logged,
// and truncation never splits a UTF-8 sequence of a valid input.
func FuzzS3Responses(f *testing.F) {
	f.Add(403, []byte(`<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message><RequestId>R</RequestId></Error>`))
	f.Add(200, []byte(`<InitiateMultipartUploadResult><UploadId>abc.def</UploadId></InitiateMultipartUploadResult>`))
	f.Add(200, []byte(`<CompleteMultipartUploadResult><Key>k</Key></CompleteMultipartUploadResult>`))
	f.Add(200, []byte("<?xml version=\"1.0\"?>\n<Error><Code>Slow\nDown</Code></Error>"))
	f.Add(502, []byte("<html>bad gateway</html>"))
	f.Add(999, []byte{})
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		e := parseS3Error("Op", "key", status, body)
		if e.Code == "" {
			t.Fatal("S3Error without a code")
		}
		for _, s := range []string{e.Code, e.Message, e.RequestID, e.Error()} {
			if strings.ContainsAny(s, "\r\n\x00") {
				t.Fatalf("control character survived: %q", s)
			}
		}
		if utf8.ValidString(string(body)) {
			for _, s := range []string{e.Code, e.Message, e.RequestID} {
				if !utf8.ValidString(s) {
					t.Fatalf("truncation broke UTF-8: %q", s)
				}
			}
		}
		if id, err := parseInitiateMultipart(body); err == nil {
			if id == "" || !isPrintableASCII(id) {
				t.Fatalf("accepted upload ID %q", id)
			}
		}
		err := parseCompleteMultipart("key", http.StatusOK, body)
		var s3err *S3Error
		if errors.As(err, &s3err) && s3err.Code == "" {
			t.Fatal("complete error without a code")
		}
	})
}

// FuzzS3ListXML checks the ListObjectsV2 response parser, whose input comes
// from a remote service: it never panics, and every entry it returns has a
// key of exactly the blob layout under the prefix, naming its digest, and a
// non-negative size.
func FuzzS3ListXML(f *testing.F) {
	h := Sum([]byte("x")).Hex()
	f.Add("p/", []byte(`<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>t</NextContinuationToken>`+
		`<Contents><Key>p/sha256/`+h[:2]+`/`+h+`</Key><Size>1</Size><LastModified>2026-11-20T08:30:00.000Z</LastModified></Contents></ListBucketResult>`))
	f.Add("", []byte(`<ListBucketResult><Contents><Key>sha256/`+h[:2]+`/`+strings.ToUpper(h)+`</Key><Size>-1</Size></Contents></ListBucketResult>`))
	f.Add("p/", []byte(`<ListBucketResult><Contents><Key>p/sha256/zz/`+h+`</Key></Contents><Contents><Key>p/sha256/`+h+`</Key></Contents></ListBucketResult>`))
	f.Add("", []byte(`<ListBucketResult><Contents><Key>sha256/00/`+strings.Repeat("0", 64)+`</Key></Contents></ListBucketResult>`))
	f.Add("", []byte(`<Error><Code>AccessDenied</Code></Error>`))
	f.Add("", []byte{})
	// A valid entry without LastModified, and one with an unparseable one:
	// both list with a zero ModTime, which GC treats as young.
	f.Add("p/", []byte(`<ListBucketResult><Contents><Key>p/sha256/`+h[:2]+`/`+h+`</Key><Size>1</Size></Contents></ListBucketResult>`))
	f.Add("p/", []byte(`<ListBucketResult><Contents><Key>p/sha256/`+h[:2]+`/`+h+`</Key><Size>1</Size><LastModified>yesterday</LastModified></Contents></ListBucketResult>`))
	f.Fuzz(func(t *testing.T, prefix string, body []byte) {
		page, err := parseListObjects(prefix, body)
		if err != nil {
			return
		}
		for _, e := range page.entries {
			d := e.info.Digest
			if d.IsZero() {
				t.Fatalf("entry %q has the zero digest", e.key)
			}
			h := d.Hex()
			if want := prefix + Algorithm + "/" + h[:2] + "/" + h; e.key != want {
				t.Fatalf("entry key %q, digest %s: want key %q", e.key, d, want)
			}
			if e.info.Size < 0 {
				t.Fatalf("entry %q has size %d", e.key, e.info.Size)
			}
		}
	})
}

// FuzzCloudResponses checks the parsers of what Azure and Cloud Storage
// answer: they never panic, a list entry names exactly its key, and no line
// break or NUL gets into an error.
func FuzzCloudResponses(f *testing.F) {
	h := Sum([]byte("x")).Hex()
	f.Add("p/", []byte("\xef\xbb\xbf<EnumerationResults><Blobs><Blob><Name>p/sha256/"+h[:2]+"/"+h+"</Name><Properties><Content-Length>1</Content-Length>"+
		"<Last-Modified>Fri, 20 Nov 2026 08:30:00 GMT</Last-Modified></Properties></Blob></Blobs><NextMarker>m</NextMarker></EnumerationResults>"))
	f.Add("", []byte("<EnumerationResults><Blobs><Blob><Name>sha256/zz/"+h+"</Name><Properties><Content-Length>-1</Content-Length></Properties></Blob></Blobs></EnumerationResults>"))
	f.Add("", []byte("<Error><Code>Bad\nCode</Code><Message>two\nlines</Message></Error>"))
	f.Add("p/", []byte(`{"kind":"storage#objects","nextPageToken":"t","items":[{"name":"p/sha256/`+h[:2]+`/`+h+`","size":"1","updated":"2026-11-20T08:30:00.000Z"}]}`))
	f.Add("", []byte(`{"kind":"storage#objects","items":[{"name":"sha256/`+h[:2]+`/`+h+`","size":"-1"}]}`))
	f.Add("", []byte(`{"error":{"message":"a\r\nb","errors":[{"reason":"x\u0000"}]}}`))
	f.Fuzz(func(t *testing.T, prefix string, body []byte) {
		for _, parse := range []func(string, []byte) (listPage, error){parseAzureList, parseGCSList} {
			page, err := parse(prefix, body)
			if err != nil {
				continue
			}
			for _, e := range page.entries {
				if e.key != blobKey(prefix, e.info.Digest) || e.info.Digest.IsZero() || e.info.Size < 0 {
					t.Fatalf("entry %+v", e)
				}
			}
		}
		for _, api := range []cloudAPI{&azureAPI{}, &gcsAPI{}} {
			s := &cloudStore{name: "fuzz", api: api}
			e := s.errorFrom(cloudRequest{op: "Op", key: "key"}, &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{"Content-Type": {"text/plain"}}}, body, 0)
			if e.Code == "" || strings.ContainsAny(e.Error(), "\r\n\x00") {
				t.Fatalf("error %q", e.Error())
			}
		}
	})
}
