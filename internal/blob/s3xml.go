package blob

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// maxS3ResponseXML bounds how much of an S3 XML response body is read. The
// documents parsed here (errors, multipart results) are well under 4 KiB; the
// cap keeps a misbehaving or hostile endpoint from making the client buffer
// an unbounded body.
const maxS3ResponseXML = 64 << 10

// maxS3ListXML bounds a ListObjectsV2 response body. A page of 1000 keys
// with long prefixes is well under 1 MiB.
const maxS3ListXML = 16 << 20

// S3Error is an error response from the S3 service, or a response the client
// did not expect.
type S3Error struct {
	// Op is the operation that failed, for example "PutObject".
	Op string
	// Key is the object key, when the operation had one.
	Key string
	// StatusCode is the HTTP status of the response.
	StatusCode int
	// Code is the S3 error code, for example "NoSuchKey" or "AccessDenied".
	// For responses without an XML body (HEAD) it is derived from the
	// status, for example "NotFound".
	Code string
	// Message is the human-readable message from the error document.
	Message string
	// RequestID is the service's request identifier, useful in a support
	// ticket.
	RequestID string
	// accessKeyID is the key the refused request was signed with.
	accessKeyID string

	// retryAfter is the response's Retry-After, zero when absent.
	retryAfter time.Duration
}

func (e *S3Error) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "s3 %s", e.Op)
	if e.Key != "" {
		fmt.Fprintf(&b, " %q", e.Key)
	}
	fmt.Fprintf(&b, ": HTTP %d %s", e.StatusCode, e.Code)
	if e.Message != "" {
		fmt.Fprintf(&b, ": %s", e.Message)
	}
	if e.RequestID != "" {
		fmt.Fprintf(&b, " (request ID %s)", e.RequestID)
	}
	return b.String()
}

// s3ErrorDoc is the body of an S3 error response.
type s3ErrorDoc struct {
	XMLName   xml.Name `xml:"Error"`
	Code      string   `xml:"Code"`
	Message   string   `xml:"Message"`
	RequestID string   `xml:"RequestId"`
}

// parseS3Error builds an S3Error from a response with status code status
// and body body (which may be empty or not XML at all, for example from a
// proxy in front of the service). It never fails: whatever cannot be parsed
// falls back to the status.
func parseS3Error(op, key string, status int, body []byte) *S3Error {
	e := &S3Error{Op: op, Key: key, StatusCode: status}
	var doc s3ErrorDoc
	if len(body) > 0 && xml.Unmarshal(body, &doc) == nil {
		e.Code = sanitizeText(doc.Code, 128)
		e.Message = sanitizeText(doc.Message, 512)
		e.RequestID = sanitizeText(doc.RequestID, 128)
	}
	if e.Code == "" {
		e.Code = strings.ReplaceAll(http.StatusText(status), " ", "")
		if e.Code == "" {
			e.Code = "UnknownError"
		}
	}
	return e
}

// sanitizeText keeps error fields from a remote service safe to log: control
// characters (including newlines, which could forge log lines) become
// spaces and the result is truncated to max bytes on a rune boundary.
func sanitizeText(s string, maxLen int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) <= maxLen {
		return s
	}
	cut := maxLen
	for cut > 0 && s[cut]&0xc0 == 0x80 {
		cut--
	}
	return s[:cut]
}

// readS3Body reads at most maxS3ResponseXML bytes of r.
func readS3Body(r io.Reader) ([]byte, error) {
	return readS3BodyLimit(r, maxS3ResponseXML)
}

// readS3BodyLimit reads at most limit bytes of r; a longer body is an
// error.
func readS3BodyLimit(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("response body larger than %d bytes", limit)
	}
	return b, nil
}

// listBucketResult is the body of a ListObjectsV2 response.
type listBucketResult struct {
	XMLName               xml.Name       `xml:"ListBucketResult"`
	IsTruncated           bool           `xml:"IsTruncated"`
	NextContinuationToken string         `xml:"NextContinuationToken"`
	Contents              []listContents `xml:"Contents"`
}

// listContents is one object in a ListObjectsV2 response.
type listContents struct {
	Key          string `xml:"Key"`
	Size         int64  `xml:"Size"`
	LastModified string `xml:"LastModified"`
}

// parseListObjects parses a ListObjectsV2 response body for a store whose
// keys start with prefix. Objects whose key is not exactly
// prefix + "sha256/<xx>/<64 lowercase hex digits>", with xx the first two
// digits, or whose size is negative, are skipped. An unparseable
// LastModified leaves ModTime zero.
func parseListObjects(prefix string, body []byte) (listPage, error) {
	var doc listBucketResult
	if err := xml.Unmarshal(body, &doc); err != nil {
		return listPage{}, fmt.Errorf("parse ListObjectsV2 response: %w", err)
	}
	page := listPage{truncated: doc.IsTruncated, token: doc.NextContinuationToken}
	for _, c := range doc.Contents {
		d, ok := parseBlobKey(prefix, c.Key)
		if !ok || c.Size < 0 {
			continue
		}
		mod, err := time.Parse(time.RFC3339, c.LastModified)
		if err != nil {
			mod = time.Time{}
		}
		page.entries = append(page.entries, listEntry{key: c.Key, info: Info{Digest: d, Size: c.Size, ModTime: mod}})
	}
	return page, nil
}

// initiateMultipartResult is the body of a successful CreateMultipartUpload.
type initiateMultipartResult struct {
	XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
	UploadID string   `xml:"UploadId"`
}

// parseInitiateMultipart returns the upload ID from a CreateMultipartUpload
// response body.
func parseInitiateMultipart(body []byte) (string, error) {
	var doc initiateMultipartResult
	if err := xml.Unmarshal(body, &doc); err != nil {
		return "", fmt.Errorf("parse CreateMultipartUpload response: %w", err)
	}
	if doc.UploadID == "" || doc.UploadID != strings.TrimSpace(doc.UploadID) || !isPrintableASCII(doc.UploadID) {
		// The id is returned even when malformed, so the caller can still
		// try to abort the upload it names.
		return doc.UploadID, errors.New("parse CreateMultipartUpload response: missing or malformed UploadId")
	}
	return doc.UploadID, nil
}

// parseCompleteMultipart checks a CompleteMultipartUpload response body.
// S3 can answer 200 OK and still report failure in an Error document,
// because it starts sending the response before the upload is assembled.
func parseCompleteMultipart(key string, status int, body []byte) error {
	dec := xml.NewDecoder(strings.NewReader(string(body)))
	for {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("parse CompleteMultipartUpload response: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "CompleteMultipartUploadResult":
			return nil
		case "Error":
			return parseS3Error("CompleteMultipartUpload", key, status, body)
		default:
			return fmt.Errorf("parse CompleteMultipartUpload response: unexpected root element %q", sanitizeText(start.Name.Local, 64))
		}
	}
}

// completeMultipartUpload is the request body of CompleteMultipartUpload.
type completeMultipartUpload struct {
	XMLName xml.Name        `xml:"CompleteMultipartUpload"`
	Parts   []completedPart `xml:"Part"`
}

type completedPart struct {
	PartNumber int    `xml:"PartNumber"`
	ETag       string `xml:"ETag"`
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
