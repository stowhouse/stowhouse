package blob

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// The vectors are the worked examples in the AWS S3 SigV4 documentation
// ("Examples: Signature Calculations"), which use these example credentials.
func TestSigV4AWSExamples(t *testing.T) {
	signer := &sigV4Signer{region: "us-east-1", creds: Credentials{ //nolint:gosec // Published AWS example key.
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	}}
	now := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name        string
		method      string
		url         string
		headers     map[string]string
		payloadHash string
		wantSigned  string
		wantSig     string
	}{
		{
			name:        "GET object with range",
			method:      http.MethodGet,
			url:         "https://examplebucket.s3.amazonaws.com/test.txt",
			headers:     map[string]string{"Range": "bytes=0-9"},
			payloadHash: emptySHA256,
			wantSigned:  "host;range;x-amz-content-sha256;x-amz-date",
			wantSig:     "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
		},
		{
			name:   "PUT object with reserved character in key",
			method: http.MethodPut,
			url:    "https://examplebucket.s3.amazonaws.com/test$file.text",
			headers: map[string]string{
				"Date":                "Fri, 24 May 2013 00:00:00 GMT",
				"X-Amz-Storage-Class": "REDUCED_REDUNDANCY",
			},
			payloadHash: "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072",
			wantSigned:  "date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class",
			wantSig:     "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
		},
		{
			name:        "GET bucket lifecycle (valueless query parameter)",
			method:      http.MethodGet,
			url:         "https://examplebucket.s3.amazonaws.com/?lifecycle",
			payloadHash: emptySHA256,
			wantSigned:  "host;x-amz-content-sha256;x-amz-date",
			wantSig:     "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
		},
		{
			name:        "list objects (sorted query)",
			method:      http.MethodGet,
			url:         "https://examplebucket.s3.amazonaws.com/?prefix=J&max-keys=2",
			payloadHash: emptySHA256,
			wantSigned:  "host;x-amz-content-sha256;x-amz-date",
			wantSig:     "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(tt.method, tt.url, http.NoBody) //nolint:noctx // Never sent.
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			req.Header.Set("User-Agent", "ignored")
			signer.sign(req, tt.payloadHash, now)
			want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request," +
				"SignedHeaders=" + tt.wantSigned + ",Signature=" + tt.wantSig
			if got := req.Header.Get("Authorization"); got != want {
				t.Errorf("Authorization =\n %s\nwant\n %s", got, want)
			}
		})
	}
}

func TestSigV4SessionToken(t *testing.T) {
	signer := &sigV4Signer{region: "eu-west-1", creds: Credentials{AccessKeyID: "AK", SecretAccessKey: "SK", SessionToken: "TOKEN"}}
	req, err := http.NewRequest(http.MethodHead, "http://h.example/b/k", http.NoBody) //nolint:noctx // Never sent.
	if err != nil {
		t.Fatal(err)
	}
	signer.sign(req, emptySHA256, time.Unix(0, 0))
	if got := req.Header.Get(headerAmzSecurityToken); got != "TOKEN" {
		t.Errorf("security token header = %q", got)
	}
	if got := req.Header.Get("Authorization"); !strings.Contains(got, "x-amz-security-token") {
		t.Errorf("token not signed: %s", got)
	}
}

func TestUriEncode(t *testing.T) {
	tests := []struct {
		in    string
		slash bool
		want  string
	}{
		{"a/b c", false, "a/b%20c"},
		{"a/b c", true, "a%2Fb%20c"},
		{"AZaz09-._~", true, "AZaz09-._~"},
		{"$:+=@é", false, "%24%3A%2B%3D%40%C3%A9"},
		{"", false, ""},
	}
	for _, tt := range tests {
		if got := uriEncode(tt.in, tt.slash); got != tt.want {
			t.Errorf("uriEncode(%q, %v) = %q, want %q", tt.in, tt.slash, got, tt.want)
		}
	}
}

func TestCanonicalQuery(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", ""},
		{"uploads", "uploads="},
		{"uploadId=a%2Fb&partNumber=2", "partNumber=2&uploadId=a%2Fb"},
		{"b=2&a=2&a=1", "a=1&a=2&b=2"},
		{"x=a+b", "x=a%20b"},
		{"&&k=v&", "k=v"},
	}
	for _, tt := range tests {
		if got := canonicalQuery(tt.in); got != tt.want {
			t.Errorf("canonicalQuery(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestCredentialsRedacted(t *testing.T) {
	c := Credentials{AccessKeyID: "AK", SecretAccessKey: "very-secret", SessionToken: "tok-secret"}
	for _, s := range []string{c.String(), c.GoString()} {
		if strings.Contains(s, "secret") && !strings.Contains(s, "<redacted>") || strings.Contains(s, "very-secret") || strings.Contains(s, "tok-secret") {
			t.Errorf("credentials leak: %s", s)
		}
	}
}

// TestSignV4Service checks a service other than S3 against the get-vanilla
// and post-vanilla cases of AWS's SigV4 test suite, which sign Host and
// X-Amz-Date alone: X-Amz-Content-Sha256 is S3's.
func TestSignV4Service(t *testing.T) {
	creds := Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"} //nolint:gosec // Published AWS example key.
	at := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	for method, want := range map[string]string{
		http.MethodGet:  "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
		http.MethodPost: "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
	} {
		req, err := http.NewRequestWithContext(t.Context(), method, "https://example.amazonaws.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		SignV4(req, emptySHA256, "us-east-1", "service", creds, at)
		if got := req.Header.Get("Authorization"); got != "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request,SignedHeaders=host;x-amz-date,Signature="+want {
			t.Errorf("%s: Authorization = %s", method, got)
		}
	}
}
