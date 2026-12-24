package sigstore_test

import (
	"encoding/base64"
	"encoding/hex"
)

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func encodeB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
