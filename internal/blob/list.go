package blob

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// blobKey returns the object key of d in a store whose keys start with
// prefix: prefix + "sha256/<first two hex digits>/<64 hex digits>".
func blobKey(prefix string, d Digest) string {
	h := d.Hex()
	return prefix + Algorithm + "/" + h[:2] + "/" + h
}

// parseBlobKey returns the digest a blob key names, if key is exactly
// prefix + "sha256/<xx>/<64 lowercase hex digits>" with xx the first two
// digits.
func parseBlobKey(prefix, key string) (Digest, bool) {
	rest, ok := strings.CutPrefix(key, prefix+Algorithm+"/")
	if !ok {
		return Digest{}, false
	}
	shard, h, ok := strings.Cut(rest, "/")
	if !ok || len(h) < 2 || shard != h[:2] {
		return Digest{}, false
	}
	d, err := ParseHex(h)
	if err != nil {
		return Digest{}, false
	}
	return d, true
}

// listPage is a parsed page of an object listing: the blobs it lists, in
// response order, and how to continue.
type listPage struct {
	entries   []listEntry
	truncated bool
	token     string
}

// listEntry is one listed blob and the key it was listed under.
type listEntry struct {
	key  string
	info Info
}

// listPages collects at most limit blobs strictly after after, in ascending
// order, from the pages fetch returns. fetch is given the token to continue
// from, first or "" for the start, and the most entries to ask for; what
// names the operation in errors. next is where the listing goes on after
// the last blob returned, which is the end of a page since no page is
// asked for more than is missing; ended is true when nothing follows it.
func listPages(what string, after Digest, limit int, first string, fetch func(token string, n int) (listPage, error)) (out []Info, next listNext, err error) {
	last := after
	out = []Info{}
	token := first
	for {
		page, err := fetch(token, limit-len(out))
		if err != nil {
			return nil, listNext{}, fmt.Errorf("blob: list: %w", err)
		}
		for i, e := range page.entries {
			// Keep the result strictly ascending and after after, whatever
			// order the service answered in.
			if bytes.Compare(e.info.Digest[:], last[:]) <= 0 {
				continue
			}
			last = e.info.Digest
			out = append(out, e.info)
			if len(out) == limit {
				if i < len(page.entries)-1 {
					// More than was asked for: the rest of the page is
					// not known to next.
					return out, listNext{}, nil
				}
				return out, listNext{token: page.token, ended: !page.truncated}, nil
			}
		}
		if !page.truncated {
			return out, listNext{ended: true}, nil
		}
		if page.token == "" || page.token == token {
			return nil, listNext{}, errors.New("blob: list: " + what + ": truncated response without a new continuation token")
		}
		token = page.token
	}
}

// listNext says where a listing goes on: at token, or nowhere. The zero
// value means that this is not known.
type listNext struct {
	token string
	ended bool
}
