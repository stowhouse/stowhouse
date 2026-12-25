package hex

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"net/http"
	"sort"
	"strings"
)

// The Hex HTTP API speaks JSON and Erlang's external term format, which is
// what mix and rebar3 ask for ("application/vnd.hex+erlang"). Only what
// this API sends and is sent is written and read: maps with string keys,
// strings (as binaries), integers, booleans, nil and lists.

const (
	erlangContentType = "application/vnd.hex+erlang"

	etfVersion    = 131
	etfSmallInt   = 97
	etfInt        = 98
	etfAtom       = 100
	etfSmallTuple = 104
	etfNil        = 106
	etfString     = 107
	etfList       = 108
	etfBinary     = 109
	etfSmallBig   = 110
	etfSmallAtom  = 115
	etfMap        = 116
	etfAtomUTF8   = 118
	etfSAtomUTF8  = 119

	// maxETFDepth and maxETFNodes bound a term that is read.
	maxETFDepth = 8
	maxETFNodes = 1000
)

// etfAtomBytes writes one of the short atoms this encoder has: nil, true
// and false.
func etfAtomBytes(b []byte, name string) []byte {
	return append(append(b, etfSAtomUTF8, byte(len(name)&0xff)), name...)
}

func etfAppend(b []byte, v any) []byte {
	switch v := v.(type) {
	case nil:
		return etfAtomBytes(b, "nil")
	case bool:
		if v {
			return etfAtomBytes(b, "true")
		}
		return etfAtomBytes(b, "false")
	case string:
		b = binary.BigEndian.AppendUint32(append(b, etfBinary), uint32(len(v))) //nolint:gosec // A response's string.
		return append(b, v...)
	case int:
		return etfAppend(b, int64(v))
	case int64:
		if v >= 0 && v <= math.MaxUint8 {
			return append(b, etfSmallInt, byte(v))
		}
		if v >= math.MinInt32 && v <= math.MaxInt32 {
			return binary.BigEndian.AppendUint32(append(b, etfInt), uint32(int32(v))) //nolint:gosec // In range, checked here.
		}
		sign, u := byte(0), uint64(v) //nolint:gosec // The magnitude is taken below.
		if v < 0 {
			sign, u = 1, uint64(-v) //nolint:gosec // v is not MinInt64 in any response.
		}
		b = append(b, etfSmallBig, 8, sign)
		return binary.LittleEndian.AppendUint64(b, u)
	case []string:
		l := make([]any, len(v))
		for i, s := range v {
			l[i] = s
		}
		return etfAppend(b, l)
	case []any:
		if len(v) == 0 {
			return append(b, etfNil)
		}
		b = binary.BigEndian.AppendUint32(append(b, etfList), uint32(len(v))) //nolint:gosec // A response's list.
		for _, e := range v {
			b = etfAppend(b, e)
		}
		return append(b, etfNil)
	case map[string]string:
		m := make(map[string]any, len(v))
		for k, s := range v {
			m[k] = s
		}
		return etfAppend(b, m)
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b = binary.BigEndian.AppendUint32(append(b, etfMap), uint32(len(keys))) //nolint:gosec // A response's map.
		for _, k := range keys {
			b = etfAppend(etfAppend(b, k), v[k])
		}
		return b
	}
	return etfAtomBytes(b, "nil")
}

// etfEncode writes v in the external term format.
func etfEncode(v any) []byte { return etfAppend([]byte{etfVersion}, v) }

type etfReader struct {
	b     []byte
	nodes int
}

func (r *etfReader) take(n int) ([]byte, bool) {
	if n < 0 || n > len(r.b) {
		return nil, false
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out, true
}

func (r *etfReader) term(depth int) (any, bool) {
	if r.nodes++; depth > maxETFDepth || r.nodes > maxETFNodes {
		return nil, false
	}
	tag, ok := r.take(1)
	if !ok {
		return nil, false
	}
	sized := func(width int) ([]byte, bool) {
		l, ok := r.take(width)
		if !ok {
			return nil, false
		}
		n := 0
		for _, c := range l {
			n = n<<8 | int(c)
		}
		return r.take(n)
	}
	count := func() (int, bool) {
		l, ok := r.take(4)
		if !ok {
			return 0, false
		}
		n := binary.BigEndian.Uint32(l)
		// Every element is at least a byte.
		if uint64(n) > uint64(len(r.b)) {
			return 0, false
		}
		return int(n), true
	}
	switch tag[0] {
	case etfSmallInt:
		v, ok := r.take(1)
		if !ok {
			return nil, false
		}
		return int64(v[0]), true
	case etfInt:
		v, ok := r.take(4)
		if !ok {
			return nil, false
		}
		return int64(int32(binary.BigEndian.Uint32(v))), true //nolint:gosec // A signed 32-bit integer on the wire.
	case etfBinary:
		v, ok := sized(4)
		return string(v), ok
	case etfString:
		v, ok := sized(2)
		return string(v), ok
	case etfAtom, etfAtomUTF8, etfSmallAtom, etfSAtomUTF8:
		width := 2
		if tag[0] == etfSmallAtom || tag[0] == etfSAtomUTF8 {
			width = 1
		}
		v, ok := sized(width)
		if !ok {
			return nil, false
		}
		switch string(v) {
		case "nil", "undefined":
			return nil, true
		case "true":
			return true, true
		case "false":
			return false, true
		}
		return string(v), true
	case etfNil:
		return []any{}, true
	case etfList:
		n, ok := count()
		if !ok {
			return nil, false
		}
		out := make([]any, 0, min(n, 64))
		for range n {
			e, ok := r.term(depth + 1)
			if !ok {
				return nil, false
			}
			out = append(out, e)
		}
		// The tail, which is the empty list for a proper one.
		tail, ok := r.term(depth + 1)
		if l, isList := tail.([]any); !ok || !isList || len(l) != 0 {
			return nil, false
		}
		return out, true
	case etfSmallTuple:
		l, ok := r.take(1)
		if !ok {
			return nil, false
		}
		out := []any{} // Grows as elements are read, not by the size stated.
		for range int(l[0]) {
			e, ok := r.term(depth + 1)
			if !ok {
				return nil, false
			}
			out = append(out, e)
		}
		return out, true
	case etfMap:
		n, ok := count()
		if !ok {
			return nil, false
		}
		out := map[string]any{}
		for range n {
			k, ok := r.term(depth + 1)
			if !ok {
				return nil, false
			}
			v, ok := r.term(depth + 1)
			if !ok {
				return nil, false
			}
			if ks, isString := k.(string); isString {
				out[ks] = v
			}
		}
		return out, true
	}
	return nil, false
}

// etfDecode reads a term in the external term format. Compressed terms,
// functions, references and whatever else a request has no use for are
// refused.
func etfDecode(b []byte) (any, bool) {
	if len(b) < 2 || b[0] != etfVersion {
		return nil, false
	}
	r := &etfReader{b: b[1:]}
	v, ok := r.term(0)
	return v, ok && len(r.b) == 0
}

// wantsErlang reports whether the request asks for the external term
// format.
func wantsErlang(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), erlangContentType)
}

// apiWriter is the response of an API request, which knows the form its
// answers have.
type apiWriter struct {
	http.ResponseWriter
	erlang bool
}

// writeAPI answers an API request with v.
func writeAPI(w http.ResponseWriter, status int, v map[string]any) {
	var body []byte
	if aw, ok := w.(*apiWriter); ok && aw.erlang {
		w.Header().Set("Content-Type", erlangContentType)
		body = etfEncode(v)
	} else {
		w.Header().Set("Content-Type", "application/json")
		body, _ = json.Marshal(v)
		body = append(body, '\n')
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// writeAPIError answers as the Hex API does: {"status", "message"}.
func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeAPI(w, status, map[string]any{"status": status, "message": msg})
}

// readParams reads the parameters of an API request's body, a map in JSON
// or in the external term format.
func readParams(r *http.Request, body []byte) (map[string]any, bool) {
	if len(body) == 0 {
		return map[string]any{}, true
	}
	if strings.Contains(r.Header.Get("Content-Type"), erlangContentType) {
		v, ok := etfDecode(body)
		m, isMap := v.(map[string]any)
		return m, ok && isMap
	}
	var m map[string]any
	err := json.Unmarshal(body, &m)
	return m, err == nil && m != nil
}
