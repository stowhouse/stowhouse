package session

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestLimitBodyTime: a body that stalls fails to read once the time is up;
// one that arrived does not end the request when the time passes later.
func TestLimitBodyTime(t *testing.T) {
	const limit = 200 * time.Millisecond
	read, late := make(chan error, 1), make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limitBodyTime(w, r, limit)
		_, err := io.ReadAll(r.Body)
		read <- err
		if err == nil {
			time.Sleep(2 * limit)
			late <- r.Context().Err()
		}
	}))
	defer srv.Close()
	send := func(body string) net.Conn {
		t.Helper()
		conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if _, err := fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n%s", body); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	send("ab")
	select {
	case err := <-read:
		if err == nil {
			t.Error("a stalled body was read whole")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a stalled body holds the request open")
	}
	conn := send("abcd")
	if err := <-read; err != nil {
		t.Fatalf("a whole body: %v", err)
	}
	if err := <-late; err != nil {
		t.Errorf("the request ended while the handler worked: %v", err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		t.Errorf("response = %d", res.StatusCode)
	}
}
