//go:build e2e

package e2e

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

// A sandbox runs a command in network, mount and user namespaces of its own,
// from which one address leads anywhere: the node's. The test binary runs
// itself as the first process there (netnsMain), which
//
//   - carries connections to the node's address over a Unix socket to the
//     test outside, which connects to the node;
//   - is the resolver: it writes down every name asked for and answers with an
//     address made up for it, so that the client goes on and shows the port;
//   - routes every address to the loopback interface and writes down every TCP
//     connection and UDP packet to one outside 127.0.0.0/8 and ::1, refused or
//     not.
//
// So nothing a client tries is lost, whether it goes by name or by address,
// and nothing gets out.

// netnsEnv holds the netnsJob of a process that is to be netnsMain.
const netnsEnv = "STOWHOUSE_E2E_NETNS_JOB"

// requireNetnsEnv=1 makes a machine without user namespaces fail the test
// rather than skip it.
const requireNetnsEnv = "STOWHOUSE_REQUIRE_NETNS"

type netnsJob struct {
	// Node is the node's host:port, Socket the way to it.
	Node, Socket string
	// Resolv and NSSwitch replace the files of these names in /etc.
	Resolv, NSSwitch string
	// Record is where the netnsRecord goes.
	Record string
	Dir    string
	Env    []string
	Script string
}

// netnsRecord is what a command tried to reach besides the node.
type netnsRecord struct {
	// Names are the names it looked up.
	Names []string
	// Connections are "tcp <name or address>:<port>" and "udp ...".
	Connections []string
}

func (r netnsRecord) String() string {
	if len(r.Names)+len(r.Connections) == 0 {
		return "nothing"
	}
	return "names " + strings.Join(r.Names, ", ") + "; connections " + strings.Join(r.Connections, ", ")
}

// reached reports whether the command looked name up or connected to it.
func (r netnsRecord) reached(name string) bool {
	return slices.Contains(r.Names, name) ||
		slices.ContainsFunc(r.Connections, func(c string) bool { return strings.Contains(c, " "+name+":") })
}

func init() {
	if job := os.Getenv(netnsEnv); job != "" {
		os.Exit(netnsMain(job))
	}
}

// sandbox runs commands that reach nothing but one node.
type sandbox struct {
	job netnsJob
}

// newSandbox returns a sandbox for the node at addr. It skips the test where
// the kernel gives this user no namespaces.
func newSandbox(t *testing.T, addr string) *sandbox {
	t.Helper()
	// Not t.TempDir: a socket's path has at most 107 bytes.
	dir, err := os.MkdirTemp("", "stwns")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	s := &sandbox{job: netnsJob{Node: addr, Socket: filepath.Join(dir, "node"), Resolv: filepath.Join(dir, "resolv.conf"), NSSwitch: filepath.Join(dir, "nsswitch.conf")}}
	for name, text := range map[string]string{
		s.job.Resolv:   "nameserver 127.0.0.1\noptions timeout:2 attempts:2\n",
		s.job.NSSwitch: "passwd: files\ngroup: files\nhosts: files dns\n",
	} {
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil { //nolint:gosec // As the files it replaces.
			t.Fatal(err)
		}
	}
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", s.job.Socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go relay(l, "tcp", addr)

	if out, _, err := s.run(t, t.TempDir(), nil, "true"); err != nil {
		msg := fmt.Sprintf("this machine gives no network namespace to run clients in: %v %s", err, out)
		if os.Getenv(requireNetnsEnv) == "1" {
			t.Fatalf("%s, and %s=1", msg, requireNetnsEnv)
		}
		t.Skipf("%s; set %s=1 to make this a failure", msg, requireNetnsEnv)
	}
	return s
}

// run runs script, for /bin/sh, in dir with env and nothing else in its
// environment. It returns the output and what it tried to reach.
func (s *sandbox) run(t *testing.T, dir string, env []string, script string) (string, netnsRecord, error) {
	t.Helper()
	job := s.job
	job.Dir, job.Env, job.Script, job.Record = dir, env, script, filepath.Join(t.TempDir(), "record.json")
	b, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0]) //nolint:gosec // The test binary itself.
	cmd.Env = append(os.Environ(), netnsEnv+"="+string(b))
	cmd.WaitDelay = 10 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}},
	}
	out, err := cmd.CombinedOutput()
	var rec netnsRecord
	if b, readErr := os.ReadFile(job.Record); readErr == nil {
		if jsonErr := json.Unmarshal(b, &rec); jsonErr != nil {
			t.Fatal(jsonErr)
		}
	} else if err == nil {
		t.Fatalf("no record of what the command tried to reach: %v", readErr)
	}
	return string(out), rec, err
}

// relay joins every connection of l to one of its own to addr.
func relay(l net.Listener, network, addr string) {
	for {
		in, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer in.Close()
			out, err := (&net.Dialer{}).DialContext(context.Background(), network, addr)
			if err != nil {
				return
			}
			defer out.Close()
			var wg sync.WaitGroup
			for _, p := range [][2]net.Conn{{in, out}, {out, in}} {
				wg.Go(func() {
					_, _ = io.Copy(p[0], p[1])
					if w, ok := p[0].(interface{ CloseWrite() error }); ok {
						_ = w.CloseWrite()
					}
				})
			}
			wg.Wait()
		}()
	}
}

// netnsMain is the first process of a sandbox: it returns the exit status of
// its command, or 125 when it could not set the sandbox up.
func netnsMain(encoded string) int {
	var job netnsJob
	fail := func(what string, err error) int {
		fmt.Fprintf(os.Stderr, "sandbox: %s: %v\n", what, err)
		return 125
	}
	if err := json.Unmarshal([]byte(encoded), &job); err != nil {
		return fail("job", err)
	}
	// The files of /etc that name a resolver, in this namespace only.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fail("mounts", err)
	}
	for from, to := range map[string]string{job.Resolv: "/etc/resolv.conf", job.NSSwitch: "/etc/nsswitch.conf"} {
		if err := unix.Mount(from, to, "", unix.MS_BIND, ""); err != nil {
			return fail(to, err)
		}
	}
	if err := loopbackOnly(); err != nil {
		return fail("loopback", err)
	}
	ctx := context.Background()
	watch := &watcher{names: map[netip.Addr]string{}}
	if err := watch.sniff(); err != nil {
		return fail("packets", err)
	}
	if err := watch.resolve(ctx); err != nil {
		return fail("resolver", err)
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", job.Node)
	if err != nil {
		return fail("node", err)
	}
	go relay(l, "unix", job.Socket)

	cmd := exec.Command("/bin/sh", "-ec", job.Script) //nolint:gosec,noctx // The test's own script; killed with this process.
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = job.Dir, job.Env, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	err = cmd.Run()
	time.Sleep(100 * time.Millisecond) // For the last packets to be read.
	b, jsonErr := json.Marshal(watch.record())
	if jsonErr == nil {
		jsonErr = os.WriteFile(job.Record, b, 0o600)
	}
	if jsonErr != nil {
		return fail("record", jsonErr)
	}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		return max(1, exit.ExitCode())
	case err != nil:
		return fail("command", err)
	}
	return 0
}

// loopbackOnly brings the loopback interface up and makes every address one
// of this machine's, so that a connection to any gets as far as a packet.
func loopbackOnly() error {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	ifr.SetUint16(unix.IFF_UP | unix.IFF_RUNNING)
	if err := unix.IoctlIfreq(s, unix.SIOCSIFFLAGS, ifr); err != nil {
		return err
	}
	if err := routeAllToLoopback(unix.AF_INET); err != nil {
		return err
	}
	// Without IPv6 in the kernel there is nothing to route.
	if _, err := os.Stat("/proc/net/if_inet6"); err == nil {
		return routeAllToLoopback(unix.AF_INET6)
	}
	return nil
}

// routeAllToLoopback is `ip route add local default dev lo`.
func routeAllToLoopback(family byte) error {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return err
	}
	ne := binary.NativeEndian
	msg := make([]byte, unix.SizeofNlMsghdr, 64)
	ne.PutUint16(msg[4:], unix.RTM_NEWROUTE)
	ne.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE)
	ne.PutUint32(msg[8:], 1)
	// rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags.
	msg = append(msg, family, 0, 0, 0, unix.RT_TABLE_LOCAL, unix.RTPROT_BOOT, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, 0, 0, 0, 0)
	msg = ne.AppendUint16(msg, 8)
	msg = ne.AppendUint16(msg, unix.RTA_OIF)
	msg = ne.AppendUint32(msg, uint32(lo.Index)) //nolint:gosec // An interface index is small.
	ne.PutUint32(msg, uint32(len(msg)))          //nolint:gosec // 36 bytes.
	s, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	if err := unix.Sendto(s, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	answer := make([]byte, 4096)
	n, _, err := unix.Recvfrom(s, answer, 0)
	if err != nil {
		return err
	}
	if n < unix.SizeofNlMsghdr+4 || ne.Uint16(answer[4:]) != unix.NLMSG_ERROR {
		return errors.New("no answer to a new route")
	}
	if code := int32(ne.Uint32(answer[unix.SizeofNlMsghdr:])); code != 0 { //nolint:gosec // A negated errno.
		return fmt.Errorf("new route: %w", syscall.Errno(-code)) //nolint:gosec // An errno is small.
	}
	return nil
}

// watcher writes down what the command tries to reach.
type watcher struct {
	mu          sync.Mutex
	names       map[netip.Addr]string // By the address made up for them.
	looked      []string
	connections []string
}

func (w *watcher) record() netnsRecord {
	w.mu.Lock()
	defer w.mu.Unlock()
	return netnsRecord{Names: slices.Clone(w.looked), Connections: slices.Clone(w.connections)}
}

// address is the address of name, made up on first use, in the range set
// aside for benchmarks.
func (w *watcher) address(name string) netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !slices.Contains(w.looked, name) {
		w.looked = append(w.looked, name)
	}
	for a, n := range w.names {
		if n == name {
			return a
		}
	}
	n := len(w.names) + 1
	a := netip.AddrFrom4([4]byte{198, 18, byte(n >> 8), byte(n)}) //nolint:gosec // The two bytes of a small number.
	w.names[a] = name
	return a
}

// resolve answers DNS on 127.0.0.1.
func (w *watcher) resolve(ctx context.Context) error {
	var lc net.ListenConfig
	u, err := lc.ListenPacket(ctx, "udp", "127.0.0.1:53")
	if err != nil {
		return err
	}
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			if answer := w.answer(b[:n]); answer != nil {
				_, _ = u.WriteTo(answer, from)
			}
		}
	}()
	l, err := lc.Listen(ctx, "tcp", "127.0.0.1:53")
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var size [2]byte
				for {
					if _, err := io.ReadFull(c, size[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(size[:]))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					answer := w.answer(q)
					if answer == nil {
						return
					}
					_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...)) //nolint:gosec // One short answer.
				}
			}()
		}
	}()
	return nil
}

func (w *watcher) answer(query []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(query) != nil || m.Response || len(m.Questions) != 1 {
		return nil
	}
	q := m.Questions[0]
	a := w.address(strings.ToLower(strings.TrimSuffix(q.Name.String(), ".")))
	out := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RecursionDesired: m.RecursionDesired, RecursionAvailable: true}, Questions: m.Questions}
	if q.Type == dnsmessage.TypeA {
		out.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60}, Body: &dnsmessage.AResource{A: a.As4()}}}
	}
	b, err := out.Pack()
	if err != nil {
		return nil
	}
	return b
}

// sniff reads the packets on the loopback interface. The kernel leaves those
// within 127.0.0.0/8 and to ::1 out, which is all the traffic there is of a
// command that behaves: none is lost for want of room.
func (w *watcher) sniff() error {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return err
	}
	all := binary.NativeEndian.Uint16([]byte{unix.ETH_P_ALL >> 8, unix.ETH_P_ALL & 0xff})
	s, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	const accept = 1 << 16
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 0},                  // 0: version
		{Code: unix.BPF_ALU | unix.BPF_RSH | unix.BPF_K, K: 4},                 // 1
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 4, Jt: 0, Jf: 2},   // 2
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 16},                 // 3: first byte of the destination
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 127, Jt: 9, Jf: 8}, // 4
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 24},                 // 5: destination, IPv6
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0, Jt: 0, Jf: 6},   // 6
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 28},                 // 7
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0, Jt: 0, Jf: 4},   // 8
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 32},                 // 9
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0, Jt: 0, Jf: 2},   // 10
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 36},                 // 11
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 1, Jt: 1, Jf: 0},   // 12
		{Code: unix.BPF_RET | unix.BPF_K, K: accept},                           // 13
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},                                // 14
	}
	if err := unix.SetsockoptSockFprog(s, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err != nil { //nolint:gosec // 15 instructions.
		return err
	}
	if err := unix.Bind(s, &unix.SockaddrLinklayer{Protocol: all, Ifindex: lo.Index}); err != nil {
		return err
	}
	go func() {
		b := make([]byte, 1<<16)
		for {
			n, _, err := unix.Recvfrom(s, b, 0)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return
			}
			w.packet(b[:n])
		}
	}()
	return nil
}

// packet writes down a packet that opens a TCP connection or is UDP.
func (w *watcher) packet(b []byte) {
	if len(b) < 40 {
		b = append(slices.Clone(b), make([]byte, 40-len(b))...)
	}
	var to netip.Addr
	var proto byte
	var rest []byte
	switch b[0] >> 4 {
	case 4:
		to, proto = netip.AddrFrom4([4]byte(b[16:20])), b[9]
		rest = b[min(len(b), int(b[0]&15)*4):]
	case 6: // Without extension headers, which no client's first packet has.
		to, proto, rest = netip.AddrFrom16([16]byte(b[24:40])), b[6], b[40:]
	default:
		return
	}
	var name string
	switch {
	case proto == unix.IPPROTO_TCP && len(rest) >= 14 && rest[13]&0x12 == 0x02: // SYN without ACK.
		name = "tcp "
	case proto == unix.IPPROTO_UDP && len(rest) >= 4:
		name = "udp "
	default:
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	host := to.String()
	if n, ok := w.names[to]; ok {
		host = n
	}
	name += net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(rest[2:])))
	if !slices.Contains(w.connections, name) {
		w.connections = append(w.connections, name)
	}
}
