//go:build linux

package scan

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Landlock definitions x/sys/unix lacks.
const landlockRuleNetPort = 2

// landlockRulesetAttr is struct landlock_ruleset_attr up to ABI 6. The
// kernel accepts a shorter or longer struct whose extra bytes are zero.
type landlockRulesetAttr struct {
	handledAccessFS, handledAccessNet, scoped uint64
}

// landlockNetPortAttr is struct landlock_net_port_attr (packed, with no
// padding to lose).
type landlockNetPortAttr struct {
	allowedAccess, port uint64
}

const (
	// landlockFSRead is what a read path allows: read and execute.
	landlockFSRead = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR
	// landlockFSFile are the rights that apply to a file rather than a
	// directory; a rule on a file may allow only these.
	landlockFSFile = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	// landlockFSV1 are the file system rights of ABI 1.
	landlockFSV1 = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM
)

// sandboxReadPaths are the system paths a sandboxed scanner may read and
// execute beneath, when they exist: the loader, libraries and programs,
// the CA bundles, name resolution, users and groups, the time zone, /proc
// (ADR 0051: Landlock denies the ptrace-guarded files of a process outside
// the domain, such as /proc/<stowhouse>/environ and mem), and what the Go
// runtime reads for huge pages and the CPU quota.
var sandboxReadPaths = []string{
	"/usr", "/lib", "/lib64", "/bin",
	"/etc/ssl", "/etc/pki", "/etc/ca-certificates",
	"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/passwd", "/etc/group", "/etc/localtime",
	"/proc", "/sys/kernel/mm/transparent_hugepage", "/sys/fs/cgroup",
	"/dev/urandom",
}

// sandboxWritePaths are the system paths a sandboxed scanner may write.
var sandboxWritePaths = []string{"/dev/null"}

// landlockABI returns the kernel's Landlock ABI version. ENOSYS (an older
// kernel), EOPNOTSUPP (Landlock built but not enabled) and EPERM (a
// seccomp profile refusing the call) wrap errLandlockUnavailable.
func landlockABI() (int, error) {
	v, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	switch errno {
	case 0:
		return int(v), nil
	case unix.ENOSYS, unix.EOPNOTSUPP, unix.EPERM:
		return 0, fmt.Errorf("%w: landlock_create_ruleset: %w", errLandlockUnavailable, errno)
	}
	return 0, fmt.Errorf("landlock_create_ruleset: %w", errno)
}

// landlockHandledFS returns the file system rights ABI abi knows, all of
// which the ruleset handles (denies unless a rule allows them): the
// best-effort pattern, which confines as much as the kernel can.
func landlockHandledFS(abi int) uint64 {
	fs := uint64(landlockFSV1)
	if abi >= 2 {
		fs |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		fs |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		fs |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	return fs
}

// sandboxExec confines this thread and executes the scanner argv[0] with
// argv and this process's environment (ADR 0051): no_new_privs, no core
// dump, no capability, and a Landlock domain allowing read and execute beneath the system
// paths, the scanner's directory and p.read, read and write (not execute)
// beneath p.write, TCP connections to p.ports only and no TCP bind (ABI
// 4), and neither abstract unix sockets nor signals out of the domain (ABI
// 6). Without Landlock it executes the scanner unconfined unless
// p.required. It returns only on failure.
func sandboxExec(p sandboxPolicy, argv []string) error {
	// no_new_privs and the Landlock domain are per thread; execve keeps
	// the calling thread's, so everything runs on this one.
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("core limit: %w", err)
	}
	if err := landlockRestrict(p, argv[0]); err != nil && (p.required || !errors.Is(err, errLandlockUnavailable)) {
		return err
	}
	// Last, since dropping the bounding set needs CAP_SETPCAP.
	if err := dropCapabilities(); err != nil && (p.required || !errors.Is(err, errCapabilitiesKept)) {
		return err
	}
	if err := unix.Exec(argv[0], argv, os.Environ()); err != nil {
		return fmt.Errorf("exec %s: %w", argv[0], err)
	}
	return nil
}

// errCapabilitiesKept is dropCapabilities being unable to take a
// capability from the bounding set of a root process.
var errCapabilitiesKept = errors.New("the scanner would keep capabilities")

// dropCapabilities takes every capability from this thread and from what
// it executes (ADR 0051). A scanner needs none, and a holder of
// CAP_SYS_ADMIN or CAP_PERFMON reads /proc/<stowhouse>/environ whatever
// its Landlock domain. That is stowhouse run as root with its
// capabilities, or in a privileged container.
//
// The ambient set is cleared, then the bounding set, from which execve
// would otherwise fill the permitted set of a root process again, then
// the thread's own sets. Clearing the bounding set needs CAP_SETPCAP. A
// process other than root without it keeps its bounding set, which gives
// it nothing: no_new_privs is set and its other sets are empty. For root
// without it the error wraps errCapabilitiesKept.
func dropCapabilities() error {
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return fmt.Errorf("clear ambient capabilities: %w", err)
	}
	for c := 0; ; c++ {
		held, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0)
		if err != nil {
			break // EINVAL: past the kernel's last capability.
		}
		if held == 0 {
			continue
		}
		err = unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0)
		if errors.Is(err, unix.EPERM) && os.Geteuid() != 0 && os.Getuid() != 0 {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: drop capability %d from the bounding set: %w", errCapabilitiesKept, c, err)
		}
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var none [2]unix.CapUserData
	if err := unix.Capset(&hdr, &none[0]); err != nil {
		return fmt.Errorf("capset: %w", err)
	}
	return nil
}

// scannerReadPaths is what a sandboxed scanner at path may read of its
// own install: its directory, or only the binary when that directory is
// the root, which would otherwise open the whole file system.
func scannerReadPaths(path string) []string {
	if dir := filepath.Dir(path); dir != "/" {
		return []string{dir}
	}
	return []string{path}
}

// landlockRestrict restricts this thread to p for the scanner at scanner.
func landlockRestrict(p sandboxPolicy, scanner string) error {
	abi, err := landlockABI()
	if err != nil {
		return err
	}
	attr := landlockRulesetAttr{handledAccessFS: landlockHandledFS(abi)}
	if abi >= landlockNetABI {
		attr.handledAccessNet = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
	}
	if abi >= 6 {
		attr.scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	ruleset := int(fd)
	defer unix.Close(ruleset)

	read := append(append(scannerReadPaths(scanner), sandboxReadPaths...), p.read...)
	if resolved, err := filepath.EvalSymlinks(scanner); err == nil {
		read = append(read, scannerReadPaths(resolved)...)
	}
	for _, path := range read {
		if err := landlockAllowPath(ruleset, path, landlockFSRead&attr.handledAccessFS); err != nil {
			return err
		}
	}
	write := attr.handledAccessFS &^ unix.LANDLOCK_ACCESS_FS_EXECUTE
	for _, path := range slices.Concat(sandboxWritePaths, p.write) {
		if err := landlockAllowPath(ruleset, path, write); err != nil {
			return err
		}
	}
	if attr.handledAccessNet != 0 {
		for _, port := range p.ports {
			rule := landlockNetPortAttr{allowedAccess: unix.LANDLOCK_ACCESS_NET_CONNECT_TCP, port: uint64(port)}
			if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset), landlockRuleNetPort,
				uintptr(unsafe.Pointer(&rule)), 0, 0, 0); errno != 0 {
				return fmt.Errorf("landlock_add_rule: port %d: %w", port, errno)
			}
		}
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(ruleset), 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

// landlockAllowPath allows access beneath path, or to path itself when it
// is not a directory (limited to the rights that apply to a file). A path
// that does not exist is skipped.
func landlockAllowPath(ruleset int, path string, access uint64) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("sandbox path %s: %w", path, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("sandbox path %s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		access &= landlockFSFile
	}
	rule := unix.LandlockPathBeneathAttr{Allowed_access: access, Parent_fd: int32(fd)} //nolint:gosec // A file descriptor fits in an int32.
	if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset), unix.LANDLOCK_RULE_PATH_BENEATH,
		uintptr(unsafe.Pointer(&rule)), 0, 0, 0); errno != 0 {
		return fmt.Errorf("landlock_add_rule: %s: %w", path, errno)
	}
	return nil
}

// selfExecutable is the stowhouse binary the helper is run from. Linux
// names it /proc/self/exe, which stays valid when the file on disk is
// replaced while stowhouse runs (os.Executable then names a deleted path).
func selfExecutable() (string, error) { return "/proc/self/exe", nil }
