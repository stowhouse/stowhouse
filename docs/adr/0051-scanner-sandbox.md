# 0051 Scanner sandbox: a Landlock helper around each scanner run

Date: 2026-12-09
Status: Accepted

## Context

ADR 0042 runs Trivy or Grype as a child process on every stored SBOM, and
an SBOM is attacker-controlled input: anyone who can publish one decides
the bytes a large third-party parser reads. ADR 0042 boxed the process
(no shell, a fixed argument vector, a scrubbed environment, a private
working directory, a timeout, its own process group, a bound on its
output), but the scanner still ran as the stowhouse user with all of that
user's file system and network reach. A parser bug that gave code
execution in the scanner would have reached what stowhouse reaches: the
mounted configuration and token files, the filesystem blob store,
PostgreSQL, S3 and every upstream, and, through the same UID, the
stowhouse process itself (`/proc/<pid>/environ`, `mem`, signals).

A security review asked for the scanner to run in a separate sandboxed
workload, or at least under OS-level sandboxing, and for the scanner to be
documented as an executable stowhouse trusts as much as itself.

The pod the chart renders runs as a non-root user with every capability
dropped, `allowPrivilegeEscalation: false` and the `RuntimeDefault`
seccomp profile. That rules out setuid helpers, a separate UID and user or
mount namespaces from inside the container. Landlock (Linux 5.13 and
later) is the one mechanism an unprivileged process can apply to itself
there: it restricts file system access beneath given paths, and from ABI
4 (Linux 6.7) TCP bind and connect by port, for the calling thread and
everything it executes.

## Decision

- **The scanner is an equivalent-trust executable.** The operator picks
  the binary (`scan.scanners[].path`) and it runs inside the stowhouse
  container: a malicious or replaced scanner is as dangerous as a
  malicious stowhouse binary, and the sandbox is not a defence against
  it. Pin the scanner image by digest. The sandbox is a defence against a
  scanner that is honest but whose parser an SBOM subverts.
- **A re-exec helper confines each run.** On Linux, unless
  `scan.sandbox: off`, the exec driver runs not the scanner but its own
  executable (`os.Executable()`) as
  `stowhouse __scan-sandbox [flags] -- <scanner> <args...>`, a hidden
  subcommand that is not in the help. The helper locks its OS thread,
  sets `PR_SET_NO_NEW_PRIVS`, sets `RLIMIT_CORE` to 0, builds a Landlock
  ruleset, restricts itself and `execve`s the scanner with the
  environment it was given. The scanner therefore replaces the helper
  in place: same pid, process group, working directory and file
  descriptors, so the timeout's group kill, the output bound, the scrubbed
  environment and the run directory of ADR 0042 work as before. A helper
  that fails before the scanner runs exits 126 with the reason on
  standard error, which the run's error carries.
- **Best-effort ABI, all known rights handled.** The helper asks the
  kernel for its Landlock ABI version and handles every file system right
  that ABI knows (`REFER` from ABI 2, `TRUNCATE` from 3, `IOCTL_DEV` from
  5), so each is denied unless a rule allows it. It allows:
  - read and execute beneath `/usr`, `/lib`, `/lib64`, `/bin`,
    `/etc/ssl`, `/etc/pki`, `/etc/ca-certificates`, `/proc`, the
    `/sys` files the Go runtime reads (`/sys/kernel/mm/transparent_hugepage`,
    `/sys/fs/cgroup`), the scanner's directory (and its symlink target's),
    and `scan.sandbox_allow_read`; read of `/etc/resolv.conf`,
    `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/passwd`, `/etc/group`,
    `/etc/localtime` and `/dev/urandom`;
  - read and write, never execute, beneath the run's directory (its
    working directory, `HOME`, `XDG_*` and, when sandboxed, `TMPDIR`),
    `/dev/null`, the cache directories its environment names
    (`TRIVY_CACHE_DIR`, `GRYPE_DB_CACHE_DIR`, `XDG_CACHE_HOME`,
    `XDG_DATA_HOME` when the operator sets them), and
    `scan.sandbox_allow_write`; read of `XDG_CONFIG_HOME` when the
    operator sets it.

  A path that does not exist is skipped; a rule on a file gets only the
  rights that apply to files. Everything else, including the stowhouse
  configuration, token files, mounted secrets and the filesystem blob
  store, is denied.
- **TCP by port from ABI 4.** With ABI 4 or later the ruleset handles TCP
  bind (no rule: the scanner may not listen) and TCP connect, allowed to
  `scan.sandbox_allow_connect_ports` only (default `[443]`, for database
  downloads; add a Trivy server's port, or `[]` to allow none). This
  keeps the scanner off PostgreSQL (5432) and most internal services, but
  it is per port, not per destination: an upstream or S3 endpoint on 443
  stays reachable. Per-destination egress is the NetworkPolicy's job,
  which applies to the whole pod.
- **Scopes from ABI 6.** With ABI 6 (Linux 6.12) the domain is scoped:
  the scanner cannot connect to an abstract unix socket created outside
  it, nor send a signal to a process outside it (stowhouse included).
- **`/proc` is readable on purpose.** Programs read `/proc/self`, and
  Landlock already guards the parent. A sandboxed process may use
  ptrace, and the access checks the kernel makes as for ptrace, only on
  processes in its own domain or one nested within it. Files under
  `/proc/<pid>` that the kernel opens only after such a check (`environ`,
  `mem`, `maps`, the `fd`, `cwd` and `root` links among them), and
  `process_vm_readv`, are therefore denied for stowhouse and every other
  process outside the scanner's domain. Files the kernel shows without
  that check (`cmdline`, `status`, `stat`) stay readable; they hold no
  secret of stowhouse's (its command line names the configuration file,
  which the scanner cannot read).
- **No capabilities.** The check the kernel makes as for ptrace passes
  for a holder of CAP_SYS_ADMIN or CAP_PERFMON whatever its Landlock
  domain, so a scanner that inherited one would read
  `/proc/<stowhouse>/environ`. stowhouse holds them when it runs as root
  with its capabilities or in a privileged container; the chart's pod
  holds none. The helper therefore clears the ambient and bounding sets
  and its own sets before it executes the scanner, which needs none. A
  root process without CAP_SETPCAP cannot clear its bounding set: with
  `required` the helper refuses to run the scanner, with `auto` it runs
  it with what is left.
- **Three modes, probed once.** `scan.sandbox` is `auto` (the default),
  `required` or `off`. Driver construction probes the ABI once in the
  stowhouse process, under the same kernel and seccomp profile the helper
  will run under. With `required`, a host without Landlock (ENOSYS: an
  older kernel; EOPNOTSUPP: Landlock built but not enabled in the LSM
  list; EPERM: a seccomp profile refusing the call) or a platform other
  than Linux fails startup, and the helper itself refuses to run the
  scanner unconfined. With `auto`, stowhouse logs one warning at startup
  and keeps scanning: on Linux the helper still sets no_new_privs and the
  core limit and executes the scanner without a Landlock domain; elsewhere
  the scanner runs directly. Any other failure while building the domain
  (a path the helper cannot open, a rule the kernel refuses) fails the
  run in every mode rather than running unconfined. `off` is ADR 0042's
  direct exec. `auto` is the default so that upgrading on an older node
  does not stop scanning; run `required` in production where nodes allow
  it. `required` guarantees the file system restriction only: the TCP
  rules need ABI 4 and the signal and abstract-socket scopes ABI 6, and
  the startup log line states whether the network rules apply. Another
  probe error (one that does not mean "unavailable") fails startup in
  both modes. The helper is executed as `/proc/self/exe`, so replacing
  the binary on disk while stowhouse runs does not break scanning.
- **The allow lists are validated.** `sandbox_allow_read` and
  `sandbox_allow_write` take at most 64 clean absolute paths, never `/`;
  `sandbox_allow_connect_ports` at most 64 unique ports from 1 to 65535.

## Consequences

- A scanner parser exploited by an SBOM no longer reads the configuration,
  token or secret files, the blob store or stowhouse's memory and
  environment, cannot write outside its run and caches, cannot listen, and
  (ABI 4) cannot connect to PostgreSQL or other services off the allowed
  ports.
- What the sandbox does not cover:
  - It runs as the same UID as stowhouse. Before ABI 6 the scanner can
    signal stowhouse (a denial of service), and on every ABI it can
    connect to a pathname unix socket it can reach by path and use UDP,
    which Landlock does not restrict here.
  - Network rules are per port, not per destination, and need Linux 6.7;
    on older kernels the scanner's network reach is the pod's. Keep the
    NetworkPolicy on.
  - Memory and CPU are bounded only by the timeout and the pod's limits;
    a scanner can still exhaust the pod.
  - The kernel needs Landlock: Linux 5.13 or later with `landlock` in the
    active LSM list. On ABI 1 (5.13 to 5.18) renaming or linking a file
    across directories is always denied, which can break a database
    update that moves files between directories; use 5.19 or later.
  - The container runtime's seccomp profile must allow the three
    `landlock_*` system calls. We believe the default profiles of current
    containerd (1.7 and later) and Docker (23.0 and later) do; a profile
    that does not shows as EPERM in the `auto` warning or the `required`
    startup error, which is how to check a given node.
- Operators whose scanner reads or writes outside the default paths
  (a cache passed in `args` such as `--cache-dir`, a certificate bundle
  named by `SSL_CERT_FILE`) list it in `sandbox_allow_read` or
  `sandbox_allow_write`; a cache named by `TRIVY_CACHE_DIR` or
  `GRYPE_DB_CACHE_DIR` is picked up without that.
- The sandbox tests run only on Linux with Landlock and skip elsewhere;
  they check that a sandboxed fake scanner reads its document and allowed
  paths, is denied a file elsewhere, a write outside its run and the
  parent's `/proc/<pid>/environ`, connects only to allowed ports, and is
  still killed with its process group on timeout.
- **Follow-up: a separate scanner workload.** Full isolation (another
  UID, another pod with its own NetworkPolicy and no stowhouse secrets
  mounted, a filesystem holding only the document) needs the scanner out
  of the stowhouse pod: a scanning service stowhouse sends the document
  to, or a Job per batch. That is the documented next step and is not
  done here. Trivy's server mode is not it: `--server` moves only the
  advisory database to the server, and the client in the stowhouse pod
  still decodes and analyses the SBOM locally before sending the package
  list, so the parser that reads attacker input still runs here.
