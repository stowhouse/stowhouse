# 0033 WASM policy plugins: pinned modules, no host capabilities, a JSON ABI

Date: 2026-11-26
Status: Accepted. Builds on ADR 0006 (extensibility through WASM via
wazero) and ADR 0024 (registered rule types). Amended on 2026-12-17 for
its follow-ups (below).

## Context

Operators want rules stowhouse does not ship: refuse names that only
exist in a private registry, allow a vendor's packages early, hold
anything a ticket system has not approved. ADR 0006 rules out native
plugins and cgo and names WebAssembly run by wazero as the extension
path. ADR 0024 made rule types a registry, so a new type is a new file.

A plugin is code the operator did not necessarily write, run in the
request path of every install. It must not be able to read files, open
connections, see the clock or the environment, use unbounded time or
memory, or change behaviour without the configuration changing. Its
answers must be cacheable like any other rule's.

## Decision

- **One more rule type, `wasm`.** Its `wasm:` block holds `module` (an
  absolute path on every node), `sha256` (required, 64 lowercase hex
  digits), `config` (any YAML value with a JSON form, handed to the
  plugin as is), `timeout` (one evaluation, default 50 ms),
  `max_memory_pages` (64 KiB pages, default 512 = 32 MiB, at most 65536)
  and `max_instances` (live instances per repository, default GOMAXPROCS).
  `on_error`, `dry_run`, staging and the decision cache work as for every
  rule (ADR 0003, 0013, 0024). Traps, exits, timeouts, the memory limit and
  malformed output are rule errors, decided by `on_error`; an evaluation
  with an error is not cached.
- **Pinned by hash, refused at load.** A node reads the module when the
  engine is built (startup, or applying a configuration change), checks its
  SHA-256 against `sha256`, compiles it, checks its imports and exports and
  creates one instance. Any failure fails engine construction, naming the
  rule, so a wrong file never reaches the request path. Because the hash and
  the config are rule parameters, both are in the rule-set hash; the rule's
  state token is also `module=sha256:<hash>;config=sha256:<hash of the
  config JSON>`.
- **File only.** A runtime rule (ADR 0017) may not be of type `wasm`
  (`config.RuleType.FileOnly`, checked by `MergeRuntimeRule`): a runtime
  admin could otherwise make every node read a path of their choosing and
  report its hash. This follows the precedent of upstream credentials,
  which only the file may set (ADR 0022).
- **Runtime: wazero v1.12.0, compiled once.** wazero is pure Go (ADR
  0006); v1.12.0 (2026-05-28) is the newest release older than two weeks
  and needs only `golang.org/x/sys` v0.44.0 (2026-04-23). A module is
  compiled once per (hash, memory limit) for the process lifetime, through
  one `wazero.CompilationCache` shared by every runtime, so rebuilt engines
  reuse the compiled code. The memory limit is a runtime setting in wazero,
  hence one runtime per limit. Compiled modules are not evicted; the cost
  is bounded by the distinct modules ever configured, and a restart frees
  them.
- **Plugins must be stateless.** A plugin's output must be a function of
  its input alone. Its linear memory and globals do persist between calls
  on one instance (a fresh instance per call would pay the Go runtime's
  start-up every time), and the decision cache assumes they do not affect
  answers: a cached verdict is served to later requests without running
  the plugin.
- **Instance pools per repository, rule and config.** Compilation is
  shared per (hash, memory limit), but instances are not: each pool
  belongs to one rule of one repository with one config (and one module
  hash, memory limit and cap), so no instance ever serves two
  repositories or two configs, and state a plugin keeps despite the rule
  above cannot carry one repository's inputs into another's answers.
  A pool lives while a policy engine holds the rule (reference-counted):
  when a runtime repository is changed or deleted, the server closes its
  old engine, and the last engine using a pool closes the pool's idle
  instances and drops it (an instance busy at that moment is closed when
  its call returns). The replacement engine is built before the old one
  is closed, so an unchanged rule keeps its pool warm across the swap.
  Compiled modules, unlike pools, stay until the process exits; their
  cost is bounded by the distinct modules and memory limits ever
  configured.
- **A cap on live instances.** A pool holds at most `max_instances` live
  instances (default GOMAXPROCS). A call takes an idle instance, creates
  one if the pool is below its cap, or waits; the wait respects the
  request's context and counts against the rule's timeout, so a burst
  cannot create unbounded instances or memory. An instance returns to the
  pool only after a call that succeeded; one whose call failed in any way
  is closed, and the next call that needs an instance pays its
  initialisation, outside the timeout, within the initialisation budget
  (the timeout, and at least 5 s). So a cold call can take the timeout
  plus up to that budget, and holds a pool slot meanwhile. Load warms a
  new pool with one instance within that budget, proving the module
  starts. A call whose wait for an instance used the whole timeout
  returns a timeout error without running, and the instance goes back to
  the pool. Calls run with `WithCloseOnContextDone`, so the timeout and a
  cancelled request stop even a tight loop.
- **No host capabilities.** Toolchains that target WASI (Go's
  `GOOS=wasip1` runtime among them) import some WASI functions whatever
  the program does. stowhouse provides exactly sixteen, under
  `wasi_snapshot_preview1`, and refuses at load a module that imports any
  other function, a memory or anything from another module. All are inert:
  no arguments or environment; fake clocks that stand still, the realtime
  clock at the input's `now` and the others at a fixed value (sleeps
  return at once, advancing them); a deterministic, fixed-seed byte stream
  for `random_get`; stdout discarded and the first 512 bytes of stderr per
  call kept for the server log (a Go panic's text), never for the error a
  client sees; at most 1024 vectors per `fd_write`; every file-descriptor
  call, including the preopen enumeration, `EBADF`; `proc_exit` ends the
  instance. The host resets its state at the start of every call, so the
  clocks and the random stream are the same for the same input whatever
  came before. The monotonic clock goes back to its fixed value at every
  call, so a plugin must not rely on timers, or on `time.Since` of a time
  taken in an earlier call. A plugin that tries to open a file does not load (Go's
  `os.ReadFile` imports `path_open`).
- **ABI v1.** The module exports `stowhouse_abi_v1` (a function, never
  called, that declares the version), `memory`, `alloc(len i32) i32` and
  `evaluate(ptr i32, len i32) i64`, which returns the output's address in
  the high and its length in the low 32 bits. A reactor's `_initialize`
  runs once per instance. The input is JSON: `stage`, `now`,
  `coordinates` (`ecosystem`, `name`, `version`), `published` (or null),
  `licences` (or null), `attestation` and `scan` (empty objects until
  M4-SIG-2 and M4-SCAN-1 fill them; fields will be added without a new ABI
  version) and `config`. The output is one JSON object: `verdict`
  (`allow`, `deny` or `hold`), optional `reason` (at most 1024 bytes of
  UTF-8 with no control characters and no Unicode format characters, so
  bidirectional overrides and zero-width characters cannot make the text a
  person reads differ from the text logged) and optional `valid_until`
  (RFC 3339), which bounds the
  cached decision like min-age's expiry. The host reads at most 64 KiB of
  output and checks every pointer against the memory's size; unknown
  fields, trailing data and anything else are malformed output.
- **Stages.** The rule applies at every stage and is not stage-invariant
  (it sees the stage), so a repository with a wasm rule caches metadata
  and artifact decisions under separate keys. It does not judge single
  files by upload time (`EvaluateUpload`). A version-facts provider that
  fails fails the rule; none at all leaves the facts null.
- **Plugins in Go, without TinyGo.** The example in
  `examples/policy-plugin` is built with the standard toolchain
  (`GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared`, `//go:wasmexport`),
  and the tests build it, so CI needs nothing new.

## Consequences

- An operator can add a rule without a stowhouse release, and the plugin
  can neither leak data nor stall a request beyond its timeout.
- A Go plugin is a few MB and compiles in about a second on startup (more
  under the race detector); each instance starts a Go runtime once. Each
  repository using a rule holds up to `max_instances` instances of it,
  each with its own linear memory; an instance discarded after a failure
  is replaced on demand, and that call waits for its initialisation.
- A plugin that keeps state across calls (a counter, a cache keyed by
  input) breaks the statelessness rule; stowhouse cannot detect it, but
  confines its effect to one rule of one repository.
- A plugin's own clock and randomness are fake. Plugins that need time
  use `now`; code relying on randomness for security has none.
- A module file must be deployed to every node at the same path (an image
  layer or a ConfigMap volume). A node without it fails at startup.
- wazero v1.12.0 races on a lazily cached version string when two runtimes
  are created at once; stowhouse serialises runtime creation.
- Follow-ups: let a rule declare itself stage-invariant to keep listing
  decisions serving downloads; fill `attestation` and `scan` when those
  subsystems land; evict compiled modules and pools no engine uses; an e2e case in
  the M4 exit test with a plugin denying a name pattern. All four are
  decided in the amendment below.

## Amendment: the follow-ups (2026-12-17)

The four follow-ups above, decided as follows. ABI v1 does not change:
`stage` keeps its four values, and the fields below are added to the
`attestation` and `scan` objects, as the input section allows. A plugin
written for the original input reads the new one unchanged.

- **A rule may declare itself stage-invariant.** `wasm.stage_invariant:
  true` (default false) makes the rule count as `StageInvariant` (ADR
  0024), so a repository whose other rules are invariant too keeps
  serving a download from the decision its listing cached. Invariance is
  a property of one configured rule, not of the type, so a rule may now
  declare it itself (`policy.StageInvariantRule`); a type's
  `RuleType.StageInvariant` still declares it for all its rules. The host
  makes the declaration true whatever the plugin does: at the artifact
  stage such a rule is judged as at the metadata stage, so its input says
  `"stage": "metadata"` and carries none of the inputs only the artifact
  stage has (`scan`). The metadata and artifact decisions are then one
  decision. The publish and promote stages, which are never cached, are
  judged as before, with their own stage. Version facts (`published`,
  `licences`, the attestation hint) still come from the stage's provider;
  a plugin declared invariant must not answer differently when one
  stage's provider knows less than the other's.
- **`attestation.hint`.** Every input carries `attestation: {"hint":
  "unknown" | "none" | "present"}`, what the registry's metadata says
  about the version's attestations (`VersionInfo.AttestationHint`). It is
  a version fact like `published`, cheap at every stage, and it is never
  verified: a plugin must not treat `present` as proof. **Verified
  attestations are left out.** Summarising the bundles that verify needs
  a trust policy (which identities and keys count, which predicate types,
  which builder), which the `provenance` and `signature` rules hold (ADR
  0034) and a wasm rule does not. Giving a plugin "verified by anyone
  under the trusted root" would let a bundle signed by any workflow look
  like provenance. A repository that wants both puts a provenance rule
  beside its plugin; a later amendment can add a trust policy to the
  wasm block if a plugin needs the verified claims themselves.
- **`scan`, opted into.** `wasm.inputs: [scan]` gives the plugin the
  version's latest scan results (ADR 0042) at the artifact, publish and
  promote stages: `scan: {"results": [...]}`, one entry per latest
  successful scan of one of the version's SBOMs (of the artifact judged,
  when its digest is known) by one configured scanner, each with
  `scanner`, `db_version`, `artifact_digest`, `scanned_at` and `findings`
  (`id`, `aliases`, `package`, `version`, `purl`, `severity`,
  `fixed_versions`, as the vulnerability rule reads them). No results is
  `"results": []`. The metadata stage never reads scans (a listing would
  cost a lookup per version), so its `scan` stays `{}`, as it does for a
  rule that does not opt in. Opting in costs a read per uncached
  evaluation and adds the scan generation to the rule's state token
  (`;scan=<generation>`, read at most every 30 s as the vulnerability
  rule reads it), so a scan that changes findings misses the decisions it
  could affect; a rule that does not opt in keeps its decisions across
  scans. A node without scanning (`scan.enabled: false`) refuses such a
  rule when it builds the engine, naming it, as it refuses a
  vulnerability rule. A failure to read the results is a rule error, and
  `on_error` decides.
- **Compiled modules are evicted when nothing can use them.** A compiled
  module (one per module hash and memory limit) is reference-counted by
  the loaded `Module`s that use it. A `Module` gives its reference back
  when the garbage collector finds it unreachable (`runtime.AddCleanup`),
  not at `Close`: an engine still answers after `Close`, on fresh
  instances, for requests that were in flight on a replaced route, and
  those instances need the compiled code. Only unreachability proves that
  nothing will call it again. The last reference closes the module's
  wazero compiled code and runtime and removes it from the process
  cache, so a later `Load` of the same module compiles it again. A
  `Module` dropped without `Close` also gives back its share of its pool
  then. Pools themselves still close with the last `Close` (above).
  Memory now follows the modules configured, not every module ever
  configured since the process started.
- **The M4 exit test runs a plugin.** `TestSupplyChain` builds
  `examples/policy-plugin` with the standard toolchain, pins its hash and
  puts a `wasm` rule denying `@acme/internal-*` first on the prod npm
  repository, before the provenance rule. A real `npm publish` of such a
  name to prod is refused at the publish stage, and the promotion of a
  version of it that carries valid provenance (so the provenance rule
  would allow it) is refused at the promote stage, both naming the
  plugin's rule in the response and the audit log. Every other version
  in the test passes the plugin and is judged as before.
