# 0024 Policy rule extensions: registered types, parameter blocks, stages and facts

Date: 2026-11-26
Status: Accepted. Amends ADR 0003 (rules are judged per stage) and ADR
0018 (hosted repositories judge a publish before storing it). Amended by ADR 0113
(a rule may name fewer stages than its type has, and packages).

## Context

M4 adds six rule types: `provenance`, `signature`, `licence`,
`vulnerability`, `dependency-confusion` and `wasm`. Before this change a
rule type touched every layer through one shared point each:
`config.Rule` had one field per parameter (`min_age`), `Validate` had a
closed `switch` on the type, `policy.New` another, `RuleSetHash` hashed
only `min_age`, and the UI listed the two types in a slice. Six slices
editing the same switches in parallel would conflict on every rebase, and
a parameter forgotten in `RuleSetHash` would serve stale cached decisions
after a configuration change.

The new types also do not fit the request path the way `min-age` and
`osv-malicious` do. Verifying a signature costs an upstream fetch and a
cryptographic check. A packument lists hundreds of versions, which
`EvaluateMany` judges at once (ADR 0003), so a rule that verified each one
there would make every `npm install` cost hundreds of fetches. Some
rules need facts stowhouse stores (attestations, SBOMs, scan results)
rather than what upstream metadata says. And a hosted repository that
enforces such a rule must refuse a non-conforming package when it is
published, not only when it is read (ADR 0018 runs policy on reads only).

## Decision

- **Rule types are registered.** `config.RegisterRuleType` declares a
  type to the configuration (name, parameter block, validation) and
  `policy.RegisterRule` declares its implementation (constructor, stages,
  stage invariance, whether `EvaluateUpload` applies it). Both are called
  from `init` next to the code they describe. `Validate`, `policy.New`, the
  error messages that list the types and the UI's type list all read the
  registries. `min-age` and `osv-malicious` are the first two
  registrations, and every message they produced is unchanged.
- **One typed parameter block per type.** A type's parameters live in a
  sub-block of the rule named by the type (`licence:` for `licence`),
  decoded into the struct its registration supplies. `config.Rule` holds
  the decoded pointer in `Params`, so a rule constructor gets typed
  parameters. The block is decoded as strictly as the rest of the file
  (unknown fields, duplicate keys and wrong types are errors with their
  file line), and a block on a rule of another type is a validation error.
  An empty or null block (`licence:`, `licence: null`) is no block, as an
  omitted key is; the type's validation decides whether one is required.
  `policy.New` keeps its own copy of each block (`config.CloneRule`), so
  an engine's hash and its rules' behaviour come from one snapshot even if
  the caller changes the block later. `min_age` stays a top-level field: it is the file's existing schema.
  The six M4 blocks are not declared here. Each M4 slice adds its block,
  validation and registration in its own files, so the slices share no
  edit to a common file. This departs from the plan, which listed the six
  blocks in this change: their fields are those slices' decisions, made in
  their ADRs.
- **One code path for file and runtime rules.** A runtime rule (ADR 0017)
  parses through the same `UnmarshalYAML`, validates through the same
  registry, and is stored and served with its block as JSON with the
  file's field names. The rules API needs no change, and the change diff
  shows block edits line by line. The UI rule form gets a *Parameters
  (JSON)* textarea, the edit-as-JSON pattern of the repository form,
  shown only when a registered type has a block. Errors inside the block
  are shown on that field. The rule page shows the block.
- **The rule-set hash covers every parameter.** Per rule, `RuleSetHash`
  hashes the name, type, `on_error`, `dry_run` and the canonical JSON of
  the parameters (`config.RuleParamsJSON`: `min_age` and the block, file
  field names, sorted keys). A new type's parameters are hashed with no
  code in the hash. `hashVersion` goes from `stowhouse-policy-v2` to
  `-v3`, so every cached decision misses once after the upgrade. That is
  intended and costs one evaluation per version. The properties of the
  hash are unchanged (any change, including order, repository name and
  repository dry-run, changes it), and a test pins its value so that a
  later change to its input has to bump the version.
- **Evaluation has explicit stages.** `StageMetadata` is `EvaluateMany`,
  a metadata document. `StageArtifact` is `Evaluate` and `EvaluateUpload`,
  bytes about to be served. `StagePublish` is the new `EvaluatePublish`,
  a hosted publish before it is stored. `StagePromote` is the new
  `EvaluatePromote`, for promotion (M4-PROMO-1). A rule sees the stage in
  its `Input` and may answer differently. Expensive checks belong at the
  artifact, publish and promote stages. The metadata stage uses only cheap
  hints from the document (`VersionInfo.AttestationHint`), so a listing
  never costs one fetch per version. A rule type lists the stages it
  applies at; at the others it is skipped and does not appear in the
  result.
- **The stage is in the cache key only when it matters.** A rule type
  declares `StageInvariant` when it answers the same at the metadata and
  artifact stages. When every rule of a repository is invariant, as
  `min-age` and `osv-malicious` are, a listing's cached decision still
  serves the download that follows, as before. Otherwise the stage is
  folded into the cache key, so a cheap metadata allow can never answer
  a download that needs the full check. Invariance must be declared; the
  default is the safe one. `RegisterRule` refuses invariance on a type
  that applies at only one of those two stages, and only rules judged at
  either of them can put the stage in the key.
- **Publish and promote are never cached.** They are writes, judged once
  on the current state. A publish-time answer must not be served to a
  later read of the same coordinates.
- **The built-in rules do not judge a publish.** A version's upstream
  age and its OSV advisories are facts about a public registry's copy.
  Both still apply to every read of a hosted repository (ADR 0018) and to
  a promotion. So today no publish is refused, and this change alters no
  behaviour of the built-in rules. A characterization test recorded before
  the refactor (`internal/policy/testdata/decisions.golden`, and
  `internal/config/testdata/rules.golden` for parsing and validation)
  pins every verdict, reason, dry-run finding, expiry and message.
- **Hosted repositories judge publishes.** `hosted.Repo.CheckPublish`
  runs `EvaluatePublish` after the upload is stored in the CAS and before
  the metadata transaction. It is called by the npm, PyPI and generic
  publish paths. A refusal is a 403 naming the rule and its reason, in the
  format's error convention. It is audited as `hosted_refuse` and counted
  as `result="refused"` in `stowhouse_hosted_uploads_total`. A repository
  that enforces a rule therefore never records a version the rule
  refuses; the unreferenced blob is left for blob GC, as a conflict's is.
  In a repository in policy dry-run nothing is refused, and the dry-run
  rules that would have refused are recorded on the publish's audit event
  (`dry_run_findings`, `policy_reason`); the rules' outcomes reach the
  metrics as on reads.
  A generic file has no version, so `EvaluatePublish` accepts coordinates
  without one. The OCI publish path adds the same call when it lands
  (M3-OCI-2).
- **Facts.** `VersionInfo` gains `ArtifactDigest`, `Licences` and
  `AttestationHint`, all optional. A new `policy.Facts` interface lets a
  rule ask for stored facts of a kind (attestation, SBOM, scan) by
  coordinates and digest. `Options.Facts` is nil until the subsystems that
  store them exist. A rule type that reads facts declares `NeedsFacts`,
  and `policy.New` refuses such a rule without a facts source, so the
  server fails at startup naming the rule instead of failing every
  request. A typed-nil `Facts` counts as none. A rule that asks anyway
  fails with `ErrNoFacts`, and its `on_error` decides.

## Consequences

- Each M4 rule slice adds files only: a config block with its
  `RegisterRuleType`, a rule with its `RegisterRule`, and tests. Its
  parameters are validated, hashed, stored for runtime rules, diffed and
  editable in the UI without code of its own.
- A parameter change always misses the decision cache; no type can
  forget to hash a field.
- A type registered with config but not with policy passes validation
  and then fails at startup or at apply, naming the type. Registering both
  in the same package's `init` avoids this, and a server test asserts
  that `config.RuleTypes` and `policy.RuleTypeNames` list the same types.
- Metadata filtering by a stage-sensitive rule is only a hint. A version
  whose attestation hint is present but whose bundle fails verification is
  listed in metadata and refused at download. A resolver then fails on a
  403 rather than choosing another version. This is a known deviation
  from ADR 0003's ideal, accepted to keep listings cheap (decision M4,
  "document the metadata pre-filter limitation"). Publish and promotion
  gating keep the enforcing repositories clean.
- Every cached decision is re-evaluated once after the upgrade.
- Publishes to hosted repositories cost one policy evaluation each. With
  today's rules that is a filter over an empty rule list, with no I/O.
