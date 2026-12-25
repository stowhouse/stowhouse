package config

// FormatGitLFS is a Git LFS server: the batch API with the basic transfer
// adapter and file locking, for the large files of Git repositories
// (ADR 0148). Hosted only.
const FormatGitLFS = "gitlfs"

// gitLFSPolicyMsg refuses policy rules on a gitlfs repository: accepted,
// they would look as if they protected something.
const gitLFSPolicyMsg = "a gitlfs repository cannot have policy rules: an object is named by the SHA-256 of its content and has no " +
	"version, which every rule judges, so no rule would be applied; limit who writes with token scopes and path patterns"
