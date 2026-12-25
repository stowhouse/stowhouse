package config

// FormatSwift is the Swift package registry that SwiftPM reads and publishes
// to: the registry service specification of SE-0292, with the publishing of
// SE-0321 and the signatures of SE-0391 (ADR 0149).
const FormatSwift = "swift"

// RuleSwiftChecksum is the rule on the audit event of a source archive that
// does not have the checksum its registry states. Its ':' keeps it from
// being a configured rule's name.
const RuleSwiftChecksum = "swift:checksum"
