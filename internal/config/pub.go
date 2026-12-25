package config

// FormatPub is the repository of Dart and Flutter packages that `dart pub`
// and `flutter pub` read: the hosted pub repository specification, version 2
// (ADR 0150).
const FormatPub = "pub"

// DefaultPubURL is the upstream url default for a pub repository: pub.dev,
// which also serves its archives from that host.
const DefaultPubURL = "https://pub.dev"

// RulePubChecksum is the rule on the audit event of an archive that does not
// have the archive_sha256 its repository states. Its ':' keeps it from being
// a configured rule's name.
const RulePubChecksum = "pub:checksum"
