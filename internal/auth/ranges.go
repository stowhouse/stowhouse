package auth

import (
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
)

// Address ranges of tokens (allowed_cidrs, ADR 0130).
//
// Invariants:
//   - Whatever resolves a presented credential to an entry checks the entry's
//     ranges against the client's address before anything is done for it:
//     authenticated, linked and Exchange are all there are. A guard inside
//     another one, and code that asks a handler in process, go by the Identity
//     that one of those made.
//   - What is derived from a token keeps its ranges. An exchanged token takes
//     them from its rule at each request, as it does its grants, and a download
//     link carries them. A URL of the blob store cannot, so a token with ranges
//     gets none (Identity.AddressBound).
//   - The answer to a token from elsewhere is the one an unknown token gets,
//     and it charges the same failure budget: whoever found a token does not
//     learn that it is one. The log, the metric and the audit log say why.

// sources are the address ranges a token is accepted from; nil is every
// address.
type sources []netip.Prefix

// newSources parses cidrs, which were validated. One that does not parse
// allows nothing, rather than lifting the limit.
func newSources(cidrs []string) sources {
	if len(cidrs) == 0 {
		return nil
	}
	s := make(sources, 0, len(cidrs))
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			s = append(s, p)
		}
	}
	return s
}

// allow reports whether a client at ip, as audit.ClientIP returns it, may use
// the token. An address that does not parse is in no range.
func (s sources) allow(ip string) bool {
	if s == nil {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return slices.ContainsFunc(s, func(p netip.Prefix) bool { return p.Contains(a) })
}

// strings is s as the configuration has it; nil for every address.
func (s sources) strings() []string {
	if s == nil {
		return nil
	}
	out := make([]string, len(s))
	for i, p := range s {
		out[i] = p.String()
	}
	return out
}

// AddressBound reports whether the token of id is accepted from some addresses
// only. Nothing that works without stowhouse, such as a signed URL of the blob
// store, may then be given to its holder: it would work from anywhere.
func (id Identity) AddressBound() bool { return id.e != nil && id.e.from != nil }

const (
	// addressNoteInterval is the least time between two log lines, and two
	// audit events, about one token used from one address.
	addressNoteInterval = time.Minute
	maxAddressNotes     = 4096
)

// addressNote is a token refused at a client's address (clientKey).
type addressNote struct {
	principal string
	client    netip.Prefix
}

// AddressRefusal is a valid token, or a download link given to one, refused
// because the client's address is not in the token's ranges.
type AddressRefusal struct {
	Principal   string
	OwnerUserID int64
	// Repo is the repository asked for, or "" for another endpoint.
	Repo     string
	ClientIP string
	Allowed  []string
}

// noteAddress tells the operator that e was refused at ip, at most once per
// addressNoteInterval for a token and address: a link can be tried without
// charging the failure budget.
func (a *Authenticator) noteAddress(r *http.Request, repo, ip string, e *entry) {
	if ok, _ := a.addressNotes.take(addressNote{e.name, clientKey(ip)}); !ok {
		return
	}
	ref := AddressRefusal{Principal: e.name, OwnerUserID: e.owner, Repo: repo, ClientIP: ip, Allowed: e.from.strings()}
	a.log.LogAttrs(r.Context(), slog.LevelWarn, "auth: valid token refused: the client's address is not in its allowed_cidrs",
		slog.String("principal", e.name), slog.String("client_ip", ip), slog.String("repo", repo), slog.Any("allowed_cidrs", ref.Allowed))
	if a.onAddressRefused != nil {
		a.onAddressRefused(audit.WithOwner(r.Context(), e.name, e.owner), ref)
	}
}
