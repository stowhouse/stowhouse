package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/stowhouse/stowhouse/internal/auditlog"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const auditUsage = `usage: stowhouse audit verify -config FILE [-json] [-expect SEQ:HASH ...]

Walks the audit log's hash chain (audit.chain) in the database, from the
checkpoint retention left as its anchor to its head, and reports the first
link that does not hold. -expect names a link and the hash it must have, as
a checkpoint kept elsewhere says (the reason of an audit_checkpoint event a
sink received); it may be given more than once. Exit status 4 when the
chain does not hold.
`

// auditExitBroken is the exit status of a chain that does not hold.
const auditExitBroken = 4

// expectFlag collects -expect SEQ:HASH.
type expectFlag map[int64]string

func (e expectFlag) String() string { return "" }

func (e expectFlag) Set(v string) error {
	seq, hash, ok := strings.Cut(v, ":")
	n, err := strconv.ParseInt(seq, 10, 64)
	if b, herr := hex.DecodeString(hash); !ok || err != nil || n <= 0 || herr != nil || len(b) != meta.AuditChainHashSize {
		return fmt.Errorf("%q is not SEQ:HASH with a hash of %d hex digits", v, 2*meta.AuditChainHashSize)
	}
	e[n] = strings.ToLower(hash)
	return nil
}

func auditCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprint(stderr, auditUsage)
		return 2
	}
	var asJSON bool
	expect := expectFlag{}
	cfg, code := loadConfig("audit verify", args[1:], stderr, func(fs *flag.FlagSet) {
		fs.BoolVar(&asJSON, "json", false, "print the report as JSON")
		fs.Var(expect, "expect", "SEQ:HASH a link must have; may be repeated")
	})
	if cfg == nil {
		return code
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	// The keys of a host that only verifies are all in trusted_keys; one
	// that signs has them in the environment, and both count.
	envs := cfg.Audit.Chain.SigningKeyEnvs
	if len(cfg.Audit.Chain.TrustedKeys) > 0 {
		set := envs[:0:0]
		for _, name := range envs {
			if os.Getenv(name) != "" {
				set = append(set, name)
			}
		}
		envs = set
	}
	_, keys, err := auditlog.ChainKeys(envs, cfg.Audit.Chain.TrustedKeys, os.Getenv, os.ReadFile)
	if err != nil {
		return fail(err)
	}
	if len(keys) == 0 {
		return fail(fmt.Errorf("audit.chain names no key to verify checkpoints with: set signing_key_envs or trusted_keys"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ms, err := openMeta(ctx, cfg.Storage.Metadata)
	if err != nil {
		return fail(err)
	}
	defer ms.Close()
	chain, ok := ms.(meta.AuditChain)
	if !ok {
		return fail(fmt.Errorf("the metadata store has no audit chain"))
	}
	rep, err := auditlog.Verify(ctx, auditlog.VerifyOptions{Store: chain, Keys: keys, Keep: cfg.Audit.Retention.Std(), Expect: expect})
	if err != nil {
		return fail(err)
	}
	if asJSON {
		writeJSONOut(stdout, rep)
	} else {
		printAuditReport(stdout, rep)
	}
	if !rep.OK {
		return auditExitBroken
	}
	return 0
}

func printAuditReport(w io.Writer, rep auditlog.Report) {
	from := "the first link"
	if rep.AnchorSeq > 0 {
		from = fmt.Sprintf("the checkpoint at link %d", rep.AnchorSeq)
		if rep.AnchorTime != nil {
			from += ", signed " + rep.AnchorTime.UTC().Format("2006-01-02T15:04:05Z")
		}
	}
	if rep.OK {
		fmt.Fprintf(w, "ok: %d links from %s to the head at %d hold; %d checkpoint signatures verified\n", rep.Verified, from, rep.HeadSeq, rep.Checkpoints)
		fmt.Fprintf(w, "head: %d %s\n", rep.HeadSeq, rep.HeadHash)
	} else {
		b := rep.Break
		fmt.Fprintf(w, "BROKEN at link %d (%s): %s\n", b.Seq, b.Kind, b.Detail)
		if b.AuditID != 0 {
			fmt.Fprintf(w, "audit event: %d\n", b.AuditID)
		}
		fmt.Fprintf(w, "%d links from %s held before it\n", rep.Verified, from)
	}
	if rep.Waiting > 0 {
		fmt.Fprintf(w, "waiting: %d rows are not chained yet\n", rep.Waiting)
	}
	if !rep.Active {
		fmt.Fprintln(w, "the chain is off: new rows are not chained")
	}
	for _, warn := range rep.Warnings {
		fmt.Fprintf(w, "warning: %s\n", warn)
	}
}
