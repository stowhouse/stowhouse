package usage

import "github.com/stowhouse/stowhouse/internal/metrics"

// usageMetrics are the usage metrics (ADR 0044, section 7). A nil
// *usageMetrics records nothing.
type usageMetrics struct {
	bytes       *metrics.GaugeVec
	files       *metrics.GaugeVec
	limit       *metrics.GaugeVec
	nsBytes     *metrics.GaugeVec
	nsFiles     *metrics.GaugeVec
	nsLimit     *metrics.GaugeVec
	corrections *metrics.CounterVec
	runs        *metrics.CounterVec
}

func newMetrics(r *metrics.Registry) *usageMetrics {
	return &usageMetrics{
		bytes: r.NewGaugeVec("stowhouse_repository_usage_bytes",
			"Logical bytes a repository holds: the sizes of its files, cached artifacts, manifests and blob links, shared blobs counted in full.", "repo"),
		files: r.NewGaugeVec("stowhouse_repository_usage_files",
			"Files, cached artifacts, manifests and blob links a repository holds.", "repo"),
		limit: r.NewGaugeVec("stowhouse_repository_quota_bytes",
			"Operator-set storage limit of a repository: kind quota refuses publishes over it, kind cache evicts down to it.", "repo", "kind"),
		nsBytes: r.NewGaugeVec("stowhouse_repository_namespace_usage_bytes",
			"Logical bytes a namespace of a hosted repository holds; only namespaces that have a limit (quota.namespaces).", "repo", "namespace"),
		nsFiles: r.NewGaugeVec("stowhouse_repository_namespace_usage_files",
			"Files, manifests and blob links a namespace of a hosted repository holds; only namespaces that have a limit.", "repo", "namespace"),
		nsLimit: r.NewGaugeVec("stowhouse_repository_namespace_quota_bytes",
			"Operator-set storage limit of a namespace of a hosted repository (quota.namespaces): publishes over it are refused.", "repo", "namespace"),
		corrections: r.NewCounterVec("stowhouse_usage_reconcile_corrections_total",
			"Repositories whose stored usage a reconcile found drifted and corrected.", "repo"),
		runs: r.NewCounterVec("stowhouse_usage_reconcile_runs_total",
			"Usage reconcile runs, by result (success or error).", "result"),
	}
}

// show sets e's series, removing old's limit series when its kind
// changed or went away.
func (m *usageMetrics) show(e, old Entry) {
	m.bytes.With(e.Repo).Set(float64(e.Bytes))
	m.files.With(e.Repo).Set(float64(e.Files))
	if old.LimitKind != "" && old.LimitKind != e.LimitKind {
		m.limit.Delete(old.Repo, old.LimitKind)
	}
	if e.LimitKind != "" {
		m.limit.With(e.Repo, e.LimitKind).Set(float64(e.LimitBytes))
	}
	// Only namespaces with a limit are in a List entry, so the series
	// are bounded by the configuration.
	now := map[string]bool{}
	for _, n := range e.Namespaces {
		now[n.Namespace] = true
		m.nsBytes.With(e.Repo, n.Namespace).Set(float64(n.Bytes))
		m.nsFiles.With(e.Repo, n.Namespace).Set(float64(n.Files))
		m.nsLimit.With(e.Repo, n.Namespace).Set(float64(n.LimitBytes))
	}
	for _, n := range old.Namespaces {
		if !now[n.Namespace] {
			m.hideNamespace(old.Repo, n.Namespace)
		}
	}
}

func (m *usageMetrics) hideNamespace(repo, ns string) {
	m.nsBytes.Delete(repo, ns)
	m.nsFiles.Delete(repo, ns)
	m.nsLimit.Delete(repo, ns)
}

// hide removes e's series.
func (m *usageMetrics) hide(e Entry) {
	m.bytes.Delete(e.Repo)
	m.files.Delete(e.Repo)
	if e.LimitKind != "" {
		m.limit.Delete(e.Repo, e.LimitKind)
	}
	for _, n := range e.Namespaces {
		m.hideNamespace(e.Repo, n.Namespace)
	}
}

func (m *usageMetrics) corrected(repo string) {
	if m != nil {
		m.corrections.With(repo).Inc()
	}
}

func (m *usageMetrics) ran(result string) {
	if m != nil {
		m.runs.With(result).Inc()
	}
}
