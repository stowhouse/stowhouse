package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/evaluate"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/session"
)

// evaluateRepos finds the repositories the evaluation endpoint asks
// through the router, as a client's request does. It asks what a group
// asks its members through: the complete handler, authorization included,
// without the access log's note.
type evaluateRepos struct{ s *Server }

func (e evaluateRepos) Repository(name string) (evaluate.Repository, bool) {
	route := e.s.router.snapshot()[name]
	if route == nil {
		return evaluate.Repository{}, false
	}
	return evaluate.Repository{Config: route.repo, Handler: route.member}, true
}

// versionEvaluator is the api.Evaluator of the view of refused versions
// (ADR 0105). It shares the endpoint's Service, and so its limits.
type versionEvaluator struct{ s *evaluate.Service }

// EvaluateVersion asks as the signed-in person, or as the token, that id
// is: with the rights a personal token of theirs has at most.
func (v versionEvaluator) EvaluateVersion(ctx context.Context, id session.Identity, repo string, c coord.Coordinates) (api.CurrentVerdict, error) {
	who := auth.IdentityFrom(auth.WithUser(ctx, id.Principal, auth.NewOwnerRights(string(id.Role), id.RepositoryRoles)))
	res, err := v.s.Evaluate(ctx, evaluate.Caller{Identity: who, Limited: api.Limited(id)},
		evaluate.Request{Repo: repo, Items: []evaluate.Item{{Coordinates: c}}})
	unknown := func(why string) (api.CurrentVerdict, error) {
		return api.CurrentVerdict{Outcome: string(evaluate.Unknown), Reason: why}, nil
	}
	switch {
	case errors.Is(err, evaluate.ErrBusy):
		return api.CurrentVerdict{}, fmt.Errorf("server: evaluate: %w", api.ErrEvaluatorBusy)
	case errors.Is(err, evaluate.ErrNotFound):
		return unknown("the repository is not served any more")
	case errors.Is(err, evaluate.ErrInvalid):
		// An apt or rpm version, say, which only a file's path names.
		return unknown("the version cannot be evaluated by its name alone")
	case err != nil:
		return api.CurrentVerdict{}, fmt.Errorf("server: evaluate: %w", err)
	}
	r := res[0]
	out := api.CurrentVerdict{Outcome: string(r.Outcome), Rule: r.Rule, Reason: r.Reason, Missing: r.Missing}
	for _, x := range r.Rules {
		if verdict := policy.Verdict(x.Outcome); x.Enforced && (verdict == policy.Deny || verdict == policy.Hold) {
			out.Refusing = append(out.Refusing, api.RefusingRule{Name: x.Name, Type: x.Type, Verdict: verdict, Reason: x.Reason,
				Failed: x.Failed, Advisories: x.Advisories})
		}
	}
	return out, nil
}

// mountEvaluate mounts evaluate.Path (ADR 0091), answered by svc.
func (s *Server) mountEvaluate(mux *http.ServeMux, svc *evaluate.Service) {
	evaluate.NewHandler(evaluate.HandlerOptions{Service: svc, Auth: s.authn,
		TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(), Logger: s.log}).
		Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
}
