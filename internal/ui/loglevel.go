package ui

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/loglevel"
	"github.com/stowhouse/stowhouse/internal/session"
)

// LogLevelPath takes the settings page's form that changes the level of
// the operational log (ADR 0155).
const LogLevelPath = SettingsPath + "/log-level"

// logLevelExpiries are the form's choices of how long a change applies;
// the first is preselected.
var logLevelExpiries = []struct {
	Value, Label string
	d            time.Duration
}{
	{"1h", "1 hour", time.Hour},
	{"15m", "15 minutes", 15 * time.Minute},
	{"4h", "4 hours", 4 * time.Hour},
	{"24h", "24 hours", 24 * time.Hour},
	{"never", "Until changed", 0},
}

type logLevelComponent struct{ Name, Level string }

// logLevelView is the settings page's section on the log level.
type logLevelView struct {
	loglevel.Status
	// CanChange is whether the viewer may change it.
	CanChange bool
	// InForce are the component levels in force, by name.
	InForce []logLevelComponent
	// Levels and Expiries are the form's choices.
	Levels   []string
	Expiries any
}

// logLevelView returns the section, or nil where the level cannot be
// changed at runtime.
func (h *Handler) logLevelView(id session.Identity) *logLevelView {
	if h.logLevel == nil || !h.logLevel.Enabled() {
		return nil
	}
	v := &logLevelView{Status: h.logLevel.Status(), CanChange: api.Authorize(id, api.ActionLogLevel) == nil,
		Levels: []string{"debug", "info", "warn", "error"}, Expiries: logLevelExpiries}
	for name, level := range v.Components {
		v.InForce = append(v.InForce, logLevelComponent{name, level})
	}
	slices.SortFunc(v.InForce, func(a, b logLevelComponent) int { return strings.Compare(a.Name, b.Name) })
	return v
}

// parseLogComponents reads "oidc=debug, upstream=debug". ok is false for
// text that is not of that form.
func parseLogComponents(s string) (map[string]string, bool) {
	out := map[string]string{}
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, level, found := strings.Cut(part, "=")
		if !found {
			return nil, false
		}
		out[strings.TrimSpace(name)] = strings.TrimSpace(level)
	}
	return out, true
}

func (h *Handler) setLogLevel(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := api.Authorize(id, api.ActionLogLevel); err != nil {
		h.fail(w, r, id, err)
		return
	}
	if h.logLevel == nil || !h.logLevel.Enabled() {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "The log level cannot be changed at runtime on this server."})
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	var c loglevel.Change
	done := "reset"
	if r.PostForm.Get("reset") == "" {
		done = "set"
		components, ok := parseLogComponents(r.PostForm.Get("components"))
		if !ok {
			h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Field: "components",
				Message: "Components are written as name=level, separated by commas, such as oidc=debug, upstream=debug."})
			return
		}
		c = loglevel.Change{Level: r.PostForm.Get("level"), Components: components}
		if c.Level == "" && len(components) == 0 {
			h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Field: "level",
				Message: "Choose a level or name a component; to go back to the configuration file's level, remove the override."})
			return
		}
		i := slices.IndexFunc(logLevelExpiries, func(e struct {
			Value, Label string
			d            time.Duration
		}) bool {
			return e.Value == r.PostForm.Get("expires")
		})
		if i < 0 {
			h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Field: "expires", Message: "Choose one of the listed durations."})
			return
		}
		c.TTL = logLevelExpiries[i].d
	}
	if _, err := h.logLevel.Set(r.Context(), id.Principal, c); err != nil {
		if p, ok := api.LogLevelProblem(err); ok {
			h.problem(w, r, id, p)
			return
		}
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, SettingsPath+"?"+url.Values{"done": {done}}.Encode()+"#log-level", http.StatusSeeOther)
}
