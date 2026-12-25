package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"text/template"
	"text/template/parse"
)

// ParseWebhookTemplate parses a webhook's body_template (ADR 0146): a Go
// text/template over the event, a map with the keys of the documented
// body ("type", "id", "time", "actor", "repositories", "data"). It has
// one function beside the built-in ones, json, which writes its argument
// as JSON, quotes included. It may not define or call other templates, so
// that it cannot recurse.
func ParseWebhookTemplate(src string) (*template.Template, error) {
	if len(src) > MaxWebhookTemplate {
		return nil, fmt.Errorf("is %d bytes long, at most %d", len(src), MaxWebhookTemplate)
	}
	t, err := template.New("body").Option("missingkey=zero").Funcs(template.FuncMap{"json": templateJSON}).Parse(src)
	if err != nil {
		return nil, fmt.Errorf("is not a template: %w", err)
	}
	if len(t.Templates()) != 1 || t.Tree == nil || callsTemplate(t.Root) {
		return nil, errors.New("must not define or call other templates")
	}
	return t, nil
}

func templateJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

// callsTemplate reports whether n holds a {{template}} action.
func callsTemplate(n parse.Node) bool {
	switch n := n.(type) {
	case *parse.TemplateNode:
		return true
	case *parse.ListNode:
		if n == nil {
			return false
		}
		for _, c := range n.Nodes {
			if callsTemplate(c) {
				return true
			}
		}
	case *parse.IfNode:
		return callsTemplate(n.List) || callsTemplate(n.ElseList)
	case *parse.RangeNode:
		return callsTemplate(n.List) || callsTemplate(n.ElseList)
	case *parse.WithNode:
		return callsTemplate(n.List) || callsTemplate(n.ElseList)
	}
	return false
}
