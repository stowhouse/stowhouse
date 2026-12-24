package session

import "strings"

// product is a name in a User-Agent header and what to call it.
type product struct{ token, name string }

// Most browsers name the ones they descend from too, so the order matters.
var (
	browsers = []product{
		{"Edg/", "Edge"}, {"EdgA/", "Edge"}, {"EdgiOS/", "Edge"}, {"OPR/", "Opera"},
		{"Firefox/", "Firefox"}, {"FxiOS/", "Firefox"},
		{"Chrome/", "Chrome"}, {"CriOS/", "Chrome"}, {"Safari/", "Safari"},
	}
	systems = []product{
		{"Android", "Android"}, {"iPhone", "iOS"}, {"iPad", "iOS"}, {"Windows", "Windows"},
		{"Mac OS X", "macOS"}, {"CrOS", "ChromeOS"}, {"Linux", "Linux"},
	}
)

// otherBrowser is a client browserName does not know.
const otherBrowser = "another client"

// browserName names the browser and system of a User-Agent header, such as
// "Firefox on Linux", so that people can tell their sessions apart. It is one
// of a few fixed texts and never quotes the header, which anybody can fill
// with anything and which tells more about a person than this needs (ADR 0122).
func browserName(userAgent string) string {
	if userAgent == "" {
		return ""
	}
	name := func(ps []product) string {
		for _, p := range ps {
			if strings.Contains(userAgent, p.token) {
				return p.name
			}
		}
		return ""
	}
	b, s := name(browsers), name(systems)
	switch {
	case b == "":
		return otherBrowser
	case s == "":
		return b
	}
	return b + " on " + s
}
