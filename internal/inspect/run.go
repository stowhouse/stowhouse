package inspect

import (
	"context"
	"io"
	"strings"
)

// Archive inspects one stored file: an archive (zip, or tar under gzip,
// zstd or bzip2, or bare), read with what is nested in it, or any other
// file, which is looked at as it is. name is the file's name, which says
// what a file that is no archive is, and size its length, or -1.
//
// The error wraps ErrLimit for content over opt.Limits, ErrFormat for an
// archive that cannot be read at its top level, or is ctx's or r's.
func Archive(ctx context.Context, opt Options, name string, r io.Reader, size int64) (*Inventory, error) {
	inv := &Inventory{}
	w := newWalker(ctx, opt, inv, "")
	w.root = name
	var cs []Component
	w.found = func(_ string, found []Component) { cs = append(cs, found...) }
	if err := w.archive("", "", sourceReader{r}, size, 1); err != nil {
		return nil, err
	}
	if len(cs) > opt.Limits.MaxComponents {
		return nil, limitErr("more than %d components", opt.Limits.MaxComponents)
	}
	inv.Components = cs
	// A file that is no archive was read under no path of its own.
	base := name[strings.LastIndexByte(name, '/')+1:]
	for i := range inv.Components {
		if inv.Components[i].Path == "" {
			inv.Components[i].Path = base
		}
	}
	for i := range inv.Secrets {
		if inv.Secrets[i].Path == "" {
			inv.Secrets[i].Path = base
		}
	}
	inv.finish()
	return inv, nil
}

func newWalker(ctx context.Context, opt Options, inv *Inventory, layer string) *walker {
	w := &walker{ctx: ctx, opt: opt, inv: inv, layer: layer}
	w.secret = func(s Secret) {
		if len(inv.Secrets) < opt.Limits.MaxSecrets {
			inv.Secrets = append(inv.Secrets, s)
		}
	}
	return w
}

// Layer is one layer of a container image, lowest first.
type Layer struct {
	// Digest is the layer's digest as the manifest names it.
	Digest string
	// Open returns the layer's bytes as stored: a tar archive, bare or
	// under gzip or zstd.
	Open func(ctx context.Context) (io.ReadCloser, error)
}

// Image inspects a container image by its layers: the packages of the file
// system the layers add up to, a file or directory that an upper layer
// removes (a whiteout) or replaces taking its packages with it, and the
// secrets of every layer, removed files included, since a layer that is
// pulled holds them whatever a later one hides.
//
// An error of a layer's Open is returned as it is.
func Image(ctx context.Context, opt Options, layers []Layer) (*Inventory, error) {
	inv := &Inventory{}
	// What the layers so far hold, by the file it was read from.
	files := map[string][]Component{}
	release := map[string]OS{}
	seen := map[[2]string]bool{}
	count := 0
	for _, l := range layers {
		w := newWalker(ctx, opt, inv, l.Digest)
		added := map[string][]Component{}
		addedOS := map[string]OS{}
		type removal struct {
			path   string
			opaque bool
		}
		var removals []removal
		w.found = func(top string, cs []Component) { added[top] = append(added[top], cs...) }
		w.os = func(p string, o OS) { addedOS[p] = o }
		w.removed = func(p string, opaque bool) { removals = append(removals, removal{p, opaque}) }
		// A file the layer holds replaces the one below, packages or none.
		w.present = func(p string) {
			_, below := files[p]
			_, here := added[p]
			if below || here {
				added[p] = nil
			}
			delete(addedOS, p)
			delete(release, p)
		}
		// The same secret in the same file of several layers is one, of the
		// lowest.
		w.secret = func(s Secret) {
			k := [2]string{s.Rule, s.Path}
			if !seen[k] && len(inv.Secrets) < opt.Limits.MaxSecrets {
				seen[k] = true
				inv.Secrets = append(inv.Secrets, s)
			}
		}
		rc, err := l.Open(ctx)
		if err != nil {
			return nil, err
		}
		err = w.stream("", "", sourceReader{rc}, -1, 1, 0)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		// Whiteouts hide what the layers below hold, never the layer's own
		// files, wherever in the layer they stand.
		for _, r := range removals {
			for p := range files {
				if !r.opaque && p == r.path || strings.HasPrefix(p, r.path+"/") || r.opaque && r.path == "" {
					delete(files, p)
				}
			}
			for p := range release {
				if !r.opaque && p == r.path || strings.HasPrefix(p, r.path+"/") || r.opaque && r.path == "" {
					delete(release, p)
				}
			}
		}
		for p, cs := range added {
			count += len(cs) - len(files[p])
			files[p] = cs
		}
		for p, o := range addedOS {
			release[p] = o
		}
		if count > 4*opt.Limits.MaxComponents {
			return nil, limitErr("more than %d components", opt.Limits.MaxComponents)
		}
	}
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		if o, ok := release[p]; ok {
			inv.OS = &o
			break
		}
	}
	for _, cs := range files {
		inv.Components = append(inv.Components, cs...)
	}
	if len(inv.Components) > opt.Limits.MaxComponents {
		return nil, limitErr("more than %d components", opt.Limits.MaxComponents)
	}
	inv.finish()
	return inv, nil
}
