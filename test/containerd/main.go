// Command containerd-client drives containerd's registry client (the
// resolver, fetcher and pusher of core/remotes/docker, which docker,
// BuildKit, nerdctl and the kubelet's pulls go through) as a library, with
// no daemon. It lives in a module of its own, as test/conformance does, so
// containerd's dependencies stay out of stowhouse's go.mod (ADR 0006).
// test/e2e (TestOCIContainerdClient) builds it with `go build` and runs it
// against a booted stowhouse.
//
// Usage:
//
//	containerd-client push <oci-layout> <ref>
//	containerd-client pull <ref> <dir>
//
// push reads the image index that the layout's index.json names and pushes
// it, every platform included, with remotes.PushContent, as `ctr push` and
// nerdctl do. pull resolves ref, fetches the index and every manifest,
// config and layer it reaches into a containerd content store at dir
// (whose blobs/sha256 directory has an OCI layout's shape), verifying each
// digest as containerd's own pull does, and prints the resolved digest.
// Both talk plain HTTP and, when CONTAINERD_CLIENT_USERNAME is set, send it
// and CONTAINERD_CLIENT_PASSWORD on the registry's challenge.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/remotes"
	"github.com/containerd/containerd/v2/core/remotes/docker"
	"github.com/containerd/containerd/v2/plugins/content/local"
	"github.com/containerd/platforms"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "containerd-client:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) != 3 {
		return errors.New("usage: containerd-client push <oci-layout> <ref> | pull <ref> <dir>")
	}
	switch args[0] {
	case "push":
		return push(ctx, args[1], args[2])
	case "pull":
		d, err := pull(ctx, args[1], args[2])
		if err != nil {
			return err
		}
		fmt.Println(d)
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

// resolver is containerd's docker resolver over plain HTTP, with the
// credentials from the environment, if any.
func resolver() remotes.Resolver {
	user, pass := os.Getenv("CONTAINERD_CLIENT_USERNAME"), os.Getenv("CONTAINERD_CLIENT_PASSWORD")
	authz := docker.NewDockerAuthorizer(docker.WithAuthCreds(func(string) (string, string, error) {
		return user, pass, nil
	}))
	return docker.NewResolver(docker.ResolverOptions{
		Hosts: docker.ConfigureDefaultRegistries(
			docker.WithPlainHTTP(docker.MatchAllHosts),
			docker.WithAuthorizer(authz),
		),
	})
}

// push pushes the image index named by the OCI layout's index.json to ref.
// containerd's local content store keeps blobs at blobs/<alg>/<hex>, as an
// OCI layout does, so it reads the layout directly.
func push(ctx context.Context, layout, ref string) error {
	b, err := os.ReadFile(filepath.Join(layout, "index.json")) //nolint:gosec // The caller names the layout.
	if err != nil {
		return err
	}
	var idx ocispec.Index
	if err := json.Unmarshal(b, &idx); err != nil {
		return fmt.Errorf("index.json: %w", err)
	}
	if len(idx.Manifests) != 1 {
		return fmt.Errorf("index.json names %d manifests, want 1", len(idx.Manifests))
	}
	store, err := local.NewStore(layout)
	if err != nil {
		return err
	}
	pusher, err := resolver().Pusher(ctx, ref)
	if err != nil {
		return err
	}
	return remotes.PushContent(ctx, pusher, idx.Manifests[0], store, nil, platforms.All, nil)
}

// pull resolves ref and fetches everything it reaches, every platform
// included, into a content store at dir.
func pull(ctx context.Context, ref, dir string) (string, error) {
	r := resolver()
	name, desc, err := r.Resolve(ctx, ref)
	if err != nil {
		return "", err
	}
	fetcher, err := r.Fetcher(ctx, name)
	if err != nil {
		return "", err
	}
	store, err := local.NewStore(dir)
	if err != nil {
		return "", err
	}
	h := images.Handlers(remotes.FetchHandler(store, fetcher), images.ChildrenHandler(store))
	if err := images.Dispatch(ctx, h, nil, desc); err != nil {
		return "", err
	}
	return desc.Digest.String(), nil
}
