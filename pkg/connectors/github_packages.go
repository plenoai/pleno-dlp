package connectors

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"

	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/sources"
	"github.com/plenoai/pleno-dlp/pkg/sources/dockerimage"
	"github.com/plenoai/pleno-dlp/pkg/termsafe"
)

const (
	githubSurfaceContainerLayer = "container-layer"
	// Layers scanned without binaries are not covered for a scan with them.
	githubSurfaceContainerLayerBinary = "container-layer-binary"
	githubContainerRegistry           = "ghcr.io"
	githubLayerConcurrency            = 8
)

type githubPackage struct {
	Name       string `json:"name"`
	Visibility string `json:"visibility"`
	Owner      struct {
		Login string `json:"login"`
	} `json:"owner"`
	Repository *githubRepoRef `json:"repository"`
}

type githubPackageVersion struct {
	Name string `json:"name"` // manifest digest
}

// githubRegistryAuth presents the API identity to the registry. It asks the
// provider each time, so GitHub App installation tokens are refreshed.
type githubRegistryAuth struct {
	ctx      context.Context
	provider githubTokenProvider
}

func (a githubRegistryAuth) Authorization() (*authn.AuthConfig, error) {
	value, err := a.provider.Token(a.ctx)
	if err != nil {
		return nil, err
	}
	return &authn.AuthConfig{Auth: base64.StdEncoding.EncodeToString([]byte("x-access-token:" + value))}, nil
}

// githubRegistryHost maps the API origin to its container registry:
// ghcr.io for github.com, containers.<host> for GitHub Enterprise.
func githubRegistryHost(cfg Config, apiBase string) (string, error) {
	if host := cfg["container_registry"]; host != "" {
		return host, nil
	}
	if strings.TrimRight(apiBase, "/") == githubDefaultAPIBase {
		return githubContainerRegistry, nil
	}
	u, err := url.Parse(apiBase)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("github: invalid api_base %q", apiBase)
	}
	return "containers." + strings.TrimPrefix(u.Host, "api."), nil
}

// scanGitHubPackages scans every version of the container packages owned by
// the selected org, users or repository. A layer shared by versions or
// packages is fetched once.
func scanGitHubPackages(ctx context.Context, cfg Config, auth githubTokenProvider, apiBase string, emit Emit) error {
	host, err := githubRegistryHost(cfg, apiBase)
	if err != nil {
		return err
	}
	cli := newGitHubClient(apiBase, auth)
	refs, failures, err := githubPackageRefs(ctx, cli, cfg, host)
	if err != nil {
		return err
	}
	termsafe.Fprintf(os.Stderr, "github: container packages: %d version(s)\n", len(refs))
	if len(refs) == 0 {
		return githubDegraded(failures)
	}
	src := &dockerimage.Source{Auth: githubRegistryAuth{ctx, auth}}
	raw, err := json.Marshal(dockerimage.Config{
		Images: refs, AllPlatforms: true, IncludeBinary: parseBool(cfg["include_package_binaries"]),
	})
	if err != nil {
		return err
	}
	if err := src.Init(ctx, "github", 0, 0, false, raw, githubLayerConcurrency); err != nil {
		return err
	}

	state, err := githubSurfaceState(cfg)
	if err != nil {
		return err
	}
	surface := githubSurfaceContainerLayer
	if parseBool(cfg["include_package_binaries"]) {
		surface = githubSurfaceContainerLayerBinary
	}
	previous := state.Surfaces[surface]
	next := make(map[string]githubRepoIncrementalState, len(previous))
	for key, value := range previous {
		next[key] = value
	}
	state.Surfaces[surface] = next
	scanned := make(map[string]bool, len(previous))
	for key := range previous {
		scanned[key] = true
	}
	seed, err := json.Marshal(map[string]any{"version": 1, "layers": scanned})
	if err != nil {
		return err
	}
	if err := src.SetIncrementalState(seed); err != nil {
		return err
	}
	lastFlush := time.Now()
	src.LayerDone = func(key string) {
		next[key] = githubRepoIncrementalState{}
		flush := IncrementalFlushFromContext(ctx)
		if flush == nil || time.Since(lastFlush) < githubIncrementalFlushInterval {
			return
		}
		lastFlush = time.Now()
		if data, err := json.Marshal(state); err == nil {
			if err := flush(data); err != nil {
				termsafe.Fprintf(os.Stderr, "WARN: github incremental flush failed: %v\n", err)
			}
		}
	}
	walkErr := src.Walk(ctx, func(c *sources.Chunk) error { return emit(c.Data, c.SourceMetadata) })
	gap, fatal := engine.PartitionDegradedErrors(walkErr)
	if fatal != nil {
		return fatal
	}
	if gap != nil {
		failures = append(failures, gap.Failures...)
	}
	return errors.Join(githubDegraded(failures), storeGitHubSurfaceState(ctx, cfg, state))
}

// githubPackageRefs lists immutable digest references. A package that cannot
// be listed is a gap; packages of other owners continue.
func githubPackageRefs(ctx context.Context, cli *githubClient, cfg Config, host string) ([]string, []engine.ScanFailure, error) {
	type owner struct{ kind, login string }
	var owners []owner
	repo := cfg["repo"]
	switch {
	case cfg["org"] != "":
		owners = []owner{{"orgs", cfg["org"]}}
	case repo != "":
		login, _, _ := strings.Cut(repo, "/")
		var account struct {
			Type string `json:"type"`
		}
		if _, err := cli.getJSON(ctx, "/users/"+url.PathEscape(login), &account); err != nil {
			return nil, nil, fmt.Errorf("github: get owner %s: %w", login, err)
		}
		kind := "users"
		if account.Type == "Organization" {
			kind = "orgs"
		}
		owners = []owner{{kind, login}}
	default:
		for _, u := range splitList(cfg["user"]) {
			owners = append(owners, owner{"users", u})
		}
	}
	var refs []string
	var failures []engine.ScanFailure
	for _, o := range owners {
		base := "/" + o.kind + "/" + url.PathEscape(o.login) + "/packages"
		packages, err := githubPages[githubPackage](ctx, cli, base+"?package_type=container&per_page=100")
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			failures = append(failures, engine.ScanFailure{Kind: engine.FailureSource, Source: "github:packages/" + o.login, Err: githubPackagesError(o.login, err)})
			continue
		}
		for _, p := range packages {
			selected, err := githubPackageSelected(cfg, repo, p)
			if err != nil {
				return nil, nil, err
			}
			if !selected {
				continue
			}
			versions, err := githubPages[githubPackageVersion](ctx, cli, base+"/container/"+githubPackagePath(p.Name)+"/versions?per_page=100")
			if err != nil {
				if ctx.Err() != nil {
					return nil, nil, ctx.Err()
				}
				failures = append(failures, engine.ScanFailure{Kind: engine.FailureSource, Source: "github:packages/" + o.login + "/" + p.Name, Err: err})
				continue
			}
			for _, v := range versions {
				refs = append(refs, host+"/"+strings.ToLower(o.login+"/"+p.Name)+"@"+v.Name)
			}
		}
	}
	slices.Sort(refs)
	return slices.Compact(refs), failures, nil
}

// githubPackagePath escapes a package name; nested names need %2F.
func githubPackagePath(name string) string { return url.PathEscape(name) }

// githubPackageSelected applies the repository filters to the package's linked
// repository. An unlinked package matches only when no include filter is set.
func githubPackageSelected(cfg Config, repo string, p githubPackage) (bool, error) {
	if p.Repository == nil || p.Repository.Name == "" {
		return repo == "" && cfg["include_repo_globs"] == "", nil
	}
	if repo != "" {
		return strings.EqualFold(p.Repository.Owner.Login+"/"+p.Repository.Name, repo), nil
	}
	selected, _, err := githubFilterRepos(cfg, []githubRepoRef{*p.Repository})
	return len(selected) == 1, err
}

// githubPackagesError names the likely cause, because the Packages API
// answers 403 for a missing scope and for a missing SSO authorization alike.
func githubPackagesError(owner string, err error) error {
	var api *githubAPIError
	if !errors.As(err, &api) || (api.Status != http.StatusForbidden && api.Status != http.StatusUnauthorized) {
		return err
	}
	return fmt.Errorf("%w (container packages need a classic PAT with read:packages, authorized for SSO on %s)", err, owner)
}

func githubPages[T any](ctx context.Context, cli *githubClient, next string) ([]T, error) {
	var all []T
	for next != "" {
		var page []T
		resp, err := cli.getJSON(ctx, next, &page)
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		next = parseLinkHeader(resp.Header.Get("Link"))
	}
	return all, nil
}

func githubDegraded(failures []engine.ScanFailure) error {
	if len(failures) == 0 {
		return nil
	}
	return &engine.DegradedError{Total: len(failures), Counts: map[engine.FailureKind]int{engine.FailureSource: len(failures)}, Failures: failures}
}

// githubSurfaceState loads the state an earlier surface of this run already
// advanced, or the previous run's.
func githubSurfaceState(cfg Config) (*githubIncrementalState, error) {
	raw := cfg[configKeyIncrementalNextState]
	if raw == "" {
		raw = cfg[configKeyIncrementalPreviousState]
	}
	state, err := loadGitHubIncrementalState(raw)
	if err != nil || state != nil {
		return state, err
	}
	return &githubIncrementalState{Version: 3, Surfaces: map[string]map[string]githubRepoIncrementalState{}}, nil
}

func storeGitHubSurfaceState(ctx context.Context, cfg Config, state *githubIncrementalState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	cfg[configKeyIncrementalNextState] = string(data)
	if flush := IncrementalFlushFromContext(ctx); flush != nil {
		return flush(data)
	}
	return nil
}
