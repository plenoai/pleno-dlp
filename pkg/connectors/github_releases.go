package connectors

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"

	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/sources"
	"github.com/plenoai/pleno-dlp/pkg/termsafe"
)

const (
	githubSurfaceRelease           = "release"
	githubReleaseConcurrency       = 8
	githubDefaultReleaseAssetBytes = 500 << 20
	githubReleaseAssetAttempts     = 3
	githubReleaseAssetTimeout      = 30 * time.Minute
)

type githubRelease struct {
	ID      int64                `json:"id"`
	TagName string               `json:"tag_name"`
	Name    string               `json:"name"`
	Body    string               `json:"body"`
	HTMLURL string               `json:"html_url"`
	Assets  []githubReleaseAsset `json:"assets"`
}

type githubReleaseAsset struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	Size      int64  `json:"size"`
	UpdatedAt string `json:"updated_at"`
}

// scanGitHubReleases scans release notes and every uploaded asset of the
// selected repositories. Archives are expanded by the engine.
func scanGitHubReleases(ctx context.Context, cfg Config, auth githubTokenProvider, apiBase, org, repo string, emit Emit) error {
	limit := int64(githubDefaultReleaseAssetBytes)
	if raw := cfg["release_asset_max_bytes"]; raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			return fmt.Errorf("github: release_asset_max_bytes must be positive, got %q", raw)
		}
		limit = n
	}
	cli := newGitHubClient(apiBase, auth)
	repos, _, _, err := githubEnumerateRepos(ctx, cli, cfg, org, repo)
	if err != nil {
		return err
	}
	state, err := githubSurfaceState(cfg)
	if err != nil {
		return err
	}
	previous := state.Surfaces[githubSurfaceRelease]
	next := make(map[string]githubRepoIncrementalState, len(previous))
	for key, value := range previous {
		next[key] = value
	}
	state.Surfaces[githubSurfaceRelease] = next

	var mu sync.Mutex
	var failures []engine.ScanFailure
	fail := func(source string, err error) {
		mu.Lock()
		defer mu.Unlock()
		failures = append(failures, engine.ScanFailure{Kind: engine.FailureSource, Source: source, Err: err})
	}
	done := func(key, version string) {
		mu.Lock()
		defer mu.Unlock()
		next[key] = githubRepoIncrementalState{PushedAt: version}
	}
	type item struct {
		repo    githubRepoRef
		release githubRelease
		asset   githubReleaseAsset
	}
	var items []item
	lists := make([][]githubRelease, len(repos))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(githubReleaseConcurrency)
	for i, r := range repos {
		g.Go(func() error {
			path := fmt.Sprintf("/repos/%s/%s/releases?per_page=100", url.PathEscape(r.Owner.Login), url.PathEscape(r.Name))
			releases, err := githubPages[githubRelease](gctx, cli, path)
			if err != nil {
				if gctx.Err() != nil {
					return gctx.Err()
				}
				fail("github:releases/"+r.Owner.Login+"/"+r.Name, err)
				return nil
			}
			lists[i] = releases
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	for i, r := range repos {
		for _, rel := range lists[i] {
			key := "notes:" + strconv.FormatInt(rel.ID, 10)
			version := githubTextHash(rel.Name + "\n" + rel.Body)
			if previous[key].PushedAt != version {
				if text := strings.TrimSpace(rel.Name + "\n" + rel.Body); text != "" {
					if err := emit([]byte(text), githubReleaseMeta(r, rel, "notes")); err != nil {
						return err
					}
				}
				done(key, version)
			}
			for _, a := range rel.Assets {
				if previous["asset:"+strconv.FormatInt(a.ID, 10)].PushedAt != a.UpdatedAt || a.UpdatedAt == "" {
					items = append(items, item{r, rel, a})
				}
			}
		}
	}
	termsafe.Fprintf(os.Stderr, "github: release assets: %d to scan\n", len(items))

	// Assets are held in memory, so concurrency is bounded by bytes as well:
	// small assets run in parallel, one at the size limit runs alone.
	budget := semaphore.NewWeighted(limit)
	g, gctx = errgroup.WithContext(ctx)
	g.SetLimit(githubReleaseConcurrency)
	for _, it := range items {
		g.Go(func() error {
			source := "github:release-asset/" + it.repo.Owner.Login + "/" + it.repo.Name + "/" + it.release.TagName + "/" + it.asset.Name
			if it.asset.Size > limit {
				fail(source, fmt.Errorf("github: release asset is %d bytes, over the %d byte limit", it.asset.Size, limit))
				return nil
			}
			weight := max(it.asset.Size, 1)
			if err := budget.Acquire(gctx, weight); err != nil {
				return err
			}
			defer budget.Release(weight)
			data, err := cli.downloadAsset(gctx, it.asset.URL, limit)
			if err != nil {
				if gctx.Err() != nil {
					return gctx.Err()
				}
				fail(source, err)
				return nil
			}
			// File names are scanned as well.
			if err := emit([]byte(it.asset.Name), githubReleaseMeta(it.repo, it.release, it.asset.Name+" (name)")); err != nil {
				return err
			}
			if len(data) > 0 {
				if err := emit(data, githubReleaseMeta(it.repo, it.release, it.asset.Name)); err != nil {
					return err
				}
			}
			done("asset:"+strconv.FormatInt(it.asset.ID, 10), it.asset.UpdatedAt)
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	return errors.Join(githubDegraded(failures), storeGitHubSurfaceState(ctx, cfg, state))
}

func githubReleaseMeta(r githubRepoRef, rel githubRelease, file string) sources.Metadata {
	path := "release:" + rel.TagName + "/" + file
	return sources.Metadata{GitHub: &sources.GitHubMeta{
		Repository: r.Owner.Login + "/" + r.Name, Owner: r.Owner.Login, Repo: r.Name,
		Link: rel.HTMLURL, File: path, Path: path, Entity: "release", Part: file,
		Visibility: githubVisibility(r),
	}}
}

// downloadAsset fetches an asset through the API, then follows its redirect to
// object storage anonymously.
func (c *githubClient) downloadAsset(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	var last error
	for attempt := range githubReleaseAssetAttempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * time.Second):
			}
		}
		data, retry, err := c.downloadAssetOnce(ctx, rawURL, limit)
		if err == nil || !retry || ctx.Err() != nil {
			return data, err
		}
		last = err
	}
	return nil, last
}

func (c *githubClient) downloadAssetOnce(ctx context.Context, rawURL string, limit int64) (data []byte, retry bool, err error) {
	target, err := c.resolveURL(rawURL)
	if err != nil {
		return nil, false, err
	}
	if err := c.waitForBucket(ctx); err != nil {
		return nil, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Accept", "application/octet-stream")
	if c.auth != nil {
		token, err := c.auth.Token(ctx)
		if err != nil {
			return nil, false, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	noFollow := &http.Client{Timeout: githubReleaseAssetTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Do(req)
	if err != nil {
		return nil, true, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		location, err := resp.Location()
		if err != nil {
			return nil, false, err
		}
		if location.Scheme != req.URL.Scheme || location.User != nil {
			return nil, false, errors.New("github: rejected release asset redirect")
		}
		storage, err := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
		if err != nil {
			return nil, false, err
		}
		if resp, err = noFollow.Do(storage); err != nil {
			// The storage URL is signed, so it stays out of errors.
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return nil, true, fmt.Errorf("github: release asset storage: %w", err)
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		transient := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		return nil, transient, fmt.Errorf("github: release asset download status %d", resp.StatusCode)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, true, fmt.Errorf("github: release asset read: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, false, fmt.Errorf("github: release asset exceeds the %d byte limit", limit)
	}
	return data, false, nil
}
