package cmd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/plenoai/pleno-dlp/pkg/sources"
)

type dockerFlags struct {
	images       []string
	imageFile    string
	allPlatforms bool
	binary       bool
	platform     string
	fromDaemon   bool
	username     string
	password     string
	include      []string
	exclude      []string
	maxLayerSize int64
}

var dockerOpts dockerFlags

var scanDockerCmd = &cobra.Command{
	Use:   "docker-image --image <ref>",
	Short: "Scan secrets baked into Docker/OCI image layers and config",
	Long: `Scan a Docker/OCI image for secrets in:
  - image config (ENV, labels, Cmd, Entrypoint)
  - the build history (RUN commands and build args)
  - every text file, archive and path name in every image layer

Repeat --image or pass --image-file to scan several images in one run. Layers
are scanned concurrently (--concurrency), and a layer shared by several images
is fetched once; its findings list every image in source.metadata.images.

By default the image is pulled from the registry using keychain auth
(docker config / credential helpers). Use --from-daemon to load a
locally cached image from the Docker daemon instead.

Examples:
  pleno-dlp scan docker-image --image alpine:3.20
  pleno-dlp scan docker-image --image myregistry.io/app:prod --platform linux/amd64
  pleno-dlp scan docker-image --image myapp:dev --from-daemon
  pleno-dlp scan docker-image --image-file refs.txt --all-platforms --no-verify`,
	Args: cobra.NoArgs,
	RunE: runScanDocker,
}

func init() {
	scanDockerCmd.Flags().StringArrayVar(&dockerOpts.images, "image", nil, "image reference (e.g. docker.io/library/alpine:3.20); repeatable")
	scanDockerCmd.Flags().StringVar(&dockerOpts.imageFile, "image-file", "", "file with one image reference per line ('-' reads stdin; blank lines and # comments are ignored)")
	scanDockerCmd.Flags().BoolVar(&dockerOpts.allPlatforms, "all-platforms", false, "scan every platform, build attestation and BuildKit cache blob of a multi-arch image")
	scanDockerCmd.Flags().BoolVar(&dockerOpts.binary, "include-binary", false, "also scan binary files in layers")
	scanDockerCmd.Flags().StringVar(&dockerOpts.platform, "platform", "", "platform to pull for multi-arch images (e.g. linux/amd64)")
	scanDockerCmd.Flags().BoolVar(&dockerOpts.fromDaemon, "from-daemon", false, "load image from local Docker daemon instead of registry")
	scanDockerCmd.Flags().StringVar(&dockerOpts.username, "username", "", "registry username (default: keychain / docker config)")
	scanDockerCmd.Flags().StringVar(&dockerOpts.password, "password", "", "registry password")
	scanDockerCmd.Flags().StringSliceVar(&dockerOpts.include, "include", nil, "glob(s) to include (matched against layer file paths and basenames)")
	scanDockerCmd.Flags().StringSliceVar(&dockerOpts.exclude, "exclude", nil, "glob(s) to exclude")
	scanDockerCmd.Flags().Int64Var(&dockerOpts.maxLayerSize, "max-layer-size", 0, "read at most this many uncompressed bytes per layer and report the rest as a coverage gap (0 = default 16 GiB)")
	scanDockerCmd.MarkFlagsOneRequired("image", "image-file")
}

func runScanDocker(cmd *cobra.Command, _ []string) error {
	src := sources.New(sources.SourceDockerImage)
	if src == nil {
		return fmt.Errorf("docker-image source is not registered (missing pkg/sources/all import?)")
	}
	images := dockerOpts.images
	if dockerOpts.imageFile != "" {
		listed, err := readImageList(cmd, dockerOpts.imageFile)
		if err != nil {
			return err
		}
		images = append(slices.Clone(images), listed...)
	}
	if len(images) == 0 {
		return errors.New("docker-image: no image references given")
	}
	cfg, err := json.Marshal(map[string]any{
		"images":         images,
		"all_platforms":  dockerOpts.allPlatforms,
		"include_binary": dockerOpts.binary,
		"platform":       dockerOpts.platform,
		"from_daemon":    dockerOpts.fromDaemon,
		"username":       dockerOpts.username,
		"password":       dockerOpts.password,
		"include":        dockerOpts.include,
		"exclude":        dockerOpts.exclude,
		"max_layer_size": dockerOpts.maxLayerSize,
	})
	if err != nil {
		return fmt.Errorf("encode source config: %w", err)
	}
	return runScanCommon(cmd, src, cfg, "docker-image")
}

func readImageList(cmd *cobra.Command, path string) ([]string, error) {
	var in io.Reader = cmd.InOrStdin()
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("docker-image: %w", err)
		}
		defer f.Close()
		in = f
	}
	var refs []string
	lines := bufio.NewScanner(in)
	for lines.Scan() {
		if ref := strings.TrimSpace(lines.Text()); ref != "" && !strings.HasPrefix(ref, "#") {
			refs = append(refs, ref)
		}
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("docker-image: read image list: %w", err)
	}
	return refs, nil
}
