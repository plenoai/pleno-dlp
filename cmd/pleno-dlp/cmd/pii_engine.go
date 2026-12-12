package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	piidetector "github.com/plenoai/pleno-dlp/pkg/detectors/anonymize"
	"github.com/plenoai/pleno-dlp/pkg/piiengine"
	"github.com/plenoai/pleno-dlp/pkg/piiengine/anonymize"
	"github.com/plenoai/pleno-dlp/pkg/piiengine/builtin"
)

// Per-engine defaults for --pii-engine-cmd.
const (
	defaultAnonymizeCmd = "pleno-dlp pii-server --port {PORT}"
)

// errNativeNotBuilt is returned when --pii-engine=openai-pf-native is
// selected on a binary without the opf_native build tag. Defined here
// (untagged) so scan.go's preflight and the stub both reference one source
// of truth across build modes (ADR-0005 §F).
var errNativeNotBuilt = errors.New("--pii-engine=openai-pf-native requires an opf_native build: download pleno-dlp-opf-native_<os>_<arch> from https://github.com/plenoai/pleno-dlp/releases or run 'make opf-native-build' (see docs/pii-detection.md#openai-pf-native)")

// validPIIEngineMode reports whether mode is a recognized --pii-engine value.
// Callers validate this before scanning so an unknown value (an operator typo
// such as "openai-pf" mistyped, or the upstream name "opf") fails fast as a
// config error. That is deliberately distinct from a runtime spawn failure of
// a *valid* engine, which startPIIEngine's callers downgrade to a warning and
// "continue without PII" — a typo must not silently degrade to a secret-only
// scan while the operator believes PII detection is live.
func validPIIEngineMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "off", "builtin", "anonymize", "openai-pf-native":
		return true
	default:
		return false
	}
}

func unknownPIIEngine(mode string) error {
	return fmt.Errorf("unknown --pii-engine %q (valid: off, builtin, anonymize, openai-pf-native)", mode)
}

func startPIIEngine(ctx context.Context, cmd *cobra.Command, stderr io.Writer, dets []detectors.Detector) (stop func(), err error) {
	mode := strings.ToLower(strings.TrimSpace(scanOpts.piiEngine))
	switch mode {
	case "", "off", "builtin":
		var analyzer piiengine.Analyzer
		if mode == "builtin" {
			analyzer = builtin.New()
		} else {
			mode = "off"
		}
		for index, detector := range dets {
			if detector.Type() == detectors.PIIAnonymize {
				dets[index] = piidetector.New(mode, analyzer)
			}
		}
		return nil, nil
	case "anonymize":
		return startAnonymize(ctx, cmd, stderr)
	case "openai-pf-native":
		return startOpenAIPFNative(ctx, cmd, stderr)
	default:
		return nil, unknownPIIEngine(scanOpts.piiEngine)
	}
}

// piiEngineCmdValue applies the per-engine default when the flag was not overridden.
func piiEngineCmdValue(cmd *cobra.Command, mode string) string {
	if cmd != nil {
		if f := cmd.Flag("pii-engine-cmd"); f != nil && !f.Changed {
			switch mode {
			case "anonymize":
				return defaultAnonymizeCmd
			}
		}
	}
	return scanOpts.piiEngineCmd
}

// startAnonymize spawns and publishes the anonymize supervisor.
func startAnonymize(ctx context.Context, cmd *cobra.Command, stderr io.Writer) (stop func(), err error) {
	language := scanOpts.piiEngineLanguage
	if strings.EqualFold(language, "auto") {
		language = ""
	}

	argv, err := splitArgv(piiEngineCmdValue(cmd, "anonymize"))
	if err != nil {
		return nil, fmt.Errorf("parse --pii-engine-cmd: %w", err)
	}
	if argv[0] == "pleno-dlp" {
		argv[0] = resolveExecutable()
	}

	sup, err := anonymize.New(anonymize.Config{
		Cmd:            argv,
		Port:           scanOpts.piiEnginePort,
		ReadyTimeout:   scanOpts.piiEngineReady,
		RequestTimeout: scanOpts.piiEngineRequest,
		Language:       language,
		Stderr:         stderr,
	})
	if err != nil {
		return nil, err
	}
	if err := sup.Start(ctx); err != nil {
		_ = sup.Stop()
		return nil, err
	}
	anonymize.SetDefault(sup)
	fmt.Fprintf(stderr, "pii-engine: anonymize started at %s\n", sup.BaseURL())

	return func() {
		anonymize.SetDefault(nil)
		_ = sup.Stop()
	}, nil
}

// resolveExecutable prefers os.Executable and falls back to os.Args[0].
func resolveExecutable() string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	if len(os.Args) > 0 && os.Args[0] != "" {
		return os.Args[0]
	}
	return "pleno-dlp"
}

// splitArgv splits --pii-engine-cmd using whitespace plus simple quotes.
func splitArgv(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("--pii-engine-cmd is empty")
	}
	var out []string
	var cur strings.Builder
	var quote rune // 0, '\'', or '"'
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
				continue
			}
			cur.WriteRune(r)
		case r == '\'' || r == '"':
			quote = r
		case r == ' ' || r == '\t':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in argv")
	}
	flush()
	if len(out) == 0 {
		return nil, fmt.Errorf("--pii-engine-cmd parsed to empty argv")
	}
	return out, nil
}
