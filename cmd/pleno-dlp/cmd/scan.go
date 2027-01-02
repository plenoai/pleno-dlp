// Package cmd hosts cobra subcommands for the pleno-dlp binary.
package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/plenoai/pleno-dlp/pkg/alerts"
	"github.com/plenoai/pleno-dlp/pkg/connectors"
	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/detectors/custom"
	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/output"
	"github.com/plenoai/pleno-dlp/pkg/piidb"
	"github.com/plenoai/pleno-dlp/pkg/sources"
	gitsource "github.com/plenoai/pleno-dlp/pkg/sources/git"
	"github.com/plenoai/pleno-dlp/pkg/sources/stdin"
	"github.com/plenoai/pleno-dlp/pkg/verify"

	"github.com/plenoai/pleno-dlp/pkg/termsafe"
)

var Root = &cobra.Command{
	Use:           "pleno-dlp",
	Short:         "Risk-Based Detection of PII and Secrets for Continuous Forensics",
	SilenceUsage:  true,
	SilenceErrors: true,
}

var (
	toolVersion string
	toolCommit  string
)

func SetVersion(version, commit string) {
	toolVersion = version
	toolCommit = commit
	Root.Version = fmt.Sprintf("%s (%s)", version, commit)
}

// scanFlags holds flags shared by every source kind.
type scanFlags struct {
	format             string
	onlyVerified       bool
	providerOnly       bool
	noVerify           bool
	verifyMinAssurance string
	dropIndeterminate  bool
	verifyRPS          int
	concurrency        int
	rulesPath          string
	failOn             string
	failOnCoverage     string
	alertWebhooks      []string
	alertMinSeverity   string
	alertDryRun        bool
	alertFormat        string
	alertOn            string
	extractionDepth    int
	noExtractArchives  bool
	noDedup            bool
	ruleStats          bool
	inlineAllowTokens  []string
	userAgentSuffix    string
	outputPath         string
	listOnly           bool
	verifyRPSDetector  []string
	verifyRetries      int
	verifyTimeout      time.Duration
	alertFindingFilter string
	alertDetail        string
	alertPreventEmpty  bool
	alertReportURL     string
	skipAWSAccounts    []string
	skipAWSAccountFile string
	allowlistPath      string
	baselinePath       string
	noInlineAllow      bool
	skipRegex          []string
	skipWord           []string
	includeDetectors   []string
	excludeDetectors   []string
	quiet              bool
	revokeOnVerified   bool
	revokeDryRun       bool
	revokeSpool        string
	auditTrail         string
	blastRadiusOnly    bool
	showSuppressed     bool
	incremental        bool
	incrementalState   string
	cpuProfile         string
	piiEngine          string
	piiEngineCmd       string
	piiEnginePort      int
	piiEngineLanguage  string
	piiEngineReady     time.Duration
	piiEngineRequest   time.Duration
	piiEngineDevice    string
	piiModel           string
	piiModelPath       string
}

var scanOpts scanFlags

// scanCmd is the parent command for source-specific subcommands.
var scanCmd = &cobra.Command{
	Use:   "scan <kind> [args...]",
	Short: "Scan a source for secrets and, optionally, PII",
	Long: "Scan a source for secrets. Set --pii-engine to include PII detection.\n\nSupported kinds:\n" +
		"  filesystem  walk one or more local paths\n" +
		"  git         walk the commit history of a local git repo\n" +
		"  s3          walk objects in an S3 bucket (or S3-compatible store)\n" +
		"  stdin       read input from os.Stdin (e.g. `cat file | pleno-dlp scan stdin`)\n" +
		"  github      walk full commit history across safe advertised refs; optional REST issues/PRs/comments/gists and opt-in wikis/artifacts\n" +
		"  gitlab      walk GitLab API blobs; --include-comments scans MR notes/discussions\n" +
		"  forgejo|gitea|gogs|gitbucket|codeberg  scan issue comments via forge API\n" +
		"  onedev|codebase|pagure                  scan issue/PR comments via forge API\n" +
		"  sqldump     scan SQL dump files (mysqldump, pg_dump, sqlite3 .dump)",
}

var scanFilesystemCmd = &cobra.Command{
	Use:   "filesystem <path> [path...]",
	Short: "Scan local filesystem paths",
	Args:  cobra.MinimumNArgs(1),
	RunE:  runScanFilesystem,
}

type fsFlags struct {
	include                []string
	exclude                []string
	maxSizeBytes           int64
	disableDefaultExcludes bool
	scanNestedRepos        bool
}

var fsOpts fsFlags

type gitFlags struct {
	repo                    string
	branch                  string
	since                   string
	sinceCommit             string
	branchRootCommit        string
	maxDepth                int
	include                 []string
	exclude                 []string
	allOccurrences          bool
	includeCommitMetadata   bool
	skipMergeCommits        bool
	trufflehogCompatible    bool
	includeGitArchives      bool
	includeGitBinaries      bool
	gitArtifactMaxBytes     int64
	archiveMaxExpandedBytes int64
	archiveMaxFiles         int
	archiveMaxDepth         int
	archiveTimeout          time.Duration
	gitURL                  string
	gitUsername             string
	gitToken                string
}

var gitOpts gitFlags

var scanGitCmd = &cobra.Command{
	Use:   "git (--repo <path> | --git-url <url>)",
	Short: "Scan a local or remote git repository's commit history",
	Args:  cobra.NoArgs,
	RunE:  runScanGit,
}

type stdinFlags struct {
	label    string
	maxBytes int64
	diff     bool
}

var stdinOpts stdinFlags

var scanStdinCmd = &cobra.Command{
	Use:   "stdin",
	Short: "Scan input piped to standard input",
	Args:  cobra.NoArgs,
	RunE:  runScanStdin,
}

type sqldumpFlags struct {
	format         string
	includeTables  []string
	excludeTables  []string
	maxSizeBytes   int64
	maxLineBytes   int
	chunkLineCount int
}

var sqldumpOpts sqldumpFlags

var scanSQLDumpCmd = &cobra.Command{
	Use:   "sqldump <file> [file...]",
	Short: "Scan SQL dump files (mysqldump, pg_dump, sqlite3 .dump)",
	Long: "Scan SQL dump files for secrets. Supports mysqldump, pg_dump, and sqlite3 .dump formats.\n" +
		"Auto-detects the format from file headers; override with --dump-format.\n\n" +
		"Example (AWS RDS):\n" +
		"  mysqldump -h mydb.abc123.us-east-1.rds.amazonaws.com -u admin -p mydb > dump.sql\n" +
		"  pleno-dlp scan sqldump dump.sql",
	Args: cobra.MinimumNArgs(1),
	RunE: runScanSQLDump,
}

func init() {
	scanCmd.PersistentFlags().StringVar(&scanOpts.format, "format", "table", "output format: "+output.FormatsHelp)
	scanCmd.PersistentFlags().BoolVar(&scanOpts.onlyVerified, "only-verified", false, "legacy compatibility mode: emit, count, and optionally revoke detector-verified findings regardless of assurance; indeterminate findings are kept by default — see --drop-indeterminate and --only-provider-confirmed")
	scanCmd.PersistentFlags().BoolVar(&scanOpts.providerOnly, "only-provider-confirmed", false,
		"verify, emit, count, and optionally revoke only findings from detectors whose semantics were audited as provider-confirmed; unaudited and weaker verification requests are skipped")
	scanCmd.PersistentFlags().BoolVar(&scanOpts.noVerify, "no-verify", false,
		"skip every detector's network Verify() round-trip so the scan runs fully offline and fast. "+
			"Verification is never attempted, so every finding's verdict is unverified — not indeterminate; "+
			"indeterminate specifically means an attempt was made and failed (see --only-verified), which cannot "+
			"happen here. This trades confidence for latency, meant for latency-sensitive callers like "+
			"pre-commit/agent hooks (see pleno-dlp hooks install, issue #303), not for CI gating. Mutually "+
			"exclusive with --only-verified, which would otherwise always yield zero findings.")
	scanCmd.PersistentFlags().StringVar(&scanOpts.verifyMinAssurance, "verify-min-assurance", "unknown",
		"attempt remote verification only for detectors audited to at least this level, while still emitting other candidates as unverified: unknown|heuristic|response-confirmed|provider-confirmed")
	scanCmd.PersistentFlags().BoolVar(&scanOpts.dropIndeterminate, "drop-indeterminate", false,
		"with --only-verified, also drop findings whose verification attempt failed instead of keeping them as indeterminate. "+
			"The default keeps them: a failed verification attempt means liveness is unknown, not disproven, so dropping by "+
			"default would silently hide a possibly-live credential during a provider outage. Ignored without --only-verified.")
	scanCmd.PersistentFlags().IntVar(&scanOpts.verifyRPS, "verify-rps", 10, "per-host requests-per-second cap during verification (0 = disable rate limiting)")
	scanCmd.PersistentFlags().IntVar(&scanOpts.extractionDepth, "extraction-depth", engine.DefaultArchiveMaxDepth,
		fmt.Sprintf("maximum nested archive depth expanded inside scanned files (1-%d; Git history uses --git-archive-max-depth)", engine.MaxArchiveMaxDepth))
	scanCmd.PersistentFlags().StringArrayVar(&scanOpts.verifyRPSDetector, "verify-rps-detector", nil,
		"per-detector verification RPS override as DETECTOR=RPS (repeatable, case-insensitive type name; requests share one bucket per detector)")
	scanCmd.PersistentFlags().IntVar(&scanOpts.verifyRetries, "verify-retries", 0,
		fmt.Sprintf("extra verification attempts on network errors, 429, and 5xx (0-%d; replayable requests only)", verify.MaxRetries))
	scanCmd.PersistentFlags().DurationVar(&scanOpts.verifyTimeout, "verify-timeout", 0,
		"per-attempt verification HTTP timeout, e.g. 10s (0 = detector defaults)")
	scanCmd.PersistentFlags().BoolVar(&scanOpts.listOnly, "list-only", false,
		"print the repositories the scan would cover (github, gitlab, bitbucket, azure-devops, huggingface, gitea family) and exit without scanning")
	scanCmd.PersistentFlags().IntVar(&scanOpts.concurrency, "concurrency", 8, "number of scan workers (default: one per CPU, minimum 8, for local git and filesystem scans; 8 otherwise)")
	scanCmd.PersistentFlags().StringVar(&scanOpts.rulesPath, "rules", "", "path to a custom rules JSON file (org-specific patterns)")
	scanCmd.PersistentFlags().StringVar(&scanOpts.failOn, "fail-on", "high", "minimum severity that triggers exit 1: any|info|low|medium|high|critical "+
		"(default high: audit-first rollout — verified/critical and named unverified-secret findings gate CI; "+
		"generic-entropy, JWT, PEM, and PII findings default to medium and do not; pass any to gate on every finding, "+
		"including that lower tier, once the repo's baseline is clean; applies to all source kinds, including stdin)")
	scanCmd.PersistentFlags().StringVar(&scanOpts.failOnCoverage, "fail-on-coverage", "gap",
		"incomplete coverage that triggers a non-zero exit: gap (real coverage gaps only; corrupt or over-budget archives skipped by policy are reported but do not fail) or any (also fail on policy-limited archive skips)")
	scanCmd.PersistentFlags().StringArrayVar(&scanOpts.alertWebhooks, "alert-webhook", nil,
		"POST a redacted findings summary to this webhook when the scan reports findings (repeatable; Slack/Teams payload inferred from host, generic JSON otherwise; delivery failures warn and never change the exit code)")
	scanCmd.PersistentFlags().StringVar(&scanOpts.alertMinSeverity, "alert-min-severity", "medium",
		"minimum severity included in alerts: info|low|medium|high|critical")
	scanCmd.PersistentFlags().BoolVar(&scanOpts.alertDryRun, "alert-dry-run", false,
		"print each alert payload to stderr instead of POSTing it")
	scanCmd.PersistentFlags().StringSliceVar(&scanOpts.skipAWSAccounts, "skip-aws-account", nil,
		"12-digit AWS account ID(s) whose keys are never verified (canary tokens); repeatable, comma-separated. Known Thinkst canary accounts are always skipped")
	scanCmd.PersistentFlags().StringVar(&scanOpts.skipAWSAccountFile, "skip-aws-account-file", "",
		"file of AWS account IDs to skip verifying, one per line (blank lines and # comments allowed)")
	scanCmd.PersistentFlags().StringVar(&scanOpts.alertOn, "alert-on", "findings",
		"when to deliver alerts: findings (only when the scan produced findings)|always (heartbeat, even on clean runs)")
	scanCmd.PersistentFlags().StringVar(&scanOpts.alertFindingFilter, "alert-finding-filter", "all",
		"restrict alerted findings: all|exclude-inactive (drop provider-rejected)|only-active (verified)|access-map-only (verified with a --blast-radius map)")
	scanCmd.PersistentFlags().StringVar(&scanOpts.alertDetail, "alert-detail", "auto",
		"per-finding detail in chat payloads: auto (summary above 25 findings)|summary|detail")
	scanCmd.PersistentFlags().BoolVar(&scanOpts.alertPreventEmpty, "alert-prevent-empty", true,
		"skip delivery when the severity/finding filters leave nothing to report (pass =false to post an empty alert whenever the scan had findings; --alert-on always still posts)")
	scanCmd.PersistentFlags().StringVar(&scanOpts.alertReportURL, "alert-report-url", "",
		"http(s) link rendered in every alert, e.g. the CI run URL (falls back to PLENO_DLP_ALERT_REPORT_URL)")
	scanCmd.PersistentFlags().StringVar(&scanOpts.alertFormat, "alert-format", "auto",
		"alert payload shape for every --alert-webhook: auto (infer from host)|slack|teams|discord|mattermost|googlechat|generic")
	scanCmd.PersistentFlags().StringVar(&scanOpts.allowlistPath, "allowlist", "", "path to a JSON allowlist file that mutes known false positives (auto-discovers .pleno-allow.json from the repo root)")
	registerSuppressionFlags(scanCmd.PersistentFlags())
	scanCmd.PersistentFlags().StringSliceVar(&scanOpts.includeDetectors, "include-detectors", nil, "only run these detectors (comma-separated, case-insensitive Type names; see 'pleno-dlp detectors list'). Custom rules from --rules count as GenericHighEntropy.")
	scanCmd.PersistentFlags().StringSliceVar(&scanOpts.excludeDetectors, "exclude-detectors", nil, "skip these detectors (comma-separated, case-insensitive Type names). Applied after --include-detectors.")
	scanCmd.PersistentFlags().BoolVar(&scanOpts.quiet, "quiet", false, "suppress the end-of-scan summary line on stderr (use in scripted callers parsing stderr)")
	scanCmd.PersistentFlags().BoolVar(&scanOpts.revokeOnVerified, "revoke-on-verified", false,
		"after a finding verifies, immediately call the detector's Revoker to invalidate the secret upstream. "+
			"Refuses to run unless "+EnvAllowRevoke+"=1 is set in the environment so a misconfigured CI cannot accidentally revoke live credentials. Detectors without a Revoker implementation are skipped.")
	scanCmd.PersistentFlags().BoolVar(&scanOpts.revokeDryRun, "revoke-dry-run", false,
		"when used with --revoke-on-verified, log what would be revoked without contacting the provider")
	scanCmd.PersistentFlags().StringVar(&scanOpts.revokeSpool, "revoke-spool", "",
		"path to a JSONL spool file that captures verified findings whose detector supports revoke. "+
			"Decouples scan from revoke: replay later with 'pleno-dlp revoke --revoke-from-spool <path>'. "+
			"The file holds raw secrets and is created mode 0600. "+
			"Requires "+EnvAllowRawExport+"=1 so a misconfigured CI cannot accidentally serialize live credentials. "+
			"Mutually exclusive with --revoke-on-verified.")
	scanCmd.PersistentFlags().StringVar(&scanOpts.auditTrail, auditTrailFlagName, "", auditTrailFlagHelp+" Only applies with --revoke-on-verified.")
	scanCmd.PersistentFlags().BoolVar(&scanOpts.blastRadiusOnly, "blast-radius-only", false,
		"emit and count only findings the engine has tagged blast_radius=true "+
			"(driftwood-pattern flags: any *_privileged, *_high_value, or *_high_risk). "+
			"Combine with --fail-on to gate CI on high-impact leaks only.")
	scanCmd.PersistentFlags().BoolVar(&scanOpts.showSuppressed, "show-suppressed", false,
		"also emit findings the placeholder filter suppressed (tagged suppressed_by=\"placeholder\" in --format json/sarif, "+
			"a SUPPRESSED column in --format table), so a false-drop is falsifiable instead of silent (issue #290). "+
			"Suppressed findings never affect --fail-on / exit code or dedup — they bypass the counting chain entirely.")
	scanCmd.PersistentFlags().BoolVar(&scanOpts.incremental, "incremental", false,
		"skip the scan when source resources and scan configuration match the previous successful baseline")
	scanCmd.PersistentFlags().StringVar(&scanOpts.incrementalState, "incremental-state", ".pleno-dlp-incremental.json",
		"path to the incremental scan state file")
	scanCmd.PersistentFlags().StringVar(&scanOpts.cpuProfile, "cpu-profile", "", "write a Go CPU profile for the complete scan to this file (disabled by default)")

	scanCmd.PersistentFlags().StringVar(&scanOpts.piiEngine, "pii-engine", "off",
		"PII detection engine: 'off' disables PII detection; 'builtin' scans mixed Japanese and English offline in Go; 'anonymize' spawns the pleno-anonymize HTTP server (requires uv + Python 3.12+); 'openai-pf-native' runs privacy-filter.cpp in-process and requires a binary built with the opf_native build tag. Mutually exclusive — choose one.")
	scanCmd.PersistentFlags().StringVar(&scanOpts.piiEngineCmd, "pii-engine-cmd",
		"pleno-dlp pii-server --port {PORT}",
		"argv to spawn the anonymize PII engine; the literal '{PORT}' is substituted with the chosen ephemeral loopback port. Defaults to 'pleno-dlp pii-server --port {PORT}'. 'pleno-dlp' as argv[0] is auto-resolved via os.Executable().")
	scanCmd.PersistentFlags().IntVar(&scanOpts.piiEnginePort, "pii-engine-port", 0,
		"loopback port for the anonymize PII engine (0 = auto-allocate).")
	scanCmd.PersistentFlags().StringVar(&scanOpts.piiEngineLanguage, "pii-engine-language", "auto",
		"language hint passed to the anonymize PII engine: 'ja', 'en', or 'auto'.")
	scanCmd.PersistentFlags().DurationVar(&scanOpts.piiEngineReady, "pii-engine-ready-timeout", 0,
		"how long to wait for the anonymize engine's /ready endpoint before giving up and continuing without PII detection. 0 defaults to 60s.")
	scanCmd.PersistentFlags().DurationVar(&scanOpts.piiEngineRequest, "pii-engine-request-timeout", 10*time.Second,
		"per-request timeout for anonymize /api/analyze calls.")
	scanCmd.PersistentFlags().StringVar(&scanOpts.piiEngineDevice, "pii-engine-device", "auto",
		"inference device for --pii-engine=openai-pf-native: 'auto' | 'cpu' | 'cuda' | 'mps'. 'auto' picks Metal on darwin and CPU on linux; 'mps' maps to Metal. Ignored by anonymize.")
	scanCmd.PersistentFlags().StringVar(&scanOpts.piiModel, "pii-model", "q8",
		"GGUF weight variant for --pii-engine=openai-pf-native: 'q8' (default, ~1.5GB) or 'f16' (~2.6GB). Downloaded and cached under os.UserCacheDir()/pleno-dlp/models on first use, checksum-verified (a mismatch on a downloaded file is fatal). Ignored by other engines.")
	scanCmd.PersistentFlags().StringVar(&scanOpts.piiModelPath, "pii-model-path", "",
		"explicit path to a privacy-filter GGUF for --pii-engine=openai-pf-native, bypassing download and checksum verification (a user-supplied path is trusted; lets air-gapped operators pre-place the weights). Ignored by other engines.")

	scanFilesystemCmd.Flags().StringSliceVar(&fsOpts.include, "include", nil, "glob(s) to include (matched against root-relative paths and basenames)")
	scanFilesystemCmd.Flags().StringSliceVar(&fsOpts.exclude, "exclude", nil, "glob(s) to exclude (in addition to default excludes)")
	scanFilesystemCmd.Flags().Int64Var(&fsOpts.maxSizeBytes, "max-size", 0, "skip files larger than this many bytes (0 = default 10 MiB)")
	scanFilesystemCmd.Flags().BoolVar(&fsOpts.disableDefaultExcludes, "no-default-excludes", false, "disable default excludes (.git, node_modules, vendor, target, ...)")

	scanGitCmd.Flags().StringVar(&gitOpts.repo, "repo", "", "absolute or relative path to a local git repository")
	scanGitCmd.Flags().StringVar(&gitOpts.gitURL, "git-url", "", "remote repository URL to clone and scan (mutually exclusive with --repo)")
	scanGitCmd.Flags().StringVar(&gitOpts.gitUsername, "git-username", "", "HTTP username for --git-url (default x-access-token)")
	scanGitCmd.Flags().StringVar(&gitOpts.gitToken, "git-token", "", "HTTPS token for --git-url (falls back to the PLENO_GIT_TOKEN env var)")
	scanGitCmd.Flags().StringVar(&gitOpts.branch, "branch", "", "branch to walk (default: all safe advertised history refs)")
	scanGitCmd.Flags().StringVar(&gitOpts.since, "since", "", "RFC3339 cutoff; commits older than this are skipped")
	scanGitCmd.Flags().StringVar(&gitOpts.sinceCommit, "since-commit", "", "scan only commits not reachable from this revision (exclusive ancestry boundary, e.g. origin/main or a PR base SHA)")
	scanGitCmd.Flags().StringVar(&gitOpts.branchRootCommit, "branch-root-commit", "", "scan this commit and its descendants only (inclusive variant of --since-commit)")
	scanGitCmd.MarkFlagsMutuallyExclusive("since-commit", "branch-root-commit")
	scanGitCmd.Flags().IntVar(&gitOpts.maxDepth, "max-depth", 0, "cap on commits walked (0 = unbounded)")
	scanGitCmd.Flags().StringSliceVar(&gitOpts.include, "include", nil, "glob(s) to include (matched against repo-relative paths)")
	scanGitCmd.Flags().StringSliceVar(&gitOpts.exclude, "exclude", nil, "glob(s) to exclude")
	scanGitCmd.Flags().BoolVar(&gitOpts.allOccurrences, "all-occurrences", false, "report every commit a secret appears in; default collapses to the introducing commit with extra_data.occurrence_count")
	scanGitCmd.Flags().BoolVar(&gitOpts.includeCommitMetadata, "include-commit-metadata", false, "scan commit messages, author/committer identities, and git notes (opt-in because identities contain expected PII)")
	scanGitCmd.Flags().BoolVar(&gitOpts.skipMergeCommits, "skip-merge-commits", false, "omit merge-commit diffs while retaining non-merge history")
	scanGitCmd.Flags().BoolVar(&gitOpts.trufflehogCompatible, "trufflehog-compatible", false, "match trufflehog's Git diff surface (omit merge/rename diffs and blank unchanged context)")
	scanGitCmd.Flags().BoolVar(&gitOpts.includeGitArchives, "include-git-archives", false, "expand and scan recognized archives in Git history within strict resource budgets")
	scanGitCmd.Flags().BoolVar(&gitOpts.includeGitBinaries, "include-git-binaries", false, "scan otherwise-binary blobs in Git history within strict resource budgets")
	scanGitCmd.Flags().Int64Var(&gitOpts.gitArtifactMaxBytes, "git-artifact-max-bytes", gitsource.DefaultGitArtifactMaxBytes, "maximum compressed archive or raw binary blob bytes (hard cap 2 GiB)")
	scanGitCmd.Flags().Int64Var(&gitOpts.archiveMaxExpandedBytes, "git-archive-max-expanded-bytes", gitsource.DefaultArchiveMaxExpandedBytes, "maximum total expanded archive bytes per changed blob (hard cap 2 GiB)")
	scanGitCmd.Flags().IntVar(&gitOpts.archiveMaxFiles, "git-archive-max-files", 1000, "maximum expanded files per changed archive")
	scanGitCmd.Flags().IntVar(&gitOpts.archiveMaxDepth, "git-archive-max-depth", 3, "maximum nested archive recursion depth")
	scanGitCmd.Flags().DurationVar(&gitOpts.archiveTimeout, "git-archive-timeout", 5*time.Second, "maximum archive expansion time per changed blob")
	_ = scanGitCmd.MarkFlagRequired("repo")

	scanStdinCmd.Flags().StringVar(&stdinOpts.label, "label", "", "label for the stdin input (rendered in output; default \"<stdin>\")")
	scanStdinCmd.Flags().Int64Var(&stdinOpts.maxBytes, "max-bytes", 0, "buffer cap for stdin (0 = default 64 MiB); truncation warns on stderr and turns an otherwise successful scan into exit 2")
	scanStdinCmd.Flags().BoolVar(&stdinOpts.diff, "diff", false, "treat stdin as a unified diff: scan only added lines and report each finding at its real file path and line")

	scanSQLDumpCmd.Flags().StringVar(&sqldumpOpts.format, "dump-format", "auto", "dump format: auto, mysql, postgres, sqlite")
	scanSQLDumpCmd.Flags().StringSliceVar(&sqldumpOpts.includeTables, "include-tables", nil, "only scan these tables (case-insensitive)")
	scanSQLDumpCmd.Flags().StringSliceVar(&sqldumpOpts.excludeTables, "exclude-tables", nil, "skip these tables (case-insensitive)")
	scanSQLDumpCmd.Flags().Int64Var(&sqldumpOpts.maxSizeBytes, "max-size", 0, "skip dump files larger than this many bytes (0 = default 512 MiB)")
	scanSQLDumpCmd.Flags().IntVar(&sqldumpOpts.maxLineBytes, "max-line-bytes", 0, "max bytes per line (0 = default 4 MiB); longer lines are skipped")
	scanSQLDumpCmd.Flags().IntVar(&sqldumpOpts.chunkLineCount, "chunk-lines", 0, "number of data lines per chunk (0 = default 50)")

	scanCmd.AddCommand(scanDockerCmd)
	scanCmd.AddCommand(scanFilesystemCmd)
	scanCmd.AddCommand(scanGCSCmd)
	scanCmd.AddCommand(scanGitCmd)
	scanCmd.AddCommand(scanS3Cmd)
	scanCmd.AddCommand(scanStdinCmd)
	scanCmd.AddCommand(scanSQLDumpCmd)
	Root.AddCommand(scanCmd)
}

func runScanFilesystem(cmd *cobra.Command, args []string) error {
	capScanProcs(filesystemScanProcs)
	src := sources.New(sources.SourceFilesystem)
	if src == nil {
		return fmt.Errorf("filesystem source is not registered (missing pkg/sources/all import?)")
	}
	cfg, err := json.Marshal(map[string]any{
		"paths":                    args,
		"include":                  fsOpts.include,
		"exclude":                  fsOpts.exclude,
		"max_size_bytes":           fsOpts.maxSizeBytes,
		"disable_default_excludes": fsOpts.disableDefaultExcludes,
		"scan_nested_repos":        fsOpts.scanNestedRepos,
	})
	if err != nil {
		return fmt.Errorf("encode source config: %w", err)
	}
	return runScanCommon(cmd, src, cfg, "filesystem")
}

func runScanStdin(cmd *cobra.Command, _ []string) error {
	// Stdin scans are pipe-only.
	if isTerminalReader(cmd.InOrStdin()) {
		return fmt.Errorf("stdin source: refusing to read from a terminal — pipe input via `cmd | pleno-dlp scan stdin`")
	}
	src := sources.New(sources.SourceStdin)
	if src == nil {
		return fmt.Errorf("stdin source is not registered (missing pkg/sources/all import?)")
	}
	cfg, err := json.Marshal(map[string]any{
		"label":     stdinOpts.label,
		"max_bytes": stdinOpts.maxBytes,
		"diff":      stdinOpts.diff,
	})
	if err != nil {
		return fmt.Errorf("encode source config: %w", err)
	}
	if r := cmd.InOrStdin(); r != nil {
		if setter, ok := src.(interface{ SetReader(io.Reader) }); ok {
			setter.SetReader(r)
		}
	}
	return runScanCommon(cmd, src, cfg, "stdin")
}

func runScanGit(cmd *cobra.Command, _ []string) error {
	src := sources.New(sources.SourceGit)
	if src == nil {
		return fmt.Errorf("git source is not registered (missing pkg/sources/all import?)")
	}
	for name, valid := range map[string]bool{
		"git-artifact-max-bytes": gitOpts.gitArtifactMaxBytes > 0, "git-archive-max-expanded-bytes": gitOpts.archiveMaxExpandedBytes > 0,
		"git-archive-max-files": gitOpts.archiveMaxFiles > 0, "git-archive-max-depth": gitOpts.archiveMaxDepth > 0, "git-archive-timeout": gitOpts.archiveTimeout > 0,
	} {
		if cmd.Flags().Changed(name) && !valid {
			return fmt.Errorf("git: --%s must be positive", name)
		}
	}
	if gitOpts.gitArtifactMaxBytes == 0 {
		gitOpts.gitArtifactMaxBytes = gitsource.DefaultGitArtifactMaxBytes
	}
	if gitOpts.archiveMaxExpandedBytes == 0 {
		gitOpts.archiveMaxExpandedBytes = gitsource.DefaultArchiveMaxExpandedBytes
	}
	if gitOpts.archiveMaxFiles == 0 {
		gitOpts.archiveMaxFiles = 1000
	}
	if gitOpts.archiveMaxDepth == 0 {
		gitOpts.archiveMaxDepth = 3
	}
	if gitOpts.archiveTimeout == 0 {
		gitOpts.archiveTimeout = 5 * time.Second
	}
	if gitOpts.gitArtifactMaxBytes < 0 || gitOpts.archiveMaxExpandedBytes < 0 || gitOpts.archiveMaxFiles < 0 || gitOpts.archiveMaxDepth < 0 || gitOpts.archiveTimeout < 0 {
		return errors.New("git: artifact limits must be positive")
	}
	if gitOpts.gitArtifactMaxBytes > gitsource.MaxGitArtifactBytes || gitOpts.archiveMaxExpandedBytes > gitsource.MaxArchiveExpandedBytes || gitOpts.archiveMaxFiles > 10000 || gitOpts.archiveMaxDepth > 8 || gitOpts.archiveTimeout > time.Minute {
		return errors.New("git: artifact limits exceed hard caps")
	}
	repoPath, cleanup, err := resolveGitScanRepo(cmd.Context(), gitOpts)
	if err != nil {
		return err
	}
	defer cleanup()
	capScanProcs(gitScanProcsFor(gitPackBytes(repoPath)))
	cfg, err := json.Marshal(map[string]any{
		"repo":                    repoPath,
		"branch":                  gitOpts.branch,
		"all_branches":            gitOpts.branch == "",
		"since":                   gitOpts.since,
		"since_commit":            gitOpts.sinceCommit,
		"branch_root_commit":      gitOpts.branchRootCommit,
		"max_depth":               gitOpts.maxDepth,
		"include":                 gitOpts.include,
		"exclude":                 gitOpts.exclude,
		"include_commit_metadata": gitOpts.includeCommitMetadata,
		"skip_merge_commits":      gitOpts.skipMergeCommits,
		"trufflehog_compatible":   gitOpts.trufflehogCompatible,
		"include_git_archives":    gitOpts.includeGitArchives,
		"include_git_binaries":    gitOpts.includeGitBinaries,
		// Identical diffs are scanned once only when the cross-commit
		// dedup sink (which expands their replicas) is in the chain.
		"collapse_identical_diffs":   !gitOpts.allOccurrences && !scanOpts.noDedup,
		"git_artifact_max_bytes":     gitOpts.gitArtifactMaxBytes,
		"archive_max_expanded_bytes": gitOpts.archiveMaxExpandedBytes,
		"archive_max_files":          gitOpts.archiveMaxFiles,
		"archive_max_depth":          gitOpts.archiveMaxDepth,
		"archive_timeout":            gitOpts.archiveTimeout,
	})
	if err != nil {
		return fmt.Errorf("encode source config: %w", err)
	}
	return runScanCommon(cmd, src, cfg, "git")
}

// resolveGitScanRepo returns the local repository to walk: --repo as given,
// or a temporary bare clone of --git-url.
func resolveGitScanRepo(ctx context.Context, opts gitFlags) (string, func(), error) {
	noop := func() {}
	if opts.gitURL == "" {
		if opts.gitToken != "" || opts.gitUsername != "" {
			return "", noop, errors.New("git: --git-token/--git-username require --git-url")
		}
		return opts.repo, noop, nil
	}
	if opts.repo != "" {
		return "", noop, errors.New("git: --repo and --git-url are mutually exclusive")
	}
	token := opts.gitToken
	if token == "" {
		token = os.Getenv("PLENO_GIT_TOKEN")
	}
	dir, cleanup, err := gitsource.CloneRemote(ctx, opts.gitURL, gitsource.RemoteAuth{Username: opts.gitUsername, Password: token})
	if err != nil {
		return "", noop, err
	}
	return dir, cleanup, nil
}

func runScanSQLDump(cmd *cobra.Command, args []string) error {
	src := sources.New(sources.SourceSQLDump)
	if src == nil {
		return fmt.Errorf("sqldump source is not registered (missing pkg/sources/all import?)")
	}
	cfg, err := json.Marshal(map[string]any{
		"paths":            args,
		"format":           sqldumpOpts.format,
		"include_tables":   sqldumpOpts.includeTables,
		"exclude_tables":   sqldumpOpts.excludeTables,
		"max_size_bytes":   sqldumpOpts.maxSizeBytes,
		"max_line_bytes":   sqldumpOpts.maxLineBytes,
		"chunk_line_count": sqldumpOpts.chunkLineCount,
	})
	if err != nil {
		return fmt.Errorf("encode source config: %w", err)
	}
	return runScanCommon(cmd, src, cfg, "sqldump")
}

// runScanCommon wires source init, engine execution, and output.
func runScanCommon(cmd *cobra.Command, src sources.Source, cfg []byte, kind string) (retErr error) {
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if scanOpts.listOnly {
		return fmt.Errorf("--list-only is not supported for scan %s (supported: %s)", kind, strings.Join(connectors.ListOnlyConnectors(), ", "))
	}
	if scanOpts.extractionDepth < 1 || scanOpts.extractionDepth > engine.MaxArchiveMaxDepth {
		return fmt.Errorf("--extraction-depth: must be between 1 and %d (got %d)", engine.MaxArchiveMaxDepth, scanOpts.extractionDepth)
	}
	if scanOpts.noVerify && scanOpts.onlyVerified {
		return fmt.Errorf("--no-verify and --only-verified are mutually exclusive: with --no-verify no finding is ever verified, so --only-verified would always emit zero results")
	}
	if scanOpts.onlyVerified && scanOpts.providerOnly {
		return fmt.Errorf("--only-verified and --only-provider-confirmed are mutually exclusive")
	}
	if scanOpts.noVerify && scanOpts.providerOnly {
		return fmt.Errorf("--no-verify and --only-provider-confirmed are mutually exclusive: provider confirmation requires verification")
	}
	minimumVerificationAssurance, err := parseVerificationAssurance(scanOpts.verifyMinAssurance)
	if err != nil {
		return err
	}
	if scanOpts.providerOnly {
		minimumVerificationAssurance = detectors.AssuranceProviderConfirmed
	}
	if scanOpts.noVerify && minimumVerificationAssurance != detectors.AssuranceUnknown {
		return fmt.Errorf("--no-verify and --verify-min-assurance are mutually exclusive")
	}
	// Reject an unknown --pii-engine as a hard config error rather than
	// letting startPIIEngine's error be swallowed by the "continue without
	// PII" downgrade below — otherwise a typo silently produces a
	// secret-only scan the operator reads as a full DLP pass.
	if !validPIIEngineMode(scanOpts.piiEngine) {
		return unknownPIIEngine(scanOpts.piiEngine)
	}
	// openai-pf-native needs the opf_native build tag. Hard-fail as a config
	// error here — a valid engine that this binary simply cannot provide —
	// so it is not swallowed by the "continue without PII" spawn-failure
	// downgrade below (ADR-0005 §F). nativeOPFBuilt is a build-tagged const.
	if strings.EqualFold(strings.TrimSpace(scanOpts.piiEngine), "openai-pf-native") && !nativeOPFBuilt {
		return errNativeNotBuilt
	}
	// --concurrency < 1 was silently clamped to 8 inside the engine, so
	// `--concurrency 0` scanned as if unset with no signal. Reject it here.
	if scanOpts.concurrency < 1 {
		return fmt.Errorf("--concurrency must be >= 1, got %d", scanOpts.concurrency)
	}
	if f := cmd.Flags().Lookup("concurrency"); f != nil && !f.Changed {
		scanOpts.concurrency = defaultScanConcurrency(kind)
	}
	if scanOpts.revokeOnVerified {
		if !scanOpts.revokeDryRun && os.Getenv(EnvAllowRevoke) != "1" {
			return fmt.Errorf("--revoke-on-verified refuses to run without %s=1 (irreversible operation; set the env var to opt in or pass --revoke-dry-run)", EnvAllowRevoke)
		}
	}
	if scanOpts.revokeSpool != "" {
		if scanOpts.revokeOnVerified {
			return fmt.Errorf("--revoke-spool is mutually exclusive with --revoke-on-verified (pick one trust model: inline revoke or deferred spool)")
		}
		if os.Getenv(EnvAllowRawExport) != "1" {
			return fmt.Errorf("--revoke-spool refuses to run without %s=1 (the spool file persists raw secrets to disk; set the env var to opt in)", EnvAllowRawExport)
		}
	}

	// The verify arg is the trufflehog Source contract, not a CLI option:
	// verification is unconditional.
	if err := src.Init(ctx, "cli", 0, 0, true, cfg, scanOpts.concurrency); err != nil {
		return fmt.Errorf("init %s source: %w", kind, err)
	}

	dets, err := filterDetectors(detectors.All(), scanOpts.includeDetectors, scanOpts.excludeDetectors)
	if err != nil {
		return err
	}
	// Custom rules pass through unfiltered: --rules is an explicit opt-in,
	// so the operator already chose to run them. Filtering would also be
	// awkward — custom rules all share Type=GenericHighEntropy, so an
	// `--include-detectors aws` would silently drop every custom rule.
	if scanOpts.rulesPath != "" {
		extra, err := custom.LoadFile(scanOpts.rulesPath)
		if err != nil {
			return err
		}
		for _, d := range extra {
			dets = append(dets, d)
		}
	}

	threshold, err := parseFailOn(scanOpts.failOn)
	if err != nil {
		return err
	}
	if err := applySkipAWSAccounts(scanOpts.skipAWSAccounts, scanOpts.skipAWSAccountFile); err != nil {
		return err
	}
	alertFormat, err := alerts.ParseFormat(scanOpts.alertFormat)
	if err != nil {
		return err
	}
	var alertHooks []alerts.Webhook
	for _, raw := range scanOpts.alertWebhooks {
		w, err := alerts.ParseWebhook(raw)
		if err != nil {
			return err
		}
		if alertFormat != "" {
			w.Format = alertFormat
		}
		alertHooks = append(alertHooks, w)
	}
	alertPolicy, alertFilter, err := parseAlertPolicy()
	if err != nil {
		return err
	}
	alertMin, err := parseAlertMinSeverity(scanOpts.alertMinSeverity)
	if err != nil {
		return err
	}
	if scanOpts.failOnCoverage != "gap" && scanOpts.failOnCoverage != "any" {
		return fmt.Errorf("invalid --fail-on-coverage %q: want gap or any", scanOpts.failOnCoverage)
	}

	allowlist, err := loadSuppressionPolicy()
	if err != nil {
		return err
	}
	incrementalKey, incrementalEntry, incrementalState, err := prepareIncremental(ctx, kind, cfg, src)
	if err != nil {
		return err
	}
	var priorIncrementalEntry incrementalStateEntry
	var hasPriorIncrementalEntry bool
	if incrementalKey != "" && incrementalState != nil {
		priorIncrementalEntry, hasPriorIncrementalEntry = incrementalState.Entries[incrementalKey]
	}
	restorePriorIncrementalState := func(runErr error) error {
		if incrementalKey == "" || incrementalState == nil {
			return runErr
		}
		if hasPriorIncrementalEntry {
			incrementalState.Entries[incrementalKey] = priorIncrementalEntry
		} else {
			delete(incrementalState.Entries, incrementalKey)
		}
		if err := saveIncrementalState(scanOpts.incrementalState, incrementalState); err != nil {
			return errors.Join(runErr, fmt.Errorf("restore incremental state after failed scan: %w", err))
		}
		return runErr
	}
	if incrementalEntry != nil {
		if !scanOpts.quiet {
			fmt.Fprintf(cmd.ErrOrStderr(),
				"incremental: unchanged resources; skipped scan (previous chunks=%d bytes=%d findings=%d)\n",
				incrementalEntry.Chunks, incrementalEntry.Bytes, incrementalEntry.Findings,
			)
		}
		if incrementalEntry.Failing > 0 {
			return errFindingsFound
		}
		return nil
	}

	// per-repo / per-unit の partial flush。 source が IncrementalFlushSource
	// を実装していれば、 connector が unit 完了ごとにこの callback を呼ぶ。
	// callback の中で incremental state file を atomic に書き戻す。
	// scan が exit 非 0 で死んでも前回到達点までの state が残るので、 次回
	// 起動が resume できる。
	if incrementalKey != "" && incrementalState != nil {
		flush := sources.IncrementalFlushFunc(func(sourceState json.RawMessage) error {
			incrementalState.Entries[incrementalKey] = incrementalStateEntry{
				// A partial source checkpoint is resumable, but it does not
				// prove whole-resource coverage. Leaving this empty prevents the
				// next run from taking the unchanged-resource fast path before
				// failed units have been retried.
				ResourceFingerprint: "",
				ScannerFingerprint:  incrementalState.PendingScannerFingerprint,
				SourceState:         sourceState,
				UpdatedAt:           time.Now().UTC().Format(time.RFC3339),
			}
			return saveIncrementalState(scanOpts.incrementalState, incrementalState)
		})
		if fs, ok := src.(sources.IncrementalFlushSource); ok {
			fs.SetIncrementalFlush(flush)
		}
	}

	// Install the per-host verify rate limiter. Verification always runs,
	// so this is unconditional. Detectors
	// all share http.DefaultTransport, so wrapping it here — once, before
	// any detector runs — covers the entire scan without per-detector
	// refactoring. We restore on exit so unit tests in the same process
	// aren't affected by leftover state.
	if kind == "github" {
		defer engine.SetFailureClassifier(func(failure engine.ScanFailure) string {
			return githubFailureClass(failure, scanGitHubOpts.allowCorruptArchives, scanGitHubOpts.allowArchiveLimits, scanGitHubOpts.allowRepoWalkTimeouts, scanGitHubOpts.allowRepoCloneFailures)
		})()
	}
	verifyPolicy, err := scanVerifyPolicy()
	if err != nil {
		return err
	}
	prev := verify.InstallPolicy(verifyPolicy)
	defer verify.Restore(prev)

	// PII engine lifecycle. When --pii-engine=anonymize is set, spawn
	// the pleno-anonymize HTTP server and publish it via the
	// package-level handle so the anonymize detector can dispatch
	// chunks against it. Spawn failure is downgraded to a single
	// stderr warning + skip; we never abort the secret scan because
	// the PII side-channel is unavailable.
	if stopPII, err := startPIIEngine(ctx, cmd, cmd.ErrOrStderr(), dets); err != nil {
		termsafe.Fprintf(cmd.ErrOrStderr(), "pii-engine: %v — continuing without PII detection\n", err)
	} else if stopPII != nil {
		defer stopPII()
	}

	sink, err := output.NewSink(scanOpts.format, cmd.OutOrStdout(), toolVersion)
	if err != nil {
		return err
	}
	auditMeta, _ := sink.(output.AuditMetaSetter)
	if auditMeta != nil {
		auditMeta.SetAuditMeta(func(m *output.AuditMeta) {
			m.Source = kind
			m.VerifyMode = auditVerifyMode()
			// Flag names only: values can carry tokens or private paths.
			cmd.Flags().Visit(func(f *pflag.Flag) { m.Flags = append(m.Flags, f.Name) })
		})
	}

	// chain owns Close/Flush for every sink tracked below, so wiring a
	// new buffering sink into this chain can never again silently drop
	// its output the way gitCrossCommitSink's did in #273 — see
	// engine.SinkChain and issue #282.
	chain := engine.NewSinkChain()
	chain.Track(sink)

	// suppressedAudit is the --show-suppressed extension point (#290):
	// when set, placeholder-suppressed findings are forwarded directly
	// to the raw output sink (tagged via Finding.SuppressedBy) instead
	// of only being tallied. Pointing it at sink rather than at
	// counter/piidbSink/etc. is deliberate — a suppressed finding must
	// still be visible for audit, but must not re-enter dedup, PII
	// classification, --only-verified, --blast-radius-only, or the
	// --fail-on gate the way a normal finding does. Strict provider-only
	// mode remains an outer trust boundary even for audit output.
	var suppressedAudit engine.Sink
	if scanOpts.showSuppressed {
		suppressedAudit = sink
		if scanOpts.providerOnly {
			suppressedAudit = &providerConfirmedOnlySink{inner: sink}
		}
	}

	// Wrap with the counting+dedup+placeholder+allowlist chain. Order
	// matters:
	//   - dedup is outermost so the counter only sees unique findings,
	//     which makes the exit code reflect what the user actually saw.
	//   - placeholder filter sits between dedup and allowlist so the
	//     well-known doc literals are gone before any user-curated
	//     allowlist entries are consulted. Users shouldn't have to
	//     enumerate vendor-docs placeholders in their own config.
	//   - allowlist sits inside placeholder so suppressed entries
	//     don't poison the dedup map (a different finding nearby
	//     should still emit).
	// The alert collector tees the exact findings the counter (and the
	// user) see, recording only their redacted projection.
	var counterInner engine.Sink = sink
	var alertCollector *alerts.Collector
	if len(alertHooks) > 0 {
		alertCollector = &alerts.Collector{Inner: sink, MinSeverity: alertMin, Filter: alertFilter, VerifyDisabled: scanOpts.noVerify}
		counterInner = alertCollector
	}
	counter := &countingSink{inner: counterInner, threshold: threshold}
	chain.Track(counter)
	// PIIDB classification sits between counter and the upstream
	// chain. PII findings are buffered, classified in batch at Close,
	// then forwarded to counter with escalated severity so --fail-on
	// reflects the escalated level.
	piidbSink := piidb.NewSink(counter)
	chain.Track(piidbSink)
	// revokingSink wraps piidbSink when --revoke-on-verified is set.
	// PII findings are never verified so they pass through revoker
	// untouched; secrets that are verified get revoked before reaching
	// the PIIDB buffer.
	var topSink engine.Sink = piidbSink
	var revoker *revokingSink
	var spool *spoolSink
	if scanOpts.revokeOnVerified {
		auditW, closeAudit, err := openAuditTrail(cmd, scanOpts.auditTrail)
		if err != nil {
			return err
		}
		defer func() { _ = closeAudit() }()
		revoker = newRevokingSink(piidbSink, dets, scanOpts.revokeDryRun, cmd.ErrOrStderr(), auditW)
		topSink = chain.Track(revoker)
	}
	if scanOpts.revokeSpool != "" {
		spool, err = newSpoolSink(piidbSink, dets, scanOpts.revokeSpool, cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		topSink = chain.Track(spool)
	}
	var onlyVerified *verifiedOnlySink
	if scanOpts.onlyVerified {
		onlyVerified = &verifiedOnlySink{inner: topSink, dropIndeterminate: scanOpts.dropIndeterminate}
		topSink = chain.Track(onlyVerified)
	}
	if scanOpts.providerOnly {
		topSink = chain.Track(&providerConfirmedOnlySink{inner: topSink})
	}
	// --blast-radius-only sits OUTSIDE counter+revoker so the filter
	// happens first: non-blast-radius findings never reach the counter
	// (so they don't trigger exit 1) and never reach the user-facing
	// sink (so they don't print). With --fail-on critical, this means
	// CI gates on "is there a verified credential with elevated impact"
	// instead of "any finding at all".
	if scanBlastRadius && !scanOpts.noVerify {
		topSink = chain.Track(&blastRadiusMapSink{inner: topSink, reg: blastRadiusRegistry()})
	}
	if scanOpts.blastRadiusOnly {
		topSink = chain.Track(&blastRadiusFilterSink{inner: topSink})
	}
	allowed := chain.Track(engine.NewAllowlistWithAudit(allowlist, topSink, suppressedAudit))
	placeheld := chain.Track(engine.NewPlaceholderFilter(allowed, suppressedAudit))
	// --no-dedup forwards every finding, including repeats at the same
	// location, shadow generic hits on a provider detector's bytes, and
	// every commit a git secret appears in.
	deduped := placeheld
	if !scanOpts.noDedup {
		deduped = chain.Track(engine.NewDedup(placeheld))
	}
	// Git-mode cross-commit dedup: collapse the same secret+file across many
	// commits to a single introducing-commit finding (with occurrence_count).
	// Wraps the per-location dedup so the counter only sees unique secrets.
	scanSink := deduped
	if kind == "git" && !gitOpts.allOccurrences && !scanOpts.noDedup {
		scanSink = chain.Track(engine.NewGitCrossCommitDedup(deduped))
	}
	defer func() { _ = chain.Close() }()
	defer func() {
		reportSuppressions(cmd.ErrOrStderr(), allowed)
		if n := engine.PlaceholderSuppressedCounter(placeheld); n > 0 {
			fmt.Fprintf(cmd.ErrOrStderr(), "placeholder: suppressed %d finding(s)\n", n)
		}
		// Not gated by --quiet: this is a signal about output
		// trustworthiness, not routine progress noise. A caller piping
		// --only-verified into an auto-rotate script needs to know some
		// results weren't actually confirmed dead — they just couldn't be
		// confirmed at all. See issue #246.
		if onlyVerified != nil {
			if n := onlyVerified.indeterminate.Load(); n > 0 {
				if scanOpts.dropIndeterminate {
					fmt.Fprintf(cmd.ErrOrStderr(),
						"only-verified: dropped %d indeterminate finding(s) (verification attempt failed) due to --drop-indeterminate\n", n)
				} else {
					fmt.Fprintf(cmd.ErrOrStderr(),
						"only-verified: kept %d indeterminate finding(s) — verification attempt failed (network error, provider 5xx, rate limit), so liveness is unknown rather than disproven; pass --drop-indeterminate to exclude them\n", n)
				}
			}
		}
	}()

	eng := engine.NewWithDetectors(dets, engine.Options{
		Concurrency:                  scanOpts.concurrency,
		ArchiveMaxDepth:              scanOpts.extractionDepth,
		NoArchiveExtraction:          scanOpts.noExtractArchives,
		InlineAllowTokens:            scanOpts.inlineAllowTokens,
		DetectorStats:                scanOpts.ruleStats,
		NoVerify:                     scanOpts.noVerify,
		MinimumVerificationAssurance: minimumVerificationAssurance,
	}, scanSink)

	// Start only after every fallible configuration and output setup step.
	// A rejected invocation must never truncate an existing profile file.
	stopCPUProfile, err := startCPUProfile(scanOpts.cpuProfile)
	if err != nil {
		return err
	}
	defer func() {
		if err := stopCPUProfile(); err != nil {
			retErr = errors.Join(retErr, err)
		}
	}()

	stats, err := eng.RunWithStats(ctx, src)
	if scanOpts.ruleStats {
		printDetectorStats(cmd.ErrOrStderr(), eng.DetectorStats())
	}
	var coverageErr *engine.DegradedError
	if err != nil {
		var fatalErr error
		coverageErr, fatalErr = engine.PartitionDegradedErrors(err)
		if auditMeta != nil && coverageErr != nil {
			auditMeta.SetAuditMeta(func(m *output.AuditMeta) { m.CoverageGaps = coverageErr.Total })
		}
		if stdin.IsTruncationError(fatalErr) {
			fmt.Fprintf(cmd.ErrOrStderr(),
				"stdin: input exceeded max_bytes; trailing data was not scanned (raise --max-bytes to scan it all)\n")
			defer func() {
				if retErr == errFindingsFound {
					if onlyStdinTruncation(fatalErr) {
						return
					}
					retErr = nil
				}
				retErr = errors.Join(retErr, fmt.Errorf("scan coverage incomplete: %w", fatalErr))
			}()
		} else if fatalErr != nil {
			return restorePriorIncrementalState(fmt.Errorf("scan: %w", fatalErr))
		}
	}

	if auditMeta != nil {
		auditMeta.SetAuditMeta(func(m *output.AuditMeta) { m.Chunks, m.Bytes = stats.Chunks, stats.Bytes })
	}

	// Every buffering sink tracked into chain (git cross-commit dedup,
	// PIIDB classification, and any future addition) forwards its
	// buffered findings to counter here, before we read counter's state
	// below — without this, chain.Close()'s deferred cascade would still
	// reach them, but only after the summary line and exit code are
	// already computed. See issue #282.
	if err := chain.Flush(); err != nil {
		return restorePriorIncrementalState(fmt.Errorf("sink chain flush: %w", err))
	}
	// Output sinks can latch Emit failures or write their final JSON/SARIF
	// envelope only during Close. Confirm report durability before advancing
	// incremental state; the deferred Close remains as idempotent cleanup.
	if err := chain.Close(); err != nil {
		return restorePriorIncrementalState(fmt.Errorf("sink chain close: %w", err))
	}

	if alertCollector != nil {
		if fs := alertCollector.Findings(); alertPolicy.ShouldSend(len(fs), alertCollector.ScanTotal()) {
			n := &alerts.Notifier{Webhooks: alertHooks, Retries: 2, DryRun: scanOpts.alertDryRun, Log: cmd.ErrOrStderr()}
			if err := n.Send(ctx, alertPolicy.Apply(alerts.BuildSummary(toolVersion, kind, alertMin, fs))); err != nil {
				termsafe.Fprintf(cmd.ErrOrStderr(), "warning: alert delivery failed: %v\n", err)
			}
		}
	}

	// End-of-scan summary on stderr so it doesn't pollute --format json /
	// sarif output. Single line so scripts can parse it; --quiet skips
	// it for callers that prefer silence (eg structured pipelines).
	if !scanOpts.quiet {
		fmt.Fprintf(cmd.ErrOrStderr(),
			"scanned %d chunk(s), %d byte(s), %d finding(s) in %s\n",
			stats.Chunks, stats.Bytes, counter.count.Load(), stats.Duration.Round(time.Millisecond),
		)
		if stats.VerificationCacheHits+stats.VerificationCacheMisses+stats.VerifiedDetectorCalls > 0 {
			fmt.Fprintf(cmd.ErrOrStderr(),
				"verification cache: verdict_hits=%d missed_passes=%d partial_hits_wasted=%d bypasses=%d evictions=%d verified_passes_saved=%d verified_detector_calls=%d verified_call_time=%s\n",
				stats.VerificationCacheHits, stats.VerificationCacheMisses,
				stats.VerificationCacheHitsWasted, stats.VerificationCacheBypasses,
				stats.VerificationCacheEvictions,
				stats.VerifiedPassesSaved,
				stats.VerifiedDetectorCalls, stats.VerifiedDetectorCallDuration.Round(time.Millisecond),
			)
		}
		// Discoverability for the audit-first default (#250): when
		// some findings were emitted but didn't meet the --fail-on
		// gate, say so explicitly and name the escape hatch. Without
		// this, "exit 0 despite findings" reads as the scan silently
		// missing something rather than a deliberate, tunable policy.
		// In --fail-on=any mode every finding meets the gate, so below
		// is always 0 there and this never fires.
		if below := counter.count.Load() - counter.failing.Load(); below > 0 {
			fmt.Fprintf(cmd.ErrOrStderr(),
				"exit gate: --fail-on=%s (%d %s finding(s) did not affect exit code; use --fail-on=any to block on all)\n",
				scanOpts.failOn, below, gateBelowLabel(threshold),
			)
		}
		if revoker != nil {
			fmt.Fprintf(cmd.ErrOrStderr(),
				"revoke: attempted=%d revoked=%d failed=%d skipped-no-revoker=%d dry-run=%t\n",
				revoker.attempted.Load(), revoker.revoked.Load(), revoker.failed.Load(),
				revoker.skipped.Load(), scanOpts.revokeDryRun,
			)
		}
		if spool != nil {
			termsafe.Fprintf(cmd.ErrOrStderr(),
				"revoke-spool: queued=%d skipped-no-revoker=%d write-errors=%d path=%s\n",
				spool.queued.Load(), spool.skippedNoRv.Load(), spool.writeErrs.Load(), scanOpts.revokeSpool,
			)
		}
	}
	acceptCoverage, acceptedCorruptArchives, acceptedRepoWalkTimeouts, acceptedRepoCloneFailures := false, 0, 0, 0
	partialRepositoryState := false
	if coverageErr != nil && kind == "github" {
		acceptCoverage, acceptedCorruptArchives, acceptedRepoWalkTimeouts, acceptedRepoCloneFailures = acceptedGitHubCoverage(
			coverageErr,
			scanGitHubOpts.allowCorruptArchives,
			scanGitHubOpts.allowArchiveLimits,
			scanGitHubOpts.allowRepoWalkTimeouts,
			scanGitHubOpts.allowRepoCloneFailures,
		)
		if !acceptCoverage && scanGitHubOpts.publishPartialRepositoryState && githubPartialRepositoryStateSafe(coverageErr, src) {
			acceptCoverage = true
			partialRepositoryState = true
		}
	}
	policySkipOnly := coverageErr != nil && coverageErr.Gaps() == 0
	if !acceptCoverage && policySkipOnly && scanOpts.failOnCoverage == "gap" {
		acceptCoverage = true
	}
	if incrementalKey != "" {
		entry := incrementalStateEntry{
			ResourceFingerprint: incrementalState.PendingResourceFingerprint,
			ScannerFingerprint:  incrementalState.PendingScannerFingerprint,
			Chunks:              stats.Chunks,
			Bytes:               stats.Bytes,
			Findings:            counter.count.Load(),
			Failing:             counter.failing.Load(),
			UpdatedAt:           time.Now().UTC().Format(time.RFC3339),
		}
		if coverageErr != nil && !acceptCoverage {
			// Findings are not persisted with the source checkpoint. Advancing
			// source state after incomplete engine/source coverage would make
			// the retry skip bytes whose findings were only in the failed run.
			if hasPriorIncrementalEntry {
				entry = priorIncrementalEntry
			}
			entry.ResourceFingerprint = ""
			entry.ScannerFingerprint = incrementalState.PendingScannerFingerprint
			entry.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		} else if iss, ok := src.(sources.IncrementalStateSource); ok {
			entry.SourceState = iss.IncrementalState()
			if acceptCoverage {
				entry.ResourceFingerprint = ""
			}
		}
		incrementalState.Entries[incrementalKey] = entry
		if err := saveIncrementalState(scanOpts.incrementalState, incrementalState); err != nil {
			return err
		}
	}
	if coverageErr != nil {
		reportCoverage(cmd.ErrOrStderr(), coverageErr, policySkipOnly)
		if acceptCoverage {
			if partialRepositoryState {
				fmt.Fprintf(cmd.ErrOrStderr(), "coverage: partial-repository-state=%d checkpoint=failed-repositories-retained retry=next-incremental-run\n", coverageErr.Total)
			}
			if acceptedCorruptArchives > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "coverage: accepted-corrupt-archives=%d retry=on-repository-change\n", acceptedCorruptArchives)
			}
			if acceptedRepoWalkTimeouts > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "coverage: accepted-repo-walk-timeouts=%d retry=next-incremental-run\n", acceptedRepoWalkTimeouts)
			}
			if acceptedRepoCloneFailures > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "coverage: accepted-repo-clone-failures=%d retry=next-incremental-run\n", acceptedRepoCloneFailures)
			}
		} else {
			return fmt.Errorf("scan: %w", coverageErr)
		}
	}

	if counter.failing.Load() > 0 {
		return errFindingsFound
	}
	return nil
}

func onlyStdinTruncation(err error) bool {
	for err != nil {
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			children := joined.Unwrap()
			if len(children) != 1 {
				return false
			}
			err = children[0]
		} else if cause := errors.Unwrap(err); cause != nil {
			err = cause
		} else {
			return stdin.IsTruncationError(err)
		}
	}
	return false
}

// maxCoverageEntriesPerSeverity bounds per-failure coverage lines so a
// repeatedly failing corpus cannot flood stderr.
const maxCoverageEntriesPerSeverity = 10

// reportCoverage writes the coverage status line followed by one entry per
// retained failure, capped per severity with an entries-omitted count that
// also accounts for failures beyond the engine's example cap.
func reportCoverage(w io.Writer, coverage *engine.DegradedError, policySkipOnly bool) {
	skips, gaps := coverage.PolicySkips(), coverage.Gaps()
	status := "degraded"
	if policySkipOnly {
		status = "ok"
	}
	line := fmt.Sprintf("coverage: status=%s failures=%d skipped_by_policy=%d gaps=%d source=%d archive=%d detector=%d",
		status, coverage.Total, skips, gaps,
		coverage.Counts[engine.FailureSource], coverage.Counts[engine.FailureArchive], coverage.Counts[engine.FailureDetector])
	if !policySkipOnly {
		var reasons []string
		if n := coverage.Counts[engine.FailureSource]; n > 0 {
			reasons = append(reasons, "source-failure")
		}
		if coverage.Counts[engine.FailureArchive] > skips {
			reasons = append(reasons, "archive-failure")
		}
		if coverage.Counts[engine.FailureDetector] > 0 {
			reasons = append(reasons, "detector-failure")
		}
		if len(reasons) == 0 {
			reasons = append(reasons, "unclassified")
		}
		line += " reason=" + strings.Join(reasons, ",")
	}
	fmt.Fprintln(w, line)
	printed := map[engine.CoverageSeverity]int{}
	for _, failure := range coverage.Failures {
		severity := failure.Severity()
		if printed[severity] >= maxCoverageEntriesPerSeverity {
			continue
		}
		printed[severity]++
		label := string(failure.Kind)
		if failure.Kind == engine.FailureDetector {
			label += " " + failure.Detector.String()
		}
		termsafe.Fprintf(w, "coverage: entry severity=%s kind=%s source=%q error=%q\n", severity, label, failure.Source, fmt.Sprint(failure.Err))
	}
	for _, severity := range []engine.CoverageSeverity{engine.SeverityGap, engine.SeverityPolicySkip} {
		total := gaps
		if severity == engine.SeverityPolicySkip {
			total = skips
		}
		if omitted := total - printed[severity]; omitted > 0 {
			fmt.Fprintf(w, "coverage: entries-omitted=%d severity=%s\n", omitted, severity)
		}
	}
}

func githubPartialRepositoryStateSafe(coverage *engine.DegradedError, src sources.Source) bool {
	if coverage == nil || coverage.Total == 0 {
		return false
	}
	archives := coverage.Counts[engine.FailureArchive]
	if coverage.Counts[engine.FailureSource]+archives != coverage.Total {
		return false
	}
	// Archive skips are safe beside failed repositories only when policy accepts them on their own.
	if archives > 0 && (!scanGitHubOpts.allowCorruptArchives || !scanGitHubOpts.allowArchiveLimits || coverage.PolicySkips() != archives) {
		return false
	}
	partial, ok := src.(sources.PartialIncrementalStateSource)
	return ok && partial.PartialIncrementalStateSafe()
}

const (
	githubFailureCorruptArchive = "corrupt-archive"
	githubFailureRepoWalkLimit  = "repo-walk-limit"
	githubFailureRepoClone      = "repo-clone-failure"
)

func githubFailureClass(failure engine.ScanFailure, allowCorruptArchives, allowArchiveLimits, allowRepoWalkTimeouts, allowRepoCloneFailures bool) string {
	switch {
	case allowRepoWalkTimeouts && repositoryWalkTimeoutFailure(failure):
		return githubFailureRepoWalkLimit
	case allowRepoCloneFailures && repositoryCloneFailure(failure):
		return githubFailureRepoClone
	case failure.Kind == engine.FailureDetector:
		return ""
	case allowCorruptArchives && gitsource.ArchiveGapOnly(failure.Err, allowArchiveLimits):
		return githubFailureCorruptArchive
	}
	return ""
}

func acceptedGitHubCoverage(coverage *engine.DegradedError, allowCorruptArchives, allowArchiveLimits, allowRepoWalkTimeouts, allowRepoCloneFailures bool) (bool, int, int, int) {
	if coverage == nil || coverage.Total == 0 {
		return false, 0, 0, 0
	}
	classes := coverage.Classes
	if coverage.Total == len(coverage.Failures) {
		classes = make(map[string]int)
		for _, failure := range coverage.Failures {
			class := githubFailureClass(failure, allowCorruptArchives, allowArchiveLimits, allowRepoWalkTimeouts, allowRepoCloneFailures)
			if class == "" {
				return false, 0, 0, 0
			}
			classes[class]++
		}
	}
	corruptArchives, repoWalkTimeouts, repoCloneFailures := classes[githubFailureCorruptArchive], classes[githubFailureRepoWalkLimit], classes[githubFailureRepoClone]
	if corruptArchives+repoWalkTimeouts+repoCloneFailures != coverage.Total {
		return false, 0, 0, 0
	}
	return true, corruptArchives, repoWalkTimeouts, repoCloneFailures
}

func corruptArchiveCoverageOnly(coverage *engine.DegradedError) bool {
	accepted, corruptArchives, repoWalkTimeouts, repoCloneFailures := acceptedGitHubCoverage(coverage, true, false, false, false)
	return accepted && corruptArchives == coverage.Total && repoWalkTimeouts == 0 && repoCloneFailures == 0
}

func repositoryWalkTimeoutFailure(failure engine.ScanFailure) bool {
	if failure.Kind != engine.FailureSource || !strings.HasPrefix(failure.Source, "repository-history:") || failure.Err == nil {
		return false
	}
	if errors.Is(failure.Err, gitsource.ErrNativeRawDiffLimit) {
		return true
	}
	message := failure.Err.Error()
	return errors.Is(failure.Err, context.DeadlineExceeded) &&
		strings.HasPrefix(message, "github: repository walk ") &&
		strings.Contains(message, " exceeded ")
}

func repositoryCloneFailure(failure engine.ScanFailure) bool {
	return failure.Kind == engine.FailureSource &&
		strings.HasPrefix(failure.Source, "repository-history:") &&
		connectors.IsGitHubCloneFailure(failure.Err)
}

func startCPUProfile(path string) (func() error, error) {
	if path == "" {
		return func() error { return nil }, nil
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return nil, fmt.Errorf("create CPU profile %q: %w", path, err)
	}
	tempPath := f.Name()
	removeTemp := func() error {
		err := os.Remove(tempPath)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("remove temporary CPU profile %q: %w", tempPath, err)
		}
		return nil
	}
	discard := func() error {
		closeErr := f.Close()
		if closeErr != nil {
			closeErr = fmt.Errorf("close temporary CPU profile %q: %w", tempPath, closeErr)
		}
		return errors.Join(closeErr, removeTemp())
	}
	if err := f.Chmod(0o600); err != nil {
		return nil, errors.Join(fmt.Errorf("secure CPU profile %q: %w", path, err), discard())
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		return nil, errors.Join(fmt.Errorf("start CPU profile %q: %w", path, err), discard())
	}
	return func() error {
		pprof.StopCPUProfile()
		if err := f.Close(); err != nil {
			return errors.Join(fmt.Errorf("close CPU profile %q: %w", path, err), removeTemp())
		}
		if err := os.Rename(tempPath, path); err != nil {
			return errors.Join(fmt.Errorf("replace CPU profile %q: %w", path, err), removeTemp())
		}
		return nil
	}, nil
}

// filterDetectors narrows a detector slice by include / exclude name lists.
// Names are matched case-insensitively against DetectorType.String(). Both
// lists may contain comma-separated entries from cobra's StringSlice
// behaviour — those are already split for us.
//
// Validation: an unknown name returns an error rather than silently doing
// nothing. Typos in CI configs would otherwise emit zero findings without
// any signal — exactly the false-confidence failure mode this scanner
// exists to prevent.
//
// Order: include first (treated as an allowlist; empty means "all"), then
// exclude removes from that result. Both nil → return as-is.
func filterDetectors(in []detectors.Detector, include, exclude []string) ([]detectors.Detector, error) {
	if len(include) == 0 && len(exclude) == 0 {
		return in, nil
	}
	known := map[string]struct{}{}
	for _, d := range in {
		known[strings.ToLower(d.Type().String())] = struct{}{}
	}
	normalise := func(names []string, label string) (map[string]struct{}, error) {
		set := make(map[string]struct{}, len(names))
		for _, raw := range names {
			n := strings.ToLower(strings.TrimSpace(raw))
			if n == "" {
				continue
			}
			if _, ok := known[n]; !ok {
				return nil, fmt.Errorf("--%s: unknown detector %q (run `pleno-dlp detectors list --format names` to see registered types)", label, raw)
			}
			set[n] = struct{}{}
		}
		return set, nil
	}
	incSet, err := normalise(include, "include-detectors")
	if err != nil {
		return nil, err
	}
	excSet, err := normalise(exclude, "exclude-detectors")
	if err != nil {
		return nil, err
	}
	out := make([]detectors.Detector, 0, len(in))
	for _, d := range in {
		name := strings.ToLower(d.Type().String())
		if len(incSet) > 0 {
			if _, ok := incSet[name]; !ok {
				continue
			}
		}
		if _, drop := excSet[name]; drop {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

func parseVerificationAssurance(s string) (detectors.VerificationAssurance, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "unknown":
		return detectors.AssuranceUnknown, nil
	case "heuristic":
		return detectors.AssuranceHeuristic, nil
	case "response-confirmed":
		return detectors.AssuranceResponseConfirmed, nil
	case "provider-confirmed":
		return detectors.AssuranceProviderConfirmed, nil
	default:
		return detectors.AssuranceUnknown, fmt.Errorf(
			"--verify-min-assurance: unknown value %q (valid: unknown, heuristic, response-confirmed, provider-confirmed)",
			s,
		)
	}
}

// parseFailOn turns the --fail-on string into a Severity threshold. The
// special value "any" means any finding (severity > Unknown) trips the
// gate — this preserves the historical behaviour for callers that don't
// pass --fail-on explicitly.
func parseFailOn(s string) (detectors.Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "any":
		// Sentinel: every finding trips the gate. Implemented in
		// countingSink as "trip on count > 0" rather than a severity
		// comparison, so the threshold returned here doesn't matter
		// once the failing-count logic checks it. Return Info to keep
		// types tidy.
		return detectors.SeverityInfo, nil
	case "info":
		return detectors.SeverityInfo, nil
	case "low":
		return detectors.SeverityLow, nil
	case "medium":
		return detectors.SeverityMedium, nil
	case "high":
		return detectors.SeverityHigh, nil
	case "critical":
		return detectors.SeverityCritical, nil
	default:
		return 0, fmt.Errorf("--fail-on: unknown value %q (valid: any, info, low, medium, high, critical)", s)
	}
}

// auditVerifyMode summarises the verification policy for audit reports.
func auditVerifyMode() string {
	switch {
	case scanOpts.noVerify:
		return "disabled (--no-verify)"
	case scanOpts.providerOnly:
		return "enabled; only provider-confirmed findings emitted"
	case scanOpts.onlyVerified:
		return "enabled; only verified findings emitted"
	}
	return "enabled (minimum assurance " + scanOpts.verifyMinAssurance + ")"
}

// scanVerifyPolicy assembles the verification transport policy from
// --verify-rps, --verify-rps-detector, --verify-retries, --verify-timeout.
func scanVerifyPolicy() (verify.Policy, error) {
	det, err := verify.ParseDetectorRPS(scanOpts.verifyRPSDetector)
	if err != nil {
		return verify.Policy{}, fmt.Errorf("--verify-rps-detector: %w", err)
	}
	if len(det) > 0 {
		known := map[string]bool{}
		for _, d := range detectors.All() {
			known[strings.ToLower(d.Type().String())] = true
		}
		for name := range det {
			if !known[name] {
				return verify.Policy{}, fmt.Errorf("--verify-rps-detector: unknown detector %q (see 'pleno-dlp detectors list')", name)
			}
		}
	}
	p := verify.Policy{HostRPS: scanOpts.verifyRPS, DetectorRPS: det, Retries: scanOpts.verifyRetries, Timeout: scanOpts.verifyTimeout}
	if err := p.Validate(); err != nil {
		return verify.Policy{}, fmt.Errorf("--verify-retries/--verify-timeout: %w", err)
	}
	return p, nil
}

// parseAlertPolicy validates --alert-on, --alert-finding-filter,
// --alert-detail, --alert-prevent-empty, and --alert-report-url (with the
// PLENO_DLP_ALERT_REPORT_URL fallback).
func parseAlertPolicy() (alerts.Policy, alerts.FindingFilter, error) {
	on, err := alerts.ParseOn(scanOpts.alertOn)
	if err != nil {
		return alerts.Policy{}, "", err
	}
	filter, err := alerts.ParseFindingFilter(scanOpts.alertFindingFilter)
	if err != nil {
		return alerts.Policy{}, "", err
	}
	detail, err := alerts.ParseDetail(scanOpts.alertDetail)
	if err != nil {
		return alerts.Policy{}, "", err
	}
	raw := scanOpts.alertReportURL
	if raw == "" {
		raw = os.Getenv("PLENO_DLP_ALERT_REPORT_URL")
	}
	reportURL, err := alerts.ParseReportURL(raw)
	if err != nil {
		return alerts.Policy{}, "", err
	}
	return alerts.Policy{On: on, PreventEmpty: scanOpts.alertPreventEmpty, Detail: detail, ReportURL: reportURL}, filter, nil
}

// parseAlertMinSeverity parses --alert-min-severity.
func parseAlertMinSeverity(s string) (detectors.Severity, error) {
	if strings.EqualFold(strings.TrimSpace(s), "any") {
		return 0, fmt.Errorf("--alert-min-severity: unknown value %q (valid: info, low, medium, high, critical)", s)
	}
	sev, err := parseFailOn(s)
	if err != nil || strings.TrimSpace(s) == "" {
		return 0, fmt.Errorf("--alert-min-severity: unknown value %q (valid: info, low, medium, high, critical)", s)
	}
	return sev, nil
}

// gateBelowLabel names the severities strictly below threshold, for the
// end-of-scan "exit gate" hint (#250). SeverityInfo is left out: no
// detector or built-in severity mapping currently emits it (DefaultSeverity
// only ever returns medium/high/critical; custom rules default to info only
// when a rule omits "severity" entirely), so listing it would name a
// category that's realistically always empty and read as noise.
func gateBelowLabel(threshold detectors.Severity) string {
	ordered := []detectors.Severity{
		detectors.SeverityLow, detectors.SeverityMedium, detectors.SeverityHigh, detectors.SeverityCritical,
	}
	var names []string
	for _, s := range ordered {
		if s < threshold {
			names = append(names, s.String())
		}
	}
	if len(names) == 0 {
		return "lower-severity"
	}
	return strings.Join(names, "/")
}

// isTerminalReader reports whether r is the process's terminal stdin.
// True only when r is *os.File AND that file is a character device — any
// other reader returns false so we don't accidentally block scripted
// callers.
func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// loadAllowlistMaybe loads the allowlist file at explicitPath when set,
// otherwise auto-discovers `.pleno-allow.json` walking up from the
// process's cwd. Returns (nil, nil) when neither is present so the
// engine layer's nil-allowlist pass-through kicks in.
//
// Auto-discovery walks up to 8 directories (covers nested monorepos
// without scanning the entire filesystem). The first match wins.
func loadAllowlistMaybe(explicitPath string) (*engine.Allowlist, error) {
	path := discoverAllowlistPath(explicitPath)
	if path == "" {
		return nil, nil
	}
	return engine.LoadAllowlistFile(path)
}

func discoverAllowlistPath(explicitPath string) string {
	if explicitPath != "" {
		return explicitPath
	}
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	dir := wd
	for i := 0; i < 8; i++ {
		candidate := dir + string(os.PathSeparator) + ".pleno-allow.json"
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
		parent := dirParent(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

type incrementalStateFile struct {
	Version                    int                              `json:"version"`
	Entries                    map[string]incrementalStateEntry `json:"entries"`
	PendingResourceFingerprint string                           `json:"-"`
	PendingScannerFingerprint  string                           `json:"-"`
}

type incrementalStateEntry struct {
	ResourceFingerprint string          `json:"resource_fingerprint"`
	ScannerFingerprint  string          `json:"scanner_fingerprint"`
	SourceState         json.RawMessage `json:"source_state,omitempty"`
	Chunks              int64           `json:"chunks"`
	Bytes               int64           `json:"bytes"`
	Findings            int64           `json:"findings"`
	Failing             int64           `json:"failing"`
	UpdatedAt           string          `json:"updated_at"`
}

func prepareIncremental(ctx context.Context, kind string, cfg []byte, src sources.Source) (string, *incrementalStateEntry, *incrementalStateFile, error) {
	if !scanOpts.incremental {
		return "", nil, nil, nil
	}
	fp, ok := src.(sources.ResourceFingerprinter)
	if !ok {
		return "", nil, nil, fmt.Errorf("--incremental is not supported for %s source", kind)
	}
	if !scanOpts.quiet {
		termsafe.Fprintf(os.Stderr, "incremental: fingerprinting %s resources\n", kind)
	}
	resourceFP, err := fp.ResourceFingerprint(ctx)
	if err != nil {
		return "", nil, nil, fmt.Errorf("incremental: fingerprint %s source: %w", kind, err)
	}
	scannerFP, err := scannerFingerprint(kind, cfg)
	if err != nil {
		return "", nil, nil, err
	}
	state, err := loadIncrementalState(scanOpts.incrementalState)
	if err != nil {
		return "", nil, nil, err
	}
	if src.Type() == sources.SourceStdin && strings.HasSuffix(resourceFP, ":truncated") {
		return "", nil, nil, nil
	}
	key := kind + ":" + scannerFP
	entry, ok := state.Entries[key]
	if !ok && kind == "github" {
		migrated, found, err := largestGitHubIncrementalEntry(state.Entries)
		if err != nil {
			return "", nil, nil, err
		}
		if found {
			entry, ok = migrated, true
		}
	}
	// 空 fingerprint は「安価な全体 fingerprint が存在しない」という
	// source からの opt-out。 skip
	// fast-path だけを諦め、 per-unit incremental は SourceState 経由で
	// そのまま効かせる。
	if ok && resourceFP != "" && entry.ResourceFingerprint == resourceFP && entry.ScannerFingerprint == scannerFP {
		return key, &entry, state, nil
	}
	if iss, supportsIncrementalState := src.(sources.IncrementalStateSource); supportsIncrementalState {
		if ok {
			if err := iss.SetIncrementalState(entry.SourceState); err != nil {
				return "", nil, nil, fmt.Errorf("incremental: configure %s source state: %w", kind, err)
			}
		} else if err := iss.SetIncrementalState(nil); err != nil {
			return "", nil, nil, fmt.Errorf("incremental: configure %s source state: %w", kind, err)
		}
	}
	state.PendingResourceFingerprint = resourceFP
	state.PendingScannerFingerprint = scannerFP
	return key, nil, state, nil
}

func largestGitHubIncrementalEntry(entries map[string]incrementalStateEntry) (incrementalStateEntry, bool, error) {
	type githubStateSummary struct {
		Version  int                                   `json:"version"`
		Surfaces map[string]map[string]json.RawMessage `json:"surfaces"`
	}
	var selected incrementalStateEntry
	selectedCount, ambiguous := 0, false
	for key, entry := range entries {
		if !strings.HasPrefix(key, "github:") || len(entry.SourceState) == 0 {
			continue
		}
		var state githubStateSummary
		if err := json.Unmarshal(entry.SourceState, &state); err != nil || state.Version != 3 {
			continue
		}
		count := len(state.Surfaces["repository-history"])
		if count == 0 {
			continue
		}
		if count > selectedCount {
			selected, selectedCount, ambiguous = entry, count, false
			continue
		}
		if count < selectedCount || bytes.Equal(entry.SourceState, selected.SourceState) {
			continue
		}
		switch entryAt, selectedAt := incrementalEntryUpdatedAt(entry), incrementalEntryUpdatedAt(selected); {
		case entryAt.After(selectedAt):
			selected, ambiguous = entry, false
		case entryAt.Equal(selectedAt):
			ambiguous = true
		}
	}
	if ambiguous {
		return incrementalStateEntry{}, false, fmt.Errorf("incremental: ambiguous GitHub state migration candidates with %d repositories", selectedCount)
	}
	return selected, selectedCount > 0, nil
}

func incrementalEntryUpdatedAt(entry incrementalStateEntry) time.Time {
	at, err := time.Parse(time.RFC3339, entry.UpdatedAt)
	if err != nil {
		return time.Time{}
	}
	return at
}

func scannerFingerprint(kind string, cfg []byte) (string, error) {
	rulesHash, err := fileContentHash(scanOpts.rulesPath)
	if err != nil {
		return "", fmt.Errorf("incremental: hash --rules: %w", err)
	}
	allowlistHash, err := fileContentHash(discoverAllowlistPath(scanOpts.allowlistPath))
	if err != nil {
		return "", fmt.Errorf("incremental: hash allowlist: %w", err)
	}
	baselineHash, err := fileContentHash(scanOpts.baselinePath)
	if err != nil {
		return "", fmt.Errorf("incremental: hash baseline: %w", err)
	}
	payload := map[string]any{
		"version":                 1,
		"baseline_path":           scanOpts.baselinePath,
		"baseline_hash":           baselineHash,
		"no_inline_allow":         scanOpts.noInlineAllow,
		"skip_regex":              scanOpts.skipRegex,
		"skip_word":               scanOpts.skipWord,
		"tool_version":            toolVersion,
		"kind":                    kind,
		"source_config":           json.RawMessage(cfg),
		"only_verified":           scanOpts.onlyVerified,
		"only_provider_confirmed": scanOpts.providerOnly,
		"no_verify":               scanOpts.noVerify,
		"verify_min_assurance":    scanOpts.verifyMinAssurance,
		"drop_indeterminate":      scanOpts.dropIndeterminate,
		"verify_rps":              scanOpts.verifyRPS,
		"skip_aws_accounts":       scanOpts.skipAWSAccounts,
		"skip_aws_account_file":   scanOpts.skipAWSAccountFile,
		"rules_path":              scanOpts.rulesPath,
		"rules_hash":              rulesHash,
		"fail_on":                 scanOpts.failOn,
		"allowlist_path":          discoverAllowlistPath(scanOpts.allowlistPath),
		"allowlist_hash":          allowlistHash,
		"include_detectors":       scanOpts.includeDetectors,
		"exclude_detectors":       scanOpts.excludeDetectors,
		"blast_radius_only":       scanOpts.blastRadiusOnly,
		"pii_engine":              scanOpts.piiEngine,
		"pii_engine_cmd":          scanOpts.piiEngineCmd,
		"pii_engine_language":     scanOpts.piiEngineLanguage,
		"pii_engine_device":       scanOpts.piiEngineDevice,
		"pii_model":               scanOpts.piiModel,
		"pii_model_path":          scanOpts.piiModelPath,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func fileContentHash(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func loadIncrementalState(path string) (*incrementalStateFile, error) {
	state := &incrementalStateFile{Version: 1, Entries: map[string]incrementalStateEntry{}}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return state, nil
		}
		return nil, fmt.Errorf("incremental: read state: %w", err)
	}
	if len(data) == 0 {
		return state, nil
	}
	if err := json.Unmarshal(data, state); err != nil {
		return nil, fmt.Errorf("incremental: parse state: %w", err)
	}
	if state.Entries == nil {
		state.Entries = map[string]incrementalStateEntry{}
	}
	state.Version = 1
	return state, nil
}

func saveIncrementalState(path string, state *incrementalStateFile) error {
	if state == nil {
		return nil
	}
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("incremental: create state dir: %w", err)
		}
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("incremental: encode state: %w", err)
	}
	data = append(data, '\n')
	// per-repo の partial flush が頻繁に走るため、 reader が中途半端な
	// JSON を見ないように temp file → rename で atomic 化する。 同一
	// FS なら rename は POSIX で atomic。
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("incremental: write state tmp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("incremental: rename state: %w", err)
	}
	return nil
}

// dirParent returns dir's parent. Inlined here rather than depending on
// path/filepath.Dir to keep the auto-discovery loop transparent — Dir's
// behaviour at root differs subtly across platforms and we want the
// loop bound to win, not Dir's edge cases.
func dirParent(dir string) string {
	for i := len(dir) - 1; i >= 0; i-- {
		if dir[i] == os.PathSeparator {
			if i == 0 {
				return string(os.PathSeparator)
			}
			return dir[:i]
		}
	}
	return dir
}

// errFindingsFound is the sentinel used to signal "scan succeeded but
// secrets were found". main.go maps this to exit code 1.
var errFindingsFound = fmt.Errorf("findings detected")

func IsFindingsError(err error) bool { return err == errFindingsFound }

// countingSink is a tiny pass-through that tallies forwarded findings
// and how many of them met the --fail-on severity gate. Lives here
// rather than pkg/engine because exit-code policy is a CLI concern —
// the engine itself has no opinion on exit codes.
type countingSink struct {
	inner     engine.Sink
	threshold detectors.Severity
	count     atomic.Int64
	failing   atomic.Int64
}

func (c *countingSink) Emit(f engine.Finding) {
	c.count.Add(1)
	if f.Result.Severity >= c.threshold {
		c.failing.Add(1)
	}
	c.inner.Emit(f)
}

func (c *countingSink) Close() error { return c.inner.Close() }

// blastRadiusFilterSink drops every finding that doesn't carry
// ExtraData["blast_radius"]=="true". Findings reach this sink only when
// --blast-radius-only is set. The engine's cross-cutting rollup (see
// pkg/engine.tagBlastRadius) is what populates that field from the
// per-provider *_privileged / *_high_value / *_high_risk flags, so this
// filter doesn't have to know the per-provider vocabulary.
type blastRadiusFilterSink struct {
	inner   engine.Sink
	dropped atomic.Int64
}

func (b *blastRadiusFilterSink) Emit(f engine.Finding) {
	if f.Result.ExtraData["blast_radius"] != "true" {
		b.dropped.Add(1)
		return
	}
	b.inner.Emit(f)
}

func (b *blastRadiusFilterSink) Close() error { return b.inner.Close() }

// verifiedOnlySink is the backward-compatible detector-verdict filter. It
// does not require an audited assurance level and treats the
// three verification verdicts differently rather than collapsing to a
// boolean (issue #246):
//   - Verified: always forwarded — that's the whole point of the flag.
//   - Indeterminate (verification attempt failed: network error, provider
//     5xx, rate limit): forwarded by default. The provider never actually
//     said "not live" — dropping it here would be indistinguishable from
//     "no secret found" for a live credential caught in a transient
//     outage. --drop-indeterminate opts back into the strict pre-#246
//     behaviour for callers that would rather under-report than see an
//     unconfirmed finding.
//   - Unverified (provider confirmed the secret is not live): always
//     dropped — this is the case --only-verified exists to filter out.
type verifiedOnlySink struct {
	inner             engine.Sink
	dropIndeterminate bool
	dropped           atomic.Int64
	indeterminate     atomic.Int64
}

func (v *verifiedOnlySink) Emit(f engine.Finding) {
	switch f.Result.Verdict() {
	case detectors.VerdictVerified:
		v.inner.Emit(f)
	case detectors.VerdictIndeterminate:
		v.indeterminate.Add(1)
		if v.dropIndeterminate {
			v.dropped.Add(1)
			return
		}
		v.inner.Emit(f)
	default:
		v.dropped.Add(1)
	}
}

func (v *verifiedOnlySink) Close() error { return v.inner.Close() }

type providerConfirmedOnlySink struct {
	inner   engine.Sink
	dropped atomic.Int64
}

func (s *providerConfirmedOnlySink) Emit(f engine.Finding) {
	if f.Result.Verdict() != detectors.VerdictVerified ||
		f.Result.VerificationAssurance != detectors.AssuranceProviderConfirmed {
		s.dropped.Add(1)
		return
	}
	s.inner.Emit(f)
}

func (s *providerConfirmedOnlySink) Close() error { return s.inner.Close() }

// Execute is a thin wrapper main.go invokes. Returning instead of calling
// os.Exit here keeps the cmd package testable.
//
// It installs the --crash-report recovery so a panic anywhere in the command
// tree is turned into a local report when that flag was given. Without the
// flag handleCrash re-panics, so the opt-in telemetry path in main.go (and
// ordinary crash behaviour) is unchanged.
func Execute(ctx context.Context) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = handleCrash(r)
		}
	}()
	return Root.ExecuteContext(ctx)
}

// gitScanProcs is the Go scheduler width for a local git scan: two
// thirds of the CPUs, at least 4. The `git log --patch` shard children
// occupy the remaining cores, so letting Go run on every CPU only adds
// idle spinning (usleep/kevent/cond_wait were ~4 CPU-s on django).
// Measured on a 30-CPU host (hyperfine median, CPU incl. git children):
// croc 2.96→2.77, django 43.4→41.2, rails 44.8→43.7 CPU-s, wall equal or
// lower. Half the CPUs saved more CPU but cost croc its wall lead over
// kingfisher (#1018).
func gitScanProcs(cpus int) int { return max(4, cpus*2/3) }

// gitLargeScanProcs is the scheduler width for a history whose packs reach
// gitLargePackBytes: half the CPUs, at least 4. Long walks keep every
// worker busy for seconds, so the extra Ps of gitScanProcs mostly add idle
// spinning (findRunnable netpoll, osyield on the scheduler lock, and
// madvise on fresh spans were ~40% of samples on rails). Measured on a
// 30-CPU host (CPU-s incl. git children / wall s, #1038): django
// 26.6/1.9 -> 25.2/2.2 and rails 33.4/2.7 -> 31.3/2.9 against kingfisher's
// 22.2/2.8 and 26.0/4.3. Mid-sized histories keep gitScanProcs and small
// ones use gitSmallScanProcs.
func gitLargeScanProcs(cpus int) int { return max(4, cpus/2) }

// gitLargePackBytes is the packed-object size from which a repository
// uses gitLargeScanProcs (croc packs 13 MiB, django 279 MiB, rails 320 MiB).
const gitLargePackBytes = 64 << 20

// gitSmallScanProcs is the scheduler width for a history whose packs stay
// below gitSmallPackBytes: a third of the CPUs, at least 4. Once the
// in-process renderer fed patches to the parser in place and stopped
// forking check-attr (#1041, #1042), croc's walk finished early enough
// that the extra Ps of gitScanProcs mostly spun. Measured on a 30-CPU host
// (hyperfine median, CPU-s incl. git children / wall s, #1035): croc
// 1.83/0.19 at 20 Ps and 1.58/0.24 at 10 Ps against kingfisher's
// 1.11/0.28; 8 Ps saved a little more CPU but left almost no wall lead.
func gitSmallScanProcs(cpus int) int { return max(4, cpus/3) }

// gitSmallPackBytes is the packed-object size below which a repository
// uses gitSmallScanProcs.
const gitSmallPackBytes = 32 << 20

func gitScanProcsFor(packBytes int64) func(cpus int) int {
	switch {
	case packBytes >= gitLargePackBytes:
		return gitLargeScanProcs
	case packBytes < gitSmallPackBytes:
		return gitSmallScanProcs
	}
	return gitScanProcs
}

// gitPackBytes sums the pack files of the repository at repo (a worktree
// with a .git directory, a linked worktree or submodule whose .git file
// names its git directory, or a bare repository). It returns 0 when the
// object directory cannot be found, which keeps the default width.
func gitPackBytes(repo string) int64 {
	gitDir := filepath.Join(repo, ".git")
	if data, err := os.ReadFile(gitDir); err == nil {
		line, _, _ := strings.Cut(string(data), "\n")
		target, ok := strings.CutPrefix(strings.TrimSpace(line), "gitdir:")
		if !ok {
			return 0
		}
		gitDir = strings.TrimSpace(target)
		if !filepath.IsAbs(gitDir) {
			gitDir = filepath.Join(repo, gitDir)
		}
	} else if fi, err := os.Stat(gitDir); err != nil || !fi.IsDir() {
		gitDir = repo
	}
	if common, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		dir := strings.TrimSpace(string(common))
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(gitDir, dir)
		}
		gitDir = dir
	}
	packs, err := os.ReadDir(filepath.Join(gitDir, "objects", "pack"))
	if err != nil {
		return 0
	}
	var total int64
	for _, e := range packs {
		if !strings.HasSuffix(e.Name(), ".pack") {
			continue
		}
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
	}
	return total
}

// filesystemScanProcs is the Go scheduler width for a filesystem scan: a
// third of the CPUs, at least 4. File open/stat/close serialize in the
// kernel and idle detector workers spin in the scheduler, so CPU grew with
// GOMAXPROCS while wall time stayed flat. Measured on a 30-CPU host
// (hyperfine median, #1020): django 3.03→2.39 and rails 1.93→1.55 CPU-s at
// 10 procs, wall within noise of 30 procs and of kingfisher.
func filesystemScanProcs(cpus int) int { return max(4, cpus/3) }

// capScanProcs lowers GOMAXPROCS to procs(NumCPU) unless the operator set
// GOMAXPROCS explicitly.
func capScanProcs(procs func(cpus int) int) {
	if os.Getenv("GOMAXPROCS") != "" {
		return
	}
	if n := procs(runtime.NumCPU()); n < runtime.GOMAXPROCS(0) {
		runtime.GOMAXPROCS(n)
	}
}

// defaultScanConcurrency is the worker count used when --concurrency is not
// given. Local git and filesystem scans are CPU-bound (detector regexps and
// parallel `git log` shards), so they use every CPU like kingfisher does;
// remote sources keep 8 so API connectors are not fanned out further.
func defaultScanConcurrency(kind string) int {
	switch kind {
	case "git", "filesystem":
		return max(8, runtime.NumCPU())
	}
	return 8
}
