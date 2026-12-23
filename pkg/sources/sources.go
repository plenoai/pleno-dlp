// Package sources defines the Source interface and the Chunk shape that
// detectors consume. Concrete sources live under pkg/sources/<name>/ and
// self-register in registry.go via init().
package sources

import (
	"context"
	"encoding/json"
	"io"
	"sort"
	"sync"
)

type SourceType int32

const (
	SourceUnknown SourceType = iota
	SourceFilesystem
	SourceGit
	SourceGitHub
	SourceGitLab
	SourceS3
	SourceGCS
	SourceSlack
	SourceJira
	SourceConfluence
	SourceAzureBlob
	SourceBitbucket
	SourceNotion
	SourceStdin
	SourceForgejo
	SourceGitea
	SourceGogs
	SourceGitbucket
	SourceCodeberg
	SourceOneDev
	SourceCodebase
	SourcePagure
	SourceDatadog
	SourceSplunk
	SourceBigQuery
	SourceRedash
	SourceSQLDump
	SourceDockerImage
	SourceElasticsearch
	SourceJenkins
	SourcePostman
	SourceHuggingFace
	SourceCircleCI
	SourceTeams
	SourceAzureDevOps
)

// Line contract
//
// Every line-bearing metadata field (Filesystem, Git, GitHub, Forge, SQLDump,
// DockerImage) records the 1-based line number of the first byte of the
// Chunk.Data it accompanies. The engine derives a finding's line as
// Line + the number of newlines between Data[0] and the match
// (engine.computeLineFromMatch), so Line MUST point at Data[0] — the start of
// the emitted window, including any unchanged context prepended to it — and
// never at the first changed line. A source that prepends leading context but
// sets Line to the first added line reports findings up to the context length
// too high. Every line-bearing source (filesystem, git, github, forge,
// sqldump, dockerimage) must pass the shared contract check in
// pkg/engine/line_contract_test.go.
type Metadata struct {
	Filesystem  *FilesystemMeta
	Git         *GitMeta
	GitHub      *GitHubMeta
	GitLab      *GitLabMeta
	S3          *S3Meta
	GCS         *GCSMeta
	AzureBlob   *AzureBlobMeta
	Slack       *SlackMeta
	Confluence  *ConfluenceMeta
	Jira        *JiraMeta
	Notion      *NotionMeta
	Bitbucket   *BitbucketMeta
	Stdin       *StdinMeta
	Forge       *ForgeMeta
	SIEM        *SIEMMeta
	SQLDump     *SQLDumpMeta
	DockerImage *DockerImageMeta
	HuggingFace *HuggingFaceMeta
}

type FilesystemMeta struct {
	Path string
	Line int // 1-based line of Chunk.Data[0]; see "Line contract"
}

type GitMeta struct {
	Repository   string
	Commit       string
	File         string
	Line         int // 1-based line of Chunk.Data[0]; see "Line contract"
	Email        string
	Author       string
	AuthoredDate string // RFC3339
	Message      string // first line of commit message
	// Ordinal is the 1-based position of Commit in the walk's oldest-first
	// order, set when chunks may arrive out of commit order (parallel
	// history shards). 0 means unknown: consumers fall back to arrival
	// order. Never serialized.
	Ordinal int64 `json:"-"`
	// Replicas, when non-nil, lists the other commits whose diff of File
	// is byte-identical to this chunk's (same path, pre-image, and
	// post-image blob), so the source scanned the diff only once. The
	// git cross-commit dedup sink expands every finding of such a chunk
	// into one occurrence per replica before choosing the introducing
	// commit, so findings and occurrence counts match a scan of every
	// copy. Never serialized.
	Replicas *DiffReplicas `json:"-"`
}

// DiffReplica is the commit-level provenance of one skipped identical diff.
type DiffReplica struct {
	Commit       string
	Email        string
	Author       string
	AuthoredDate string
	Message      string
	Ordinal      int64
}

// DiffReplicas collects the commits sharing one identical file diff. It is
// safe for concurrent use: parallel history shards append while others
// may already have emitted the scanned copy.
type DiffReplicas struct {
	mu   sync.Mutex
	list []DiffReplica
}

// Add records one more commit carrying the identical diff.
func (r *DiffReplicas) Add(d DiffReplica) {
	r.mu.Lock()
	r.list = append(r.list, d)
	r.mu.Unlock()
}

// List returns a snapshot of the recorded replicas.
func (r *DiffReplicas) List() []DiffReplica {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]DiffReplica(nil), r.list...)
}

// Apply returns a copy of m attributed to commit d. Repository, File, and
// Line are kept: an identical diff renders identical lines.
func (d DiffReplica) Apply(m GitMeta) GitMeta {
	m.Commit, m.Email, m.Author, m.AuthoredDate, m.Message, m.Ordinal = d.Commit, d.Email, d.Author, d.AuthoredDate, d.Message, d.Ordinal
	m.Replicas = nil
	return m
}

// GitHubMeta is populated by the GitHub source / SaaS connector. The legacy
// fields (Repository, Link, Commit, File, Line, Visibility) are preserved so
// existing output formatters keep rendering. The connector port added
// the typed fields below — Owner, Repo, Path, Sha, Branch — so downstream
// code can address blob coordinates without re-parsing "owner/name" strings
// or guessing whether Commit holds a commit-sha or a blob-sha.
type GitHubMeta struct {
	Repository string
	Link       string
	Commit     string
	File       string
	Line       int // 1-based line of Chunk.Data[0]; see "Line contract"
	Visibility string
	Owner      string
	Repo       string
	Path       string
	Sha        string
	Branch     string
	Entity     string // issue or pull_request
	Number     int
	Part       string // title, body, or comment
}

// GitLabMeta is populated by the GitLab source / SaaS connector. Mirrors
// the GitHubMeta structure so downstream formatters can render provenance
// without provider-specific branching on coordinate shape.
type GitLabMeta struct {
	ProjectID int64
	Path      string
	Sha       string
	Branch    string
	Group     string
	Project   string
}

type S3Meta struct {
	Bucket    string
	Key       string
	VersionID string
	ETag      string
}

type GCSMeta struct {
	Bucket     string
	Object     string
	Generation int64
}

// AzureBlobMeta locates one blob. Endpoint is scheme://host only; the
// SAS used to read it is never stored in metadata.
type AzureBlobMeta struct {
	Endpoint  string
	Container string
	Blob      string
	ETag      string
}

// Locator returns the blob's URL without any credential.
func (m *AzureBlobMeta) Locator() string {
	return m.Endpoint + "/" + m.Container + "/" + m.Blob
}

type SlackMeta struct {
	Channel   string
	Timestamp string
	Permalink string
}

// ConfluenceMeta is populated by the Confluence SaaS connector. It captures
// the space, page, and content coordinates so output formatters can render
// provenance without re-fetching the API.
type ConfluenceMeta struct {
	SpaceKey  string
	SpaceName string
	PageID    string
	Title     string
	URL       string
	Type      string // "page" or "footer-comment" or "inline-comment"
}

type JiraMeta struct {
	Project  string
	IssueKey string
	Part     string // "description" or "comment:<id>"
}

type NotionMeta struct {
	PageID   string
	Database string
	Title    string
	URL      string
	Part     string // "page" or "database_row:<id>" or "block:<id>"
}

type BitbucketMeta struct {
	Workspace string
	Repo      string
	Path      string
	Commit    string
	Branch    string
}

// StdinMeta describes a chunk read from standard input. Label defaults to
// "<stdin>" but callers can override it so the output formatters render
// something more useful than a generic placeholder.
// LineLocation is a file path plus a 1-based line number (0 when only the
// file is known). Diff-backed stdin callers (protect, the agent hooks)
// attach one per scanned line so findings carry the real location even
// though the bytes arrived through the path-less stdin source.
type LineLocation struct {
	Path string `json:"path"`
	Line int    `json:"line"`
}

type StdinMeta struct {
	Label string
	// Locations optionally maps a 1-based line number within the chunk's
	// Data to the file and line that content was collected from. The
	// engine rewrites a finding on such a line to FilesystemMeta, which the
	// allowlist and every output formatter already understand.
	Locations map[int]LineLocation
}

type ForgeMeta struct {
	Provider   string
	Repository string
	Branch     string
	Commit     string
	File       string
	Line       int // 1-based line of Chunk.Data[0]; see "Line contract"
}

// SIEMMeta is populated by SIEM connectors (Datadog, Splunk, BigQuery,
// Redash). Provider distinguishes the SIEM system; the remaining fields
// map to the event/log/query provenance so output formatters can render
// a clickable location without provider-specific branching.
type SIEMMeta struct {
	Provider  string // "datadog", "splunk", "bigquery", "redash"
	Host      string // SIEM host or project
	Index     string // index, dataset, or query name
	EventID   string // unique event/log/row identifier
	Timestamp string // event timestamp (RFC 3339 or provider-native)
	Link      string // deep link to the event in the SIEM UI
}

// SQLDumpMeta is populated by the sqldump source. It tracks provenance down
// to the table and line within the dump file so operators can locate the
// original record.
type SQLDumpMeta struct {
	File     string // path to the dump file
	Database string // database name (from USE or CREATE DATABASE)
	Table    string // current table context (from INSERT INTO or CREATE TABLE)
	Line     int    // 1-based line of Chunk.Data[0]; see "Line contract"
	Format   string // "mysql", "postgres", or "sqlite"
}

// ChunkReaderAtOpener opens a replayable source body for the engine worker.
// The worker owns the returned closer until the scan completes. A nil reader
// with a nil error means the source skipped the item after admission checks
// (for example a binary or an over-limit file).
//
// Size is the size observed when the body is opened. It is returned alongside
// the reader because a lazy source must not make the engine stat an arbitrary
// path after the source has handed it off.
type ChunkReaderAtOpener func(context.Context) (reader io.ReaderAt, closer io.Closer, size int64, err error)

// Chunk is a unit of data emitted by a Source for detectors to scan. Sources
// MUST select on ctx.Done() when sending so cancellation propagates promptly.
// Sources populate Data or Open. Consumers must invoke Open when present and
// close its returned closer after scanning; the engine performs this inside
// the worker so queued metadata does not retain file bodies or descriptors.
type Chunk struct {
	SourceID       int64
	SourceType     SourceType
	SourceName     string
	Data           []byte
	Open           ChunkReaderAtOpener
	SourceMetadata Metadata
	// InputOffsets is set when the source scans a reduced form of its input,
	// as stdin does for a unified diff. It converts body offsets to offsets in
	// the input the caller supplied. Nil means the two are the same.
	InputOffsets OffsetMap
}

// OffsetSegment says that the bytes from Body onward, up to the next segment,
// were copied from the input starting at Input.
type OffsetSegment struct {
	Body  int
	Input int
}

// OffsetMap converts byte offsets in a scanned body to offsets in the input it
// was reduced from. Segments are sorted by Body and the first Body is 0.
type OffsetMap []OffsetSegment

// Span converts the body span [start, end) to the input span from its first
// byte to its last. When the body span crosses segments, the input span also
// covers the bytes the reduction dropped between them. A nil map returns the
// span unchanged.
func (m OffsetMap) Span(start, end int) (int, int) {
	if len(m) == 0 || start < 0 || end <= start {
		return start, end
	}
	return m.at(start), m.at(end-1) + 1
}

func (m OffsetMap) at(offset int) int {
	i := sort.Search(len(m), func(i int) bool { return m[i].Body > offset }) - 1
	return m[i].Input + offset - m[i].Body
}

// DockerImageMeta is populated by the docker-image source. It captures
// the image reference, layer digest, and file path within the layer so
// output formatters can render where the secret was found without
// re-fetching the image.
type DockerImageMeta struct {
	Image string // full image reference (e.g., "docker.io/library/alpine:3.20")
	// Images lists every scanned reference that contains Layer, Image first.
	// The layer is scanned once, so a finding applies to all of them.
	Images []string
	Digest string // image manifest digest (sha256:...)
	Layer  string // layer digest (sha256:...) or "config" for the image config blob
	File   string // path within the layer (empty for the config blob)
	Line   int    // 1-based line of Chunk.Data[0]; see "Line contract"
}

// HuggingFaceMeta is populated by the HuggingFace connector. It tracks
// provenance to the organization, repository, and file path within the repo
// so output formatters can render where the secret was found.
type HuggingFaceMeta struct {
	Organization string `json:"organization"`
	Repository   string `json:"repository"`
	RepoType     string `json:"repo_type"`
	Path         string `json:"path"`
	Commit       string `json:"commit"`
}

// Source is the trufflehog-compatible source contract. Init parses config and
// validates auth; Chunks streams data into ch and closes when done. Returning
// an error from Chunks means the source itself failed (auth, fatal config).
// Per-item errors should be logged and skipped so partial results survive.
type Source interface {
	Init(ctx context.Context, name string, jobID, sourceID int64, verify bool, config []byte, concurrency int) error
	Chunks(ctx context.Context, ch chan<- *Chunk) error
	Type() SourceType
}

// InlineScanner is an optional Source extension for sources that produce
// chunks from many goroutines at once. Instead of funnelling every chunk
// through the engine's single shared channel (whose lock dominated CPU when
// 30 git log shards fed 30 workers ~500k small chunks), the engine hands the
// source a scan callback that each producer goroutine calls inline.
//
// ChunksInline must deliver every chunk exactly once, either by calling scan
// (safe for concurrent use) or by sending it on ch, and must not run more
// than workers concurrent scan calls. ch is drained by the engine's regular
// worker pool. Returning ends the run exactly as Chunks returning would.
type InlineScanner interface {
	ChunksInline(ctx context.Context, ch chan<- *Chunk, workers int, scan func(*Chunk)) error
}

// ResourceFingerprinter is an optional Source extension used by the CLI's
// incremental mode. Implementations return a stable digest for the resources
// this initialized source would scan. It must be computed after Init, because
// source config such as include/exclude/max-size changes the resource set.
//
// Returning ("", nil) means no cheap fingerprint exists for the configured
// resource set. The caller must then never treat the resource as unchanged
// (the skip fast-path is disabled); per-unit incremental state still applies.
type ResourceFingerprinter interface {
	ResourceFingerprint(ctx context.Context) (string, error)
}

// IncrementalStateSource is an optional Source extension for sources that can
// narrow a changed scan to only resources newer than the previous baseline.
type IncrementalStateSource interface {
	SetIncrementalState(previous json.RawMessage) error
	IncrementalState() json.RawMessage
}

// PartialIncrementalStateSource certifies that IncrementalState contains only
// completed resource progress after a degraded scan. Failed resources must
// retain their previous checkpoint (or remain absent), so publishing this
// state cannot make the next incremental run skip incomplete coverage.
type PartialIncrementalStateSource interface {
	IncrementalStateSource
	PartialIncrementalStateSafe() bool
}

// IncrementalFlushFunc は partial に処理が進んだ時点の source state を
// 呼び出し元 (cmd 層) に流すための callback。 cmd 層は受け取った
// sourceState を incremental state file に wrap して atomic に persist
// する想定。 callback 自体は nil 安全。
type IncrementalFlushFunc func(sourceState json.RawMessage) error

// IncrementalFlushSource は IncrementalStateSource の opt-in 拡張。
// 大量 resource を順番に処理する source が、 unit (例: per-repo) 完了の
// たびに最新 state を flush できるようにする。 中断後の resume と、
// scan が exit 非 0 で死んだ場合の partial state 永続化のための仕組み。
type IncrementalFlushSource interface {
	IncrementalStateSource
	SetIncrementalFlush(IncrementalFlushFunc)
}
