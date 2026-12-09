package cmd

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// resetCommandFlagsNow resets every flag on every command in the Root
// tree to its declared default, including cobra's own lazily-attached
// "help"/"version" bool flags, right now. cobra binds each flag's
// Value to the package-level *Opts struct field it was declared with
// (StringVar, BoolVar, ...), so Value.Set(DefValue) restores that
// field too — one walk fixes both cobra-internal and this package's
// shared state.
//
// Background: #283, following #273/PR #279. cobra's help flag is a
// normal pflag Value on the resolved leaf command; Parse only touches
// flags present in argv, so "--help" sets it true and it stays true
// for every later Execute() of that same command in the process,
// silently short-circuiting real invocations into printing help. The
// same applies to any sticky string/bool flag whose backing struct
// field a test mutates without resetting. Resetting once per test is
// not enough for a test that itself calls Root.Execute() more than
// once with different flags (e.g. --help then a real run): call this
// bare function again between such calls, in addition to
// resetCommandFlags at the top of the test.
func resetCommandFlagsNow() {
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		c.InitDefaultHelpFlag()
		c.InitDefaultVersionFlag()
		c.Flags().VisitAll(func(f *pflag.Flag) {
			f.Changed = false
			// pflag.SliceValue (StringSliceVar, IntSliceVar, ...) is the
			// one type where Set(f.DefValue) is not a safe reset: once a
			// real Parse() has called Set on it, the concrete Value's own
			// internal "changed" bit (private to pflag, distinct from
			// f.Changed above) latches to true and every later Set call
			// appends instead of replacing — Set("") on a leaked
			// ["aws","generichighentropy"] silently no-ops instead of
			// clearing it (#283: this is what let --exclude-detectors
			// from one test filter out the AWS detector in every test
			// that ran afterward in the same binary). Replace bypasses
			// that latch unconditionally, so it is used whenever available.
			if sv, ok := f.Value.(pflag.SliceValue); ok {
				_ = sv.Replace(decodeDefaultSlice(f.DefValue))
				return
			}
			_ = f.Value.Set(f.DefValue)
		})
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(Root)
}

// decodeDefaultSlice inverts pflag's stringSliceValue.String(), which
// renders a slice default as "[" + csv-joined-elements + "]". Feeding
// that same bracketed form back into Set (rather than Replace) does
// not invert cleanly — see resetCommandFlagsNow — so callers that need
// the actual default elements go through this decoder instead.
func decodeDefaultSlice(defValue string) []string {
	inner := strings.TrimSuffix(strings.TrimPrefix(defValue, "["), "]")
	if inner == "" {
		return nil
	}
	rec, err := csv.NewReader(strings.NewReader(inner)).Read()
	if err != nil {
		return nil
	}
	return rec
}

// resetCommandFlags is resetCommandFlagsNow wired to a test: once now
// (undoing whatever an earlier test in the same binary left behind)
// and once more via t.Cleanup (so the next test starts clean
// regardless of run order, per -shuffle=on). Call it as the first
// line of any test that calls Root.Execute() or Root.SetArgs.
func resetCommandFlags(t *testing.T) {
	t.Helper()
	resetCommandFlagsNow()
	t.Cleanup(resetCommandFlagsNow)
}

// TestHelpInvocationDoesNotLeakIntoNextExecution is the regression
// guard for #283: running "<cmd> --help" must not silently short-
// circuit a later real invocation of the same command within the same
// test binary. Each case runs --help first, then a real invocation,
// and asserts the second one actually executed (rather than printing
// help again) by checking for output that only the real command path
// produces.
func TestHelpInvocationDoesNotLeakIntoNextExecution(t *testing.T) {
	cases := []struct {
		name     string
		helpArgs []string
		run      func(t *testing.T) (stdout string, err error)
	}{
		{
			// The exact scenario from PR #279's background: "scan git
			// --help" used to leave scanGitCmd's help flag stuck true.
			name:     "scan git",
			helpArgs: []string{"scan", "git", "--help"},
			run: func(t *testing.T) (string, error) {
				dir := t.TempDir()
				repo, err := gogit.PlainInit(dir, false)
				if err != nil {
					t.Fatalf("PlainInit: %v", err)
				}
				wt, err := repo.Worktree()
				if err != nil {
					t.Fatalf("Worktree: %v", err)
				}
				if err := writeFile(dir+"/clean.txt", "nothing secret here\n"); err != nil {
					t.Fatalf("seed fixture: %v", err)
				}
				if _, err := wt.Add("clean.txt"); err != nil {
					t.Fatalf("add: %v", err)
				}
				sig := &object.Signature{Name: "Test", Email: "test@example.com"}
				if _, err := wt.Commit("add-clean", &gogit.CommitOptions{Author: sig, Committer: sig}); err != nil {
					t.Fatalf("commit: %v", err)
				}

				var out bytes.Buffer
				Root.SetOut(&out)
				Root.SetErr(&out)
				Root.SetArgs([]string{"scan", "--format", "json", "git", "--repo", dir})
				err = Root.Execute()
				return out.String(), err
			},
		},
		{
			// A second, unrelated command family: proves the fix is
			// general (walks the whole tree) rather than a one-off
			// patch for scanGitCmd alone.
			name:     "detectors list",
			helpArgs: []string{"detectors", "list", "--help"},
			run: func(t *testing.T) (string, error) {
				var out bytes.Buffer
				Root.SetOut(&out)
				Root.SetErr(&out)
				Root.SetArgs([]string{"detectors", "list", "--format", "names"})
				err := Root.Execute()
				return out.String(), err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetCommandFlags(t)

			var helpOut bytes.Buffer
			Root.SetOut(&helpOut)
			Root.SetErr(&helpOut)
			Root.SetArgs(tc.helpArgs)
			if err := Root.Execute(); err != nil {
				t.Fatalf("%v --help: %v", tc.helpArgs, err)
			}
			if !strings.Contains(helpOut.String(), "Usage:") {
				t.Fatalf("%v did not produce help output; got:\n%s", tc.helpArgs, helpOut.String())
			}

			// The convention for any test issuing more than one
			// Execute() call: reset again between calls, not just at
			// the top of the test. Without this line the assertions
			// below fail — the leftover --help state silently turns
			// the next call into another help print (#283).
			resetCommandFlagsNow()

			stdout, err := tc.run(t)
			if err != nil {
				t.Fatalf("real invocation after --help returned error: %v\noutput:\n%s", err, stdout)
			}
			if strings.Contains(stdout, "Usage:") {
				t.Fatalf("real invocation printed help instead of running; the --help flag leaked. output:\n%s", stdout)
			}
		})
	}
}

// TestNoBackticksInFlagUsage is the regression guard for the corrupt
// --help output caused by backticks in flag usage strings. cobra's
// UnquoteUsage promotes the first backtick-quoted word in a flag's
// usage to its value placeholder, so a backticked command reference
// such as "`pleno-dlp detectors list`" renders as
// "--include-detectors pleno-dlp detectors list" instead of the real
// "--include-detectors strings". Walk every command in the Root tree
// and reject any flag usage containing a backtick; command references
// in usage text belong in single quotes.
func TestNoBackticksInFlagUsage(t *testing.T) {
	seen := map[*pflag.Flag]bool{}
	check := func(c *cobra.Command, fs *pflag.FlagSet) {
		fs.VisitAll(func(f *pflag.Flag) {
			if seen[f] {
				return
			}
			seen[f] = true
			if strings.Contains(f.Usage, "`") {
				t.Errorf("%s --%s usage contains a backtick (cobra's UnquoteUsage turns it into the value placeholder): %q",
					c.CommandPath(), f.Name, f.Usage)
			}
		})
	}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		check(c, c.Flags())
		check(c, c.PersistentFlags())
		check(c, c.LocalFlags())
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(Root)
}

// Check the rendered help as well as the declarations: pflag interprets
// backticks even for boolean flags, where the bogus placeholder otherwise
// makes --no-fetch look like it accepts a value. pflag renders boolean
// flags as --name[=true|false], so expect exactly that and nothing else. Include a scan subcommand
// to check the persistent flag's inherited help too.
func TestFlagUsageHelp(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "pii-server",
			args: []string{"pii-server", "--help"},
			want: []string{
				"--source string",
				"--no-fetch[=true|false]   skip the 'git fetch'",
				"A 'git+<URL>[#subdirectory=<dir>]' value",
			},
		},
		{
			name: "revoke",
			args: []string{"revoke", "--help"},
			want: []string{
				"--secret string",
				"--revoke-from-spool string",
				"produced by 'pleno-dlp scan --revoke-spool'",
			},
		},
		{
			name: "scan",
			args: []string{"scan", "--help"},
			want: []string{
				"--revoke-spool string",
				"replay later with 'pleno-dlp revoke --revoke-from-spool <path>'",
			},
		},
		{
			name: "scan git",
			args: []string{"scan", "git", "--help"},
			want: []string{
				"--revoke-spool string",
				"--include-detectors strings",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetCommandFlags(t)
			var out bytes.Buffer
			Root.SetOut(&out)
			Root.SetErr(&out)
			Root.SetArgs(tc.args)
			if err := Root.Execute(); err != nil {
				t.Fatalf("%s --help: %v", tc.name, err)
			}
			// Ignore column padding while preserving flag/placeholder order.
			got := strings.Join(strings.Fields(out.String()), " ")
			for _, want := range tc.want {
				want = strings.Join(strings.Fields(want), " ")
				if !strings.Contains(got, want) {
					t.Errorf("%s help missing %q:\n%s", tc.name, want, out.String())
				}
			}
		})
	}
}
