package crash

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// All names below are synthetic. pathLeaks lists every directory and file
// name component used in the cases, so a surviving component fails even when
// the complete path is gone.
var pathLeaks = []string{"quill", "Quill", "Ledger", "ledger", "Brien", "帳簿", "澄葉", "acme", "Final"}

var pathCases = []struct{ name, in, want string }{
	{"posix", "open /srv/quill/ledger.db: permission denied", "open [PATH]: permission denied"},
	{"home prefix", "open /home/fixture/quill/ledger.db: permission denied", "open $HOME/[PATH]: permission denied"},
	{"home itself", "chdir /home/fixture: permission denied", "chdir $HOME: permission denied"},
	{"home is not a component", "at /home/fixturequill/x now", "at [PATH] now"},
	{"home inside a path", "at /srv/home/fixture/quill now", "at [PATH] now"},
	{"tilde", "see ~/quill/ledger.db now", "see ~/[PATH] now"},
	{"rewritten prefix", "see $HOME/quill/ledger.db now", "see $HOME/[PATH] now"},
	{"windows variable", `see %USERPROFILE%\quill\ledger.db now`, "see %USERPROFILE%/[PATH] now"},
	{"module directory", "open /srv/github.com/plenoai/pleno-dlp/quill.csv: no such file", "open [PATH]: no such file"},
	{"posix whitespace", "stat /srv/Quill Files/Ledger Final.txt: no such file or directory", "stat [PATH]: no such file or directory"},
	{"whitespace without extension", "walk: /srv/Quill Ledger: permission denied", "walk: [PATH]: permission denied"},
	{"whitespace in prose", "cannot use /srv/Quill Files/Ledger (1).txt here", "cannot use [PATH] here"},
	{"quoted", `bad file "/srv/Quill Files/Ledger Final" here`, `bad file "[PATH]" here`},
	{"single quoted apostrophe", "bad file '/srv/O'Brien/Ledger Final' here", "bad file '[PATH]' here"},
	{"apostrophe", "bad file /srv/O'Brien/ledger here", "bad file [PATH] here"},
	{"colon", "bad file /srv/a:quill/ledger here", "bad file [PATH] here"},
	{"parentheses", "bad file /srv/quill(Final).txt here", "bad file [PATH] here"},
	{"unicode", "open /srv/澄葉/帳簿 控え.txt: no such file or directory", "open [PATH]: no such file or directory"},
	{"windows", `open C:\Users\quill\ledger.db: Access is denied.`, "open [PATH]: Access is denied."},
	{"windows whitespace", `load C:\Users\Quill Files\Ledger Final.txt failed`, "load [PATH] failed"},
	{"windows slashes", "load D:/quill/ledger.db failed", "load [PATH] failed"},
	{"unc", `load \\acme\quill\ledger.db failed`, "load [PATH] failed"},
	{"list", "roots [/srv/quill /srv/acme]", "roots [[PATH] [PATH]"},
	{"explicit relative", "load ../quill/ledger.db failed", "load [PATH] failed"},
	{"rename", "rename /srv/quill /srv/acme: file exists", "rename [PATH]: file exists"},
	{"second path", "copy /srv/quill to /srv/acme failed", "copy [PATH] to [PATH] failed"},
	{"position", "parse /srv/quill/ledger.go:12 failed", "parse [PATH]:12 failed"},
	{"safe text", "read/write ratio 1/2; run go test ./... in pkg/engine/engine.go:12", "read/write ratio 1/2; run go test ./... in pkg/engine/engine.go:12"},
}

func pathTestRedactors() map[string]*Redactor {
	builtin := NewRedactor(envFunc(nil), nil)
	builtin.Prefixes = map[string]string{"/home/fixture": "$HOME"}
	return map[string]*Redactor{"patterns": {Prefixes: builtin.Prefixes}, "builtin": builtin}
}

func TestSavedReportRemovesEveryPathComponent(t *testing.T) {
	for engine, red := range pathTestRedactors() {
		for _, tc := range pathCases {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				report := Build(KindCrash, tc.in, tc.in, Meta{Command: tc.in}, red, time.Now())
				file := filepath.Join(t.TempDir(), "crash.json")
				if err := WriteFile(file, report); err != nil {
					t.Fatal(err)
				}
				saved, raw, err := ReadReport(file)
				if err != nil {
					t.Fatal(err)
				}
				for field, got := range map[string]string{"message": saved.Message, "stack": saved.Stack, "command": saved.Command} {
					if got != tc.want {
						t.Errorf("%s = %q, want %q", field, got, tc.want)
					}
				}
				for _, leak := range pathLeaks {
					if strings.Contains(string(raw), leak) {
						t.Errorf("saved report contains %q", leak)
					}
				}
				if again := red.Redact(saved.Message); again != saved.Message {
					t.Errorf("redacting again = %q, want %q", again, saved.Message)
				}
			})
		}
	}
}

func TestStackKeepsOnlyPackageSources(t *testing.T) {
	red := &Redactor{Prefixes: map[string]string{"/home/fixture": "$HOME", "/opt/quill go": "$GOROOT"}}
	for _, tc := range []struct{ name, in, want string }{
		{"trimpath", "github.com/plenoai/pleno-dlp/pkg/x/x.go:4", "github.com/plenoai/pleno-dlp/pkg/x/x.go:4"},
		{"trimpath stdlib", "runtime/proc.go:9", "runtime/proc.go:9"},
		{"checkout with whitespace", "/srv/Quill My Files/github.com/plenoai/pleno-dlp/pkg/x/x.go:4 +0x1c", "github.com/plenoai/pleno-dlp/pkg/x/x.go:4"},
		{"windows checkout", "C:/Users/quill/github.com/plenoai/pleno-dlp/pkg/x/x.go:4", "github.com/plenoai/pleno-dlp/pkg/x/x.go:4"},
		{"default module cache", "/home/fixture/go/pkg/mod/golang.org/x/sync@v0.10.0/errgroup/errgroup.go:78", "$GOMODCACHE/golang.org/x/sync@v0.10.0/errgroup/errgroup.go:78"},
		{"goroot", "/opt/quill go/src/runtime/proc.go:9", "$GOROOT/src/runtime/proc.go:9"},
		{"goroot elsewhere", "/opt/quill go/ledger/x.go:9", "[PATH]:9"},
		{"private checkout", "/home/fixture/Quill Files/ledger.go:9", "[PATH]:9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Build(KindCrash, "panic: x\n\t"+tc.in, "main.f()\n\t"+tc.in+"\n", Meta{}, red, time.Now())
			if want := "main.f()\n\t" + tc.want + "\n"; got.Stack != want {
				t.Errorf("stack = %q, want %q", got.Stack, want)
			}
			if again := red.Redact(got.Stack); again != got.Stack {
				t.Errorf("redacting again = %q, want %q", again, got.Stack)
			}
			// A frame-shaped line in the message is free text.
			if strings.HasPrefix(tc.in, "/") && !strings.HasPrefix(got.Message, "panic: x\n\t[PATH]:") {
				t.Errorf("message = %q, want a masked path", got.Message)
			}
		})
	}
}

func TestFindPathsStaysLinear(t *testing.T) {
	red := &Redactor{Prefixes: map[string]string{"/home/fixture": "$HOME"}}
	for _, unit := range []string{"/a ", "/a:", "“/a ", "/a'b", "a:b ", "/a b "} {
		start := time.Now()
		red.findPaths(strings.Repeat(unit, 1<<20/len(unit)))
		if elapsed := time.Since(start); elapsed > 20*time.Second {
			t.Errorf("scanning 1 MiB of %q took %s", unit, elapsed)
		}
	}
}

// recoverPanic runs Recover around a panic and returns stderr.
func recoverPanic(t *testing.T, rt *Runtime, stderr *strings.Builder, value any) string {
	t.Helper()
	func() {
		defer func() {
			if v := recover(); v != "exit 2" {
				t.Fatalf("exit = %v, want exit 2", v)
			}
		}()
		_ = rt.Recover(nil, func() error { panic(value) })
	}()
	return stderr.String()
}

func TestRecoverReprintsRedactedPanic(t *testing.T) {
	const value = "open /srv/quill/Ledger Final.txt: permission denied"
	_, source, _, _ := runtime.Caller(0)
	checkout := strings.TrimSuffix(filepath.ToSlash(source), "/pkg/telemetry/crash/paths_test.go")
	for _, scenario := range []string{"saved", "save fails", "last.json fails"} {
		t.Run(scenario, func(t *testing.T) {
			rt, env, stderr := newTestRuntime(t, false, "")
			spool := filepath.Join(env[EnvDir], "crash")
			switch scenario {
			case "save fails":
				if err := os.WriteFile(spool, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			case "last.json fails":
				if err := os.MkdirAll(filepath.Join(spool, LastFile), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			out := recoverPanic(t, rt, stderr, value)
			notice, dump, found := strings.Cut(out, "panic: ")
			if !found || !strings.HasPrefix(dump, "open [PATH]: permission denied\n\ngoroutine [running]:\n") {
				t.Fatalf("stderr = %q", out)
			}
			leaks := pathLeaks
			if filepath.IsAbs(source) { // false under -trimpath
				leaks = append([]string{checkout}, leaks...)
			}
			for _, leak := range leaks {
				if strings.Contains(dump, leak) {
					t.Errorf("panic output contains %q:\n%s", leak, dump)
				}
			}
			saved := scenario != "save fails"
			if strings.Contains(notice, "report saved to "+spool) != saved ||
				strings.Contains(notice, "crash report not saved") == saved {
				t.Errorf("notice = %q, saved = %v", notice, saved)
			}
			if !saved {
				return
			}
			if files := spooled(t, env[EnvDir]); len(files) != 1 {
				t.Errorf("spool holds %d reports, want 1", len(files))
			}
		})
	}
}
