package gitcredentialsurl

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/detectors/internal/redactiontest"
)

// scanBoth runs the same synthetic input through FromData and FromReader with
// verification disabled and returns both result sets.
func scanBoth(t *testing.T, data []byte) (fromData, fromReader []detectors.Result) {
	t.Helper()
	fromData, err := redactiontest.FromData(t, Scanner{}, context.Background(), false, data)
	if err != nil {
		t.Fatalf("FromData: %v", err)
	}
	fromReader, err = redactiontest.FromReader(t, Scanner{}, context.Background(), false, bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("FromReader: %v", err)
	}
	return fromData, fromReader
}

// noUserinfoLines generates one-line URLs whose authority is only a host or
// host:port, with `:` and `@` appearing after the first `/`, `?` or `#`.
func noUserinfoLines() []string {
	hosts := []string{"files.example.com", "localhost", "192.0.2.10", "[2001:db8::1]"}
	ports := []string{"", ":8443", ":21"}
	tails := map[string][]string{
		"path": {
			"/pkg/tool:v1.2.3@sha256",
			"/team/repo.git@refs/heads/main:README.md",
			"/a:b@c",
		},
		"query": {
			"?ref=release:candidate@stable",
			"/search?q=owner:alice@example.org",
			"?a:b@c",
		},
		"fragment": {
			"#section:intro@v2",
			"/docs/page#anchor:top@rev7",
			"/docs/page?lang=ja#note:one@two",
		},
	}
	var lines []string
	for _, scheme := range []string{"https", "ftp"} {
		for _, host := range hosts {
			for _, port := range ports {
				for _, part := range []string{"path", "query", "fragment"} {
					for _, tail := range tails[part] {
						lines = append(lines, scheme+"://"+host+port+tail)
					}
				}
			}
		}
	}
	return lines
}

// TestNoUserinfoLinesAreNotReported pins the false-positive class: a URL with
// no userinfo must not have its host, port, path, query or fragment reported
// as a credential just because a later component contains `:` and `@`.
func TestNoUserinfoLinesAreNotReported(t *testing.T) {
	lines := noUserinfoLines()
	if len(lines) != 2*4*3*9 {
		t.Fatalf("generated %d lines", len(lines))
	}
	for _, line := range lines {
		t.Run(line, func(t *testing.T) {
			data := []byte(line + "\n")
			fromData, fromReader := scanBoth(t, data)
			for name, results := range map[string][]detectors.Result{"FromData": fromData, "FromReader": fromReader} {
				for _, r := range results {
					t.Errorf("%s reported user=%q pass=%q host=%q", name, r.ExtraData["user"], r.Raw, r.ExtraData["host"])
				}
			}
		})
	}

	// The same lines in one multi-line input, where each is still a whole line.
	var all bytes.Buffer
	for _, line := range lines {
		fmt.Fprintf(&all, " \t%s \n", line)
	}
	fromData, fromReader := scanBoth(t, all.Bytes())
	if len(fromData) != 0 || len(fromReader) != 0 {
		t.Fatalf("combined input: FromData=%d FromReader=%d findings, want 0", len(fromData), len(fromReader))
	}
}

// TestCredentialStoreLinesKeepExactExtraction fixes legacy credential-store
// lines whose userinfo holds unescaped `#`, extra `@` or `/`, plus lines with
// percent-encoded separators after the host. Each must keep its exact user,
// password, host and byte span in the input.
func TestCredentialStoreLinesKeepExactExtraction(t *testing.T) {
	// A leading comment line and indentation give every span a non-zero offset.
	const prefix = "# synthetic fixture\n\t"
	cases := []struct {
		name             string
		line             string
		user, pass, host string
		// passStart/passEnd and lineStart/lineEnd are byte offsets in
		// prefix+line+"\n" of the password and of the whole reported URL.
		passStart, passEnd int
		lineStart, lineEnd int
	}{
		{
			name: "at in user and hash in password",
			line: "https://ops@example.com:Qx7!#Zeta9@github.example.com",
			user: "ops@example.com", pass: "Qx7!#Zeta9", host: "github.example.com",
			passStart: 45, passEnd: 55, lineStart: 21, lineEnd: 74,
		},
		{
			name: "slash in password",
			line: "https://deploy:Kq9/Vt2+LmX@git.example.com",
			user: "deploy", pass: "Kq9/Vt2+LmX", host: "git.example.com",
			passStart: 36, passEnd: 47, lineStart: 21, lineEnd: 63,
		},
		{
			name: "slash in password with repository path",
			line: "ftp://mirror:Hn4/Ty8@files.example.com/pub/release.tar",
			user: "mirror", pass: "Hn4/Ty8", host: "files.example.com",
			passStart: 34, passEnd: 41, lineStart: 21, lineEnd: 75,
		},
		{
			name: "extra at and slash in password",
			line: "https://ci@builds.example.org:Tz4/Wq8@Rv6@git.example.com/team/repo.git",
			user: "ci@builds.example.org", pass: "Tz4/Wq8@Rv6", host: "git.example.com",
			passStart: 51, passEnd: 62, lineStart: 21, lineEnd: 92,
		},
		{
			name: "hash and extra at in password",
			line: "https://deploy:Kq9#Vt2@LmX@git.example.com",
			user: "deploy", pass: "Kq9#Vt2@LmX", host: "git.example.com",
			passStart: 36, passEnd: 47, lineStart: 21, lineEnd: 63,
		},
		{
			name: "digits beyond the port range before slash",
			line: "https://backup:654321/Lk3@store.example.com",
			user: "backup", pass: "654321/Lk3", host: "store.example.com",
			passStart: 36, passEnd: 46, lineStart: 21, lineEnd: 64,
		},
		{
			name: "hash before colon in password",
			line: "http://svc-user:Bd3#Jf7:Mw2@registry.example.net:5000",
			user: "svc-user", pass: "Bd3#Jf7:Mw2", host: "registry.example.net:5000",
			passStart: 37, passEnd: 48, lineStart: 21, lineEnd: 74,
		},
		{
			name: "question mark in password",
			line: "https://release:Gp5?Xc1@pkg.example.com",
			user: "release", pass: "Gp5?Xc1", host: "pkg.example.com",
			passStart: 37, passEnd: 44, lineStart: 21, lineEnd: 60,
		},
		{
			name: "non-numeric port-like password before slash",
			line: "https://backup:99x/Lk3@store.example.com",
			user: "backup", pass: "99x/Lk3", host: "store.example.com",
			passStart: 36, passEnd: 43, lineStart: 21, lineEnd: 61,
		},
		{
			name: "percent-encoded separators after host",
			line: "https://ops@example.com:Qx7!#Zeta9@github.example.com/team%2Frepo%40v1%3Amain",
			user: "ops@example.com", pass: "Qx7!#Zeta9", host: "github.example.com",
			passStart: 45, passEnd: 55, lineStart: 21, lineEnd: 98,
		},
		{
			name: "percent-encoded separators after host and slash in password",
			line: "https://deploy:Kq9/Vt2+LmX@git.example.com/a%3Ab%40c%23d",
			user: "deploy", pass: "Kq9/Vt2+LmX", host: "git.example.com",
			passStart: 36, passEnd: 47, lineStart: 21, lineEnd: 77,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte(prefix + tc.line + "\n")
			fromData, fromReader := scanBoth(t, data)
			for name, results := range map[string][]detectors.Result{"FromData": fromData, "FromReader": fromReader} {
				if len(results) != 1 {
					t.Fatalf("%s: got %d findings, want 1: %+v", name, len(results), results)
				}
				r := results[0]
				if got := string(r.Raw); got != tc.pass {
					t.Errorf("%s: pass = %q, want %q", name, got, tc.pass)
				}
				if got := r.ExtraData["user"]; got != tc.user {
					t.Errorf("%s: user = %q, want %q", name, got, tc.user)
				}
				if got := r.ExtraData["host"]; got != tc.host {
					t.Errorf("%s: host = %q, want %q", name, got, tc.host)
				}
				if got := string(r.RawV2); got != tc.line {
					t.Errorf("%s: RawV2 = %q, want %q", name, got, tc.line)
				}
				lineStart := bytes.Index(data, r.RawV2)
				if lineStart != tc.lineStart || lineStart+len(r.RawV2) != tc.lineEnd {
					t.Errorf("%s: URL span = [%d,%d), want [%d,%d)", name, lineStart, lineStart+len(r.RawV2), tc.lineStart, tc.lineEnd)
				}
				// The password is located inside the reported URL, after the
				// scheme separator.
				afterScheme := bytes.Index(r.RawV2, []byte("://")) + 3
				passStart := lineStart + afterScheme + bytes.Index(r.RawV2[afterScheme:], r.Raw)
				if passStart != tc.passStart || passStart+len(r.Raw) != tc.passEnd {
					t.Errorf("%s: password span = [%d,%d), want [%d,%d)", name, passStart, passStart+len(r.Raw), tc.passStart, tc.passEnd)
				}
				if got := string(data[tc.passStart:tc.passEnd]); got != tc.pass {
					t.Errorf("%s: data[%d:%d] = %q, want %q", name, tc.passStart, tc.passEnd, got, tc.pass)
				}
				if got := string(data[tc.lineStart:tc.lineEnd]); got != tc.line {
					t.Errorf("%s: data[%d:%d] = %q, want %q", name, tc.lineStart, tc.lineEnd, got, tc.line)
				}
			}
		})
	}
}

// TestIsHostPort pins the boundary of "complete authority without userinfo":
// anything that is not a host or host:port stays on the reporting side.
func TestIsHostPort(t *testing.T) {
	cases := map[string]bool{
		"files.example.com":        true,
		"files.example.com.":       true,
		"localhost":                true,
		"build_cache.example.com":  true,
		"192.0.2.10":               true,
		"files.example.com:0":      true,
		"files.example.com:65535":  true,
		"[2001:db8::1]":            true,
		"[2001:db8::1]:8443":       true,
		"":                         false,
		".":                        false,
		"files..example.com":       false,
		"-files.example.com":       false,
		"files-.example.com":       false,
		"files.example.com:":       false,
		"files.example.com:65536":  false,
		"files.example.com:080808": false,
		"files.example.com:8o":     false,
		"files.example.com:+80":    false,
		"deploy:Kq9":               false,
		"ops@example.com":          false,
		"ops@example.com:8443":     false,
		"files.example.com:80:80":  false,
		"fil%65s.example.com":      false,
		"[2001:db8::1":             false,
		"[192.0.2.10]":             false,
		"[2001:db8::1]8443":        false,
		"[2001:db8::1]:":           false,
		"[fe80::1%eth0]":           false,
		"2001:db8::1":              false,
	}
	for in, want := range cases {
		if got := isHostPort(in); got != want {
			t.Errorf("isHostPort(%q) = %v, want %v", in, got, want)
		}
	}
}
