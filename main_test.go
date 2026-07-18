package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseCVE(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		input     string
		want      CVE
		wantError bool
	}{
		{name: "canonical", input: "CVE-2026-0013", want: CVE{ID: "CVE-2026-0013", Year: "2026"}},
		{name: "lowercase and whitespace", input: "  cve-2024-21410\t", want: CVE{ID: "CVE-2024-21410", Year: "2024"}},
		{name: "long sequence", input: "CVE-2026-123456", want: CVE{ID: "CVE-2026-123456", Year: "2026"}},
		{name: "short sequence", input: "CVE-2026-123", wantError: true},
		{name: "wrong prefix", input: "CAN-2026-0013", wantError: true},
		{name: "path traversal", input: "CVE-2026-0013/../../README", wantError: true},
		{name: "empty", input: "", wantError: true},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseCVE(test.input)
			if test.wantError {
				if !errors.Is(err, ErrInvalidCVE) {
					t.Fatalf("ParseCVE(%q) error = %v, want ErrInvalidCVE", test.input, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseCVE(%q) unexpected error: %v", test.input, err)
			}
			if got != test.want {
				t.Fatalf("ParseCVE(%q) = %#v, want %#v", test.input, got, test.want)
			}
		})
	}
}

func TestClientLookup(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/2026/CVE-2026-0013.json" {
			t.Errorf("request path = %q, want %q", r.URL.Path, "/2026/CVE-2026-0013.json")
		}
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Errorf("Accept header = %q, want application/json", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"name":"first","full_name":"example/first","html_url":"https://github.com/example/first"},
			{"name":"missing-url"},
			{"name":"second","full_name":"example/second","html_url":"https://github.com/example/second"}
		]`))
	}))
	defer server.Close()

	client := Client{BaseURL: server.URL, HTTPClient: server.Client()}
	got, err := client.Lookup(context.Background(), CVE{ID: "CVE-2026-0013", Year: "2026"})
	if err != nil {
		t.Fatalf("Lookup() unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("Lookup() returned %d repositories, want 2", len(got))
	}
	if got[0].HTMLURL != "https://github.com/example/first" || got[1].HTMLURL != "https://github.com/example/second" {
		t.Fatalf("Lookup() URLs = %q, %q", got[0].HTMLURL, got[1].HTMLURL)
	}
}

func TestClientLookupErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		statusCode int
		body       string
		wantError  error
		wantText   string
	}{
		{name: "not found", statusCode: http.StatusNotFound, body: "not found", wantError: ErrNotFound},
		{name: "empty list", statusCode: http.StatusOK, body: `[]`, wantError: ErrNotFound},
		{name: "malformed JSON", statusCode: http.StatusOK, body: `{`, wantText: "decode CVE-2025-0001 response"},
		{name: "upstream error", statusCode: http.StatusBadGateway, body: "bad gateway", wantText: "502 Bad Gateway: bad gateway"},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.statusCode)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()

			client := Client{BaseURL: server.URL, HTTPClient: server.Client()}
			_, err := client.Lookup(context.Background(), CVE{ID: "CVE-2025-0001", Year: "2025"})
			if err == nil {
				t.Fatal("Lookup() error = nil, want an error")
			}
			if test.wantError != nil && !errors.Is(err, test.wantError) {
				t.Fatalf("Lookup() error = %v, want %v", err, test.wantError)
			}
			if test.wantText != "" && !strings.Contains(err.Error(), test.wantText) {
				t.Fatalf("Lookup() error = %q, want it to contain %q", err, test.wantText)
			}
		})
	}
}

func TestRun(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{
			"id":123,
			"name":"poc",
			"full_name":"example/poc",
			"owner":{"login":"example","html_url":"https://github.com/example"},
			"html_url":"https://github.com/example/poc",
			"description":"Demonstration PoC",
			"created_at":"2026-01-01T00:00:00Z",
			"updated_at":"2026-01-02T00:00:00Z",
			"pushed_at":"2026-01-03T00:00:00Z",
			"stargazers_count":7,
			"watchers_count":8,
			"forks_count":2,
			"topics":["security","poc"],
			"visibility":"public",
			"subscribers_count":3
		}]`))
	}))
	defer server.Close()
	client := Client{BaseURL: server.URL, HTTPClient: server.Client()}

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantOutput []string
		wantStderr string
		warning    bool
	}{
		{name: "plain output", args: []string{"cve-2026-0013"}, wantCode: 0, wantStdout: "┌─[01] Repository: example/poc\n│ Description: Demonstration PoC\n└─ Link: https://github.com/example/poc\n", warning: true},
		{name: "verbose output", args: []string{"-v", "cve-2026-0013"}, wantCode: 0, wantOutput: []string{"cve2poc // CVE-2026-0013", "Source: https://github.com/nomi-sec/PoC-in-GitHub/blob/master/2026/CVE-2026-0013.json", "PoCs found: 1", "[01] Repository: example/poc", "Owner: example (https://github.com/example)", "Stars: 7 · Forks: 2 · Watchers: 8 · Subscribers: 3", "Topics: security, poc"}, warning: true},
		{name: "long verbose flag", args: []string{"--verbose", "cve-2026-0013"}, wantCode: 0, wantOutput: []string{"Repository ID: 123", "Created: 2026-01-01T00:00:00Z", "Updated: 2026-01-02T00:00:00Z", "Pushed: 2026-01-03T00:00:00Z"}, warning: true},
		{name: "JSON output", args: []string{"--json", "CVE-2026-0013"}, wantCode: 0, wantStdout: "{\n  \"cve\": \"CVE-2026-0013\",\n  \"pocs\": [\n    {\n      \"repository\": \"example/poc\",\n      \"description\": \"Demonstration PoC\",\n      \"link\": \"https://github.com/example/poc\"\n    }\n  ]\n}\n", warning: true},
		{name: "verbose JSON output", args: []string{"-v", "--json", "CVE-2026-0013"}, wantCode: 0, wantOutput: []string{"\"source\": \"https://github.com/nomi-sec/PoC-in-GitHub/blob/master/2026/CVE-2026-0013.json\"", "\"full_name\": \"example/poc\"", "\"stargazers_count\": 7"}, warning: true},
		{name: "invalid CVE", args: []string{"CVE-nope"}, wantCode: 2, wantStderr: "invalid CVE identifier"},
		{name: "invalid color", args: []string{"--color", "rainbow", "CVE-2026-0013"}, wantCode: 2, wantStderr: "invalid --color value"},
		{name: "missing CVE", args: nil, wantCode: 2, wantStderr: "Usage: cve2poc"},
		{name: "too many arguments", args: []string{"CVE-2026-0013", "CVE-2025-0001"}, wantCode: 2, wantStderr: "Usage: cve2poc"},
		{name: "help", args: []string{"--help"}, wantCode: 0, wantStderr: "untrusted PoC reference"},
		{name: "version", args: []string{"--version"}, wantCode: 0, wantStdout: "cve2poc dev\n"},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			var stdout bytes.Buffer
			var stderr bytes.Buffer
			gotCode := run(context.Background(), test.args, &stdout, &stderr, client)
			if gotCode != test.wantCode {
				t.Errorf("run() code = %d, want %d", gotCode, test.wantCode)
			}
			if test.wantStdout != "" && stdout.String() != test.wantStdout {
				t.Errorf("run() stdout = %q, want %q", stdout.String(), test.wantStdout)
			}
			for _, want := range test.wantOutput {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("run() stdout = %q, want it to contain %q", stdout.String(), want)
				}
			}
			if !strings.Contains(stderr.String(), test.wantStderr) {
				t.Errorf("run() stderr = %q, want it to contain %q", stderr.String(), test.wantStderr)
			}
			if test.warning && !strings.Contains(stderr.String(), "inspect for malicious/backdoored code") {
				t.Errorf("run() stderr = %q, want the due-diligence warning", stderr.String())
			}
		})
	}
}

func TestHelpAcknowledgesSourceAndRisk(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	code := run(context.Background(), []string{"-h"}, &stdout, &stderr, Client{})
	if code != 0 {
		t.Fatalf("run(-h) code = %d, want 0", code)
	}

	for _, want := range []string{
		"Usage: cve2poc [options] CVE-YYYY-NNNN",
		"https://github.com/nomi-sec/PoC-in-GitHub",
		"cve2poc -v CVE-2026-0013",
		"malicious/backdoored code",
		"Perform due diligence",
	} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("help output does not contain %q\noutput:\n%s", want, stderr.String())
		}
	}
}

func TestColorModes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"name":"poc","full_name":"example/poc","html_url":"https://github.com/example/poc"}]`))
	}))
	defer server.Close()
	client := Client{BaseURL: server.URL, HTTPClient: server.Client()}

	for _, test := range []struct {
		name      string
		mode      string
		wantColor bool
	}{
		{name: "always", mode: "always", wantColor: true},
		{name: "never", mode: "never", wantColor: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stdout bytes.Buffer
			var stderr bytes.Buffer
			code := run(context.Background(), []string{"--color", test.mode, "CVE-2026-0013"}, &stdout, &stderr, client)
			if code != 0 {
				t.Fatalf("run() code = %d, want 0", code)
			}
			for name, output := range map[string]string{"stdout": stdout.String(), "stderr": stderr.String()} {
				hasColor := strings.Contains(output, "\x1b[")
				if hasColor != test.wantColor {
					t.Errorf("%s color presence = %v, want %v; output = %q", name, hasColor, test.wantColor, output)
				}
			}
		})
	}
}
