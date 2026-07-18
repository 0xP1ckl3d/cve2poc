# cve2poc

`cve2poc` is a small Go CLI that finds public proof-of-concept repositories for a CVE using [nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub).

```console
$ cve2poc cve-2026-0013
⚠  untrusted PoC reference · inspect for malicious/backdoored code · authorized testing only

┌─[01] Repository: inforcqb/cve-2026-0013-exploit
│ Description: (none provided)
└─ Link: https://github.com/inforcqb/cve-2026-0013-exploit
```

It is designed for pentesters and CTF participants who want a quick lookup. The tool only reads the upstream JSON index and reports its repository metadata; it does not clone, download, or execute PoC code.

> [!CAUTION]
> Referenced PoCs are untrusted and may be inaccurate, malicious, or backdoored. Perform due diligence before downloading or running any code: inspect the source and commit history, review dependencies and binaries, use an isolated environment, and only test systems you are explicitly authorized to assess.

## Install

Go 1.22 or newer is required.

```console
git clone <this-repository-url>
cd cve2poc
go install .
```

Or build a binary in the current directory:

```console
go build -o cve2poc .
```

## Usage

Run `cve2poc --help` for the built-in helper menu. The CVE identifier is case-insensitive and is normalized before lookup:

```console
cve2poc CVE-2024-21410
cve2poc cve-2026-0013
```

Every lookup prints a subtle due-diligence warning before its results. The warning is written to standard error so JSON and redirected standard output remain valid and easy to process.

Normal output shows the repository name, description, and link for each indexed PoC. Add `-v` or `--verbose` to display all useful fields supplied by the source JSON, including the owner, repository ID, visibility, fork status, stars, forks, watchers, subscribers, timestamps, topics, and the exact source file:

```console
$ cve2poc -v CVE-2026-0013
⚠  untrusted PoC reference · inspect for malicious/backdoored code · authorized testing only

╭─ cve2poc // CVE-2026-0013
├─ Source: https://github.com/nomi-sec/PoC-in-GitHub/blob/master/2026/CVE-2026-0013.json
╰─ PoCs found: 1

┌─[01] Repository: inforcqb/cve-2026-0013-exploit
│ Link: https://github.com/inforcqb/cve-2026-0013-exploit
│ Description: (none provided)
│ Owner: inforcqb (https://github.com/inforcqb)
│ Repository ID: 1254864345
│ Visibility: public · Fork: no
│ Stars: 1 · Forks: 0 · Watchers: 1 · Subscribers: 0
│ Created: 2026-05-31T05:02:25Z
│ Updated: 2026-07-15T19:02:27Z
│ Pushed: 2026-05-31T05:22:38Z
└─ Topics: (none)
```

### Color

Interactive terminals receive a neon green, cyan, purple, and muted amber theme automatically. Color is disabled when output is redirected, when `NO_COLOR` is set, or when the terminal reports `TERM=dumb`.

```console
cve2poc --color always CVE-2026-0013
cve2poc --color never CVE-2026-0013
```

The accepted color modes are `auto` (default), `always`, and `never`.

Use `--json` for structured summary output, or combine `--json -v` to return the full upstream repository records plus their source file:

```console
$ cve2poc --json CVE-2026-0013
{
  "cve": "CVE-2026-0013",
  "pocs": [
    {
      "repository": "inforcqb/cve-2026-0013-exploit",
      "description": "(none provided)",
      "link": "https://github.com/inforcqb/cve-2026-0013-exploit"
    }
  ]
}
```

Exit codes are `0` for a successful lookup, `1` when no PoC is indexed or the upstream request fails, and `2` for invalid command-line usage.

## How it works

[nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) stores one JSON array per CVE at `<year>/<CVE-ID>.json`. `cve2poc` validates the supplied identifier, requests the corresponding raw file from the upstream `master` branch, and reports fields from every repository record. All indexed PoC data is sourced from and credited to that project.

## Development

```console
go test ./...
go vet ./...
```

The project uses only the Go standard library.
