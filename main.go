package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	defaultBaseURL  = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master"
	sourceRepoURL   = "https://github.com/nomi-sec/PoC-in-GitHub"
	maxResponseSize = 16 << 20 // 16 MiB
)

var (
	version       = "dev"
	cvePattern    = regexp.MustCompile(`(?i)^CVE-(\d{4})-(\d{4,})$`)
	ErrInvalidCVE = errors.New("invalid CVE identifier")
	ErrNotFound   = errors.New("no PoCs found")
)

const (
	ansiReset   = "\x1b[0m"
	ansiNeon    = "\x1b[1;38;5;82m"
	ansiCyan    = "\x1b[38;5;51m"
	ansiPurple  = "\x1b[1;38;5;213m"
	ansiAmber   = "\x1b[2;38;5;214m"
	ansiMuted   = "\x1b[38;5;245m"
	ansiBorder  = "\x1b[38;5;240m"
	ansiDanger  = "\x1b[1;38;5;203m"
	ansiHeading = "\x1b[1;38;5;87m"
)

type palette struct {
	enabled bool
}

func (p palette) paint(code, text string) string {
	if !p.enabled {
		return text
	}
	return code + text + ansiReset
}

func (p palette) neon(text string) string   { return p.paint(ansiNeon, text) }
func (p palette) cyan(text string) string   { return p.paint(ansiCyan, text) }
func (p palette) purple(text string) string { return p.paint(ansiPurple, text) }
func (p palette) amber(text string) string  { return p.paint(ansiAmber, text) }
func (p palette) muted(text string) string  { return p.paint(ansiMuted, text) }
func (p palette) border(text string) string { return p.paint(ansiBorder, text) }
func (p palette) danger(text string) string { return p.paint(ansiDanger, text) }
func (p palette) heading(text string) string {
	return p.paint(ansiHeading, text)
}

func validColorMode(mode string) bool {
	switch strings.ToLower(mode) {
	case "auto", "always", "never":
		return true
	default:
		return false
	}
}

func paletteFor(mode string, writer io.Writer) palette {
	switch strings.ToLower(mode) {
	case "always":
		return palette{enabled: true}
	case "never":
		return palette{}
	}

	if _, disabled := os.LookupEnv("NO_COLOR"); disabled {
		return palette{}
	}
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return palette{}
	}
	file, ok := writer.(*os.File)
	if !ok {
		return palette{}
	}
	info, err := file.Stat()
	return palette{enabled: err == nil && info.Mode()&os.ModeCharDevice != 0}
}

func printDisclaimer(writer io.Writer, colors palette) {
	message := "⚠  untrusted PoC reference · inspect for malicious/backdoored code · authorized testing only"
	fmt.Fprintln(writer, colors.amber(message))
	fmt.Fprintln(writer)
}

func printError(writer io.Writer, colors palette, err error) {
	fmt.Fprintf(writer, "%s %v\n", colors.danger("[-] cve2poc:"), err)
}

// CVE is a validated, canonical CVE identifier and its year component.
type CVE struct {
	ID   string
	Year string
}

// Repository contains the fields used from PoC-in-GitHub repository records.
type Repository struct {
	ID               int64    `json:"id"`
	Name             string   `json:"name"`
	FullName         string   `json:"full_name"`
	Owner            Owner    `json:"owner"`
	HTMLURL          string   `json:"html_url"`
	Description      *string  `json:"description"`
	Fork             bool     `json:"fork"`
	CreatedAt        string   `json:"created_at"`
	UpdatedAt        string   `json:"updated_at"`
	PushedAt         string   `json:"pushed_at"`
	StargazersCount  int      `json:"stargazers_count"`
	WatchersCount    int      `json:"watchers_count"`
	ForksCount       int      `json:"forks_count"`
	Topics           []string `json:"topics"`
	Visibility       string   `json:"visibility"`
	SubscribersCount int      `json:"subscribers_count"`
}

// Owner contains the owner details included in a PoC-in-GitHub record.
type Owner struct {
	Login     string `json:"login"`
	ID        int64  `json:"id"`
	AvatarURL string `json:"avatar_url"`
	HTMLURL   string `json:"html_url"`
}

// Client retrieves PoC records from PoC-in-GitHub.
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

// ParseCVE validates an identifier and returns its canonical uppercase form.
func ParseCVE(input string) (CVE, error) {
	input = strings.TrimSpace(input)
	matches := cvePattern.FindStringSubmatch(input)
	if matches == nil {
		return CVE{}, fmt.Errorf("%w: %q (expected CVE-YYYY-NNNN)", ErrInvalidCVE, input)
	}

	return CVE{
		ID:   "CVE-" + matches[1] + "-" + matches[2],
		Year: matches[1],
	}, nil
}

// Lookup returns every repository record listed for a CVE.
func (c Client) Lookup(ctx context.Context, cve CVE) ([]Repository, error) {
	baseURL := strings.TrimRight(c.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultBaseURL
	}

	endpoint := baseURL + "/" + cve.Year + "/" + url.PathEscape(cve.ID) + ".json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cve2poc/"+version)

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", cve.ID, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w for %s", ErrNotFound, cve.ID)
	}
	if resp.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		messageText := strings.TrimSpace(string(message))
		if messageText == "" {
			messageText = http.StatusText(resp.StatusCode)
		}
		return nil, fmt.Errorf("fetch %s: upstream returned %s: %s", cve.ID, resp.Status, messageText)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s response: %w", cve.ID, err)
	}
	if len(body) > maxResponseSize {
		return nil, fmt.Errorf("read %s response: exceeds %d MiB limit", cve.ID, maxResponseSize>>20)
	}

	var repositories []Repository
	if err := json.Unmarshal(body, &repositories); err != nil {
		return nil, fmt.Errorf("decode %s response: %w", cve.ID, err)
	}

	withURLs := repositories[:0]
	for _, repository := range repositories {
		if strings.TrimSpace(repository.HTMLURL) != "" {
			withURLs = append(withURLs, repository)
		}
	}
	if len(withURLs) == 0 {
		return nil, fmt.Errorf("%w for %s", ErrNotFound, cve.ID)
	}

	return withURLs, nil
}

type jsonResult struct {
	CVE  string       `json:"cve"`
	PoCs []PoCSummary `json:"pocs"`
}

// PoCSummary is the default, compact representation of an indexed repository.
type PoCSummary struct {
	Repository  string `json:"repository"`
	Description string `json:"description"`
	Link        string `json:"link"`
}

type verboseJSONResult struct {
	CVE    string       `json:"cve"`
	Source string       `json:"source"`
	PoCs   []Repository `json:"pocs"`
}

func sourceFileURL(cve CVE) string {
	return sourceRepoURL + "/blob/master/" + cve.Year + "/" + url.PathEscape(cve.ID) + ".json"
}

func valueOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func descriptionOrNone(repository Repository) string {
	if repository.Description == nil {
		return "(none provided)"
	}
	return valueOr(*repository.Description, "(none provided)")
}

func repositoryName(repository Repository) string {
	return valueOr(repository.FullName, valueOr(repository.Name, "(unknown repository)"))
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func printStandard(stdout io.Writer, repositories []Repository, colors palette) {
	for i, repository := range repositories {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		fmt.Fprintf(stdout, "%s %s %s\n", colors.border(fmt.Sprintf("┌─[%02d]", i+1)), colors.muted("Repository:"), colors.neon(repositoryName(repository)))
		fmt.Fprintf(stdout, "%s %s %s\n", colors.border("│"), colors.muted("Description:"), descriptionOrNone(repository))
		fmt.Fprintf(stdout, "%s %s %s\n", colors.border("└─"), colors.muted("Link:"), colors.cyan(repository.HTMLURL))
	}
}

func summarize(repositories []Repository) []PoCSummary {
	summaries := make([]PoCSummary, 0, len(repositories))
	for _, repository := range repositories {
		summaries = append(summaries, PoCSummary{
			Repository:  repositoryName(repository),
			Description: descriptionOrNone(repository),
			Link:        repository.HTMLURL,
		})
	}
	return summaries
}

func printVerbose(stdout io.Writer, cve CVE, repositories []Repository, colors palette) {
	fmt.Fprintf(stdout, "%s %s\n", colors.border("╭─"), colors.heading("cve2poc // "+cve.ID))
	fmt.Fprintf(stdout, "%s %s %s\n", colors.border("├─"), colors.muted("Source:"), colors.cyan(sourceFileURL(cve)))
	fmt.Fprintf(stdout, "%s %s %s\n", colors.border("╰─"), colors.muted("PoCs found:"), colors.purple(fmt.Sprintf("%d", len(repositories))))

	for i, repository := range repositories {
		owner := valueOr(repository.Owner.Login, "(unknown)")
		if repository.Owner.HTMLURL != "" {
			owner += " (" + repository.Owner.HTMLURL + ")"
		}
		topics := "(none)"
		if len(repository.Topics) > 0 {
			topics = strings.Join(repository.Topics, ", ")
		}

		fmt.Fprintf(stdout, "\n%s %s %s\n", colors.border(fmt.Sprintf("┌─[%02d]", i+1)), colors.muted("Repository:"), colors.neon(repositoryName(repository)))
		fmt.Fprintf(stdout, "%s %s %s\n", colors.border("│"), colors.muted("Link:"), colors.cyan(repository.HTMLURL))
		fmt.Fprintf(stdout, "%s %s %s\n", colors.border("│"), colors.muted("Description:"), descriptionOrNone(repository))
		fmt.Fprintf(stdout, "%s %s %s\n", colors.border("│"), colors.muted("Owner:"), owner)
		fmt.Fprintf(stdout, "%s %s %d\n", colors.border("│"), colors.muted("Repository ID:"), repository.ID)
		fmt.Fprintf(stdout, "%s %s %s %s %s\n", colors.border("│"), colors.muted("Visibility:"), valueOr(repository.Visibility, "unknown"), colors.muted("· Fork:"), yesNo(repository.Fork))
		fmt.Fprintf(stdout, "%s %s %d %s %d %s %d %s %d\n", colors.border("│"), colors.muted("Stars:"), repository.StargazersCount, colors.muted("· Forks:"), repository.ForksCount, colors.muted("· Watchers:"), repository.WatchersCount, colors.muted("· Subscribers:"), repository.SubscribersCount)
		fmt.Fprintf(stdout, "%s %s %s\n", colors.border("│"), colors.muted("Created:"), valueOr(repository.CreatedAt, "unknown"))
		fmt.Fprintf(stdout, "%s %s %s\n", colors.border("│"), colors.muted("Updated:"), valueOr(repository.UpdatedAt, "unknown"))
		fmt.Fprintf(stdout, "%s %s %s\n", colors.border("│"), colors.muted("Pushed:"), valueOr(repository.PushedAt, "unknown"))
		fmt.Fprintf(stdout, "%s %s %s\n", colors.border("└─"), colors.muted("Topics:"), topics)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, client Client) int {
	flags := flag.NewFlagSet("cve2poc", flag.ContinueOnError)
	flags.SetOutput(stderr)
	colorMode := flags.String("color", "auto", "color output: auto, always, or never")
	jsonOutput := flags.Bool("json", false, "print results as JSON")
	var verbose bool
	flags.BoolVar(&verbose, "v", false, "show detailed repository information")
	flags.BoolVar(&verbose, "verbose", false, "show detailed repository information")
	showVersion := flags.Bool("version", false, "print the version")
	flags.Usage = func() {
		colors := paletteFor(*colorMode, stderr)
		fmt.Fprintln(stderr, colors.heading("cve2poc // PoC index lookup"))
		fmt.Fprintln(stderr, colors.muted("Usage: cve2poc [options] CVE-YYYY-NNNN"))
		fmt.Fprintln(stderr, "")
		fmt.Fprintln(stderr, "Find public PoC repositories indexed by:")
		fmt.Fprintf(stderr, "  %s\n", colors.cyan(sourceRepoURL))
		fmt.Fprintln(stderr, "")
		fmt.Fprintln(stderr, "Examples:")
		fmt.Fprintln(stderr, "  cve2poc CVE-2026-0013       Show repository, description, and link")
		fmt.Fprintln(stderr, "  cve2poc -v CVE-2026-0013    Show all available repository details")
		fmt.Fprintln(stderr, "  cve2poc --json CVE-2026-0013")
		fmt.Fprintln(stderr, "")
		fmt.Fprintln(stderr, "Options:")
		flags.PrintDefaults()
		fmt.Fprintln(stderr, "")
		printDisclaimer(stderr, colors)
		fmt.Fprintln(stderr, "Perform due diligence before downloading or running code, and only test")
		fmt.Fprintln(stderr, "systems you are explicitly authorized to assess.")
	}

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if !validColorMode(*colorMode) {
		fmt.Fprintf(stderr, "cve2poc: invalid --color value %q (expected auto, always, or never)\n", *colorMode)
		return 2
	}
	outputColors := paletteFor(*colorMode, stdout)
	errorColors := paletteFor(*colorMode, stderr)
	if *showVersion {
		fmt.Fprintf(stdout, "%s %s\n", outputColors.neon("cve2poc"), outputColors.muted(version))
		return 0
	}
	if flags.NArg() != 1 {
		flags.Usage()
		return 2
	}

	cve, err := ParseCVE(flags.Arg(0))
	if err != nil {
		printError(stderr, errorColors, err)
		return 2
	}

	printDisclaimer(stderr, errorColors)
	repositories, err := client.Lookup(ctx, cve)
	if err != nil {
		printError(stderr, errorColors, err)
		return 1
	}

	if *jsonOutput && verbose {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(verboseJSONResult{CVE: cve.ID, Source: sourceFileURL(cve), PoCs: repositories}); err != nil {
			fmt.Fprintf(stderr, "cve2poc: write output: %v\n", err)
			return 1
		}
		return 0
	}

	if *jsonOutput {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(jsonResult{CVE: cve.ID, PoCs: summarize(repositories)}); err != nil {
			fmt.Fprintf(stderr, "cve2poc: write output: %v\n", err)
			return 1
		}
		return 0
	}
	if verbose {
		printVerbose(stdout, cve, repositories, outputColors)
		return 0
	}

	printStandard(stdout, repositories, outputColors)
	return 0
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, Client{}))
}
