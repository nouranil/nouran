package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Finding struct {
	Type     string `json:"type"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Match    string `json:"match"`
	Severity string `json:"severity"`
}

type ScanResult struct {
	TotalFindings int       `json:"total_findings"`
	Findings      []Finding `json:"findings"`
	ScannedAt     string    `json:"scanned_at"`
	Platform      string    `json:"platform"`
	Target        string    `json:"target"`
}

type Scanner struct {
	patterns []*regexp.Regexp
	names    []string
	severity []string
	client   *http.Client
	maxBytes int
	excludes []string
	ghToken  string
	glToken  string
	crawlMax int
	pagesMax int
	doCrawl  bool
}

func NewScanner() *Scanner {
	patterns := []struct{ name, pattern, severity string }{
		{"AWS Access Key", `AKIA[0-9A-Z]{16}`, "critical"},
		{"AWS Secret Key", `(?i)aws_secret_access_key\s*=\s*["']?([A-Za-z0-9/+=]{40})["']?`, "critical"},
		{"GitHub Token", `gh[pousr]_[A-Za-z0-9]{36,}`, "critical"},
		{"Private Key", `-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----`, "critical"},
		{"Google API Key", `AIza[0-9A-Za-z\-_]{35}`, "high"},
		{"Slack Token", `xox[baprs]-[0-9a-zA-Z]{10,48}`, "high"},
		{"Stripe Key", `sk_live_[0-9a-zA-Z]{24,}`, "critical"},
		{"Password in URL", `[a-zA-Z]{3,10}://[^/\s:]+:([^@\s]+)@`, "high"},
		{"Bearer Token", `(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*`, "high"},
		{"JWT Token", `eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`, "high"},
		{"DB Connection", `(?i)(mongodb|mysql|postgres|redis)://[^/\s:]+:[^@\s]+@`, "critical"},
		{"Telegram Bot", `[0-9]{8,10}:[A-Za-z0-9_-]{35}`, "high"},
		{"NPM Token", `npm_[A-Za-z0-9]{36}`, "high"},
	}

	p, n, s := make([]*regexp.Regexp, len(patterns)), make([]string, len(patterns)), make([]string, len(patterns))
	for i, pt := range patterns {
		if r, err := regexp.Compile(pt.pattern); err == nil {
			p[i], n[i], s[i] = r, pt.name, pt.severity
		}
	}

	getEnvInt := func(key string, def int) int {
		if v, err := strconv.Atoi(os.Getenv(key)); err == nil && v > 0 {
			return v
		}
		return def
	}

	excludes := []string{"node_modules/", "vendor/", ".git/", "dist/", "build/"}
	if e := os.Getenv("EXCLUDE_PATHS"); e != "" {
		excludes = strings.Split(e, ",")
	}

	return &Scanner{
		patterns: p, names: n, severity: s,
		client:   &http.Client{Timeout: 30 * time.Second},
		maxBytes: getEnvInt("MAX_DOWNLOAD_BYTES", 2*1024*1024),
		excludes: excludes, ghToken: os.Getenv("GITHUB_TOKEN"), glToken: os.Getenv("GITLAB_TOKEN"),
		crawlMax: getEnvInt("CRAWL_MAX_DEPTH", 3), pagesMax: getEnvInt("CRAWL_MAX_PAGES", 100),
		doCrawl: os.Getenv("ENABLE_CRAWLER") == "true",
	}
}

func (s *Scanner) scanContent(content, filename string) []Finding {
	var findings []Finding
	for i, p := range s.patterns {
		if p == nil {
			continue
		}
		matches := p.FindAllStringSubmatch(content, -1)
		for _, m := range matches {
			txt := m[0]
			if len(m) > 1 && m[1] != "" {
				txt = m[1]
			}
			if s.isFake(txt, s.names[i]) {
				continue
			}
			if len(txt) > 50 {
				txt = txt[:50] + "..."
			}
			idx := strings.Index(content, m[0])
			if idx == -1 {
				idx = 0
			}
			findings = append(findings, Finding{s.names[i], filename, strings.Count(content[:idx], "\n") + 1, txt, s.severity[i]})
		}
	}
	return findings
}

func (s *Scanner) isFake(match, typ string) bool {
	fakes := []string{"example", "test", "demo", "placeholder", "YOUR_", "xxx", "fake", "dummy", "mock", "12345"}
	ml := strings.ToLower(match)
	for _, f := range fakes {
		if strings.Contains(ml, strings.ToLower(f)) {
			return true
		}
	}
	if len(match) > 10 && strings.Count(match, string(match[0])) == len(match) {
		return true
	}
	if strings.Contains(typ, "AWS") && s.entropy(match) < 3.5 {
		return true
	}
	if len(match) > 20 && s.entropy(match) < 3.0 {
		return true
	}
	return false
}

func (s *Scanner) entropy(str string) float64 {
	if len(str) == 0 {
		return 0
	}
	freq := make(map[rune]float64)
	for _, c := range str {
		freq[c]++
	}
	var e float64
	l := float64(len(str))
	for _, cnt := range freq {
		if p := cnt / l; p > 0 {
			e -= p * math.Log2(p)
		}
	}
	return e
}

func (s *Scanner) Scan(domain string) (*ScanResult, error) {
	if domain == "" {
		return nil, fmt.Errorf("empty domain")
	}
	if !strings.HasPrefix(domain, "http") {
		domain = "https://" + domain
	}

	u, err := url.Parse(domain)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid URL")
	}

	r := &ScanResult{ScannedAt: time.Now().Format(time.RFC3339), Target: domain, Findings: []Finding{}}
	host, path := strings.ToLower(u.Hostname()), strings.Trim(u.Path, "/")

	switch {
	case strings.Contains(host, "github.com") && strings.Contains(path, "gist"):
		r.Platform = "Gist"
		for _, p := range strings.Split(path, "/") {
			if p != "" && p != "gist" {
				return s.scanGist(p, r)
			}
		}
	case strings.Contains(host, "github.com"):
		r.Platform = "GitHub"
		parts := []string{}
		for _, p := range strings.Split(path, "/") {
			if p != "" {
				parts = append(parts, p)
			}
		}
		if len(parts) >= 2 {
			return s.scanGitHub(parts[0], parts[1], r)
		}
	case strings.Contains(host, "pastebin.com"):
		r.Platform = "Pastebin"
		for _, p := range strings.Split(path, "/") {
			if p != "" && p != "raw" {
				return s.scanPastebin(p, r)
			}
		}
	default:
		r.Platform = "URL"
		if s.doCrawl {
			return s.crawl(domain, r)
		}
		return s.scanURL(domain, r)
	}
	return nil, fmt.Errorf("invalid URL format")
}

func (s *Scanner) req(method, url string) (*http.Request, error) {
	r, err := http.NewRequest(method, url, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Accept", "application/vnd.github.v3+json")
	r.Header.Set("User-Agent", "CredentialScanner/1.0")
	if s.ghToken != "" && strings.Contains(url, "api.github.com") {
		r.Header.Set("Authorization", "token "+s.ghToken)
	}
	if s.glToken != "" && strings.Contains(url, "gitlab.com") {
		r.Header.Set("Authorization", "Bearer "+s.glToken)
	}
	return r, nil
}

func (s *Scanner) scanGitHub(owner, repo string, r *ScanResult) (*ScanResult, error) {
	req, _ := s.req("GET", fmt.Sprintf("https://api.github.com/repos/%s/%s/git/trees/HEAD?recursive=1", owner, repo))
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub API: %d", resp.StatusCode)
	}

	var tree struct {
		Tree []struct {
			Path, Type string
		}
	}
	json.NewDecoder(resp.Body).Decode(&tree)

	for _, i := range tree.Tree {
		if i.Type == "blob" && !s.exclude(i.Path) && s.shouldScan(i.Path) {
			if c, e := s.fetch(fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/HEAD/%s", owner, repo, i.Path), 3); e == nil {
				r.Findings = append(r.Findings, s.scanContent(c, i.Path)...)
			}
		}
	}
	r.TotalFindings = len(r.Findings)
	return r, nil
}

func (s *Scanner) scanGist(id string, r *ScanResult) (*ScanResult, error) {
	req, _ := s.req("GET", fmt.Sprintf("https://api.github.com/gists/%s", id))
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("Gist API: %d", resp.StatusCode)
	}

	var gist struct {
		Files map[string]struct {
			Filename, RawURL string
		}
	}
	json.NewDecoder(resp.Body).Decode(&gist)

	for _, f := range gist.Files {
		if s.shouldScan(f.Filename) {
			if c, e := s.fetch(f.RawURL, 3); e == nil {
				r.Findings = append(r.Findings, s.scanContent(c, f.Filename)...)
			}
		}
	}
	r.TotalFindings = len(r.Findings)
	return r, nil
}

func (s *Scanner) scanPastebin(id string, r *ScanResult) (*ScanResult, error) {
	c, err := s.fetch(fmt.Sprintf("https://pastebin.com/raw/%s", id), 3)
	if err != nil {
		return nil, err
	}
	r.Findings = s.scanContent(c, "pastebin:"+id)
	r.TotalFindings = len(r.Findings)
	return r, nil
}

func (s *Scanner) scanURL(url string, r *ScanResult) (*ScanResult, error) {
	c, err := s.fetch(url, 3)
	if err != nil {
		return nil, err
	}
	r.Findings = s.scanContent(c, url)
	r.TotalFindings = len(r.Findings)
	return r, nil
}

func (s *Scanner) crawl(base string, r *ScanResult) (*ScanResult, error) {
	u, _ := url.Parse(base)
	vis := make(map[string]bool)
	var mu sync.Mutex
	q := []struct {
		url   string
		depth int
	}{{base, 0}}
	re := regexp.MustCompile(`(?i)<(?:a|link|script)\s+[^>]*(?:href|src)\s*=\s*["']([^"']+)["']`)

	for len(q) > 0 && len(vis) < s.pagesMax {
		cur := q[0]
		q = q[1:]
		mu.Lock()
		if vis[cur.url] || cur.depth > s.crawlMax {
			mu.Unlock()
			continue
		}
		vis[cur.url] = true
		mu.Unlock()

		c, err := s.fetch(cur.url, 2)
		if err != nil {
			continue
		}

		mu.Lock()
		r.Findings = append(r.Findings, s.scanContent(c, cur.url)...)
		mu.Unlock()

		if cur.depth < s.crawlMax {
			for _, m := range re.FindAllStringSubmatch(c, -1) {
				if len(m) < 2 {
					continue
				}
				link := s.norm(m[1], u)
				if p, _ := url.Parse(link); link != "" && p != nil && p.Host == u.Host && s.crawlable(link) {
					mu.Lock()
					if !vis[link] {
						q = append(q, struct {
							url   string
							depth int
						}{link, cur.depth + 1})
					}
					mu.Unlock()
				}
			}
		}
	}
	r.TotalFindings = len(r.Findings)
	return r, nil
}

func (s *Scanner) norm(link string, base *url.URL) string {
	link = strings.TrimSpace(link)
	if strings.HasPrefix(link, "javascript:") || strings.HasPrefix(link, "mailto:") || link == "" {
		return ""
	}
	if p, err := url.Parse(link); err == nil {
		r := base.ResolveReference(p)
		r.Fragment = ""
		return r.String()
	}
	return ""
}

func (s *Scanner) crawlable(url string) bool {
	skip := []string{".png", ".jpg", ".gif", ".pdf", ".zip", ".mp4", ".woff", ".ttf"}
	l := strings.ToLower(url)
	for _, e := range skip {
		if strings.HasSuffix(l, e) {
			return false
		}
	}
	ok := []string{".html", ".js", ".json", ".xml", ".txt", ".env", ".php"}
	for _, e := range ok {
		if strings.HasSuffix(l, e) {
			return true
		}
	}
	return !strings.Contains(strings.Split(url, "?")[0], ".")
}

func (s *Scanner) fetch(url string, tries int) (string, error) {
	var err error
	for i := 1; i <= tries; i++ {
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 CredentialScanner/1.0")
		resp, e := s.client.Do(req)
		if e != nil {
			err = e
			time.Sleep(time.Duration(i) * time.Second)
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			err = fmt.Errorf("status %d", resp.StatusCode)
			if resp.StatusCode == 429 {
				time.Sleep(time.Duration(i*i) * time.Second)
			}
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, int64(s.maxBytes)))
		return string(body), nil
	}
	return "", err
}

func (s *Scanner) exclude(path string) bool {
	p := strings.ToLower(path)
	for _, e := range s.excludes {
		if strings.Contains(p, strings.ToLower(e)) {
			return true
		}
	}
	return false
}

func (s *Scanner) shouldScan(f string) bool {
	exts := []string{".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs", ".cpp", ".sh", ".yaml", ".yml", ".json", ".xml", ".env", ".config", ".txt", ".sql"}
	fl := strings.ToLower(f)
	for _, e := range exts {
		if strings.HasSuffix(fl, e) {
			return true
		}
	}
	return strings.Contains(fl, ".env") || fl == "dockerfile"
}

func ScanDomain(domain string) (*ScanResult, error) {
	return NewScanner().Scan(domain)
}

func ScanDomainWithOutput(domain, outFile string) error {
	fmt.Printf("🔍 Scanning: %s\n\n", domain)
	r, err := ScanDomain(domain)
	if err != nil {
		return err
	}
	d, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(d))
	os.WriteFile(outFile, d, 0644)
	fmt.Fprintf(os.Stderr, "\n✅ Saved to %s\n", outFile)
	if r.TotalFindings > 0 {
		fmt.Fprintf(os.Stderr, "⚠️  Found %d credential(s)\n", r.TotalFindings)
		return fmt.Errorf("credentials found")
	}
	fmt.Fprintf(os.Stderr, "✅ No credentials found\n")
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: go run you.go <target> [output-file]")
		fmt.Println("\nExamples:")
		fmt.Println("  go run you.go github.com/user/repo")
		fmt.Println("  go run you.go github.com/user/repo results.json")
		fmt.Println("  go run you.go pastebin.com/abc123")
		fmt.Println("  go run you.go https://example.com output.json")
		os.Exit(1)
	}

	target := os.Args[1]
	outputFile := "scan_results.json"
	if len(os.Args) >= 3 {
		outputFile = os.Args[2]
	}

	err := ScanDomainWithOutput(target, outputFile)
	if err != nil && !strings.Contains(err.Error(), "credentials found") {
		fmt.Println("Error:", err)
		os.Exit(1)
	}
}
