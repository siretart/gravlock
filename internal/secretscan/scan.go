package secretscan

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
)

var (
	globalScanner   *scan.Scanner
	initScannerErr  error
	initScannerOnce sync.Once
)

func getScanner() (*scan.Scanner, error) {
	initScannerOnce.Do(func() {
		cfg, err := config.Default()
		if err != nil {
			initScannerErr = fmt.Errorf("failed to load default betterleaks config: %w", err)
			return
		}
		// Construct offline scanner with precompiled regexes and bounded recursive decoding.
		// Default inline allow markers (betterleaks:allow, gitleaks:allow) are intentionally
		// preserved so repositories can suppress known benign fixtures against accidental leakage.
		s, err := scan.New(cfg, scan.WithPrecompile(), scan.WithMaxDecodeDepth(1))
		if err != nil {
			initScannerErr = fmt.Errorf("failed to initialize scanner: %w", err)
			return
		}
		globalScanner = s
	})
	return globalScanner, initScannerErr
}

// ScanText scans text using Betterleaks v2 and filters obvious mock/dummy placeholders.
func ScanText(text string) (leakDetected bool, diagnosticLog string, scanErr error) {
	return scanText(text, true)
}

func scanText(text string, filterMocks bool) (leakDetected bool, diagnosticLog string, scanErr error) {
	defer func() {
		if r := recover(); r != nil {
			scanErr = fmt.Errorf("in-process scanner panic: %v", r)
			leakDetected = false
			diagnosticLog = ""
		}
	}()

	scanner, err := getScanner()
	if err != nil {
		return false, "", fmt.Errorf("scanner initialization failed: %w", err)
	}

	findings := scanner.ScanString(text)
	if len(findings) == 0 {
		return false, "", nil
	}

	var validFindings []report.Finding
	for _, f := range findings {
		val := f.Match.Value
		if val == "" {
			val = f.Match.Full
		}
		if filterMocks && IsMockOrDummySecret(val) {
			continue
		}
		validFindings = append(validFindings, f)
	}

	if len(validFindings) == 0 {
		return false, "", nil
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "Found %d potential secret leak(s):\n", len(validFindings))
	for i, f := range validFindings {
		f.Redact(80)
		fmt.Fprintf(&sb, "\n[%d] Rule: %s (%s)\n    Confidence: %s\n    Value: %s\n    Match: %s\n    Line: %d\n",
			i+1, f.RuleID, f.Description, f.Confidence, f.Match.Value, f.Match.Full, f.Location.StartLine)
	}

	return true, strings.TrimSpace(sb.String()), nil
}

// ScanFile resolves path (relative paths are checked against workspacePaths)
// and streams its full contents in overlapping chunks to scan for secrets.
// Missing or non-regular files return (false, nil) so the tool handles them normally.
func ScanFile(path string, workspacePaths []string, chunkSize int64) (bool, error) {
	resolved, ok := resolveExistingFile(path, workspacePaths)
	if !ok {
		return false, nil
	}

	f, err := os.Open(resolved)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()

	if chunkSize <= 0 {
		chunkSize = 1 * 1024 * 1024
	}
	overlap := int64(4096)
	if overlap >= chunkSize {
		overlap = chunkSize / 4
	}

	const maxCarryBytes = 4 * 1024 * 1024

	readBuf := make([]byte, chunkSize)
	var carry []byte

	for {
		n, readErr := io.ReadFull(f, readBuf)
		if n > 0 {
			carry = append(carry, readBuf[:n]...)
		}
		if len(carry) > 0 {
			leakDetected, _, scanErr := scanText(string(carry), false)
			if scanErr != nil {
				return false, scanErr
			}
			if leakDetected {
				return true, nil
			}
		}

		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
		if readErr != nil {
			return false, readErr
		}

		keepFrom := len(carry)
		if overlap > 0 && len(carry) > int(overlap) {
			keepFrom = len(carry) - int(overlap)
		} else if overlap > 0 {
			keepFrom = 0
		}
		if pemStart := unclosedPEMStart(carry); pemStart >= 0 && pemStart < keepFrom {
			keepFrom = pemStart
		}

		nextLen := len(carry) - keepFrom
		if nextLen > maxCarryBytes {
			return false, fmt.Errorf("unclosed multiline secret block exceeds %d bytes", maxCarryBytes)
		}
		carry = append([]byte(nil), carry[keepFrom:]...)
	}

	return false, nil
}

var (
	pemBeginMarker = []byte("-----BEGIN ")
	pemEndMarker   = []byte("-----END ")
	pemMarkerTail  = []byte("-----")
)

func unclosedPEMStart(data []byte) int {
	idx := bytes.LastIndex(data, pemBeginMarker)
	if idx < 0 {
		return -1
	}
	afterBegin := data[idx+len(pemBeginMarker):]
	endIdx := bytes.Index(afterBegin, pemEndMarker)
	if endIdx < 0 {
		return idx
	}
	afterEndPrefix := afterBegin[endIdx+len(pemEndMarker):]
	if nlIdx := bytes.IndexByte(afterEndPrefix, '\n'); nlIdx >= 0 {
		afterEndPrefix = afterEndPrefix[:nlIdx]
	}
	if !bytes.Contains(afterEndPrefix, pemMarkerTail) {
		return idx
	}
	return -1
}

func resolveExistingFile(path string, workspacePaths []string) (string, bool) {
	path = strings.TrimSpace(strings.Trim(path, `"'`))
	if path == "" {
		return "", false
	}

	var candidates []string
	if filepath.IsAbs(path) {
		candidates = []string{path}
	} else {
		for _, ws := range workspacePaths {
			if strings.TrimSpace(ws) != "" {
				candidates = append(candidates, filepath.Join(ws, path))
			}
		}
		candidates = append(candidates, path)
	}

	for _, c := range candidates {
		info, err := os.Stat(c)
		if err == nil && info.Mode().IsRegular() {
			return c, true
		}
	}
	return "", false
}

// IsMockOrDummySecret evaluates whether a detected secret string is an obvious mock, dummy,
// test fixture, or low-entropy placeholder that should not trigger a security violation.
func IsMockOrDummySecret(secret string) bool {
	s := strings.TrimSpace(secret)
	if s == "" {
		return true
	}

	lower := strings.ToLower(s)

	mockKeywords := []string{
		"example",
		"dummy",
		"sample",
		"placeholder",
		"fake",
		"mock",
		"testtoken",
		"test_token",
	}
	for _, kw := range mockKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}

	// Strip known vendor prefixes to inspect entropy and patterns of the actual payload
	payload := s
	if idx := strings.Index(s, "_"); idx != -1 && idx < 6 {
		payload = s[idx+1:]
	}

	if len(payload) == 0 {
		return true
	}

	// Single repeated character (e.g. 0000000..., aaaaaaa...)
	allSame := true
	firstChar := payload[0]
	for i := 1; i < len(payload); i++ {
		if payload[i] != firstChar {
			allSame = false
			break
		}
	}
	if allSame {
		return true
	}

	// Repeating sub-patterns / periodic sequences
	if isPeriodic(payload) {
		return true
	}

	// Sequential runs of characters (ascending or descending)
	if hasLongSequentialRun(payload, 8) {
		return true
	}

	// Shannon entropy check
	if len(payload) >= 16 && calculateShannonEntropy(payload) < 2.8 {
		return true
	}

	return false
}

func isPeriodic(s string) bool {
	n := len(s)
	if n < 4 {
		return false
	}
	for k := 1; k <= n/2; k++ {
		pattern := s[:k]
		repeats := true
		for i := 0; i < n; i++ {
			if s[i] != pattern[i%k] {
				repeats = false
				break
			}
		}
		if repeats {
			return true
		}
	}
	return false
}

func hasLongSequentialRun(s string, minLen int) bool {
	if len(s) < minLen {
		return false
	}
	ascCount := 1
	descCount := 1
	for i := 1; i < len(s); i++ {
		if s[i] == s[i-1]+1 {
			ascCount++
			if ascCount >= minLen {
				return true
			}
		} else {
			ascCount = 1
		}

		if s[i]+1 == s[i-1] {
			descCount++
			if descCount >= minLen {
				return true
			}
		} else {
			descCount = 1
		}
	}
	return false
}

func calculateShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]float64)
	for _, r := range s {
		freq[r]++
	}
	var entropy float64
	length := float64(len(s))
	for _, count := range freq {
		p := count / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}
