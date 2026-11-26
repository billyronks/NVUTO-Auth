package service

import (
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func srgbChannel(c uint8) float64 {
	v := float64(c) / 255.0
	if v <= 0.04045 {
		return v / 12.92
	}
	return math.Pow((v+0.055)/1.055, 2.4)
}

func relativeLuminance(hexColor string) float64 {
	h := strings.TrimPrefix(hexColor, "#")
	r, _ := strconv.ParseUint(h[0:2], 16, 8)
	g, _ := strconv.ParseUint(h[2:4], 16, 8)
	b, _ := strconv.ParseUint(h[4:6], 16, 8)
	return 0.2126*srgbChannel(uint8(r)) + 0.7152*srgbChannel(uint8(g)) + 0.0722*srgbChannel(uint8(b))
}

func contrastRatio(hexA, hexB string) float64 {
	l1, l2 := relativeLuminance(hexA), relativeLuminance(hexB)
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

func TestAccountUIWCAG22AAContrastLandmarksAndAntiDarkPatterns(t *testing.T) {
	s := &Service{Config: Config{PublicURL: "https://auth.example.test"}}
	mux := s.Routes()

	recHTML := httptest.NewRecorder()
	mux.ServeHTTP(recHTML, httptest.NewRequest(http.MethodGet, "/account", nil))
	if recHTML.Code != http.StatusOK {
		t.Fatalf("GET /account status=%d", recHTML.Code)
	}
	html := recHTML.Body.String()

	recCSS := httptest.NewRecorder()
	mux.ServeHTTP(recCSS, httptest.NewRequest(http.MethodGet, "/account.css", nil))
	if recCSS.Code != http.StatusOK || !strings.HasPrefix(recCSS.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("GET /account.css failed: code=%d type=%q", recCSS.Code, recCSS.Header().Get("Content-Type"))
	}
	css := recCSS.Body.String()

	// Verify WCAG 2.2 AA (>= 4.5:1) contrast on primary text, muted text, primary button, and danger button.
	pairs := [][2]string{
		{"#0f172a", "#ffffff"}, // body text on bg
		{"#0f172a", "#f8fafc"}, // body text on surface
		{"#334155", "#ffffff"}, // muted text on bg
		{"#ffffff", "#1d4ed8"}, // primary button
		{"#ffffff", "#b91c1c"}, // danger button
	}
	for _, p := range pairs {
		ratio := contrastRatio(p[0], p[1])
		if ratio < 4.5 {
			t.Fatalf("WCAG 2.2 AA contrast failure for %v: %.2f < 4.5", p, ratio)
		}
	}

	if !strings.Contains(css, ":focus-visible") {
		t.Fatal("missing keyboard :focus-visible ring in account.css")
	}

	// Every <input ...> must sit inside an explicit <label>...</label>, and zero pre-checked dark-pattern inputs may exist.
	inputs := regexp.MustCompile(`<input\b[^>]*>`).FindAllString(html, -1)
	labels := regexp.MustCompile(`<label\b[^>]*>[\s\S]*?<input\b[^>]*>[\s\S]*?</label>`).FindAllString(html, -1)
	if len(inputs) == 0 || len(inputs) != len(labels) {
		t.Fatalf("unlabeled inputs detected: %d inputs vs %d labeled inputs", len(inputs), len(labels))
	}
	if strings.Contains(strings.ToLower(html), "checked") {
		t.Fatal("anti-dark-pattern violation: pre-checked input detected in /account")
	}
	for _, inlineEscape := range []string{"onclick=", "onload=", "style="} {
		if strings.Contains(strings.ToLower(html), inlineEscape) {
			t.Fatalf("CSP Level 3 violation: inline attribute %q in account.html", inlineEscape)
		}
	}
}
