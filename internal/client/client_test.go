package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/MSAdministrator/opencti-enrichment/internal/config"
	"github.com/MSAdministrator/opencti-enrichment/internal/types"
)

func newTestClient(t *testing.T, handler http.HandlerFunc) (Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	cfg := config.Configuration{}
	cfg.OpenCTI.URL = srv.URL
	cfg.OpenCTI.APIToken = "test-token"
	cfg.OpenCTI.Timeout = 5 * time.Second
	return New(cfg), srv
}

func TestIsValidObservable(t *testing.T) {
	c := Client{}
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{"ipv4", "8.8.8.8", true},
		{"ipv6", "2001:4860:4860::8888", true},
		{"url", "https://example.com/path", true},
		{"domain", "example.com", true},
		{"md5", strings.Repeat("a", 32), true},
		{"sha256", strings.Repeat("a", 64), true},
		{"empty", "", false},
		{"bare-word", "notahash", false},
		{"mailto", "mailto:user@example.com", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := c.isValidObservable(tc.input); got != tc.want {
				t.Fatalf("isValidObservable(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestIsURL(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{"http", "http://example.com", true},
		{"https-path", "https://example.com/a/b?c=d", true},
		{"https-port", "https://example.com:8443/x", true},
		{"uppercase-scheme", "HTTPS://example.com", true},
		{"mailto", "mailto:user@example.com", false},
		{"javascript", "javascript:alert(1)", false},
		{"file", "file:///etc/passwd", false},
		{"no-host", "http:///path", false},
		{"schemeless", "example.com/path", false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isURL(tc.input); got != tc.want {
				t.Fatalf("isURL(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestIsDomain(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{"simple", "example.com", true},
		{"subdomain", "mail.example.co.uk", true},
		{"hyphenated", "my-host.example.com", true},
		{"idn", "bücher.de", true},
		{"single-label", "localhost", false},
		{"trailing-hyphen-label", "bad-.example.com", false},
		{"leading-hyphen-label", "-bad.example.com", false},
		{"numeric-tld", "example.123", false},
		{"one-char-tld", "example.c", false},
		{"empty-label", "example..com", false},
		{"overlong-label", strings.Repeat("a", 64) + ".com", false},
		{"bare-word", "notahash", false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isDomain(tc.input); got != tc.want {
				t.Fatalf("isDomain(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestIsHash(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{"md5", strings.Repeat("a", 32), true},
		{"sha1", strings.Repeat("F", 40), true},
		{"sha256-lower", strings.Repeat("a", 64), true},
		{"sha512", strings.Repeat("0", 128), true},
		{"sha256-mixed-case", "9F86D081884C7D659A2FEAA0C55AD015a3bf4f1b2b0b822cd15d6c15b0f00a08", true},
		{"wrong-length", strings.Repeat("a", 50), false},
		{"64-non-hex", strings.Repeat("z", 64), false},
		{"63-hex", strings.Repeat("a", 63), false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isHash(tc.input); got != tc.want {
				t.Fatalf("isHash(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestLookupObservableParsesWrappedResponse(t *testing.T) {
	var gotBody types.OpenCTIRequestBody
	var gotAuth string

	c, srv := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		// objectLabel is an array of {value} objects, matching the real OpenCTI schema.
		io.WriteString(w, `{"data":{"indicators":{"edges":[
			{"node":{"id":"ind-1","name":"bad","x_opencti_score":80,"confidence":75,
			 "objectLabel":[{"value":"malware"},{"value":"c2"}]}}
		]}}}`)
	})
	defer srv.Close()

	indicators, err := c.LookupObservable(context.Background(), "8.8.8.8")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(indicators) != 1 {
		t.Fatalf("expected 1 indicator, got %d", len(indicators))
	}
	if indicators[0].XOpenCTIScore != 80 || indicators[0].Confidence != 75 {
		t.Fatalf("numeric fields not parsed: score=%d confidence=%d", indicators[0].XOpenCTIScore, indicators[0].Confidence)
	}
	if len(indicators[0].ObjectLabel) != 2 || indicators[0].ObjectLabel[0].Value != "malware" {
		t.Fatalf("objectLabel not parsed: %#v", indicators[0].ObjectLabel)
	}

	// Observable must travel as a GraphQL variable, never interpolated into the query.
	if strings.Contains(gotBody.Query, "8.8.8.8") {
		t.Fatalf("observable leaked into query body: %s", gotBody.Query)
	}
	// The observable is quote-anchored so it matches the value inside a STIX pattern.
	patterns, ok := gotBody.Variables["patterns"].([]any)
	if !ok || len(patterns) != 1 || patterns[0] != "'8.8.8.8'" {
		t.Fatalf("observable not sent as quote-anchored variable: %#v", gotBody.Variables)
	}
	if gotAuth != "Bearer test-token" {
		t.Fatalf("unexpected auth header: %q", gotAuth)
	}
}

func TestLookupObservableRejectsInvalid(t *testing.T) {
	c, srv := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("backend should not be called for invalid observable")
	})
	defer srv.Close()

	_, err := c.LookupObservable(context.Background(), "")
	if err == nil {
		t.Fatal("expected error for invalid observable")
	}
	if !errors.Is(err, ErrInvalidObservable) {
		t.Fatalf("expected ErrInvalidObservable, got %v", err)
	}
}

func TestRequestSurfacesGraphQLErrors(t *testing.T) {
	c, srv := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"errors":[{"message":"boom"}]}`)
	})
	defer srv.Close()

	_, err := c.LookupObservable(context.Background(), "8.8.8.8")
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected GraphQL error surfaced, got %v", err)
	}
}

func TestRequestSurfacesNon2xx(t *testing.T) {
	c, srv := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer srv.Close()

	_, err := c.LookupObservable(context.Background(), "8.8.8.8")
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected status error, got %v", err)
	}
}

// routeStatus drives the Gin handler and returns the HTTP status for a given
// observable path parameter.
func routeStatus(t *testing.T, c Client, observable string) int {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)
	ctx.Params = gin.Params{{Key: "observable", Value: observable}}
	ctx.Request = httptest.NewRequest(http.MethodGet, "/api/enrichment/"+observable, nil)
	c.Route(ctx)
	return w.Code
}

func TestRouteReturns400ForInvalidObservable(t *testing.T) {
	c, srv := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("backend should not be called for invalid observable")
	})
	defer srv.Close()

	if code := routeStatus(t, c, "not-a-valid-observable!!"); code != http.StatusBadRequest {
		t.Fatalf("invalid observable: got status %d, want %d", code, http.StatusBadRequest)
	}
}

func TestRouteReturns502ForBackendError(t *testing.T) {
	c, srv := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer srv.Close()

	if code := routeStatus(t, c, "8.8.8.8"); code != http.StatusBadGateway {
		t.Fatalf("backend error: got status %d, want %d", code, http.StatusBadGateway)
	}
}
