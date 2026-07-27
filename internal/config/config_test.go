package config

import (
	"testing"
	"time"
)

func TestNewUsesDefaultsWhenEnvUnset(t *testing.T) {
	// t.Setenv registers cleanup, so these do not leak to other tests.
	for _, k := range []string{"LISTENING_PORT", "EXPECTED_HOST", "OPENCTI_URL", "OPENCTI_NAME", "OPENCTI_API_TOKEN", "OPENCTI_TIMEOUT"} {
		t.Setenv(k, "")
	}

	cfg, err := New()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ListeningPort != defaultListeningPort {
		t.Errorf("ListeningPort = %d, want %d", cfg.ListeningPort, defaultListeningPort)
	}
	if cfg.OpenCTI.URL != OpenCTIURL {
		t.Errorf("OpenCTI.URL = %q, want %q", cfg.OpenCTI.URL, OpenCTIURL)
	}
	if cfg.OpenCTI.Timeout != defaultOpenCTITimeout {
		t.Errorf("OpenCTI.Timeout = %s, want %s", cfg.OpenCTI.Timeout, defaultOpenCTITimeout)
	}
}

func TestNewReadsEnv(t *testing.T) {
	t.Setenv("LISTENING_PORT", "9090")
	t.Setenv("EXPECTED_HOST", "enrich.internal:9090")
	t.Setenv("OPENCTI_URL", "http://localhost:8080/graphql")
	t.Setenv("OPENCTI_API_TOKEN", "secret")
	t.Setenv("OPENCTI_TIMEOUT", "30s")

	cfg, err := New()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ListeningPort != 9090 {
		t.Errorf("ListeningPort = %d, want 9090", cfg.ListeningPort)
	}
	if cfg.ExpectedHost != "enrich.internal:9090" {
		t.Errorf("ExpectedHost = %q", cfg.ExpectedHost)
	}
	if cfg.OpenCTI.URL != "http://localhost:8080/graphql" {
		t.Errorf("OpenCTI.URL = %q", cfg.OpenCTI.URL)
	}
	if cfg.OpenCTI.APIToken != "secret" {
		t.Errorf("OpenCTI.APIToken = %q", cfg.OpenCTI.APIToken)
	}
	if cfg.OpenCTI.Timeout != 30*time.Second {
		t.Errorf("OpenCTI.Timeout = %s, want 30s", cfg.OpenCTI.Timeout)
	}
}

func TestGetEnvIntInvalidFallsBack(t *testing.T) {
	t.Setenv("LISTENING_PORT", "not-a-number")
	cfg, err := New()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ListeningPort != defaultListeningPort {
		t.Errorf("ListeningPort = %d, want fallback %d", cfg.ListeningPort, defaultListeningPort)
	}
}

func TestGetEnvDurationInvalidFallsBack(t *testing.T) {
	t.Setenv("OPENCTI_TIMEOUT", "not-a-duration")
	cfg, err := New()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.OpenCTI.Timeout != defaultOpenCTITimeout {
		t.Errorf("OpenCTI.Timeout = %s, want fallback %s", cfg.OpenCTI.Timeout, defaultOpenCTITimeout)
	}
}
