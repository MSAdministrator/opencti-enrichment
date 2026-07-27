package config

import (
	"os"
	"strconv"
	"time"

	_logger "github.com/MSAdministrator/opencti-enrichment/internal/logger"
)

const AppName = "opencti-enrichment"
const Version = "0.0.1"
const OpenCTIURL = "http://opencti01:8080/graphql/"

// Defaults applied when neither an environment variable nor a flag is set.
const (
	defaultListeningPort  = 8080
	defaultOpenCTIName    = "OpenCTI"
	defaultOpenCTITimeout = 10 * time.Second
)

var logger = _logger.NewLogger(_logger.Info)

type RESTConnectionConfig struct {
	URL       string
	Name      string
	APIToken  string
	HeaderKey string
	Timeout   time.Duration
}

type Configuration struct {
	ListeningPort int
	OpenCTI       RESTConnectionConfig
	// ExpectedHost, when non-empty, is enforced against the incoming request
	// Host header. Leave empty to disable the check (e.g. behind a proxy or
	// when serving non-browser API clients).
	ExpectedHost string
	shutdown     chan os.Signal
}

// New returns a Configuration populated from environment variables, falling
// back to built-in defaults. Command-line flags (parsed in main) take
// precedence and use these values as their defaults, giving an effective
// precedence of: flag > environment variable > default.
func New() (Configuration, error) {
	config := Configuration{}

	config.ListeningPort = config.GetEnvInt("LISTENING_PORT", defaultListeningPort)
	config.ExpectedHost = config.GetEnvString("EXPECTED_HOST", "")

	config.OpenCTI = RESTConnectionConfig{
		URL:      config.GetEnvString("OPENCTI_URL", OpenCTIURL),
		Name:     config.GetEnvString("OPENCTI_NAME", defaultOpenCTIName),
		APIToken: config.GetEnvString("OPENCTI_API_TOKEN", ""),
		Timeout:  config.GetEnvDuration("OPENCTI_TIMEOUT", defaultOpenCTITimeout),
	}

	return config, nil
}

func (config *Configuration) GetEnvString(name string, fallback string) string {
	value := os.Getenv(name)
	if len(value) == 0 {
		return fallback
	}
	return value
}

func (config *Configuration) GetEnvInt(name string, fallback int) int {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		logger.Warning("invalid integer for %s (%q), using default %d", name, raw, fallback)
		return fallback
	}
	return int(value)
}

func (config *Configuration) GetEnvDuration(name string, fallback time.Duration) time.Duration {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		logger.Warning("invalid duration for %s (%q), using default %s", name, raw, fallback)
		return fallback
	}
	return value
}
