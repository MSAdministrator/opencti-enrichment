package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/idna"

	"github.com/MSAdministrator/opencti-enrichment/internal/config"
	_logger "github.com/MSAdministrator/opencti-enrichment/internal/logger"
	"github.com/MSAdministrator/opencti-enrichment/internal/types"
)

var (
	AuthHeaderKey string = "Authorization"
	logger               = _logger.NewLogger(_logger.Info)
)

// ErrInvalidObservable is returned when the supplied observable fails
// validation. It is a client error (HTTP 400), distinct from upstream/backend
// failures (HTTP 502).
var ErrInvalidObservable = errors.New("you must provide a valid observable to lookup")

// query looks up indicators whose STIX pattern contains the observable. The
// pattern values are supplied via the $patterns GraphQL variable so that
// untrusted input can never alter the query structure (no string interpolation
// into the query body).
//
// We match with `contains` on the quote-anchored value (e.g. "'8.8.8.8'")
// rather than `eq` on a full pattern: STIX patterns embed the value as
// [<type>:value = '<observable>'], so an exact match would require the caller
// to know the whole pattern string (and be whitespace-sensitive), while a bare
// `contains "8.8.8.8"` would over-match superstrings like 18.8.8.8. Anchoring
// on the surrounding single quotes gives an exact value match across IPs,
// domains, and hashes.
const query = `
query SearchMultipleIndicators($patterns: [Any!]!) {
	indicators(
		filters: {
		mode: and
		filters: [
			{
			key: "pattern",
			values: $patterns
			operator: contains
			},
			{
			key: "x_opencti_score",
			values: ["50"],
			operator: gte
			}
		]
		filterGroups: []
		}
		first: 10
	) {
		edges {
		node {
			id
			standard_id
			name
			description
			pattern
			pattern_type
			pattern_version
			valid_from
			valid_until
			x_opencti_score
			confidence
			created_at
			updated_at
			objectLabel {
			value
			}
		}
		}
	}
}
`

type Client struct {
	URL    string
	OrgID  string
	client *http.Client
	apiKey string
	config config.Configuration
}

func New(config config.Configuration) Client {
	c := Client{
		URL:    config.OpenCTI.URL,
		apiKey: config.OpenCTI.APIToken,
		client: &http.Client{
			Timeout: config.OpenCTI.Timeout,
		},
		config: config,
	}
	return c
}

func (c *Client) Route(ginContext *gin.Context) {
	ctx, cancel := context.WithTimeout(context.Background(), c.client.Timeout)
	defer cancel()
	observable := ginContext.Param("observable")

	indicators, err := c.LookupObservable(ctx, observable)
	if err != nil {
		// Invalid input is a client error (400); anything else is an upstream
		// failure talking to OpenCTI (502).
		if errors.Is(err, ErrInvalidObservable) {
			ginContext.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		logger.Error("lookup failed for observable: %v", err)
		ginContext.JSON(http.StatusBadGateway, gin.H{
			"error": err.Error(),
		})
		return
	}
	ginContext.JSON(http.StatusOK, gin.H{"indicators": indicators})
}

func (c *Client) LookupObservable(ctx context.Context, observable string) ([]types.Indicator, error) {
	if !c.isValidObservable(observable) {
		return nil, ErrInvalidObservable
	}

	// Anchor the observable in single quotes so it matches the value inside a
	// STIX pattern ([<type>:value = '<observable>']) without over-matching
	// superstrings. Sent as a GraphQL variable, never interpolated into the query.
	request := types.OpenCTIRequestBody{
		Query: query,
		Variables: map[string]any{
			"patterns": []string{"'" + observable + "'"},
		},
	}

	jsonData, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}

	return c.request(ctx, bytes.NewBuffer(jsonData))
}

// isValidObservable uses an allow-list: an observable is accepted only when it
// matches a known IOC shape (IP address, http(s) URL, domain, or hash). All
// other input is rejected by default.
func (c *Client) isValidObservable(observable string) bool {
	if net.ParseIP(observable) != nil {
		return true
	}
	if isURL(observable) {
		return true
	}
	if isDomain(observable) {
		return true
	}
	// Recognize hash-shaped IOCs (MD5/SHA1/SHA256/SHA512). MD5 and SHA1 are
	// cryptographically weak, but remain common threat-intel indicators, so we
	// accept them for lookup while enforcing exact length and hex character set.
	if isHash(observable) {
		return true
	}
	return false
}

// isURL reports whether s is an absolute http(s) URL with a host. Restricting
// the scheme and requiring a host guards against SSRF-style inputs and other
// schemes (mailto:, javascript:, file:).
func isURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	return u.Host != ""
}

// isDomain reports whether s is a syntactically valid domain name. The value is
// IDNA-normalized first, then the ASCII form is validated: total length <= 253,
// at least two labels, each label 1-63 chars of [a-zA-Z0-9-] not starting or
// ending with a hyphen, and an alphabetic TLD of at least two characters.
func isDomain(s string) bool {
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil || ascii == "" {
		return false
	}
	if len(ascii) > 253 {
		return false
	}
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !isDomainLabel(label) {
			return false
		}
	}
	return isTLD(labels[len(labels)-1])
}

// isDomainLabel validates a single DNS label: 1-63 chars of [a-zA-Z0-9-] that
// does not start or end with a hyphen.
func isDomainLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-') {
			return false
		}
	}
	return true
}

// isTLD reports whether label is a valid top-level domain: at least two
// characters, all alphabetic (rejects numeric TLDs).
func isTLD(label string) bool {
	if len(label) < 2 {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

// isHash reports whether s is a hexadecimal string whose length matches a
// known hash digest: MD5 (32), SHA1 (40), SHA256 (64), or SHA512 (128).
func isHash(s string) bool {
	switch len(s) {
	case 32, 40, 64, 128:
	default:
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func (c *Client) request(ctx context.Context, data *bytes.Buffer) ([]types.Indicator, error) {
	// TODO: Add ratelimiter check here

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, data)
	if err != nil {
		return nil, fmt.Errorf("failed to create request against %s %w", c.config.OpenCTI.Name, err)
	}
	setOpenCTIHeaders(request, c.apiKey)

	response, err := c.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("request to %s failed %w", c.config.OpenCTI.Name, err)
	}
	defer response.Body.Close()

	rawBody, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s body %w", c.config.OpenCTI.Name, err)
	}

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("%s returned unexpected status %d", c.config.OpenCTI.Name, response.StatusCode)
	}

	var resp types.OpenCTIResponse
	if err = json.Unmarshal(rawBody, &resp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal %s body %w", c.config.OpenCTI.Name, err)
	}

	if len(resp.Errors) > 0 {
		return nil, fmt.Errorf("%s returned GraphQL errors: %s", c.config.OpenCTI.Name, resp.Errors[0].Message)
	}

	if resp.Data == nil {
		return []types.Indicator{}, nil
	}

	indicators := make([]types.Indicator, 0, len(resp.Data.Indicators.Edges))
	for _, edge := range resp.Data.Indicators.Edges {
		indicators = append(indicators, edge.Node)
	}
	return indicators, nil
}

func setOpenCTIHeaders(r *http.Request, apiKey string) {
	r.Header.Add(AuthHeaderKey, fmt.Sprintf("Bearer %s", apiKey))
	r.Header.Set("Content-Type", "application/json")
}
