package types

// ObjectLabel is a single label attached to an indicator. OpenCTI returns
// objectLabel as an array of these objects (e.g. [{"value":"malware"}]).
type ObjectLabel struct {
	Value string `json:"value"`
}

// Indicator is a single OpenCTI indicator node returned by the GraphQL query.
type Indicator struct {
	Id             string        `json:"id"`
	StandardId     string        `json:"standard_id"`
	Name           string        `json:"name"`
	Description    string        `json:"description"`
	Pattern        string        `json:"pattern"`
	PatternType    string        `json:"pattern_type"`
	PatternVersion string        `json:"pattern_version"`
	ValidFrom      string        `json:"valid_from"`
	ValidUntil     string        `json:"valid_until"`
	XOpenCTIScore  int           `json:"x_opencti_score"`
	Confidence     int           `json:"confidence"`
	CreatedAt      string        `json:"created_at"`
	UpdatedAt      string        `json:"updated_at"`
	ObjectLabel    []ObjectLabel `json:"objectLabel"`
}

// IndicatorEdge wraps a node in the GraphQL connection response.
type IndicatorEdge struct {
	Node Indicator `json:"node"`
}

// IndicatorConnection is the `indicators` connection in the response.
type IndicatorConnection struct {
	Edges []IndicatorEdge `json:"edges"`
}

// GraphQLError represents an entry in a GraphQL top-level `errors` array.
type GraphQLError struct {
	Message string `json:"message"`
}

// OpenCTIResponse is the wrapped GraphQL response envelope.
type OpenCTIResponse struct {
	Data *struct {
		Indicators IndicatorConnection `json:"indicators"`
	} `json:"data"`
	Errors []GraphQLError `json:"errors"`
}

// OpenCTIRequestBody is the GraphQL request payload. The observable(s) are
// passed via Variables rather than interpolated into Query to avoid injection.
type OpenCTIRequestBody struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables"`
}
