# opencti-enrichment

This is a Golang enrichment service to perform observable enrichment against OpenCTI to identify indicators of compromise.

## Requiremnets

To build this services container, you must have [ko](https://ko.build/) installed:

```bash
brew install ko
```

To build the container locally, you can use the following:

```bash
ko build ./cmd/opencti-enrichment --local
```

This will create a local image called `ko.local/opencti-enrichment-{hash}`. To create an image to push to a registry, you would run `ko build ./cmd/opencti-enrichment` which would create an image named `github.com/MSAdministrator/opencti-enrichment`.

## Running

To run this service, you must have `go` installed and be in this directory. Then run the following:

```bash
go run ./cmd/opencti-enrichment/main.go --port 8080 --opencti-api-token "{token}"
```

There are additional parameters, but these ones above are required.
