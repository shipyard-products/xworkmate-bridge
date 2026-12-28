# AGENTS

## Deployment Naming Rules

### Caddy config file naming

Use the following filename format for generated Caddy config files:

```text
<server-name>-<release_id>-<hostname>-<domain>.caddy
```

Example:

```text
console-6ebcdd6-jp-xhttp-contabo-console-svc-plus.caddy
```

Notes:

- `server-name` is the service or site identifier, such as `console`
- `release_id` is the normalized release identifier; use the release tag when available, otherwise use a short git commit id
- `hostname` is the target host name
- `domain` should be encoded in a filesystem-friendly form; replace `.` with `-`

## Coding Standards

### Anti-Fallback Rules

1. **No cascading fallback chains.** Prefer explicit single-path resolution. If a value is missing, fail early with a clear error instead of trying progressively degraded alternatives.

2. **No silent error swallowing.** Every error must be logged or returned. Do not use `_ = fn()` to suppress errors unless the function contract explicitly documents that the error is benign (e.g., `Close()` on a nil-safe receiver). For all other cases, log or propagate.

3. **No stale dead code.** Unused functions, types, constants, and entire files must be removed, not commented out or guarded behind unreachable branches.

4. **No redundant indirection.** One-line wrappers that simply delegate to another function must be removed. Call the canonical function directly.

5. **No hardcoded model defaults** that bypass configuration. Model selection must route through the resolver/catalog, not be baked into library code.

6. **No multi-agent orchestration in the bridge.** The bridge handles forwarding only. Any request that includes orchestration parameters (multiAgent, orchestrationMode, mode=multi-agent) must be rejected or treated as unrecognized.

### Dead Code Elimination

- Run `go vet` and ensure zero warnings before committing.
- Run `go build ./...` and verify compilation succeeds after every refactor.
- After removing a source file, verify that no remaining file imports it or references its exported symbols.
- Do not modify `*_test.go` files just to hide a production regression. When a requested behavior or protocol contract changes, update the nearest tests first or in the same change, and keep the assertions tied to the new contract.

## Vendor-Neutral SDK & Telemetry Boundary

1. **Forbidden vendor SDK boundary**: Do not introduce vendor-specific APM, telemetry, or feature-flag SDKs (including transitive linkage, dynamic imports, or wrapper shims) into `xworkmate-bridge`, `go.mod`, or its shipped binaries. All OpenTelemetry imports are confined to `internal/telemetry`.
2. **Neutral contracts & switches**: Use OpenTelemetry SDK with OTLP (`grpc` or `http/protobuf`) and W3C `traceparent`/`tracestate`/`baggage` propagation. Telemetry is runtime default-off when no `OTEL_EXPORTER_OTLP_*ENDPOINT` variable is set or when `OTEL_SDK_DISABLED=true`, and supports compile-out via `go build -tags no_apm` (preserving no-op wrappers in `internal/telemetry/telemetry_noop.go`). `OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE=delta` is supported for OTel Collector pipelines expecting delta temporality.
3. **Supported artifacts**:
   - Standard OTel-enabled binary: `go build .`
   - Minimal compiled-out binary: `go build -tags no_apm .`
4. **Mandatory verification**:
   - Run `go vet ./... && go vet -tags no_apm ./...`
   - Run `go test ./... -count=1 && go test -tags no_apm ./... -count=1`
   - Compare both binaries built from the same clean checkout using `vendor-neutral-sdk-boundary/scripts/check_go_builds.py`
5. **Independent rollback**: Setting `OTEL_SDK_DISABLED=true` or unsetting `OTEL_EXPORTER_OTLP_*ENDPOINT` disables OTLP export without affecting ACP RPC, WebSocket `/acp`, outbound forwarding, or feature-flag/traffic-lane rollbacks.
