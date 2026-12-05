# Contributing Application Profiles

Lantern application profiles are data-only YAML files stored under `profiles/<category>/<id>.yaml`.
Profiles provide **guidance and documentation only** — they never override a user's `.lantern.yaml` policy.

## Requirements
1. Every profile must set `version: 1`, a unique `id`, `name`, `docs_url` (official upstream docs), `images` (official Docker image names), `ports`, `suggested_exposure`, and `last_verified`.
2. Port and protocol claims must come from official upstream documentation.
3. Run `go test ./internal/profiles/...` to validate all profiles.

## Versioning & Deprecation
- `version: 1` is the current schema.
- Deprecated profiles should be kept with a deprecation note rather than silently deleted.
