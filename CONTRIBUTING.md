# Contributing

Go 1.27 or later. No CGO: the SQLite driver is pure Go.

```bash
ANALYTICSDROP_DEV_MODE=true ANALYTICSDROP_HOST=127.0.0.1 make run
```

Before a pull request:

- `make test`, `gofmt -l .` empty and `go vet ./...`;
- `python3 -m unittest discover -s scripts/tests` when you touch `scripts/`
  or the workflows.

Commits follow Conventional Commits. Go tests live in `tests/` and treat the
service as a black box.

One rule specific to this repository: anything that needs per-visitor state
needs a different design, not an exception. Visitor addresses, User-Agents
and full referrers are never stored, and CI fails if the code reads them.
