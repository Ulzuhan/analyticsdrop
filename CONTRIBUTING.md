# Contributing

Go 1.27+. No CGO — SQLite driver is pure Go.

```bash
cp .env.example .env
make run
```

Before PR: `make test`, `gofmt -l .` empty, `go vet ./...`. Commits follow
Conventional Commits. Tests live in `tests/` as black-box.

Extra rule for this repo: anything that needs per-visitor state needs a
different design, not an exception. Visitor IPs, User-Agents and full
referrers are never stored.
