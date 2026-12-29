# Contributing

Thanks for contributing to `rcam`.

## Local Setup

Requirements:
- Rust (edition 2024 toolchain)
- `ffmpeg` and `ffprobe` on `PATH` (for runtime tests/dev)
- `rsync` on `PATH` (optional, for rsync backup targets)
- Node.js (optional, for `node --check web/app.js`)

## Checks Before Opening a PR

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
node --check web/app.js
```

If you change workflows under `.github/workflows/`, validate them with `actionlint`:

```bash
docker run --rm -v "$PWD:/repo" -w /repo rhysd/actionlint:latest
```

## Guidelines

- Open pull requests from feature branches; do not push directly to `main`.
- Keep all web assets local — no external CDNs, fonts, or runtime scripts.
- Add unit tests for new non-trivial logic, parsers, validators, or RBAC rules.
- Update `docs/API.md`, `docs/CONFIGURATION.md`, or `README.md` when adding user-facing features or endpoints.
- Keep changes minimal and licensed under `MIT OR Apache-2.0`.
