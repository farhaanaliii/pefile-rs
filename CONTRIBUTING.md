# Contributing

Bug reports and fixes are welcome. Anything that differs from the original pefile public behavior is a bug, unless it is listed under known differences in the README.

## Setup

Requires Python 3.9 or newer, Rust (stable), and maturin.

```sh
uv venv
source .venv/bin/activate
uv pip install maturin pytest
maturin develop
python -m pytest tests/ -q
```

## Changes

- Keep the public API compatible with the original pefile: same names, same error types, same messages.
- Add or update a smoke test in `tests/` for behavior you change.
- CI runs on code paths only. Docs-only changes run no tests, that is intentional.
