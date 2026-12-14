# Contributing to mcp-audit

Thank you for your interest in contributing to `mcp-audit`!

## Development Setup

`mcp-audit` targets Python 3.11+ with zero third-party runtime dependencies.

```bash
uv sync --dev
uv run pytest
uv run ruff check src tests
```

## Adding a New Audit Rule

1. Register the rule specification in `RULES_REGISTRY` in `src/mcp_audit/rules.py` using the next available ID (`MA0xx` for static rules, `MA1xx` for live probe rules).
2. Implement the check function and wire it into `run_static_audit` or `evaluate_probe_results`.
3. Add positive and negative unit tests in `tests/test_rules.py` or `tests/test_probe.py`.
4. Document the rule in `README.md`.

## Pull Request Guidelines

- Keep runtime dependencies at zero (`dependencies = []` in `pyproject.toml`).
- Never log or print raw secret values — always pass credentials through `redact_secret()`.
- Ensure `uv run pytest` and `uv run ruff check src tests` pass cleanly.
