# Contributing to BreakRadar

Contributions are warmly welcomed! BreakRadar is built with **zero mandatory runtime dependencies** (pure Python 3.11+ stdlib) so anyone can clone, test, and contribute within seconds.

## Development Setup

```bash
git clone https://github.com/toddsky04-alt/BreakRadar.git
cd BreakRadar
uv run --with pytest pytest -v
```

## Great Places to Contribute

1. **New Language Callsite Extractors**: Add AST/symbol extractors in `src/breakradar/scanner/callsites.py` (e.g., Java/Maven, Ruby/Bundler, PHP/Composer, C#/NuGet, Swift).
2. **AI Model & Platform Sunset Registry**: Keep `src/breakradar/builtin_data/sunsets.json` up to date with official deprecation announcements (always include the official `source_url`).
3. **Editorial Profiles**: Add new plain-Markdown + JSON profiles under `profiles/<profile-name>/`.
4. **Delivery Channels**: Add new webhook adapters in `src/breakradar/reporters/webhooks.py`.

## Pull Request Guidelines

- Keep core runtime dependencies at zero (`dependencies = []` in `pyproject.toml`).
- Add unit tests in `tests/` covering new parsers, collectors, or reporters.
- Run `uv run --with pytest pytest -v` and ensure all tests pass before opening a PR.
