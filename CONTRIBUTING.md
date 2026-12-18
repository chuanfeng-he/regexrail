# Contributing to `regexrail`

Contributions, bug reports, and ReDoS rule enhancements are welcome!

## Development Setup

```bash
git clone https://github.com/chuanfeng-he/regexrail.git
cd regexrail
python -m pip install -e ".[dev]"
```

## Quality Gates

Before opening a pull request, ensure all checks pass locally:

```bash
ruff check src tests
mypy --strict --python-version 3.10 -p regexrail
pytest -v
```

## Engineering Guidelines

1. **Zero runtime dependencies** on Python 3.11+ (`tomli` backport only for Python 3.10).
2. **Zero private stdlib internals**: Do not import `sre_parse` or `re._parser`; extend the deterministic parser in `src/regexrail/regex_ast.py`.
3. **XML-valid SVG output**: Every diagram produced by `render_railroad_svg` must parse cleanly with `xml.etree.ElementTree.fromstring`.
