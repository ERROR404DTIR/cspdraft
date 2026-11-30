# cspdraft

CSP Draft helps developers write a Content-Security-Policy deliberately instead of assembling a long header by hand. It is a static policy builder, not a browser enforcement simulator; test the resulting policy against the actual site before rollout.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB) ![Runtime](https://img.shields.io/badge/runtime-standard%20library-16A34A) ![License](https://img.shields.io/badge/license-MIT-8B5CF6)

<img src="assets/flow.svg" alt="cspdraft animated workflow" width="100%">

## Features

- Build a CSP header from a readable JSON configuration file.
- Validate directive names and source-list value types.
- Warn about unsafe-inline, unsafe-eval, wildcard sources and missing defensive directives.
- Keep the generated policy deterministic and suitable for code review.

## Requirements

- Python 3.10 or newer
- No third-party runtime dependencies

## Quick start

```bash
python3 main.py csp.json
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Project layout

- `main.py` — application and command-line interface
- `tests/test_main.py` — regression tests
- `assets/flow.svg` — animated workflow illustration

## Contributing

Add regression tests for edge cases and keep the command-line output documented.

## License

MIT. See [LICENSE](LICENSE).
