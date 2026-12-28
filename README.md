# Astrarium

[![Tests](https://github.com/wl-Conglomerate/Astrarium/actions/workflows/ci-tests.yaml/badge.svg?branch=main)](https://github.com/wl-Conglomerate/Astrarium/actions/workflows/ci-tests.yaml)
[![Code Quality](https://github.com/wl-Conglomerate/Astrarium/actions/workflows/ci-code-quality.yaml/badge.svg?branch=main)](https://github.com/wl-Conglomerate/Astrarium/actions/workflows/ci-code-quality.yaml)
[![Integration](https://github.com/wl-Conglomerate/Astrarium/actions/workflows/ci-integration.yaml/badge.svg?branch=main)](https://github.com/wl-Conglomerate/Astrarium/actions/workflows/ci-integration.yaml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/downloads/)
[![Release](https://img.shields.io/github/v/release/wl-Conglomerate/Astrarium)](https://github.com/wl-Conglomerate/Astrarium/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Deploys and manages proxy fleets from one private deployment repo: manifest, HexRift topology, encrypted keys and secrets, and a pinned tool stack.
Commands: `astrarium` or `arium`.

## Prerequisites

- `Python >= 3.13`
- `uv`
- `sops` and `age`
- `git` and `ssh`

## Quick start

```bash
arium repo init <dir>
arium repo doctor
arium fleet status
arium fleet deploy
arium fleet provision
```

## Related projects

- [HexRift](https://github.com/wlix13/HexRift) -- topology modeling and Xray/HAProxy config generation
- [NullForge](https://github.com/wlix13/NullForge) -- server provisioning runes and component molds (via pyinfra)
- [Manticora](https://github.com/wlix13/Manticora) -- GitOps DNS validation and deployment

## Contributing

Development setup, checks, commit rules, and pull request guidelines live in [CONTRIBUTING.md](.github/CONTRIBUTING.md).

## License

MIT -- see [LICENSE](LICENSE).
