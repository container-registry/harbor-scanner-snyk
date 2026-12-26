# harbor-scanner-snyk

Harbor Scanner Adapter for Snyk


## Install

<!-- How to install or run the project. -->

## Usage

<!-- The shortest useful example. -->

## Limits

The report of an image without a Linux distribution, such as one that has only a Go binary, covers the applications that
the Snyk CLI recognizes, and a binary that the CLI cannot read goes unnoticed.

## Development

```bash
task setup    # install the pinned tools and the git hooks
task check    # run the gates CI runs
task --list   # everything else
```

The Helm chart lives in `deploy/chart`; `task helm:ci` runs its whole quality gate.

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Repository automation is documented in
[docs/repo-automation.md](docs/repo-automation.md), and the release process in [docs/RELEASES.md](docs/RELEASES.md).

## Security

Report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
