# Test data

Everything here is made up. No package, finding or image in these files exists.

- `find-result.json` is the answer of the fake server to a container test. It has the shape that Snyk CLI v1.1310.0 reads.
- `cli-findings.json` and `cli-clean.json` are what that CLI printed for `snyk container test --json` against the fake
  server, for a made-up image. Only `path` was changed.
- `fake-snyk` is a script that plays the CLI. See `CLI` in `cli.go`.
