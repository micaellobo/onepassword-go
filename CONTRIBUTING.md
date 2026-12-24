# Contributing

Issues and pull requests are welcome. Please be kind and respectful to everyone here.

Report a vulnerability in private, as [SECURITY.md](SECURITY.md) describes, and never in an issue or a pull request.
Do not put real secrets, tokens or server addresses in issues, tests or logs.

## Before you start

A small fix can go straight to a pull request. Please
[open an issue](https://github.com/micaellobo/onepassword-go/issues/new/choose) first for a larger change or anything
that changes the public API, so that nobody works for nothing.

The library stays small on purpose. A change should keep these rules:

- It only reads from 1Password.
- It uses only the standard library.
- It does not log and does not read environment variables.
- No error contains a secret, the token or what the server answered. The
  [package documentation](https://pkg.go.dev/github.com/micaellobo/onepassword-go) has the details.

## Set up

Fork and clone the repository. [mise](https://mise.jdx.dev) installs the same versions of Go and the linters as CI:

```sh
mise install
mise run lint
mise run test
```

Without mise, `go test -race ./...` runs the tests. They use an imitation server and need no 1Password account.

## Pull requests

- Keep each pull request to one change.
- Add a test for new behavior. For a bug fix, add a test that fails without the fix.
- Update the doc comments, the examples and the README when the behavior changes.
- Write the title as a [conventional commit](https://www.conventionalcommits.org), such as `fix: accept an empty label`.
  Use `!`, as in `feat!:`, for a change that breaks existing programs.

CI must pass, also on the oldest Go version in `go.mod`. On a pull request from a fork it starts after the
maintainer approves the run. The maintainer reviews every pull request and squashes it into one commit.

## Releases

The maintainer makes the releases. Versions follow [semantic versioning](https://semver.org), and the changes are in the
[release notes](https://github.com/micaellobo/onepassword-go/releases). Before `v1.0.0` the public API may still change.
