# Contribute to http-firewall

Bug reports, suggestions, and pull requests are welcome. Before you start a
large change, [open an issue][issues] to discuss it.

## Set up the project

1.  Install the following tools on Linux or macOS:

    *   [Go](https://go.dev/doc/install), at the version in [`go.mod`](go.mod)
        or later.
    *   [golangci-lint][golangci-lint], at the version in
        [`ci.yml`](.github/workflows/ci.yml).
    *   `make`. On Linux, also install a C compiler, which the race detector in
        `make test` needs.

1.  Clone the repository:

    ```sh
    git clone https://github.com/thirathawat/http-firewall.git
    cd http-firewall
    ```

## Code layout

The following table describes the packages:

| Package | Responsibility |
| --- | --- |
| `main` | Reads the options, and starts and stops the other parts |
| `internal/proxy` | Forwards requests and responses, and refuses those that the policy doesn't allow |
| `internal/policy` | Reads the config file, and decides what is an attack |
| `internal/inspect` | Decodes the parts of a request in every way that an application might |

The `proxy` package uses the other two, and `policy` uses `inspect` to decode paths. The
built-in rules are in [`builtin.go`](internal/policy/builtin.go).

## Make a change

1.  Add a test that fails without your change.
1.  Make the change. Use only the standard library and `golang.org/x/text`.
1.  If the behavior or an option changes, update the [README](README.md).
1.  Run the same checks as CI:

    ```sh
    make test
    make lint
    make vuln
    ```

1.  Open a pull request that explains what changes and why.

If you change a built-in rule, add examples to
[`builtin_test.go`](internal/policy/builtin_test.go): attacks that it must find, and
similar ordinary requests that it must not. Start each pattern with fixed text if you can,
because Go searches such patterns much faster.

If you change how `internal/inspect` decodes text, also run its fuzz test for a while:

```sh
go test -fuzz=FuzzForms -fuzztime=1m ./internal/inspect
```

[golangci-lint]: https://golangci-lint.run/docs/welcome/install/
[issues]: https://github.com/thirathawat/http-firewall/issues
