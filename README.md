# onepassword-go

[![Go Reference](https://pkg.go.dev/badge/github.com/micaellobo/onepassword-go.svg)](https://pkg.go.dev/github.com/micaellobo/onepassword-go)
[![CI](https://github.com/micaellobo/onepassword-go/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/micaellobo/onepassword-go/actions/workflows/ci.yml)

Unofficial, read-only 1Password secret references for Go.

It reads `op://vault/item/field` from a [1Password Connect](https://www.1password.dev/connect) server and uses only the
standard library. This is not an official 1Password product.

```sh
go get github.com/micaellobo/onepassword-go
```

It needs Go 1.26 or newer. Before `v1.0.0` the public API may still change.

```go
client, err := onepassword.NewConnect("https://connect.example.com", token)
if err != nil {
	return err
}
ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
defer cancel()
password, err := client.Resolve(ctx, "op://example/database/password")
```

The library does not read environment variables, so your program passes the address and the token.
More is on [pkg.go.dev](https://pkg.go.dev/github.com/micaellobo/onepassword-go).

## References

- Each part is a name, in upper or lower case, or an ID.
- Names are taken literally. They may contain spaces, and `%20` is not a space.
- Use the ID when a name contains `/` or `?`, or when two items or fields have the same name.
- A built-in field whose ID is also its label, such as `password`, wins over your own field with that label when you
  write its exact ID.
- Archived items do not count.
- Sections (`op://vault/item/section/field`) and queries (`?attribute=otp`) are not supported.

## Errors

- `errors.Is(err, onepassword.ErrNotFound)`: there is no such item or field, or the field is empty.
- `context.Canceled` and `context.DeadlineExceeded` also work with `errors.Is`.
- No error contains a secret, the token or what the server answered, except the names in its certificate. A valid
  reference is in the text, to help you find the mistake.

## Time limits

`Resolve` sends three requests and keeps nothing for the next call. By default a request may take 10 seconds. It is sent
up to four times when the server cannot be reached or fails, with waits of 1, 2 and 4 seconds. Set a deadline in the
context to limit the whole call.

Two options change the defaults:

```go
client, err := onepassword.NewConnect("https://connect.example.com", token,
	onepassword.WithRequestTimeout(3*time.Second), // for one request
	onepassword.WithAttempts(6))                   // in total, so 1 means no retries
```

With more attempts the wait keeps doubling, up to 30 seconds.

Redirects are not followed, and the proxy settings in the environment are not used, so the token only goes to the
address you gave. With an `http` address it travels unencrypted.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to set up the project, run the
checks and send a change. Please report a vulnerability in private, as [SECURITY.md](SECURITY.md) describes.

## License

[MIT](LICENSE)
