// Package onepassword reads secrets from 1Password by their reference, such as op://vault/item/field.
//
// It reads from a 1Password Connect server and never creates, changes or deletes anything. It does not log and does
// not read environment variables. No error contains a secret, the token or what the server answered, except the names
// in its certificate.
//
// This is not an official 1Password product.
package onepassword

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	requestTime = 10 * time.Second // unless WithRequestTimeout changes it
	attempts    = 4                // unless WithAttempts changes it
	longestWait = 30 * time.Second
	answerSize  = 64 << 20 // bytes. A longer answer is cut, and then it is no valid JSON
)

// ErrNotFound means that 1Password answered, but has no such item or field, or that the field is empty.
// A missing vault is another error, because Connect does not tell it apart from a vault that the token may not read.
var ErrNotFound = errors.New("not found in 1Password")

// Client reads secrets from 1Password. Create it with [NewConnect]. Several goroutines may use it at once.
type Client struct {
	address  string        // scheme and host
	token    func() string // a function, so that printing a Client never shows it
	http     *http.Client
	attempts int
	wait     time.Duration // before the second attempt. It doubles after each one, up to longestWait
}

// Option changes a default of [NewConnect].
type Option struct{ apply func(*Client) }

// WithRequestTimeout sets how long one request may take, instead of 10 seconds. It must be more than zero.
// It does not limit a whole call of [Client.Resolve]; a deadline in its context does.
func WithRequestTimeout(d time.Duration) Option {
	return Option{func(c *Client) { c.http.Timeout = d }}
}

// WithAttempts sets how often a request is sent in total when the server cannot be reached or fails, instead of four
// times. It must be at least 1, which means no retries.
func WithAttempts(n int) Option {
	return Option{func(c *Client) { c.attempts = n }}
}

// NewConnect returns a client for the 1Password Connect server at an address such as https://connect.example.com.
// It only checks the form of the address and the token, and sends nothing. With an http address the token
// travels unencrypted, so use that only on a private network.
//
// A request may take 10 seconds and is sent up to four times, unless [WithRequestTimeout] or [WithAttempts] is given.
func NewConnect(address, token string, options ...Option) (*Client, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" || u.User != nil ||
		strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the address of 1Password Connect must look like https://connect.example.com")
	}
	if token == "" || strings.ContainsFunc(token, func(c rune) bool { return c <= ' ' || c > '~' }) {
		return nil, errors.New("the token for 1Password Connect must be set, without spaces or line breaks")
	}
	c := &Client{
		address: (&url.URL{Scheme: u.Scheme, Host: u.Host}).String(),
		token:   func() string { return token },
		http: &http.Client{
			Timeout:   requestTime,
			Transport: &http.Transport{}, // the default one reads the address of a proxy from the environment
			// A redirect would send the token to another address.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		attempts: attempts,
		wait:     time.Second,
	}
	for _, option := range options {
		option.apply(c)
	}
	if c.http.Timeout <= 0 { // net/http would take 0 as no limit
		return nil, errors.New("the time for one request must be more than zero")
	}
	if c.attempts < 1 {
		return nil, errors.New("the number of attempts must be at least 1")
	}
	return c, nil
}

// entry is a vault with a name, an item with a title or a field with a label.
type entry struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Title string `json:"title"`
	Label string `json:"label"`
	Value string `json:"value"`
	State string `json:"state"` // only an item that is ARCHIVED or DELETED has one
}

// Resolve returns the value of the field that a reference such as op://vault/item/field names.
//
// Each part is the name, in upper or lower case, or the ID. Names are taken literally: they may contain spaces, and
// %20 is not a space. Use the ID for a name that contains a slash or a question mark. Archived items do not count.
// Two items or fields with the same name are an error; the ID tells them apart. Only a built-in field whose ID is also
// its label, such as password, wins over other fields with that label when the reference has its exact ID. References
// with a section or a query, such as ?attribute=otp, are not supported.
//
// Every call asks the server again, with three requests. By default a request may take 10 seconds, and is sent up to
// four times when the server cannot be reached or fails; [WithRequestTimeout] and [WithAttempts] change that. The wait
// before the next attempt is one second and then doubles, up to 30 seconds.
//
// Set a deadline in ctx to limit the whole call, which can otherwise take more than two minutes with the defaults.
// The error then matches [context.DeadlineExceeded]. It also matches when the last attempt of a request takes too long.
func (c *Client) Resolve(ctx context.Context, reference string) (string, error) {
	names, err := splitReference(reference)
	if err != nil {
		return "", err
	}
	value, err := c.read(ctx, names[0], names[1], names[2])
	if err != nil {
		return "", fmt.Errorf("%s: %w", reference, err)
	}
	return value, nil
}

// splitReference never repeats the reference in an error, because it may be a secret in the wrong place.
func splitReference(reference string) ([]string, error) {
	rest, ok := strings.CutPrefix(reference, "op://")
	names := strings.Split(rest, "/")
	switch {
	case !ok || len(names) < 3 || len(names) > 4 || slices.Contains(names, "") || strings.ContainsFunc(rest, unicode.IsControl):
		return nil, errors.New("the reference must look like op://vault/item/field, without empty names or line breaks")
	case strings.Contains(rest, "?"):
		return nil, errors.New("a reference with a query, such as ?attribute=otp, is not supported")
	case len(names) == 4:
		return nil, errors.New("a reference with a section is not supported, only op://vault/item/field")
	}
	return names, nil
}

// read sends the requests described at https://www.1password.dev/connect/api-reference
func (c *Client) read(ctx context.Context, vault, item, field string) (string, error) {
	var vaults, items []entry
	if err := c.ask(ctx, "/v1/vaults", &vaults); err != nil {
		return "", err
	}
	foundVault, err := find(vaults, vault)
	if errors.Is(err, ErrNotFound) {
		// A wrong name or token is always a mistake, so this is not ErrNotFound.
		return "", errors.New("the vault does not exist, or the token may not read it")
	} else if err != nil {
		return "", fmt.Errorf("vault %q: %w", vault, err)
	}
	path := "/v1/vaults/" + url.PathEscape(foundVault.ID) + "/items"
	if err := c.ask(ctx, path, &items); err != nil {
		return "", err
	}
	foundItem, err := find(items, item)
	if err != nil {
		return "", fmt.Errorf("item %q: %w", item, err)
	}
	var content struct {
		Fields []entry `json:"fields"`
	}
	if err := c.ask(ctx, path+"/"+url.PathEscape(foundItem.ID), &content); err != nil {
		return "", err
	}
	foundField, err := find(content.Fields, field)
	if err != nil {
		return "", fmt.Errorf("field %q: %w", field, err)
	}
	if foundField.Value == "" {
		return "", fmt.Errorf("the field is empty: %w", ErrNotFound)
	}
	return foundField.Value, nil
}

// find accepts an ID or a name in any case. An archived item does not count.
func find(entries []entry, name string) (entry, error) {
	var found []entry
	for _, e := range entries {
		if e.State == "" && (e.ID == name || strings.EqualFold(cmp.Or(e.Name, e.Title, e.Label), name)) {
			found = append(found, e)
		}
	}
	switch len(found) {
	case 0:
		return entry{}, ErrNotFound
	case 1:
		return found[0], nil
	}
	// The built-in fields have IDs such as "password", so for them the ID cannot tell two apart.
	for _, e := range found {
		if e.ID == name && strings.EqualFold(e.Label, name) {
			return e, nil
		}
	}
	return entry{}, fmt.Errorf("1Password has %d with this name", len(found))
}

// ask tries again when the server cannot be reached or fails, for example because it is just starting.
func (c *Client) ask(ctx context.Context, path string, answer any) error {
	for attempt, wait := 1, c.wait; ; attempt, wait = attempt+1, min(wait*2, longestWait) {
		body, status, err := c.get(ctx, path)
		switch {
		case err != nil:
			err = fmt.Errorf("1Password Connect cannot be reached: %w", reason(err))
		case status == http.StatusOK:
			// The JSON error would quote the answer. And encoding/json would silently replace raw invalid UTF-8.
			if !utf8.Valid(body) || json.Unmarshal(body, answer) != nil {
				return errors.New("the server does not answer like 1Password Connect")
			}
			return nil
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			return fmt.Errorf("1Password Connect refuses the token (status %d)", status)
		default:
			err = fmt.Errorf("1Password Connect answers with status %d", status)
		}
		if attempt < c.attempts && (status == 0 || status >= 500) {
			select {
			case <-ctx.Done():
			case <-time.After(wait):
				continue
			}
		}
		if stopped := ctx.Err(); stopped != nil && !errors.Is(err, stopped) {
			err = fmt.Errorf("%w: %w", err, stopped)
		}
		return err
	}
}

// reason keeps errors that cannot contain what the server sent. net/http can quote it in all others.
func reason(err error) error {
	if e, ok := errors.AsType[*net.OpError](err); ok {
		return e
	}
	if e, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return e
	}
	for _, known := range []error{context.Canceled, context.DeadlineExceeded, http.ErrSchemeMismatch} {
		if errors.Is(err, known) {
			return known
		}
	}
	return errors.New("no complete HTTP answer")
}

// get returns the status 0 when there was no complete answer.
func (c *Client) get(ctx context.Context, path string) (body []byte, status int, err error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, c.address+path, nil)
	if err != nil {
		return nil, 0, err
	}
	r.Header.Set("Authorization", "Bearer "+c.token())
	r.Close = true // on a connection that stays open, net/http logs whatever a broken server sends after its answer
	res, err := c.http.Do(r)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = res.Body.Close() }()
	if body, err = io.ReadAll(io.LimitReader(res.Body, answerSize)); err != nil {
		return nil, 0, err
	}
	return body, res.StatusCode, nil
}
