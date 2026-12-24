package onepassword

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Whatever contains marker must never be in an error, in a log or in a printed client.
const (
	token    = "marker-token"
	password = "marker p@ss:w/o?r#d%41&=+[]\"'\\é\nmarker"
)

// answers has the names and shapes of https://www.1password.dev/connect/api-reference
var answers = map[string]string{
	"/v1/vaults": `[
		{"id": "vault1", "name": "example", "items": 5},
		{"id": "vault2", "name": "My vault"},
		{"id": "vault3", "name": "My%20vault"},
		{"id": "vault4", "name": "twice"}, {"id": "vault5", "name": "Twice"}]`,
	"/v1/vaults/vault1/items": `[
		{"id": "old", "title": "database", "state": "ARCHIVED", "category": "LOGIN", "vault": {"id": "vault1"}},
		{"id": "deleted", "title": "database", "state": "DELETED"},
		{"id": "item1", "title": "database", "category": "LOGIN", "vault": {"id": "vault1"}},
		{"id": "gone", "title": "retired", "state": "ARCHIVED", "category": "LOGIN", "vault": {"id": "vault1"}},
		{"id": "item2", "title": "twice"}, {"id": "item3", "title": "Twice"},
		{"id": "item4", "title": "login"}]`,
	"/v1/vaults/vault1/items/item1": `{"id": "item1", "title": "database", "fields": [
		{"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain"},
		{"id": "field1", "type": "CONCEALED", "label": "password", "value": ` + quoted(password) + `},
		{"id": "field2", "type": "STRING", "label": "empty"},
		{"id": "field3", "label": "twice", "value": "marker-3"},
		{"id": "field4", "label": "Twice", "value": "marker-4", "section": {"id": "section1"}}]}`,
	// The built-in fields have a word as their ID. The others are own fields.
	"/v1/vaults/vault1/items/item4": `{"fields": [
		{"id": "username", "label": "Username", "value": "marker-username"},
		{"id": "field1", "label": "username", "value": "marker-own-username"},
		{"id": "field2", "label": "Password", "value": "marker-own-password"},
		{"id": "password", "label": "password", "value": "marker-password"},
		{"id": "hostname", "label": "server", "value": "marker-server"},
		{"id": "field3", "label": "hostname", "value": "marker-own-hostname"}]}`,
	"/v1/vaults/vault2/items":       `[{"id": "item1", "title": "api"}]`,
	"/v1/vaults/vault2/items/item1": `{"fields": [{"id": "field1", "label": "api key", "value": "marker-spaces"}]}`,
	"/v1/vaults/vault3/items":       `[{"id": "item1", "title": "api"}]`,
	"/v1/vaults/vault3/items/item1": `{"fields": [{"id": "field1", "label": "é", "value": "marker-percent"}]}`,
}

func quoted(text string) string {
	b, err := json.Marshal(text)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// fakeConnect answers as 1Password Connect does.
type fakeConnect struct {
	*httptest.Server
	mu    sync.Mutex
	asked []string // the paths
}

func (f *fakeConnect) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asked)
}

// broken answers request n itself, when it returns true.
type broken func(w http.ResponseWriter, r *http.Request, n int) bool

func newConnect(t *testing.T, b broken) *fakeConnect {
	t.Helper()
	f := unstartedConnect(t, b)
	f.Start()
	return f
}

func unstartedConnect(t *testing.T, b broken) *fakeConnect {
	t.Helper()
	f := &fakeConnect{}
	f.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.asked = append(f.asked, r.URL.Path)
		n := len(f.asked)
		f.mu.Unlock()
		if b != nil && b(w, r, n) {
			return
		}
		answer, ok := answers[r.URL.Path]
		switch {
		case r.Header.Get("Authorization") != "Bearer "+token:
			w.WriteHeader(http.StatusUnauthorized)
			answer = `{"status": 401, "message": "marker"}`
		case !ok:
			w.WriteHeader(http.StatusNotFound)
			answer = `{"status": 404, "message": "marker"}`
		}
		_, _ = io.WriteString(w, answer)
	}))
	f.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(f.Close)
	return f
}

// newClient waits only a moment before it tries again.
func newClient(t *testing.T, address, token string, options ...Option) *Client {
	t.Helper()
	c, err := NewConnect(address, token, options...)
	if err != nil {
		t.Fatal(err)
	}
	c.wait = time.Millisecond
	return c
}

// checkError wants the exact text, or only its start when want ends with a colon and a space.
func checkError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want %s", want)
	}
	if got := err.Error(); got != want && (!strings.HasSuffix(want, ": ") || !strings.HasPrefix(got, want)) {
		t.Errorf("error: %s\nwant:  %s", got, want)
	}
	checkChain(t, err)
}

// checkChain also looks at every wrapped error, because some programs report them one by one.
func checkChain(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if text := fmt.Sprintf(verb, err); strings.Contains(text, "marker") {
			t.Errorf("%s of %T shows a secret: %s", verb, err, text)
		}
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		checkChain(t, e.Unwrap())
	case interface{ Unwrap() []error }:
		for _, wrapped := range e.Unwrap() {
			checkChain(t, wrapped)
		}
	}
}

func TestResolve(t *testing.T) {
	for reference, want := range map[string]string{
		"op://example/database/password": password,
		"op://EXAMPLE/Database/PassWord": password,
		"op://vault1/item1/field1":       password,
		"op://My vault/api/api key":      "marker-spaces",
		"op://My%20vault/api/é":          "marker-percent",
		"op://example/database/field4":   "marker-4", // its label is there twice
		"op://example/login/username":    "marker-username",
		"op://example/login/password":    "marker-password",
		"op://example/login/field1":      "marker-own-username",
		"op://example/login/field2":      "marker-own-password",
		"op://example/login/server":      "marker-server",
		"op://example/login/field3":      "marker-own-hostname",
	} {
		connect := newConnect(t, nil)
		got, err := newClient(t, connect.URL+"/", token).Resolve(t.Context(), reference)
		if err != nil || got != want {
			t.Errorf("%s: %q %v", reference, got, err)
		}
		if n := len(connect.requests()); n != 3 {
			t.Errorf("%s: %d requests", reference, n)
		}
	}
}

func TestNewConnect(t *testing.T) {
	for address, want := range map[string]string{
		"https://connect.example.com":      "https://connect.example.com",
		"https://connect.example.com/":     "https://connect.example.com",
		"https://connect.example.com/#":    "https://connect.example.com",
		"http://connect.example.com:8080":  "http://connect.example.com:8080",
		"http://[::1]:8080":                "http://[::1]:8080",
		"http://[fe80::1%25eth0]:8080":     "http://[fe80::1%25eth0]:8080",
		"":                                 "",
		"marker":                           "",
		"marker:8080":                      "",
		"//marker":                         "",
		"ftp://marker":                     "",
		"http://":                          "",
		"http://:80":                       "",
		"https://marker:marker@127.0.0.1":  "",
		"https://marker/v1":                "",
		"https://marker?x=marker":          "",
		"https://marker#marker":            "",
		"https://mar ker":                  "",
		" https://marker":                  "",
		"https://marker:marker":            "",
		"https://connect.example.com\nfoo": "",
	} {
		c, err := NewConnect(address, token)
		if want == "" {
			checkError(t, err, "the address of 1Password Connect must look like https://connect.example.com")
		} else if err != nil || c.address != want {
			t.Errorf("%q: %v %v", address, c, err)
		}
	}
	if c, _ := NewConnect("https://connect.example.com", token); c.http.Timeout != 10*time.Second || c.wait != time.Second {
		t.Errorf("time limit %s, first wait %s", c.http.Timeout, c.wait)
	}
	for want, bad := range map[string][]Option{
		"the time for one request must be more than zero": {WithRequestTimeout(0), WithRequestTimeout(-time.Second)},
		"the number of attempts must be at least 1":       {WithAttempts(0), WithAttempts(-1)},
	} {
		for _, option := range bad {
			c, err := NewConnect("https://connect.example.com", token, option)
			checkError(t, err, want)
			if c != nil {
				t.Errorf("a client in spite of: %v", err)
			}
		}
	}
	for _, bad := range []string{"", "marker marker", "marker\n", "marker\x7f", "markeré"} {
		_, err := NewConnect("https://connect.example.com", bad)
		checkError(t, err, "the token for 1Password Connect must be set, without spaces or line breaks")
	}
}

func TestReferences(t *testing.T) {
	const (
		form    = "the reference must look like op://vault/item/field, without empty names or line breaks"
		section = "a reference with a section is not supported, only op://vault/item/field"
		query   = "a reference with a query, such as ?attribute=otp, is not supported"
	)
	connect := newConnect(t, nil)
	c := newClient(t, connect.URL, token)
	for reference, want := range map[string]string{
		"":                                             form,
		"marker":                                       form,
		"marker/marker/marker":                         form,
		"OP://marker/item/field":                       form,
		" op://marker/item/field":                      form,
		"https://marker/item/field":                    form,
		"op://marker":                                  form,
		"op://marker/item":                             form,
		"op://marker/a/b/c/d":                          form,
		"op:///marker/field":                           form,
		"op://marker//field":                           form,
		"op://marker/item/":                            form,
		"op://marker/item/section/":                    form,
		"op://marker/item/field\n":                     form,
		"op://marker/it\x00em/field":                   form,
		"op://marker/item/section/field":               section,
		"op://marker/item/field?attribute=otp":         query,
		"op://marker/item/section/field?attribute=otp": query,
		"op://mar?ker/item/field":                      query,
	} {
		_, err := c.Resolve(t.Context(), reference)
		checkError(t, err, want)
	}
	if asked := connect.requests(); len(asked) != 0 {
		t.Errorf("requests: %s", asked)
	}
}

func status(code int) broken {
	return func(w http.ResponseWriter, _ *http.Request, _ int) bool {
		w.WriteHeader(code)
		_, _ = io.WriteString(w, `{"message": "marker"}`)
		return true
	}
}

func text(answer string) broken {
	return func(w http.ResponseWriter, _ *http.Request, _ int) bool {
		_, _ = io.WriteString(w, answer)
		return true
	}
}

// raw answers without the help of net/http.
func raw(answer string) broken {
	return func(w http.ResponseWriter, _ *http.Request, _ int) bool {
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_, _ = io.WriteString(conn, answer)
			_ = conn.Close()
		}
		return true
	}
}

func TestFailures(t *testing.T) {
	const (
		found       = "op://example/database/password"
		unreachable = "1Password Connect cannot be reached: "
		other       = "the server does not answer like 1Password Connect"
	)
	for name, tc := range map[string]struct {
		reference string // found, when empty
		token     string // the right one, when empty
		broken    broken
		want      string // after the reference
		missing   bool
		requests  int
	}{
		"no item":       {reference: "op://example/other/password", requests: 2, missing: true, want: `item "other": not found in 1Password`},
		"archived item": {reference: "op://example/retired/password", requests: 2, missing: true, want: `item "retired": not found in 1Password`},
		"archived ID":   {reference: "op://example/gone/password", requests: 2, missing: true, want: `item "gone": not found in 1Password`},
		"no field":      {reference: "op://example/database/other", requests: 3, missing: true, want: `field "other": not found in 1Password`},
		"empty field":   {reference: "op://example/database/empty", requests: 3, missing: true, want: "the field is empty: not found in 1Password"},

		"no vault":   {reference: "op://other/database/password", requests: 1, want: "the vault does not exist, or the token may not read it"},
		"two vaults": {reference: "op://twice/database/password", requests: 1, want: `vault "twice": 1Password has 2 with this name`},
		"two items":  {reference: "op://example/twice/password", requests: 2, want: `item "twice": 1Password has 2 with this name`},
		"two fields": {reference: "op://example/database/twice", requests: 3, want: `field "twice": 1Password has 2 with this name`},
		"ID and label of two fields": {reference: "op://example/login/hostname", requests: 3,
			want: `field "hostname": 1Password has 2 with this name`},

		"refused token": {token: "marker-wrong", requests: 1, want: "1Password Connect refuses the token (status 401)"},
		"no access":     {broken: status(403), requests: 1, want: "1Password Connect refuses the token (status 403)"},
		"wrong address": {broken: status(404), requests: 1, want: "1Password Connect answers with status 404"},
		"server fails":  {broken: status(500), requests: 4, want: "1Password Connect answers with status 500"},

		"no HTTP":       {broken: raw("marker\r\n\r\n"), requests: 4, want: unreachable + "no complete HTTP answer"},
		"broken header": {broken: raw("HTTP/1.1 200 OK\r\nmarker\r\n\r\n"), requests: 4, want: unreachable + "no complete HTTP answer"},
		"redirect to a broken address": {broken: raw("HTTP/1.1 302 Found\r\nLocation: http://marker%zz/\r\nContent-Length: 0\r\n\r\n"),
			requests: 4, want: unreachable + "no complete HTTP answer"},
		"another server": {broken: text("<html>marker</html>"), requests: 1, want: other},
		"another shape":  {broken: text(`{"message": "marker"}`), requests: 1, want: other},
		"invalid UTF-8":  {broken: text("[{\"id\": \"marker\", \"name\": \"\xff\"}]"), requests: 1, want: other},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			connect := newConnect(t, tc.broken)
			if tc.reference == "" {
				tc.reference = found
			}
			if tc.token == "" {
				tc.token = token
			}
			value, err := newClient(t, connect.URL, tc.token).Resolve(t.Context(), tc.reference)
			checkError(t, err, tc.reference+": "+tc.want)
			if value != "" || errors.Is(err, ErrNotFound) != tc.missing {
				t.Errorf("%q, errors.Is(err, ErrNotFound) is %t", value, !tc.missing)
			}
			if asked := connect.requests(); len(asked) != tc.requests {
				t.Errorf("%d requests, want %d: %s", len(asked), tc.requests, asked)
			}
		})
	}
}

func TestRedirect(t *testing.T) {
	target := newConnect(t, nil)
	connect := newConnect(t, func(w http.ResponseWriter, r *http.Request, _ int) bool {
		http.Redirect(w, r, target.URL+r.URL.Path+"?marker", http.StatusFound)
		return true
	})
	_, err := newClient(t, connect.URL, token).Resolve(t.Context(), "op://example/database/password")
	checkError(t, err, "op://example/database/password: 1Password Connect answers with status 302")
	if len(connect.requests()) != 1 || len(target.requests()) != 0 {
		t.Errorf("requests: %s, and at the target: %s", connect.requests(), target.requests())
	}
}

func TestNoConnection(t *testing.T) {
	const unreachable = "op://example/database/password: 1Password Connect cannot be reached: "
	closed := newConnect(t, nil)
	closed.Close()
	plain := newConnect(t, nil)
	secure := unstartedConnect(t, nil)
	secure.StartTLS()
	for name, tc := range map[string]struct{ address, want string }{
		"nothing listens":     {closed.URL, unreachable + "dial tcp "},
		"https for http":      {strings.Replace(plain.URL, "http:", "https:", 1), unreachable + http.ErrSchemeMismatch.Error()},
		"unknown certificate": {secure.URL, unreachable + "tls: failed to verify certificate: "},
	} {
		_, err := newClient(t, tc.address, token).Resolve(t.Context(), "op://example/database/password")
		if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		checkChain(t, err)
	}
	if asked := slices.Concat(plain.requests(), secure.requests()); len(asked) != 0 {
		t.Errorf("requests: %s", asked)
	}
}

func TestLargeAnswer(t *testing.T) {
	connect := newConnect(t, func(w http.ResponseWriter, _ *http.Request, _ int) bool {
		// This is an empty list, unless it is cut.
		_, _ = io.WriteString(w, "[")
		_, _ = w.Write(bytes.Repeat([]byte(" "), answerSize))
		_, _ = io.WriteString(w, "]")
		return true
	})
	_, err := newClient(t, connect.URL, token).Resolve(t.Context(), "op://example/database/password")
	checkError(t, err, "op://example/database/password: the server does not answer like 1Password Connect")
}

func TestShortFailure(t *testing.T) {
	connect := newConnect(t, func(w http.ResponseWriter, _ *http.Request, n int) bool {
		switch n {
		case 1:
			w.WriteHeader(http.StatusBadGateway)
		case 2:
			panic(http.ErrAbortHandler) // closes the connection without an answer
		case 3:
			w.Header().Set("Content-Length", "1000") // and then ends early
			_, _ = io.WriteString(w, "[")
		default:
			return false
		}
		return true
	})
	got, err := newClient(t, connect.URL, token).Resolve(t.Context(), "op://example/database/password")
	if err != nil || got != password {
		t.Errorf("%q %v", got, err)
	}
	if asked := connect.requests(); len(asked) != 6 {
		t.Errorf("requests: %s", asked)
	}
}

// silent answers nothing until the client gives up.
func silent(_ http.ResponseWriter, r *http.Request, _ int) bool {
	<-r.Context().Done()
	return true
}

func TestTimeout(t *testing.T) {
	connect := newConnect(t, silent)
	c := newClient(t, connect.URL, token, WithRequestTimeout(50*time.Millisecond))
	// With the default limit, this deadline would end the first request.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err := c.Resolve(ctx, "op://example/database/password")
	checkError(t, err, "op://example/database/password: 1Password Connect cannot be reached: context deadline exceeded")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Error("not context.DeadlineExceeded")
	}
	if asked := connect.requests(); len(asked) != 4 {
		t.Errorf("requests: %s", asked)
	}
}

func TestAttempts(t *testing.T) {
	for _, attempts := range []int{1, 2, 6} {
		connect := newConnect(t, status(500))
		_, err := newClient(t, connect.URL, token, WithAttempts(attempts)).Resolve(t.Context(), "op://example/database/password")
		checkError(t, err, "op://example/database/password: 1Password Connect answers with status 500")
		if asked := connect.requests(); len(asked) != attempts {
			t.Errorf("%d requests, want %d", len(asked), attempts)
		}
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The clock of synctest jumps over each wait, but only without a real connection.
func TestWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := NewConnect("https://connect.example.com", token, WithAttempts(8))
		if err != nil {
			t.Fatal(err)
		}
		var waits []time.Duration
		last := time.Now()
		c.http.Transport = transport(func(*http.Request) (*http.Response, error) {
			waits = append(waits, time.Since(last))
			last = time.Now()
			return &http.Response{StatusCode: http.StatusBadGateway, Body: http.NoBody}, nil
		})
		_, err = c.Resolve(t.Context(), "op://example/database/password")
		checkError(t, err, "op://example/database/password: 1Password Connect answers with status 502")
		want := []time.Duration{0, 1, 2, 4, 8, 16, 30, 30}
		for i := range want {
			want[i] *= time.Second
		}
		if !slices.Equal(waits, want) {
			t.Errorf("waits: %s\nwant:  %s", waits, want)
		}
	})
}

func TestStop(t *testing.T) {
	const unreachable = "1Password Connect cannot be reached: context canceled"
	for name, tc := range map[string]struct {
		early    bool // stop before the first request
		status   int  // 0 is no answer
		want     string
		requests int
	}{
		"before":           {early: true, want: unreachable, requests: 0},
		"during a request": {want: unreachable, requests: 1},
		"while waiting":    {status: 502, want: "1Password Connect answers with status 502: context canceled", requests: 1},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			connect := newConnect(t, func(w http.ResponseWriter, r *http.Request, n int) bool {
				if tc.status == 0 {
					stop()
					return silent(w, r, n)
				}
				w.WriteHeader(tc.status)
				return true
			})
			c := newClient(t, connect.URL, token)
			c.wait = time.Hour
			if tc.early {
				stop()
			}
			if tc.status != 0 {
				time.AfterFunc(100*time.Millisecond, stop) // the answer has arrived by then
			}
			_, err := c.Resolve(ctx, "op://example/database/password")
			checkError(t, err, "op://example/database/password: "+tc.want)
			if !errors.Is(err, context.Canceled) {
				t.Error("not context.Canceled")
			}
			if asked := connect.requests(); len(asked) != tc.requests {
				t.Errorf("requests: %s", asked)
			}
		})
	}
}

func TestPrintedClient(t *testing.T) {
	c := newClient(t, "https://connect.example.com", token)
	holder := struct {
		Client  *Client
		Content Client
	}{c, *c}
	var out bytes.Buffer
	for _, value := range []any{c, *c, holder, &holder} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"} {
			_, _ = fmt.Fprintf(&out, verb+"\n", value)
		}
		slog.New(slog.NewTextHandler(&out, nil)).Info("text", "client", value)
		slog.New(slog.NewJSONHandler(&out, nil)).Info("json", "client", value)
	}
	hidden := fmt.Sprintf("%x", token)
	if text := out.String(); strings.Contains(text, "marker") || strings.Contains(text, hidden) {
		t.Errorf("the token is visible:\n%s", text)
	}
}

// Go never uses a proxy for this computer, so a request to the imitation server would prove nothing.
func TestNoProxy(t *testing.T) {
	c := newClient(t, "http://connect.example.com", token)
	if c.http.Transport.(*http.Transport).Proxy != nil {
		t.Error("the token could go to a proxy from the environment")
	}
}

// Not parallel, because it replaces the output of the standard logger.
func TestNothingIsLogged(t *testing.T) {
	connect := newConnect(t, func(w http.ResponseWriter, _ *http.Request, _ int) bool {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return true
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]")
		time.Sleep(50 * time.Millisecond) // the client has read its answer by then
		_, _ = io.WriteString(conn, "marker")
		_ = conn.Close()
		return true
	})
	var out bytes.Buffer
	before := log.Writer()
	log.SetOutput(&out)
	_, err := newClient(t, connect.URL, token).Resolve(t.Context(), "op://example/database/password")
	time.Sleep(150 * time.Millisecond)
	log.SetOutput(before) // before reading the buffer, because the logger may still write
	checkError(t, err, "op://example/database/password: the vault does not exist, or the token may not read it")
	if out.Len() != 0 {
		t.Errorf("logged: %s", &out)
	}
}

func TestConcurrent(t *testing.T) {
	c := newClient(t, newConnect(t, nil).URL, token)
	var group sync.WaitGroup
	for range 20 {
		group.Go(func() {
			if got, err := c.Resolve(t.Context(), "op://example/database/password"); err != nil || got != password {
				t.Errorf("%q %v", got, err)
			}
		})
	}
	group.Wait()
}
