package onepassword_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/micaellobo/onepassword-go"
)

// newServer imitates 1Password Connect, so that the examples run without one.
func newServer() *httptest.Server {
	answers := map[string]string{
		"/v1/vaults":             `[{"id": "v1", "name": "example"}]`,
		"/v1/vaults/v1/items":    `[{"id": "i1", "title": "database"}]`,
		"/v1/vaults/v1/items/i1": `{"fields": [{"id": "f1", "label": "username", "value": "app"}]}`,
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, answers[r.URL.Path])
	}))
}

func Example() {
	server := newServer() // in a real program, a 1Password Connect server
	defer server.Close()

	client, err := onepassword.NewConnect(server.URL, "the-token")
	if err != nil {
		fmt.Println(err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	username, err := client.Resolve(ctx, "op://example/database/username")
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(username)
	// Output: app
}

func ExampleNewConnect() {
	_, err := onepassword.NewConnect("https://connect.example.com", "the-token",
		onepassword.WithRequestTimeout(3*time.Second),
		onepassword.WithAttempts(6))
	fmt.Println(err)
	// Output: <nil>
}

func ExampleClient_Resolve_notFound() {
	server := newServer() // in a real program, a 1Password Connect server
	defer server.Close()

	client, err := onepassword.NewConnect(server.URL, "the-token")
	if err != nil {
		fmt.Println(err)
		return
	}
	_, err = client.Resolve(context.Background(), "op://example/database/port")
	if errors.Is(err, onepassword.ErrNotFound) {
		fmt.Println("use the default port:", err)
	}
	// Output: use the default port: op://example/database/port: field "port": not found in 1Password
}
