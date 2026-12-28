package resource_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"

	"sluis.id/sdk/resource"
	"sluis.id/sdk/resource/resourcetest"
)

// A server with two endpoints, one that reads and one that changes, and one program behind them.
func Example() {
	// In a real program the issuer is the URL of sluis, and the key is read with resource.ReadKey.
	issuer := resourcetest.New(resourcetest.Options{})
	defer issuer.Close()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		panic(err)
	}

	server, err := resource.New(resource.Config{
		Issuer: issuer.URL(),
		Endpoints: []resource.Endpoint{
			{Resource: "https://mail.example.org/read", ClientID: "mail-read", Name: "Mail, reading",
				Scopes: []string{"mail.read"}, Required: []string{"mail.read"}},
			{Resource: "https://mail.example.org/send", ClientID: "mail-send", Name: "Mail, sending",
				Scopes: []string{"mail.read", "mail.send"}, Required: []string{"mail.send"}},
		},
		LoopbackHTTP: true, // for the test issuer only
	})
	if err != nil {
		panic(err)
	}
	defer server.Close()

	// The program behind takes the tokens of the two servers in front and of nobody else.
	behind, err := resource.New(resource.Config{
		Issuer: issuer.URL(),
		Endpoints: []resource.Endpoint{{Resource: "https://store.example.org/", ClientID: "mail-store", Name: "Mail store",
			Scopes: []string{"mail.read", "mail.send"}, Fronts: []string{"mail-read", "mail-send"}}},
		LoopbackHTTP: true,
	})
	if err != nil {
		panic(err)
	}
	defer behind.Close()
	store, err := behind.Protect("mail-store", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := resource.CallerFrom(r.Context())
		_, _ = fmt.Fprintf(w, "%s, by %s through %s", c.Person, c.Agent, c.Client)
	}))
	if err != nil {
		panic(err)
	}
	storeServer := httptest.NewServer(store)
	defer storeServer.Close()

	mux := http.NewServeMux()
	for path, id := range map[string]string{"/read": "mail-read", "/send": "mail-send"} {
		// Each endpoint is a client of its own, so it has its own exchanger and its own key.
		issuer.Front(id, "key-1", &key.PublicKey)
		exchanger, err := resource.NewExchanger(resource.ExchangerConfig{
			Issuer: issuer.URL(), ClientID: id, Key: key, KeyID: "key-1", LoopbackHTTP: true,
		})
		if err != nil {
			panic(err)
		}
		defer exchanger.Close()
		source, err := exchanger.Source("mail-store")
		if err != nil {
			panic(err)
		}
		transport, err := source.Transport(storeServer.URL, nil)
		if err != nil {
			panic(err)
		}
		client := &http.Client{Transport: transport}

		handler, err := server.Protect(id, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The request to the store carries the context of the caller's request: that is what names the caller.
			req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, storeServer.URL, nil)
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			res, err := client.Do(req)
			var refused *resource.RefusedError
			switch {
			case errors.As(err, &refused):
				http.Error(w, "you are not allowed to do this", http.StatusForbidden)
				return
			case err != nil:
				http.Error(w, "try again later", http.StatusServiceUnavailable)
				return
			}
			defer func() { _ = res.Body.Close() }()
			_, _ = io.Copy(w, res.Body)
		}))
		if err != nil {
			panic(err)
		}
		mux.Handle(path, handler)
		metadataPath, metadata, err := server.Metadata(id)
		if err != nil {
			panic(err)
		}
		mux.Handle(metadataPath, metadata)
	}
	front := httptest.NewServer(mux)
	defer front.Close()

	ask := func(path, token string) {
		req, err := http.NewRequest(http.MethodGet, front.URL+path, nil)
		if err != nil {
			panic(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			panic(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, _ := io.ReadAll(res.Body)
		fmt.Println(path, res.StatusCode, string(body))
	}
	token := issuer.Agent("mail-read", "mail.read")
	ask("/read", token)
	ask("/send", token) // the other endpoint's token
	// Output:
	// /read 200 person-1, by example-agent through mail-read
	// /send 401 Unauthorized
}
