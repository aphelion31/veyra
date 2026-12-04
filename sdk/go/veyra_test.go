package veyra

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "veyra_k_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/lookup/8.8.8.8" {
			_, _ = w.Write([]byte(`{"ip":"8.8.8.8","city":"Mountain View","country_code":"US"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "veyra_k_test")
	res, err := c.Lookup(context.Background(), "8.8.8.8")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.City == nil || *res.City != "Mountain View" {
		t.Fatalf("unexpected city: %+v", res.City)
	}
}
