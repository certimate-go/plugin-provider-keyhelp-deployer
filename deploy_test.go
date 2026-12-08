package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/certimate-go/certimate/pkg/plugin"
)

func TestKeyHelpAssignmentCanRetryAfterDomainFailure(t *testing.T) {
	var uploads, updates, assignments int
	var key, leaf string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "test-token" {
			t.Error("API key missing")
		}
		switch r.Method + " " + r.URL.EscapedPath() {
		case "PUT /api/v2/certificates/name/my%20site":
			updates++
			if uploads == 0 {
				http.NotFound(w, r)
				return
			}
			w.Write([]byte(`{"id":42}`))
		case "POST /api/v2/certificates":
			uploads++
			var body struct {
				Name       string
				Components struct {
					Key         string `json:"private_key"`
					Certificate string
					CA          string `json:"ca_certificate"`
				}
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if body.Name != "my site" || body.Components.Key != key || body.Components.Certificate != leaf || body.Components.CA != leaf {
				t.Error("incorrect certificate payload")
			}
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"id":42}`))
		case "PUT /api/v2/domains/7":
			assignments++
			var body struct{ Security map[string]any }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if len(body.Security) != 2 || body.Security["id_certificate"] != float64(42) || body.Security["lets_encrypt"] != false {
				t.Error("domain update did not preserve unrelated settings")
			}
			if assignments == 1 {
				http.Error(w, "private-key-marker", http.StatusServiceUnavailable)
				return
			}
			w.Write([]byte(`{"id":7}`))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	leaf = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	der, err := x509.MarshalPKCS8PrivateKey(server.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	request := &plugin.Request{
		AccessConfigJSON:   fmt.Sprintf(`{"serverUrl":%q,"apiKey":"test-token","allowInsecureConnections":true}`, server.URL),
		ExtendedConfigJSON: `{"certificateName":"my site","domainIds":"7,7"}`,
		Deploy:             &plugin.DeployPayload{CertificatePEM: leaf + leaf, PrivateKeyPEM: key},
	}
	result, err := (&deployer{}).Process(t.Context(), request, nil)
	if result != nil || err == nil || strings.Contains(err.Error(), "private-key-marker") {
		t.Fatalf("expected sanitized failure: %v", err)
	}
	result, err = (&deployer{}).Process(t.Context(), request, nil)
	if err != nil || result == nil || result.Deploy == nil {
		t.Fatalf("retry failed: %v", err)
	}
	if uploads != 1 || updates != 2 || assignments != 2 {
		t.Fatalf("upload, update and assignment counts = %d %d %d", uploads, updates, assignments)
	}
}
