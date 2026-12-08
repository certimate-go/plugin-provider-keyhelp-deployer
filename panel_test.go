package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/certimate-go/certimate/pkg/plugin"
)

func TestPasswordAccountCanRetryWithoutChangingUnrelatedSettings(t *testing.T) {
	var uploads, assignments atomic.Int32
	uploadedName := make(chan string, 1)
	bound := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		action := r.URL.Query().Get("action")
		if r.Method == http.MethodGet && page == "" {
			io.WriteString(w, `<form id="form-login" action="index.php" method="post"><input type="hidden" name="submit" value="1"><input name="username"><input type="password" name="password"></form>`)
			return
		}
		if r.Method == http.MethodPost && page == "" {
			if r.URL.RawQuery != "" || r.ParseForm() != nil || r.Form.Get("password") != "secret-marker" || r.Form.Get("username") != "tenant" {
				t.Error("invalid password login")
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "fixture", Path: "/", Secure: true, HttpOnly: true})
			http.Redirect(w, r, "?page=client_index", http.StatusFound)
			return
		}
		if _, err := r.Cookie("session"); err != nil {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && page == "ssl_certificates" && action == "add":
			io.WriteString(w, `<form action="?page=ssl_certificates&amp;action=add" method="post" enctype="multipart/form-data">
            <input name="submit" type="hidden" value="1"><input name="_csrf_token" type="hidden" value="csrf">
            <input name="certificate_name"><input name="add_type" type="radio" value="upload">
            <textarea name="text_private_key"></textarea><textarea name="text_certificate"></textarea>
            <textarea name="text_ca_certificate"></textarea></form>`)
		case r.Method == http.MethodPost && page == "ssl_certificates" && action == "add":
			uploads.Add(1)
			if r.ParseMultipartForm(1<<20) != nil || r.Form.Get("add_type") != "upload" || r.Form.Get("_csrf_token") != "csrf" || !strings.Contains(r.Form.Get("text_private_key"), "BEGIN PRIVATE KEY") {
				t.Error("invalid certificate upload")
			}
			select {
			case uploadedName <- r.Form.Get("certificate_name"):
			default:
				t.Error("uploaded same cert twice")
			}
			http.Redirect(w, r, "?page=ssl_certificates", http.StatusSeeOther)
		case r.Method == http.MethodGet && page == "domains" && action == "edit":
			certificateOption := ""
			select {
			case name := <-uploadedName:
				selected := ""
				if bound {
					selected = " selected"
				}
				certificateOption = fmt.Sprintf(`<option value="42"%s>%s</option>`, selected, name)
				uploadedName <- name
			default:
			}
			selectedType := "none"
			if bound {
				selectedType = "custom"
			}
			fmt.Fprintf(w, `<form action="?page=domains&amp;action=edit" method="post">
            <input name="submit" type="hidden" value="1"><input name="id" type="hidden" value="7"><input name="_csrf_token" type="hidden" value="csrf">
            <input name="target_type" type="radio" value="url" checked><input name="url" value="https://target.example">
            <input name="certificate_type" type="radio" value="%s" checked>
            <input name="hsts_enabled" type="checkbox" value="1" checked><input name="hsts_max_age" value="123">
            <select name="certificate_id"><option value="0">none</option>%s</select></form>`, selectedType, certificateOption)
		case r.Method == http.MethodPost && page == "domains" && action == "edit":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			want := url.Values{
				"submit": {"1"}, "id": {"7"}, "_csrf_token": {"csrf"}, "target_type": {"url"}, "url": {"https://target.example"},
				"certificate_type": {"custom"}, "certificate_id": {"42"}, "hsts_enabled": {"1"}, "hsts_max_age": {"123"},
			}
			if r.PostForm.Encode() != want.Encode() {
				t.Error("changed unrelated domain settings or lost CSRF")
			}
			if assignments.Add(1) == 1 {
				http.Error(w, "secret-marker", http.StatusServiceUnavailable)
				return
			}
			bound = true
			http.Redirect(w, r, "?page=domains", http.StatusFound)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	der, err := x509.MarshalPKCS8PrivateKey(server.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	req := &plugin.Request{
		AccessConfigJSON:   fmt.Sprintf(`{"serverUrl":%q,"authMethod":"password","username":"tenant","password":"secret-marker","allowInsecureConnections":true}`, server.URL),
		ExtendedConfigJSON: `{"certificateName":"site","domainIds":"7"}`,
		Deploy: &plugin.DeployPayload{
			CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})),
			PrivateKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		},
	}
	d := &deployer{}
	res, err := d.Process(t.Context(), req, nil)
	if res != nil || err == nil || strings.Contains(err.Error(), "secret-marker") || uploads.Load() != 1 || assignments.Load() != 1 {
		t.Fatalf("expected sanitized domain assignment error after one successful upload: %v", err)
	}
	res, err = d.Process(t.Context(), req, nil)
	if err != nil || res == nil || res.Deploy == nil || uploads.Load() != 1 || assignments.Load() != 2 {
		t.Fatalf("retry should bind existing certificate: %v", err)
	}
}
