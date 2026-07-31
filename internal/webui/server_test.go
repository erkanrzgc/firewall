package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"testing"
	"time"
)

const testBootstrapToken = "0000000000000000000000000000000000000000000000000000000000000000"

func TestBootstrapSessionAndCSRF(t *testing.T) {
	server, err := New(filepath.Join(t.TempDir(), "state.db"), testBootstrapToken)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- server.ListenAndServe(ctx, func(address string) { ready <- address })
	}()
	var address string
	select {
	case address = <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("web server did not become ready")
	}

	plain := &http.Client{Timeout: 5 * time.Second}
	response, err := plain.Get(address + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status is %d", response.StatusCode)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	response, err = client.Get(address + "/bootstrap?token=" + testBootstrapToken)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("bootstrap final status is %d", response.StatusCode)
	}
	if response.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP header")
	}

	response, err = client.Get(address + "/api/session")
	if err != nil {
		t.Fatal(err)
	}
	var session struct {
		CSRFToken string `json:"csrfToken"`
	}
	if err := json.NewDecoder(response.Body).Decode(&session); err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if session.CSRFToken == "" {
		t.Fatal("missing CSRF token")
	}

	policyYAML := []byte(`apiVersion: firewall.erkanrzgc.dev/v1
kind: HostFirewallPolicy
metadata: {name: web-test}
spec:
  mode: audit
  profile: workstation
  defaultInbound: deny
  defaultOutbound: allow
`)
	response, err = client.Post(address+"/api/validate", "application/yaml", bytes.NewReader(policyYAML))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("mutation without CSRF is %d", response.StatusCode)
	}

	request, err := http.NewRequest(http.MethodPost, address+"/api/validate", bytes.NewReader(policyYAML))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/yaml")
	request.Header.Set("X-CSRF-Token", session.CSRFToken)
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("validated mutation is %d", response.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("web server did not shut down")
	}
}
