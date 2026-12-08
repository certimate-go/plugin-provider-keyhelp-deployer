package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
)

type certificateComponents struct {
	PrivateKey    string `json:"private_key"`
	Certificate   string `json:"certificate"`
	CACertificate string `json:"ca_certificate"`
}

type certificateConfig struct {
	Name       string                `json:"name"`
	OwnerID    int                   `json:"id_user,omitempty"`
	Components certificateComponents `json:"components"`
}

func (*deployer) Process(ctx context.Context, input *plugin.Request, logger *slog.Logger) (*plugin.Result, error) {
	if input == nil || input.Deploy == nil {
		return nil, errors.New("certificate and private key are required")
	}
	var access struct {
		ServerURL                string `json:"serverUrl"`
		AuthMethod               string `json:"authMethod"`
		Username                 string `json:"username"`
		Password                 string `json:"password"`
		APIKey                   string `json:"apiKey"`
		AllowInsecureConnections bool   `json:"allowInsecureConnections"`
	}
	if err := json.Unmarshal([]byte(input.AccessConfigJSON), &access); err != nil {
		return nil, errors.New("invalid KeyHelp access configuration")
	}
	switch access.AuthMethod {
	case "", "apiKey":
		if strings.TrimSpace(access.APIKey) == "" {
			return nil, errors.New("KeyHelp API key is required")
		}
	case "password":
		if strings.TrimSpace(access.Username) == "" || access.Password == "" {
			return nil, errors.New("KeyHelp username and password are required")
		}
	default:
		return nil, errors.New("invalid KeyHelp authentication method")
	}
	server, err := url.Parse(strings.TrimSpace(access.ServerURL))
	if err != nil || server.Scheme != "https" || server.Hostname() == "" || server.User != nil || server.RawQuery != "" || server.Fragment != "" {
		return nil, errors.New("KeyHelp server URL must be an HTTPS URL")
	}
	var options struct {
		CertificateName string `json:"certificateName"`
		DomainIDs       string `json:"domainIds"`
		OwnerID         int    `json:"ownerId"`
	}
	if input.ExtendedConfigJSON != "" && json.Unmarshal([]byte(input.ExtendedConfigJSON), &options) != nil || options.OwnerID < 0 {
		return nil, errors.New("invalid KeyHelp deployment options")
	}
	domainIDs, err := parseDomainIDs(options.DomainIDs)
	if err != nil {
		return nil, err
	}

	pair, err := tls.X509KeyPair([]byte(input.Deploy.CertificatePEM), []byte(input.Deploy.PrivateKeyPEM))
	if err != nil {
		return nil, errors.New("a valid certificate and matching private key are required")
	}
	certificateName := strings.TrimSpace(options.CertificateName)
	if certificateName == "" {
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, errors.New("invalid leaf certificate")
		}
		if len(cert.DNSNames) > 0 {
			certificateName = cert.DNSNames[0]
		} else {
			certificateName = cert.Subject.CommonName
		}
	}
	if certificateName == "" || certificateName == "." || certificateName == ".." || strings.Contains(certificateName, "/") {
		return nil, errors.New("a valid KeyHelp certificate name is required")
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	var chain bytes.Buffer
	for _, cert := range pair.Certificate[1:] {
		if err := pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: cert}); err != nil {
			return nil, errors.New("could not encode the certificate chain")
		}
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	if access.AllowInsecureConnections {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	httpClient := &http.Client{
		Transport:     transport,
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	payload := &certificateConfig{
		Name: certificateName, OwnerID: options.OwnerID,
		Components: certificateComponents{PrivateKey: input.Deploy.PrivateKeyPEM, Certificate: string(leaf), CACertificate: chain.String()},
	}

	if access.AuthMethod == "password" {
		if len(domainIDs) == 0 || options.OwnerID != 0 {
			return nil, errors.New("KeyHelp panel deployment requires domain IDs and uses the signed-in certificate owner")
		}
		fingerprint := sha256.Sum256([]byte(payload.Components.Certificate + payload.Components.CACertificate))
		payload.Name = fmt.Sprintf("%s-%x", payload.Name, fingerprint[:8])
		if err := deployToPanel(ctx, httpClient, server, access.Username, access.Password, payload, domainIDs); err != nil {
			return nil, err
		}
	} else {
		client := &keyHelpClient{server: server.JoinPath("api", "v2"), apiKey: access.APIKey, http: httpClient}
		if err := client.deploy(ctx, payload, domainIDs); err != nil {
			return nil, err
		}
	}
	if logger != nil {
		logger.Info("KeyHelp certificate deployed")
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{}}, nil
}

func (client *keyHelpClient) deploy(ctx context.Context, payload *certificateConfig, domainIDs []int) error {
	id, err := client.upsertCertificate(ctx, payload)
	if err != nil {
		return err
	}

	for _, domainID := range domainIDs {
		update := map[string]any{"security": map[string]any{"id_certificate": id, "lets_encrypt": false}}
		if _, _, err := client.request(ctx, http.MethodPut, "domains/"+strconv.Itoa(domainID), update); err != nil {
			return fmt.Errorf("could not assign KeyHelp certificate to domain ID %d: %w", domainID, err)
		}
	}
	return nil
}

func parseDomainIDs(value string) ([]int, error) {
	var ids []int
	seen := make(map[int]bool)
	for token := range strings.FieldsSeq(strings.ReplaceAll(value, ",", " ")) {
		id, err := strconv.Atoi(token)
		if err != nil || id < 1 {
			return nil, errors.New("KeyHelp domain IDs must be positive integers")
		}
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	return ids, nil
}

type keyHelpClient struct {
	http   *http.Client
	server *url.URL
	apiKey string
}

func (c *keyHelpClient) upsertCertificate(ctx context.Context, payload *certificateConfig) (int, error) {
	target := "certificates/name/" + url.PathEscape(payload.Name)
	data, status, err := c.request(ctx, http.MethodPut, target, payload)
	if status == http.StatusNotFound {
		data, status, err = c.request(ctx, http.MethodPost, "certificates", payload)
		if status == http.StatusConflict {
			data, _, err = c.request(ctx, http.MethodPut, target, payload)
		}
	}
	if err != nil {
		return 0, fmt.Errorf("could not save KeyHelp certificate: %w", err)
	}
	var response struct{ ID int }
	if err := json.Unmarshal(data, &response); err != nil || response.ID < 1 {
		return 0, errors.New("KeyHelp did not return a certificate ID")
	}
	return response.ID, nil
}

func (c *keyHelpClient) request(ctx context.Context, method, path string, body any) ([]byte, int, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, 0, errors.New("could not encode KeyHelp request")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.server.JoinPath(path).String(), bytes.NewReader(data))
	if err != nil {
		return nil, 0, errors.New("could not construct KeyHelp request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", c.apiKey)
	res, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, errors.New("KeyHelp request failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, res.StatusCode, fmt.Errorf("KeyHelp API returned HTTP %d", res.StatusCode)
	}
	result, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, res.StatusCode, errors.New("could not read KeyHelp response")
	}
	return result, res.StatusCode, nil
}
