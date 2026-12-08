package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

type panelClient struct {
	http  *http.Client
	entry *url.URL
}

func deployToPanel(ctx context.Context, client *http.Client, server *url.URL, username, password string, payload *certificateConfig, domainIDs []int) error {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return errors.New("could not initialize KeyHelp session")
	}
	client.Jar = jar
	base := *server
	if base.Path == "" {
		base.Path = "/"
	}
	entry := &base
	if !strings.HasSuffix(entry.Path, "/index.php") {
		entry = entry.JoinPath("index.php")
	}
	panel := panelClient{http: client, entry: entry}

	page, err := panel.read(ctx, entry)
	if err != nil {
		return fmt.Errorf("could not open KeyHelp login form: %w", err)
	}
	form, err := panel.findForm(page, entry, entry, "form-login")
	if err != nil {
		return fmt.Errorf("could not open KeyHelp login form: %w", err)
	}
	form.values.Set("username", username)
	form.values.Set("password", password)
	if err := panel.post(ctx, entry, form.values, false); err != nil {
		return fmt.Errorf("KeyHelp panel login failed: %w", err)
	}

	// Read the tenant's domain forms before uploading to check that each target is editable.
	var existingID string
	for _, domainID := range domainIDs {
		form, err := panel.domainForm(ctx, domainID)
		if err != nil {
			return fmt.Errorf("could not open KeyHelp domain ID %d: %w", domainID, err)
		}
		found, err := form.findCertificate(payload.Name)
		if err != nil {
			return err
		}
		if found == "" {
			continue
		}
		if existingID != "" && existingID != found {
			return errors.New("KeyHelp domain forms returned different IDs for the certificate")
		}
		existingID = found
	}
	if existingID == "" {
		if err := panel.upload(ctx, payload); err != nil {
			return fmt.Errorf("could not upload certificate to KeyHelp panel: %w", err)
		}
	}
	for _, domainID := range domainIDs {
		if err := panel.bind(ctx, domainID, payload.Name); err != nil {
			return fmt.Errorf("could not assign KeyHelp certificate to domain ID %d: %w", domainID, err)
		}
	}
	return nil
}

func (p panelClient) address(page, action string, id int) *url.URL {
	target := *p.entry
	params := url.Values{"page": {page}, "action": {action}}
	if id != 0 {
		params.Set("id", strconv.Itoa(id))
	}
	target.RawQuery = params.Encode()
	return &target
}

func (p panelClient) upload(ctx context.Context, payload *certificateConfig) error {
	address := p.address("ssl_certificates", "add", 0)
	page, err := p.read(ctx, address)
	if err != nil {
		return err
	}
	form, err := p.findForm(page, address, address, "")
	if err != nil {
		return err
	}
	if form.values.Get("_csrf_token") == "" {
		return errors.New("KeyHelp certificate upload form has no CSRF token")
	}
	values := url.Values{
		"submit": {"1"}, "_csrf_token": {form.values.Get("_csrf_token")},
		"certificate_name": {payload.Name}, "add_type": {"upload"},
		"text_private_key":    {payload.Components.PrivateKey},
		"text_certificate":    {payload.Components.Certificate},
		"text_ca_certificate": {payload.Components.CACertificate},
	}
	return p.post(ctx, address, values, true)
}

func (p panelClient) domainForm(ctx context.Context, id int) (*panelForm, error) {
	address := p.address("domains", "edit", id)
	page, err := p.read(ctx, address)
	if err != nil {
		return nil, err
	}
	form, err := p.findForm(page, address, p.address("domains", "edit", 0), "")
	if err != nil {
		return nil, err
	}
	if form.values.Get("id") != strconv.Itoa(id) || form.values.Get("_csrf_token") == "" || form.certificateSelect == nil || form.values.Get("target_type") == "" {
		return nil, errors.New("invalid KeyHelp domain settings form")
	}
	return form, nil
}

func (p panelClient) bind(ctx context.Context, id int, name string) error {
	form, err := p.domainForm(ctx, id)
	if err != nil {
		return err
	}
	certID, err := form.findCertificate(name)
	if err != nil {
		return err
	}
	if certID == "" {
		return errors.New("uploaded certificate is unavailable for this KeyHelp domain")
	}
	if form.values.Get("certificate_type") == "custom" && form.values.Get("certificate_id") == certID {
		return nil
	}

	form.values.Set("certificate_type", "custom")
	form.values.Set("certificate_id", certID)
	form.values.Del("apply_security_to_all")
	form.values.Del("apply_php_to_all")
	if err := p.post(ctx, p.address("domains", "edit", 0), form.values, false); err != nil {
		return err
	}

	verified, err := p.domainForm(ctx, id)
	if err != nil {
		return err
	}
	if verified.values.Get("certificate_type") != "custom" || verified.values.Get("certificate_id") != certID {
		return errors.New("KeyHelp did not apply the certificate to this domain")
	}
	return nil
}

func (p panelClient) read(ctx context.Context, address *url.URL) (*html.Node, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return nil, errors.New("could not construct KeyHelp panel request")
	}
	res, err := p.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("KeyHelp panel request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("KeyHelp panel returned HTTP %d", res.StatusCode)
	}
	const maxPageBytes = 4 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, maxPageBytes+1))
	if err != nil || len(body) > maxPageBytes {
		return nil, errors.New("could not read KeyHelp panel response")
	}
	page, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid KeyHelp panel response")
	}
	return page, nil
}

func (p panelClient) post(ctx context.Context, address *url.URL, values url.Values, multipartForm bool) error {
	var payload io.Reader = strings.NewReader(values.Encode())
	contentType := "application/x-www-form-urlencoded"
	if multipartForm {
		var form bytes.Buffer
		writer := multipart.NewWriter(&form)
		for name, items := range values {
			for _, item := range items {
				if err := writer.WriteField(name, item); err != nil {
					return errors.New("could not encode KeyHelp upload form")
				}
			}
		}
		if err := writer.Close(); err != nil {
			return errors.New("could not encode KeyHelp upload form")
		}
		payload = &form
		contentType = writer.FormDataContentType()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address.String(), payload)
	if err != nil {
		return errors.New("could not construct KeyHelp panel request")
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Origin", p.entry.Scheme+"://"+p.entry.Host)
	req.Header.Set("Referer", address.String())
	res, err := p.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("KeyHelp panel request failed")
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusFound || res.StatusCode == http.StatusSeeOther {
		location, err := res.Location()
		if err != nil || location.Scheme != p.entry.Scheme || location.Host != p.entry.Host || location.User != nil {
			return errors.New("KeyHelp panel returned an unexpected redirect")
		}
		return nil
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("KeyHelp panel returned HTTP %d", res.StatusCode)
	}
	return nil
}

type panelForm struct {
	values            url.Values
	certificateSelect *html.Node
}

func (p panelClient) findForm(doc *html.Node, page, want *url.URL, formID string) (*panelForm, error) {
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode || node.Data != "form" || !strings.EqualFold(htmlAttr(node, "method"), "post") {
			continue
		}
		if formID != "" && htmlAttr(node, "id") != formID {
			continue
		}
		action, err := page.Parse(htmlAttr(node, "action"))
		if err != nil || action.Scheme != p.entry.Scheme || action.Host != p.entry.Host || action.User != nil || action.Path != want.Path ||
			action.Query().Encode() != want.Query().Encode() {
			continue
		}
		return parsePanelForm(node), nil
	}
	return nil, errors.New("required KeyHelp panel form is unavailable")
}

func parsePanelForm(form *html.Node) *panelForm {
	parsed := &panelForm{values: make(url.Values)}
	for node := range form.Descendants() {
		name := htmlAttr(node, "name")
		if node.Type != html.ElementNode || name == "" || hasHTMLAttr(node, "disabled") {
			continue
		}
		switch node.Data {
		case "input":
			switch strings.ToLower(htmlAttr(node, "type")) {
			case "file", "reset", "image", "submit", "button":
				continue
			case "radio", "checkbox":
				if !hasHTMLAttr(node, "checked") {
					continue
				}
			}
			parsed.values.Add(name, htmlAttr(node, "value"))
		case "textarea":
			parsed.values.Add(name, htmlText(node))
		case "select":
			if name == "certificate_id" {
				parsed.certificateSelect = node
			}
			var options []string
			first := ""
			haveFirst := false
			for option := range node.Descendants() {
				if option.Type != html.ElementNode || option.Data != "option" || hasHTMLAttr(option, "disabled") {
					continue
				}
				value := htmlAttr(option, "value")
				if !hasHTMLAttr(option, "value") {
					value = htmlText(option)
				}
				if !haveFirst {
					first = value
					haveFirst = true
				}
				if hasHTMLAttr(option, "selected") {
					options = append(options, value)
				}
			}
			if len(options) == 0 && haveFirst && !hasHTMLAttr(node, "multiple") {
				options = append(options, first)
			}
			for _, value := range options {
				parsed.values.Add(name, value)
			}
		}
	}
	return parsed
}

func (f *panelForm) findCertificate(name string) (string, error) {
	var result string
	for option := range f.certificateSelect.Descendants() {
		if option.Type != html.ElementNode || option.Data != "option" || hasHTMLAttr(option, "disabled") || strings.TrimSpace(htmlText(option)) != name {
			continue
		}
		value := htmlAttr(option, "value")
		id, err := strconv.Atoi(value)
		if err != nil || id < 1 || result != "" {
			return "", errors.New("ambiguous certificate option in KeyHelp domain form")
		}
		result = value
	}
	return result, nil
}

func htmlAttr(node *html.Node, name string) string {
	for _, attr := range node.Attr {
		if attr.Key == name {
			return attr.Val
		}
	}
	return ""
}

func hasHTMLAttr(node *html.Node, name string) bool {
	for _, attr := range node.Attr {
		if attr.Key == name {
			return true
		}
	}
	return false
}

func htmlText(node *html.Node) string {
	var text strings.Builder
	for child := range node.Descendants() {
		if child.Type == html.TextNode {
			text.WriteString(child.Data)
		}
	}
	return text.String()
}
