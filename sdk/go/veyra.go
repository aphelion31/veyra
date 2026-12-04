package veyra

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	BaseURL    string
	APIKey     string
	HTTPClient *http.Client
}

type AsnInfo struct {
	ASN         string `json:"asn,omitempty"`
	Route       string `json:"route,omitempty"`
	Netname     string `json:"netname,omitempty"`
	Name        string `json:"name,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Domain      string `json:"domain,omitempty"`
	Type        string `json:"type,omitempty"`
	RIR         string `json:"rir,omitempty"`
}

type PrivacyInfo struct {
	IsAbuser      bool `json:"is_abuser"`
	IsAnonymous   bool `json:"is_anonymous"`
	IsBogon       bool `json:"is_bogon"`
	IsHosting     bool `json:"is_hosting"`
	IsICloudRelay bool `json:"is_icloud_relay"`
	IsProxy       bool `json:"is_proxy"`
	IsTor         bool `json:"is_tor"`
	IsVPN         bool `json:"is_vpn"`
}

type CompanyInfo struct {
	Name        string `json:"name,omitempty"`
	Domain      string `json:"domain,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Type        string `json:"type,omitempty"`
}

type AbuseInfo struct {
	Address     string `json:"address,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Email       string `json:"email,omitempty"`
	Name        string `json:"name,omitempty"`
	Network     string `json:"network,omitempty"`
	Phone       string `json:"phone,omitempty"`
}

type LookupResponse struct {
	IP           string       `json:"ip"`
	Country      *string      `json:"country"`
	CountryCode  *string      `json:"country_code"`
	IsEU         bool         `json:"is_eu"`
	City         *string      `json:"city"`
	Continent    *string      `json:"continent"`
	Latitude     *float64     `json:"latitude"`
	Longitude    *float64     `json:"longitude"`
	TimeZone     *string      `json:"time_zone"`
	PostalCode   *string      `json:"postal_code"`
	Subdivision  *string      `json:"subdivision"`
	CurrencyCode *string      `json:"currency_code"`
	CallingCode  *string      `json:"calling_code"`
	IsAnycast    bool         `json:"is_anycast"`
	IsSatellite  bool         `json:"is_satellite"`
	ASN          *AsnInfo     `json:"asn,omitempty"`
	Privacy      PrivacyInfo  `json:"privacy"`
	Company      *CompanyInfo `json:"company,omitempty"`
	Abuse        *AbuseInfo   `json:"abuse,omitempty"`
}

func NewClient(baseURL, apiKey string) *Client {
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		APIKey:     strings.TrimSpace(apiKey),
		HTTPClient: &http.Client{Timeout: 5 * time.Second},
	}
}

func (c *Client) Lookup(ctx context.Context, ip string) (*LookupResponse, error) {
	clean := strings.TrimSpace(ip)
	path := "/api/lookup/"
	if clean != "" {
		path = "/api/lookup/" + url.PathEscape(clean)
	}
	var out LookupResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Bulk(ctx context.Context, ips []string) (map[string]LookupResponse, error) {
	payload, err := json.Marshal(ips)
	if err != nil {
		return nil, err
	}
	var out map[string]LookupResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/lookup", payload, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body []byte, dst any) error {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if c.APIKey != "" {
		req.Header.Set("X-API-Key", c.APIKey)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := c.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("veyra %s returned HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}
