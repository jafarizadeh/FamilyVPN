// SPDX-License-Identifier: GPL-3.0-or-later
package bynet

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var subscriptionPath = regexp.MustCompile("^/s/([A-Za-z0-9_-]{22,128})/profile[.]json$")
var badAddress = errors.New("use a valid HTTPS ByNet subscription URL")
var fetchError = errors.New("account service unavailable")

func permitted(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() && a != netip.MustParseAddr("100.100.100.200")
}
func subscription(input string) (*url.URL, string, error) {
	if len(input) > 2048 {
		return nil, "", badAddress
	}
	u, err := url.ParseRequestURI(input)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Hostname() == "" || u.RawPath != "" || strings.ContainsAny(input, "#%\\") {
		return nil, "", badAddress
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return nil, "", badAddress
	}
	if a, err := netip.ParseAddr(h); err == nil && !permitted(a) {
		return nil, "", badAddress
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return nil, "", badAddress
		}
	}
	match := subscriptionPath.FindStringSubmatch(u.Path)
	if match == nil {
		return nil, "", badAddress
	}
	return u, match[1], nil
}
func fetch(input, resource string, limit int64) ([]byte, error) {
	u, token, err := subscription(input)
	if err != nil {
		return nil, err
	}
	u.Path = "/v1/client/" + resource
	req, err := http.NewRequest("GET", u.String(), nil)
	if err != nil {
		return nil, badAddress
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	// Resolve once per connection and dial the vetted address. TLS verifies the
	// original hostname. Explicit TLS LAN endpoints remain supported.
	transport := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16384, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, p, e := net.SplitHostPort(addr)
		if e != nil {
			return nil, fetchError
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		if e != nil {
			return nil, fetchError
		}
		for _, ip := range ips {
			if !permitted(ip) {
				return nil, badAddress
			}
		}
		d := net.Dialer{Timeout: 5 * time.Second}
		for _, ip := range ips {
			c, e := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), p))
			if e == nil {
				return c, nil
			}
		}
		return nil, fetchError
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return nil, fetchError
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.ContentLength > limit {
		return nil, fetchError
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil || int64(len(data)) > limit {
		return nil, fetchError
	}
	return data, nil
}
func DownloadProfile(subscription string) (string, error) {
	b, e := fetch(subscription, "profile", MaxProfileBytes)
	if e != nil {
		return "", e
	}
	return Validate(string(b))
}

type account struct {
	Status    string     `json:"status"`
	Used      *int64     `json:"used_bytes"`
	Quota     *int64     `json:"quota_bytes"`
	Remaining *int64     `json:"remaining_bytes"`
	Expires   *time.Time `json:"expires_at"`
	Activated *time.Time `json:"activated_at"`
	Validity  *int64     `json:"validity_seconds"`
}

func Account(subscription string) (string, error) {
	b, e := fetch(subscription, "status", 32768)
	if e != nil {
		return "", e
	}
	var s account
	if json.Unmarshal(b, &s) != nil || s.Used == nil || *s.Used < 0 {
		return "", fetchError
	}
	switch s.Status {
	case "active", "disabled", "expired", "exhausted", "revoked":
	default:
		return "", fetchError
	}
	if (s.Quota != nil && *s.Quota < 0) || (s.Remaining != nil && *s.Remaining < 0) {
		return "", fetchError
	}
	data, e := json.Marshal(s)
	return string(data), e
}
