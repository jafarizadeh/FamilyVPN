// SPDX-License-Identifier: GPL-3.0-or-later
package bynet

import (
	"encoding/json"
	"errors"
	lib "github.com/sagernet/sing-box/experimental/libbox"
	"net/netip"
	"strings"
)

const MaxProfileBytes = 262144

var invalid = errors.New("unsupported or invalid ByNet mobile profile")

type object = map[string]any

func fields(v any, allowed string) (object, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	allowed = " " + allowed + " "
	for k := range m {
		if k == "" || strings.Contains(k, " ") || !strings.Contains(allowed, " "+k+" ") {
			return nil, false
		}
	}
	return m, true
}
func array(v any, max int) ([]any, bool) {
	a, ok := v.([]any)
	return a, ok && len(a) > 0 && len(a) <= max
}

func validTLS(v any) bool {
	t, ok := fields(v, "enabled server_name insecure min_version certificate")
	if !ok || t["enabled"] != true || (t["insecure"] != nil && t["insecure"] != false) {
		return false
	}
	if anchor, exists := t["certificate"]; exists {
		pem, ok := anchor.(string)
		if !ok || !strings.HasPrefix(pem, "-----BEGIN CERTIFICATE-----") {
			return false
		}
	}
	return true
}
func Validate(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > MaxProfileBytes {
		return "", invalid
	}
	var root object
	if json.Unmarshal([]byte(raw), &root) != nil || root == nil {
		return "", invalid
	}
	if _, ok := fields(root, "log dns inbounds outbounds route"); !ok {
		return "", invalid
	}
	in, ok := array(root["inbounds"], 1)
	if !ok {
		return "", invalid
	}
	tun, ok := fields(in[0], "type tag address auto_route strict_route mtu")
	if !ok || tun["type"] != "tun" || tun["auto_route"] != true {
		return "", invalid
	}
	// Both families must be captured even if IPv6 is rejected by policy.
	prefixes, ok := array(tun["address"], 8)
	if !ok {
		return "", invalid
	}
	v4, v6 := false, false
	for _, p := range prefixes {
		s, ok := p.(string)
		if !ok {
			return "", invalid
		}
		addr, err := netip.ParsePrefix(s)
		if err != nil {
			return "", invalid
		}
		if addr.Addr().Is4() {
			v4 = true
		} else {
			v6 = true
		}
	}
	if !v4 || !v6 {
		return "", invalid
	}
	out, ok := array(root["outbounds"], 1)
	if !ok {
		return "", invalid
	}
	proxy, ok := fields(out[0], "type tag server server_port uuid tls flow packet_encoding domain_resolver")
	if !ok || proxy["type"] != "vless" || !validTLS(proxy["tls"]) {
		return "", invalid
	}
	tag, ok := proxy["tag"].(string)
	if !ok || tag == "" {return "", invalid}
	if val := proxy["domain_resolver"]; val != nil {
		if _, ok := fields(val, "server strategy"); !ok {
			return "", invalid
		}
	}
	dns, ok := fields(root["dns"], "servers final strategy")
	if !ok {
		return "", invalid
	}
	servers, ok := array(dns["servers"], 4)
	if !ok {
		return "", invalid
	}
	for _, srv := range servers {
		item, ok := fields(srv, "type tag server server_port path tls detour")
		if !ok {
			return "", invalid
		}
		if item["type"] == "https" {
			if !validTLS(item["tls"]) {
				return "", invalid
			}
		} else if item["type"] != "udp" || item["detour"] != tag {
			return "", invalid
		}
	}
	route, ok := fields(root["route"], "rules final auto_detect_interface")
	if !ok {
		return "", invalid
	}
	if route["final"] != tag {
		return "", invalid
	}
	rules, ok := array(route["rules"], 32)
	if !ok {
		return "", invalid
	}
	for _, r := range rules {
		rule, ok := fields(r, "port action ip_version ip_is_private ip_cidr server strategy")
		if !ok {
			return "", invalid
		}
		switch rule["action"] {
		case "reject", "hijack-dns", "resolve":
		default:
			return "", invalid
		}
	}
	route["auto_detect_interface"] = true
	root["log"] = object{"disabled": true}
	normalized, err := json.Marshal(root)
	if err != nil || lib.CheckConfig(string(normalized)) != nil {
		return "", invalid
	}
	return string(normalized), nil
}
