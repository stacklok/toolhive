// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"strings"
)

// connectResultURLs validates the URL passed to WithConnectReturnURL and returns
// the two redirect targets a connect ends on: raw with result=connected and with
// result=not_connected added to its query.
func connectResultURLs(raw string) (connected, notConnected string, err error) {
	if err := validateConnectReturnURL(raw); err != nil {
		return "", "", err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", errors.New("URL does not parse")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", "", errors.New("URL query does not parse")
	}
	withResult := func(result string) string {
		next := *u
		withQ := maps.Clone(q)
		withQ.Set("result", result)
		next.RawQuery = withQ.Encode()
		return next.String()
	}
	return withResult("connected"), withResult("not_connected"), nil
}

// ValidateConnectReturnURL checks a connect return URL the way NewHandler does,
// so a configuration can refuse a bad one before a handler is built.
func ValidateConnectReturnURL(raw string) error {
	return validateConnectReturnURL(raw)
}

// validateConnectReturnURL checks a URL passed to WithConnectReturnURL: https,
// or http on a loopback host, with a host, no userinfo, no fragment and a query
// that parses.
func validateConnectReturnURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("URL does not parse")
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return errors.New("URL query does not parse")
	}
	if u.Hostname() == "" {
		return errors.New("URL must have a host")
	}
	if u.User != nil {
		return errors.New("URL must not carry userinfo")
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return errors.New("URL must not carry a fragment")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return errors.New("http URL is allowed only on a loopback host")
	default:
		return fmt.Errorf("URL scheme %q is not allowed; use https", u.Scheme)
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
