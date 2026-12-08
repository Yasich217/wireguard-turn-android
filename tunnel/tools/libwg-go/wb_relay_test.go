// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestWBSelectRelayChoosesAuthenticatedTURNForConfiguredTransport(t *testing.T) {
	creds := []WbTurnCred{
		{URL: "stun:relay.example:3478", Username: "stun", Password: "irrelevant"},
		{URL: "turns:relay.example:5349?transport=tcp", Username: "tls", Password: "tls-pass"},
		{URL: "turn:relay.example:3478?transport=udp", Username: "no-password"},
		{URL: "turn:relay.example:0?transport=tcp", Username: "bad-port", Password: "bad-pass"},
		{URL: "turn:relay.example:5348?transport=tcp", Username: "tcp", Password: "tcp-pass"},
		{URL: "turn:relay.example", Username: "udp", Password: "udp-pass"},
	}
	resolve := func(_ context.Context, host string) (string, error) {
		if host != "relay.example" {
			t.Fatalf("unexpected DNS name %q", host)
		}
		return "2001:db8::1", nil
	}
	for _, tt := range []struct {
		udp      bool
		username string
		address  string
	}{
		{udp: true, username: "udp", address: "[2001:db8::1]:3478"},
		{udp: false, username: "tcp", address: "[2001:db8::1]:5348"},
	} {
		cred, address, err := wbSelectRelay(context.Background(), creds, tt.udp, resolve)
		if err != nil || address != tt.address || cred.Username != tt.username || cred.Password != tt.username+"-pass" {
			t.Fatalf("UDP %v: got address=%q user=%q err=%v", tt.udp, address, cred.Username, err)
		}
	}
}

func TestWBSelectRelaySkipsUnresolvableEndpointWithoutExposingURL(t *testing.T) {
	first := WbTurnCred{URL: "turn:private.example:3478?transport=tcp", Username: "first", Password: "first-pass"}
	second := WbTurnCred{URL: "turn:192.0.2.1:3478?transport=tcp", Username: "second", Password: "second-pass"}
	resolve := func(context.Context, string) (string, error) {
		return "", errors.New("private.example resolution failed")
	}
	cred, address, err := wbSelectRelay(context.Background(), []WbTurnCred{first, second}, false, resolve)
	if err != nil || address != "192.0.2.1:3478" || cred != second {
		t.Fatalf("did not preserve credentials for fallback endpoint: user=%q address=%q err=%v", cred.Username, address, err)
	}
	_, _, err = wbSelectRelay(context.Background(), []WbTurnCred{first}, false, resolve)
	if err == nil || !strings.Contains(err.Error(), "DNS lookup failed") || strings.Contains(err.Error(), "private.example") {
		t.Fatalf("expected sanitized DNS error, got %v", err)
	}
}
