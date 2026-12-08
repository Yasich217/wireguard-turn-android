// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestVkAccountJoinsOldLinkUsingAuthorizedCallSession(t *testing.T) {
	const code = "saved-call-link"
	const deviceID = "device-fixture"
	requests := 0
	client := &http.Client{Transport: workspaceFixtureTransport(func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()
		requests++
		if err := req.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if req.Header.Get("Cookie") != "" {
			t.Fatal("account cookies reached the call API")
		}
		var payload string
		switch requests {
		case 1:
			if req.URL.String() != vkCallTokenURL || req.Form.Get("access_token") != "user-web-token" {
				t.Fatal("call token request did not use the authorized web token")
			}
			payload = `{"response":{"token":"call-token","api_base_url":"https://calls.okcdn.ru/"}}`
		case 2:
			if req.URL.String() != workspaceCallsAPI || req.Form.Get("method") != "auth.anonymLogin" {
				t.Fatal("missing call session exchange")
			}
			var auth map[string]any
			if err := json.Unmarshal([]byte(req.Form.Get("session_data")), &auth); err != nil {
				t.Fatal(err)
			}
			if auth["auth_token"] != "call-token" || auth["device_id"] != deviceID {
				t.Fatal("call session did not use the authenticated call grant")
			}
			payload = `{"session_key":"account-session"}`
		case 3:
			if req.URL.String() != workspaceCallsAPI || req.Form.Get("method") != "vchat.joinConversationByLink" ||
				req.Form.Get("joinLink") != code || req.Form.Get("session_key") != "account-session" ||
				req.Form.Has("anonymToken") || req.Form.Has("access_token") {
				t.Fatal("incorrect authenticated call join")
			}
			payload = `{"turn_server":{"username":"turn-user","credential":"turn-secret","urls":["turn:relay.example:3478"]}}`
		default:
			t.Fatal("unexpected repeat request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(payload))}, nil
	})}
	ctx := context.Background()
	session, err := openVkAccountCallSession(ctx, client, "user-web-token", deviceID)
	if err != nil {
		t.Fatal(err)
	}
	link := vkAccountCallCode("https://vk.com/call/join/" + code + "?src=test")
	turn, err := joinVkAccountCall(ctx, client, link, session)
	if err != nil || len(turn.URLs) != 1 || turn.Username != "turn-user" || requests != 3 {
		t.Fatalf("TURN credentials not loaded after three requests: %v", err)
	}
}

func TestVkAccountRejectsTokenRedirectAndRedactsProviderResponse(t *testing.T) {
	responses := []string{
		`{"response":{"token":"private-grant","api_base_url":"https://example.net/"}}`,
		`{"error":{"error_code":5,"error_msg":"private-token","request_params":[{"value":"private-token"}]}}`,
	}
	for i, response := range responses {
		requests := 0
		client := &http.Client{Transport: workspaceFixtureTransport(func(req *http.Request) (*http.Response, error) {
			requests++
			if req.URL.String() != vkCallTokenURL || requests != 1 {
				t.Fatal("authorization data would leave the approved endpoint")
			}
			req.Body.Close()
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response))}, nil
		})}
		_, err := openVkAccountCallSession(context.Background(), client, "private-token", "device")
		if err == nil || strings.Contains(err.Error(), "private-") {
			t.Fatalf("response leaked or did not fail: %v", err)
		}
		if i == 1 && !errors.Is(err, errVKAccountInvalidToken) {
			t.Fatalf("expected refreshable token rejection, got %v", err)
		}
	}
}
