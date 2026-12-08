// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

type workspaceFixtureTransport func(*http.Request) (*http.Response, error)

func (f workspaceFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestWorkspaceJoinUsesInvitationScopedGrant(t *testing.T) {
	const code = "Guest-invite_1"
	var steps []string
	var deviceID string
	client := &http.Client{Transport: workspaceFixtureTransport(func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()
		if req.Method != http.MethodPost || req.URL.Scheme != "https" {
			t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
		}
		var payload string
		switch req.URL.String() {
		case workspaceAPI + "rapi/auth/guest":
			var body struct{ Params struct{ Scopes []string } }
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(body.Params.Scopes, []string{"calls/" + code}) {
				t.Fatalf("grant scope = %v", body.Params.Scopes)
			}
			steps = append(steps, "guest")
			payload = `{"status":{"code":20000},"results":{"token":"guest-fixture","sn":"guest-id","ts":1234}}`
		case workspaceAPI + "wim/aim/startSession":
			if err := req.ParseForm(); err != nil {
				t.Fatal(err)
			}
			deviceID = req.Form.Get("deviceId")
			if req.Form.Get("a") != "guest-fixture" || deviceID == "" || req.Form.Get("ts") != "1234" {
				t.Fatal("guest session did not use the grant from the guest response")
			}
			steps = append(steps, "session")
			payload = `{"response":{"statusCode":200,"data":{"aimsid":"session-fixture"}}}`
		case workspaceAPI + "rapi/okcalls/getAuthToken":
			var body struct{ AimSID string }
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body.AimSID != "session-fixture" {
				t.Fatal("call grant did not use the guest session")
			}
			steps = append(steps, "grant")
			payload = `{"status":{"code":20000},"results":{"token":"call-fixture"}}`
		case workspaceCallsAPI:
			if err := req.ParseForm(); err != nil {
				t.Fatal(err)
			}
			switch method := req.Form.Get("method"); method {
			case "auth.anonymLogin":
				var body struct {
					Token  string `json:"auth_token"`
					Device string `json:"device_id"`
				}
				if err := json.Unmarshal([]byte(req.Form.Get("session_data")), &body); err != nil {
					t.Fatal(err)
				}
				if body.Token != "call-fixture" || body.Device != deviceID {
					t.Fatal("call authentication did not reuse the grant and device ID")
				}
				steps = append(steps, "login")
				payload = `{"session_key":"call-session"}`
			case "vchat.joinConversationByLink":
				if req.Form.Get("joinLink") != code || req.Form.Get("session_key") != "call-session" || req.Form.Get("anonymToken") != "call-fixture" {
					t.Fatal("join did not use the original invitation and call session")
				}
				steps = append(steps, "join")
				payload = `{"turn_server":{"username":"turn-user","credential":"turn-pass","urls":["turn:relay.example:3478?transport=udp","turn:relay.example:443?transport=tcp","turns:relay.example:5349"]}}`
			default:
				t.Fatalf("unexpected call method %q", method)
			}
		default:
			t.Fatalf("unexpected service %s", req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(payload))}, nil
	})}
	turn, err := joinWorkspaceCall(context.Background(), client, code, "Test Guest")
	if err != nil || turn.Username != "turn-user" || turn.Credential != "turn-pass" {
		t.Fatalf("could not read TURN credentials: %v", err)
	}
	if !reflect.DeepEqual(steps, []string{"guest", "session", "grant", "login", "join"}) {
		t.Fatalf("sequence: %v", steps)
	}
	if udp := workspaceRelayAddresses(turn.URLs, true); !reflect.DeepEqual(udp, []string{"relay.example:3478"}) {
		t.Fatalf("UDP addresses: %v", udp)
	}
	if tcp := workspaceRelayAddresses(turn.URLs, false); !reflect.DeepEqual(tcp, []string{"relay.example:443"}) {
		t.Fatalf("TCP addresses: %v", tcp)
	}
}

func TestWorkspaceGuestRejectionStopsBeforeCallAuthentication(t *testing.T) {
	client := &http.Client{Transport: workspaceFixtureTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != workspaceAPI+"rapi/auth/guest" {
			t.Fatalf("request after guest invite failed: %s", req.URL)
		}
		return &http.Response{StatusCode: 403, Body: http.NoBody}, nil
	})}
	_, err := joinWorkspaceCall(context.Background(), client, "test", "Test Guest")
	if !errors.Is(err, errWorkspaceGuestRejected) {
		t.Fatalf("wanted guest refusal, got %v", err)
	}
}

func TestWorkspaceInviteIsRestrictedToGuestLinks(t *testing.T) {
	code, err := workspaceInviteCode("https://calls.myteam.mail.ru/join/test-invite?from=link#section")
	if err != nil || code != "test-invite" {
		t.Fatalf("guest link rejected: %v", err)
	}
	for _, link := range []string{
		"https://vk.com/call/join/test-invite",
		"https://calls.myteam.mail.ru@elsewhere.example/join/test-invite",
		"https://calls.myteam.mail.ru/join/sub/path",
		"http://calls.myteam.mail.ru/join/test-invite",
		"https://calls.myteam.mail.ru/join/",
	} {
		if _, err := workspaceInviteCode(link); !errors.Is(err, errWorkspaceInviteRequired) {
			t.Errorf("accepted %q", link)
		}
	}
}
