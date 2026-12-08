// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"
)

const vkCallTokenURL = "https://api.vk.ru/method/messages.getCallToken?v=5.280"

var errVKAccountSignIn = errors.New("VK_ACCOUNT_SIGN_IN_REQUIRED")
var errVKAccountInvalidToken = errors.New("VK rejected the web token")
var errVKAccountCallSessionExpired = errors.New("VK call session expired")
var errVKAccountCallDenied = errors.New("VK denied this account access to the call")
var errVKAccountNoCalls = errors.New("VK account mode needs at least one valid VK call link")
var errVKAccountRelayQuota = errors.New("VK relay allocation quota reached; add an accessible VK call with a different relay")

type vkAccountReply struct {
	Error struct {
		Code int `json:"error_code"`
	}
	Response struct {
		Token      string
		APIBaseURL string `json:"api_base_url"`
	}
	ErrorCode  int           `json:"error_code"`
	SessionKey string        `json:"session_key"`
	TURN       workspaceTurn `json:"turn_server"`
}

func vkAccountCallCode(raw string) string {
	raw = strings.TrimSpace(raw)
	if workspaceCodePattern.MatchString(raw) {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return ""
	}
	var prefix string
	switch strings.ToLower(u.Host) {
	case "vk.ru", "vk.com":
		prefix = "/call/join/"
	case "vk.me":
		prefix = "/join/"
	default:
		return ""
	}
	code, ok := strings.CutPrefix(u.Path, prefix)
	if !ok || !workspaceCodePattern.MatchString(code) {
		return ""
	}
	return code
}

func vkAccountForm(ctx context.Context, client *http.Client, endpoint string, fields url.Values) (vkAccountReply, error) {
	var reply vkAccountReply
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(fields.Encode()))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", "https://vk.ru")
	req.Header.Set("Referer", "https://vk.ru/")
	resp, err := client.Do(req)
	if err != nil {
		return reply, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return reply, errors.New("VK account rate limit reached")
	}
	if resp.StatusCode == http.StatusUnauthorized && endpoint == vkCallTokenURL {
		return reply, errVKAccountInvalidToken
	}
	if resp.StatusCode != http.StatusOK {
		return reply, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return reply, err
	}
	if len(data) > limit || json.Unmarshal(data, &reply) != nil {
		return reply, errors.New("invalid VK call response")
	}
	code := reply.Error.Code
	if code == 0 {
		code = reply.ErrorCode
	}
	switch code {
	case 0:
		return reply, nil
	case 5, 1116:
		if endpoint == vkCallTokenURL {
			return reply, errVKAccountInvalidToken
		}
	case 6, 29:
		return reply, errors.New("VK account rate limit reached")
	case 102, 103:
		return reply, errVKAccountCallSessionExpired
	case 9005, 960:
		return reply, errVKAccountCallDenied
	}
	return reply, fmt.Errorf("VK call API error %d", code)
}

func vkAccountCallEndpoint(raw string) (string, error) {
	if raw == "" {
		return workspaceCallsAPI, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "calls.okcdn.ru") ||
		u.User != nil || (u.Path != "" && u.Path != "/" && u.Path != "/fb.do") || u.RawQuery != "" {
		return "", errors.New("unexpected VK Calls service")
	}
	return workspaceCallsAPI, nil
}

func openVkAccountCallSession(ctx context.Context, client *http.Client, webToken, deviceID string) (string, error) {
	grant, err := vkAccountForm(ctx, client, vkCallTokenURL, url.Values{
		"access_token": {webToken}, "env": {"production"},
	})
	if err != nil {
		return "", fmt.Errorf("VK get call token: %w", err)
	}
	if grant.Response.Token == "" {
		return "", errors.New("VK did not issue a call token")
	}
	endpoint, err := vkAccountCallEndpoint(grant.Response.APIBaseURL)
	if err != nil {
		return "", err
	}
	identity, err := json.Marshal(map[string]any{
		"auth_token": grant.Response.Token, "device_id": deviceID,
		"version": 3, "client_version": 1.1, "client_type": "SDK_JS",
	})
	if err != nil {
		return "", err
	}
	login, err := callWithVkAccount(ctx, client, endpoint, "auth.anonymLogin", url.Values{"session_data": {string(identity)}})
	if err != nil {
		return "", fmt.Errorf("VK call session: %w", err)
	}
	if login.SessionKey == "" {
		return "", errors.New("VK did not issue a call session")
	}
	return login.SessionKey, nil
}

func joinVkAccountCall(ctx context.Context, client *http.Client, call, session string) (workspaceTurn, error) {
	reply, err := callWithVkAccount(ctx, client, workspaceCallsAPI, "vchat.joinConversationByLink", url.Values{
		"joinLink": {call}, "session_key": {session},
		"isVideo": {"false"}, "isAudio": {"false"}, "protocolVersion": {"5"}, "capabilities": {"2F7F"},
	})
	if err != nil {
		return workspaceTurn{}, fmt.Errorf("VK join call: %w", err)
	}
	if reply.TURN.Username == "" || reply.TURN.Credential == "" {
		return workspaceTurn{}, errors.New("VK call did not return TURN credentials")
	}
	return reply.TURN, nil
}

func callWithVkAccount(ctx context.Context, client *http.Client, endpoint, method string, fields url.Values) (vkAccountReply, error) {
	fields.Set("method", method)
	fields.Set("format", "JSON")
	fields.Set("application_key", "CGMMEJLGDIHBABABA")
	return vkAccountForm(ctx, client, endpoint, fields)
}

func createVkAccountDeviceID() string {
	return uuid.NewString()
}
