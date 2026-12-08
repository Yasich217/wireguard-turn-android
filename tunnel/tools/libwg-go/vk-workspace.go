// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

const workspaceInviteHost = "calls.myteam.mail.ru"
const workspaceAPI = "https://u.myteam.vmailru.net/api/v150/"
const workspaceCallsAPI = "https://calls.okcdn.ru/fb.do"

var workspaceCodePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
var errWorkspaceInviteRequired = errors.New("VK WorkSpace requires an HTTPS guest invitation from calls.myteam.mail.ru")
var errWorkspaceGuestRejected = errors.New("VK WorkSpace did not allow guest access to this call")
var errWorkspaceCaptcha = errors.New("VK WorkSpace requires CAPTCHA confirmation")

func workspaceInviteCode(link string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, workspaceInviteHost) || u.User != nil {
		return "", errWorkspaceInviteRequired
	}
	code, ok := strings.CutPrefix(u.Path, "/join/")
	if !ok || !workspaceCodePattern.MatchString(code) {
		return "", errWorkspaceInviteRequired
	}
	return code, nil
}

type workspaceTurn struct {
	Username   string
	Credential string
	URLs       []string
}

type workspaceResponse struct {
	ErrorCode int `json:"error_code"`
	Error     struct {
		Code int `json:"error_code"`
	}
	Status  struct{ Code int }
	Results struct {
		Token     string
		SN        string
		TS        int64
		APIServer string
	}
	Response struct {
		StatusCode int
		Data       struct{ AimSID string }
	}
	SessionKey string        `json:"session_key"`
	TURN       workspaceTurn `json:"turn_server"`
}

func workspaceRequest(ctx context.Context, client *http.Client, endpoint, contentType string, body []byte) (workspaceResponse, error) {
	var result workspaceResponse
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return result, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusForbidden, http.StatusUnauthorized:
		return result, errWorkspaceGuestRejected
	case http.StatusTooManyRequests:
		return result, errors.New("VK WorkSpace rate limit reached")
	case http.StatusOK:
	default:
		return result, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	const maxResponse = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return result, err
	}
	if len(data) > maxResponse || json.Unmarshal(data, &result) != nil {
		return result, errors.New("invalid VK WorkSpace response")
	}
	switch {
	case result.ErrorCode == 14 || result.Error.Code == 14:
		return result, errWorkspaceCaptcha
	case result.ErrorCode == 9005 || result.Error.Code == 9005:
		return result, errWorkspaceGuestRejected
	case result.ErrorCode != 0:
		return result, fmt.Errorf("VK WorkSpace error %d", result.ErrorCode)
	case result.Error.Code != 0:
		return result, fmt.Errorf("VK WorkSpace error %d", result.Error.Code)
	}
	return result, nil
}

func joinWorkspaceCall(ctx context.Context, client *http.Client, code, name string) (workspaceTurn, error) {
	deviceID := strings.ReplaceAll(uuid.NewString(), "-", "")
	post := func(step, endpoint, contentType string, data []byte) (workspaceResponse, error) {
		resp, err := workspaceRequest(ctx, client, endpoint, contentType, data)
		if err != nil {
			return resp, fmt.Errorf("VK WorkSpace %s: %w", step, err)
		}
		return resp, nil
	}
	apiJSON := func(path string, payload map[string]any) (workspaceResponse, error) {
		payload["reqId"] = uuid.NewString()
		body, err := json.Marshal(payload)
		if err != nil {
			return workspaceResponse{}, err
		}
		return post(path, workspaceAPI+path, "application/json", body)
	}
	apiForm := func(step, endpoint string, fields url.Values) (workspaceResponse, error) {
		return post(step, endpoint, "application/x-www-form-urlencoded", []byte(fields.Encode()))
	}

	// Each guest grant is limited to the call whose organizer supplied the invitation.
	guest, err := apiJSON("rapi/auth/guest", map[string]any{
		"params": map[string]any{"name": name, "scopes": []string{"calls/" + code}},
	})
	if err != nil {
		return workspaceTurn{}, err
	}
	if guest.Status.Code != 20000 || guest.Results.Token == "" || guest.Results.SN == "" || guest.Results.TS <= 0 {
		return workspaceTurn{}, fmt.Errorf("VK WorkSpace guest invitation rejected (%d): %w", guest.Status.Code, errWorkspaceGuestRejected)
	}

	session, err := apiForm("guest session", workspaceAPI+"wim/aim/startSession", url.Values{
		"a":          {guest.Results.Token},
		"userSn":     {guest.Results.SN},
		"ts":         {strconv.FormatInt(guest.Results.TS, 10)},
		"deviceId":   {deviceID},
		"k":          {"ic1zmlWFTdkiTnkL"},
		"clientName": {"webVKTeams"},
		"view":       {"online"},
		"language":   {"en-US"},
		"events":     {"myInfo,presence,webrtcMsg"},
	})
	if err != nil {
		return workspaceTurn{}, err
	}
	if session.Response.StatusCode != 200 || session.Response.Data.AimSID == "" {
		return workspaceTurn{}, fmt.Errorf("VK WorkSpace guest session rejected (%d)", session.Response.StatusCode)
	}

	grant, err := apiJSON("rapi/okcalls/getAuthToken", map[string]any{"aimsid": session.Response.Data.AimSID})
	if err != nil {
		return workspaceTurn{}, err
	}
	if grant.Status.Code != 20000 || grant.Results.Token == "" {
		return workspaceTurn{}, fmt.Errorf("VK WorkSpace call grant rejected (%d)", grant.Status.Code)
	}
	identity, err := json.Marshal(map[string]any{
		"auth_token": grant.Results.Token, "device_id": deviceID,
		"version": 3, "client_version": 1.1, "client_type": "SDK_JS",
	})
	if err != nil {
		return workspaceTurn{}, err
	}

	call := func(method string, fields url.Values) (workspaceResponse, error) {
		fields.Set("method", method)
		fields.Set("application_key", "CIAPPDKGDIHBABABA")
		fields.Set("format", "JSON")
		return apiForm(method, workspaceCallsAPI, fields)
	}
	login, err := call("auth.anonymLogin", url.Values{"session_data": {string(identity)}})
	if err != nil {
		return workspaceTurn{}, err
	}
	if login.SessionKey == "" {
		return workspaceTurn{}, errors.New("VK WorkSpace did not issue a call session")
	}
	joined, err := call("vchat.joinConversationByLink", url.Values{
		"joinLink":        {code},
		"session_key":     {login.SessionKey},
		"anonymToken":     {grant.Results.Token},
		"isVideo":         {"false"},
		"protocolVersion": {"6"},
		"capabilities":    {"253F"},
	})
	if err != nil {
		return workspaceTurn{}, err
	}
	if joined.TURN.Username == "" || joined.TURN.Credential == "" {
		return workspaceTurn{}, errors.New("VK WorkSpace did not return TURN credentials")
	}
	return joined.TURN, nil
}

func workspaceRelayAddresses(entries []string, udp bool) []string {
	protocol := "tcp"
	if udp {
		protocol = "udp"
	}
	var addresses []string
	for _, raw := range entries {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "turn" {
			continue
		}
		if transport := u.Query().Get("transport"); transport != "" && transport != protocol {
			continue
		}
		host, port, err := net.SplitHostPort(u.Opaque)
		if err == nil && host != "" && port != "" {
			addresses = append(addresses, u.Opaque)
		}
	}
	return addresses
}
