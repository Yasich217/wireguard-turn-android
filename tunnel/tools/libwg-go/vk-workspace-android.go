// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

func workspaceCredentials(ctx context.Context, invite string, udp bool) getCredsFunc {
	code, inviteErr := workspaceInviteCode(invite)
	transport := &http.Transport{DialContext: getCustomDialContext}
	client := &http.Client{
		Transport: transport,
		Timeout:   12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	context.AfterFunc(ctx, transport.CloseIdleConnections)

	// All credential groups share the same invitation and serialize joins.
	// Each group caches its own credentials so it does not share a relay quota.
	var retryAt time.Time
	var lastError error
	return func(ctx context.Context, _ string, streamID int) (string, string, string, string, error) {
		if inviteErr != nil {
			return "", "", "", "", inviteErr
		}
		cache := getStreamCache(streamID)
		cache.mutex.Lock()
		defer cache.mutex.Unlock()
		if cred := cache.creds; cred.Link == invite && cred.Profile == "vk_workspace" && time.Now().Before(cred.ExpiresAt) {
			return cred.Username, cred.Password, cred.ServerAddr, cred.Profile, nil
		}

		vkRequestMu.Lock()
		defer vkRequestMu.Unlock()
		if err := ctx.Err(); err != nil {
			return "", "", "", "", err
		}
		if time.Now().Before(retryAt) {
			return "", "", "", "", lastError
		}
		reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		turn, err := joinWorkspaceCall(reqCtx, client, code, generateName())
		if err != nil {
			if ctx.Err() == nil {
				retryAt = time.Now().Add(5 * time.Second)
				if isVKRateLimitError(err) || isWorkspaceGuestError(err) {
					retryAt = time.Now().Add(time.Minute)
				}
				lastError = err
			}
			return "", "", "", "", err
		}
		addresses := workspaceRelayAddresses(turn.URLs, udp)
		if len(addresses) == 0 {
			return "", "", "", "", fmt.Errorf("VK WorkSpace returned no TURN relay for the configured transport")
		}
		var addr string
		for _, candidate := range addresses {
			host, port, _ := net.SplitHostPort(candidate)
			if net.ParseIP(host) != nil {
				addr = candidate
				break
			}
			ip, err := hostCache.Resolve(reqCtx, host)
			if err == nil {
				addr = net.JoinHostPort(ip, port)
				break
			}
		}
		if addr == "" {
			return "", "", "", "", errors.New("VK WorkSpace TURN relay DNS lookup failed")
		}
		cache.creds = TurnCredentials{
			Username: turn.Username, Password: turn.Credential, ServerAddr: addr,
			ExpiresAt: time.Now().Add(8 * time.Minute), Link: invite, Profile: "vk_workspace",
		}
		turnLog("[STREAM %d] [VK WorkSpace] Guest TURN credentials received", streamID)
		return turn.Username, turn.Credential, addr, cache.creds.Profile, nil
	}
}

func isWorkspaceGuestError(err error) bool {
	return errors.Is(err, errWorkspaceInviteRequired) ||
		errors.Is(err, errWorkspaceGuestRejected) ||
		errors.Is(err, errWorkspaceCaptcha)
}
