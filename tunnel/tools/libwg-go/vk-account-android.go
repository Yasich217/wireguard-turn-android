// SPDX-License-Identifier: Apache-2.0

package main

/*
#include <stdlib.h>
extern char *wgRefreshVkWebToken(void);
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
	"unsafe"
)

func loadVkWebToken() (string, error) {
	response := C.wgRefreshVkWebToken()
	if response == nil {
		return "", errors.New("VK account renewal could not reach Android")
	}
	defer C.free(unsafe.Pointer(response))
	var envelope currentNetworkHTTPResponse
	if json.Unmarshal([]byte(C.GoString(response)), &envelope) != nil {
		return "", errors.New("invalid VK account renewal response")
	}
	switch envelope.Status {
	case 401, 403:
		return "", errVKAccountSignIn
	case 429:
		return "", errors.New("VK account rate limit reached")
	case 200:
	default:
		return "", fmt.Errorf("VK account renewal unavailable (HTTP %d)", envelope.Status)
	}
	var reply struct {
		Type      string
		ErrorInfo string `json:"error_info"`
		Data      struct {
			AccessToken string `json:"access_token"`
		}
	}
	if json.Unmarshal([]byte(envelope.Body), &reply) != nil {
		return "", errors.New("invalid VK account renewal body")
	}
	if reply.Type != "okay" || reply.Data.AccessToken == "" {
		if isVKRateLimitError(errors.New(reply.ErrorInfo)) {
			return "", errors.New("VK account rate limit reached")
		}
		return "", errVKAccountSignIn
	}
	return reply.Data.AccessToken, nil
}

func vkAccountCredentials(ctx context.Context, links []string, groupSize, n int, udp bool, overrideHost string, overridePort int) getCredsFunc {
	transport := &http.Transport{DialContext: getCustomDialContext}
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	context.AfterFunc(ctx, transport.CloseIdleConnections)
	calls := make([]string, 0, len(links))
	seen := make(map[string]bool)
	for _, link := range links {
		code := vkAccountCallCode(link)
		if code != "" && !seen[code] {
			calls = append(calls, code)
			seen[code] = true
		}
	}

	var mu sync.Mutex
	var session string
	var refreshAt time.Time
	var lastAttemptErr error
	device := createVkAccountDeviceID()
	type callCredentials struct {
		turn      workspaceTurn
		addresses []string
		expires   time.Time
	}
	callCache := make(map[string]callCredentials)
	byRelay := make(map[string]int)
	assignments := make(map[int]string)

	acquireSession := func(ctx context.Context) error {
		token, err := loadVkWebToken()
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		session, err = openVkAccountCallSession(ctx, client, token, device)
		if errors.Is(err, errVKAccountInvalidToken) {
			return errVKAccountSignIn
		}
		return err
	}

	return func(ctx context.Context, _ string, streamID int) (string, string, string, string, error) {
		if len(calls) == 0 {
			return "", "", "", "", errVKAccountNoCalls
		}
		slot := streamID / groupSize
		need := min(groupSize, n-slot*groupSize)
		cache := getStreamCache(streamID)
		cache.mutex.Lock()
		defer cache.mutex.Unlock()
		if cred := cache.creds; cred.Profile == "vk_account" && time.Now().Before(cred.ExpiresAt) {
			return cred.Username, cred.Password, cred.ServerAddr, cred.Profile, nil
		}

		mu.Lock()
		defer mu.Unlock()
		if err := ctx.Err(); err != nil {
			return "", "", "", "", err
		}
		if time.Now().Before(refreshAt) {
			return "", "", "", "", lastAttemptErr
		}
		reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		fail := func(err error) (string, string, string, string, error) {
			if ctx.Err() == nil && (errors.Is(err, errVKAccountSignIn) || isVKRateLimitError(err)) {
				refreshAt = time.Now().Add(time.Minute)
				lastAttemptErr = err
			}
			return "", "", "", "", err
		}
		if session == "" {
			if err := acquireSession(reqCtx); err != nil {
				return fail(err)
			}
		}

		var lastErr error
		for i := range calls {
			call := calls[(slot+i)%len(calls)]
			cred, cached := callCache[call]
			if !cached || time.Now().After(cred.expires) {
				turn, err := joinVkAccountCall(reqCtx, client, call, session)
				if errors.Is(err, errVKAccountCallSessionExpired) {
					session = ""
					if err = acquireSession(reqCtx); err == nil {
						turn, err = joinVkAccountCall(reqCtx, client, call, session)
					}
				}
				if err != nil {
					if errors.Is(err, errVKAccountSignIn) || isVKRateLimitError(err) {
						return fail(err)
					}
					lastErr = err
					continue
				}
				addresses := workspaceRelayAddresses(turn.URLs, udp)
				if len(addresses) == 0 && overrideHost == "" {
					lastErr = errors.New("VK call returned no relay for the configured transport")
					continue
				}
				cred = callCredentials{turn: turn, addresses: addresses, expires: time.Now().Add(8 * time.Minute)}
				callCache[call] = cred
			}

			addresses := cred.addresses
			if overrideHost != "" {
				port := overridePort
				if port == 0 && len(addresses) > 0 {
					_, p, _ := net.SplitHostPort(addresses[0])
					addresses = []string{net.JoinHostPort(overrideHost, p)}
				} else if port > 0 {
					addresses = []string{net.JoinHostPort(overrideHost, fmt.Sprint(port))}
				}
			} else if overridePort > 0 {
				addresses = make([]string, 0, len(cred.addresses))
				for _, candidate := range cred.addresses {
					host, _, _ := net.SplitHostPort(candidate)
					addresses = append(addresses, net.JoinHostPort(host, fmt.Sprint(overridePort)))
				}
			}
			for _, candidate := range addresses {
				host, port, _ := net.SplitHostPort(candidate)
				if net.ParseIP(host) == nil {
					ip, err := hostCache.Resolve(reqCtx, host)
					if err != nil {
						lastErr = errors.New("VK account relay DNS lookup failed")
						continue
					}
					host = ip
				}
				// VK's quota is per account and relay IP. Reissuing credentials
				// for another call on the same relay does not create capacity.
				taken := byRelay[host]
				if assignments[slot] == host {
					taken -= need
				}
				const allocationsPerRelay = 10
				if taken+need > allocationsPerRelay {
					lastErr = errVKAccountRelayQuota
					continue
				}
				if previous := assignments[slot]; previous != "" {
					byRelay[previous] -= need
				}
				assignments[slot] = host
				byRelay[host] += need
				addr := net.JoinHostPort(host, port)
				cache.creds = TurnCredentials{
					Username: cred.turn.Username, Password: cred.turn.Credential, ServerAddr: addr,
					ExpiresAt: cred.expires, Link: call, Profile: "vk_account",
				}
				turnLog("[STREAM %d] [VK account] Authorized TURN credentials ready", streamID)
				return cred.turn.Username, cred.turn.Credential, addr, "vk_account", nil
			}
		}
		if lastErr == nil {
			lastErr = errVKAccountRelayQuota
		}
		return fail(lastErr)
	}
}
