// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"errors"
	"net"
	"strconv"

	"github.com/pion/stun/v3"
)

// WbTurnCred is one ICE URL and the credentials attached to that ICE server.
type WbTurnCred struct {
	URL      string
	Username string
	Password string
}

func wbSelectRelay(ctx context.Context, creds []WbTurnCred, udp bool, resolve func(context.Context, string) (string, error)) (WbTurnCred, string, error) {
	protocol := stun.ProtoTypeTCP
	if udp {
		protocol = stun.ProtoTypeUDP
	}
	matching := false
	for _, cred := range creds {
		uri, err := stun.ParseURI(cred.URL)
		// The stream dialer supports plain TURN over UDP/TCP, not TURN over TLS.
		if err != nil || uri.Scheme != stun.SchemeTypeTURN || uri.Proto != protocol ||
			uri.Port < 1 || uri.Port > 65535 || cred.Username == "" || cred.Password == "" {
			continue
		}
		matching = true
		host := uri.Host
		if net.ParseIP(host) == nil {
			host, err = resolve(ctx, host)
			if err != nil {
				if ctx.Err() != nil {
					return WbTurnCred{}, "", ctx.Err()
				}
				continue
			}
		}
		return cred, net.JoinHostPort(host, strconv.Itoa(uri.Port)), nil
	}
	if matching {
		return WbTurnCred{}, "", errors.New("WB Stream TURN relay DNS lookup failed")
	}
	return WbTurnCred{}, "", errors.New("WB Stream did not return usable TURN credentials for " + protocol.String())
}
