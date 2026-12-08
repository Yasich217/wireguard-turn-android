// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestVKGuestAccessErrorRetainsCodeWithoutRequestParameters(t *testing.T) {
	apiErr := newVKAPIError(map[string]interface{}{
		"error_code":     float64(9005),
		"error_msg":      "Call requires auth: anonymous calls are disabled",
		"request_params": []interface{}{map[string]string{"key": "access_token", "value": "test-token"}},
	})
	err := fmt.Errorf("call preview: %w", apiErr)
	if !hasVKAPIErrorCode(err, 9005) || hasVKAPIErrorCode(err, 900) {
		t.Fatalf("unexpected error classification: %v", err)
	}
	if strings.Contains(err.Error(), "test-token") || strings.Contains(err.Error(), "request_params") {
		t.Fatalf("error exposed echoed request parameters: %v", err)
	}
}
