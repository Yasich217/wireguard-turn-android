// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
)

var errVKGuestAccessDenied = errors.New("VK denied guest access to all configured call links (9005). Use a call that allows guests.")

type vkAPIError struct {
	code    int
	message string
}

func newVKAPIError(data map[string]interface{}) *vkAPIError {
	code, _ := data["error_code"].(float64)
	message, _ := data["error_msg"].(string)
	return &vkAPIError{code: int(code), message: message}
}

func (e *vkAPIError) Error() string {
	// VK's error object also echoes request parameters, including access tokens.
	return fmt.Sprintf("VK API error (error_code:%d): %s", e.code, e.message)
}

func hasVKAPIErrorCode(err error, code int) bool {
	var apiErr *vkAPIError
	return errors.As(err, &apiErr) && apiErr.code == code
}
