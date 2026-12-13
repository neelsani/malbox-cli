// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// DeviceAuthorization is POST /v1/device/code's answer (RFC 8628 §3.2).
type DeviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// DeviceGrant is POST /v1/device/token's answer once the user approved:
// a new API key, delivered once.
type DeviceGrant struct {
	APIKey    string `json:"api_key"`
	KeyPrefix string `json:"key_prefix"`
	User      User   `json:"user"`
}

// The device token endpoint's error codes (RFC 8628 §3.5).
const (
	DeviceAuthorizationPending = "authorization_pending"
	DeviceSlowDown             = "slow_down"
	DeviceAccessDenied         = "access_denied"
	DeviceExpiredToken         = "expired_token"
)

// DeviceError is a 400 from POST /v1/device/token with one of the
// Device* codes.
type DeviceError struct {
	Code        string
	Description string
	// Interval is the poll interval in seconds a slow_down asks for (0
	// when the body has none).
	Interval int
	Err      *Error
}

func (e *DeviceError) Error() string {
	if e.Description != "" {
		return e.Code + ": " + e.Description
	}
	return e.Code
}

func (e *DeviceError) Unwrap() error { return e.Err }

// StartDevice is POST /v1/device/code: it starts a device sign-in for a
// client on hostname. It needs no key.
func (c *Client) StartDevice(ctx context.Context, clientName, hostname string) (*DeviceAuthorization, error) {
	var out DeviceAuthorization
	body := map[string]string{"client_name": clientName, "hostname": hostname}
	if err := c.JSON(ctx, Request{Method: http.MethodPost, Path: "/v1/device/code", Body: body}, &out); err != nil {
		return nil, err
	}
	if out.DeviceCode == "" || out.UserCode == "" || out.VerificationURI == "" {
		return nil, errors.New("POST /v1/device/code: the answer lacks device_code, user_code or verification_uri")
	}
	return &out, nil
}

// DeviceToken is POST /v1/device/token: one poll for the API key. Until
// the user approves it fails with a *DeviceError.
func (c *Client) DeviceToken(ctx context.Context, deviceCode string) (*DeviceGrant, error) {
	var out DeviceGrant
	err := c.JSON(ctx, Request{Method: http.MethodPost, Path: "/v1/device/token", Body: map[string]string{"device_code": deviceCode}}, &out)
	var e *Error
	if errors.As(err, &e) && e.Status == http.StatusBadRequest {
		var b struct {
			Error       string `json:"error"`
			Code        string `json:"code"`
			Description string `json:"error_description"`
			Interval    int    `json:"interval"`
		}
		_ = json.Unmarshal(e.Body, &b)
		code := b.Code
		if code == "" {
			code = b.Error
		}
		switch code {
		case DeviceAuthorizationPending, DeviceSlowDown, DeviceAccessDenied, DeviceExpiredToken:
			return nil, &DeviceError{Code: code, Description: b.Description, Interval: b.Interval, Err: e}
		}
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokedKey is DELETE /v1/auth/key's answer.
type RevokedKey struct {
	ID        int64  `json:"id"`
	Prefix    string `json:"prefix"`
	RevokedAt string `json:"revoked_at"`
}

// RevokeSelf is DELETE /v1/auth/key: it revokes the client's own key. A
// key that is already invalid gets a 401 *Error.
func (c *Client) RevokeSelf(ctx context.Context) (*RevokedKey, error) {
	if !c.HasKey() {
		return nil, errors.New("no API key to revoke")
	}
	var out struct {
		Key RevokedKey `json:"key"`
	}
	if err := c.JSON(ctx, Request{Method: http.MethodDelete, Path: "/v1/auth/key"}, &out); err != nil {
		return nil, err
	}
	return &out.Key, nil
}

// Plaintext reports whether the API origin is plain HTTP to a host other
// than loopback, where an API key must not travel.
func (c *Client) Plaintext() bool {
	return c.base.Scheme == "http" && !isLoopback(c.base.Hostname())
}

// The authorization code exchange's error codes (RFC 6749 §5.2).
const (
	GrantInvalid        = "invalid_grant"
	GrantInvalidRequest = "invalid_request"
)

// GrantError is a 400 from POST /v1/device/authorize/token: the code is
// bad, expired or used, or the verifier or redirect_uri don't match
// (GrantInvalid), or the request is malformed (GrantInvalidRequest).
type GrantError struct {
	Code        string
	Description string
	Err         *Error
}

func (e *GrantError) Error() string {
	if e.Description != "" {
		return e.Code + ": " + e.Description
	}
	return e.Code
}

func (e *GrantError) Unwrap() error { return e.Err }

// ExchangeAuthorizationCode is POST /v1/device/authorize/token: it trades
// the code a loopback redirect brought back, with the PKCE verifier and
// the same redirect_uri, for a new API key. It needs no key and is sent
// exactly once: the code is single-use, and replaying it revokes the key
// it minted. A refusal is a *GrantError.
func (c *Client) ExchangeAuthorizationCode(ctx context.Context, code, verifier, redirectURI string) (*DeviceGrant, error) {
	var out DeviceGrant
	body := map[string]string{"code": code, "code_verifier": verifier, "redirect_uri": redirectURI}
	err := c.JSON(ctx, Request{Method: http.MethodPost, Path: "/v1/device/authorize/token", Body: body, Once: true}, &out)
	var e *Error
	if errors.As(err, &e) && e.Status == http.StatusBadRequest {
		var b struct {
			Error       string `json:"error"`
			Code        string `json:"code"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(e.Body, &b)
		code := b.Code
		if code == "" {
			code = b.Error
		}
		if code == GrantInvalid || code == GrantInvalidRequest {
			return nil, &GrantError{Code: code, Description: b.Description, Err: e}
		}
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}
