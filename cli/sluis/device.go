package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// The device authorization grant (RFC 8628), `sluis login --device`: a machine with no browser shows an address and a code, a
// person opens the address in any browser and types the code, and the CLI polls the token endpoint until they decide.

const deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

// The bounds on what an issuer says of the polling: RFC 8628 section 3.5 names 5 seconds as the interval when none is given
// and as what each slow_down adds. A code that the issuer says lives longer than deviceLifeMax is waited for no longer.
const (
	deviceInterval    = 5 * time.Second
	deviceIntervalMax = time.Minute
	deviceLifeMax     = 30 * time.Minute
)

// deviceAnswer is the answer of the device authorization endpoint (section 3.2). verification_uri_complete is not read: a
// person types the code, so that they look at the machine that shows it.
type deviceAnswer struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int64  `json:"expires_in"`
	Interval        int64  `json:"interval"`
}

// printableCode says whether a user code is safe to write to a terminal: the issuer chose it.
func printableCode(s string) bool {
	return s != "" && len(s) <= 64 && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789- ") == ""
}

// deviceTokens asks for the two codes, shows the person the address and the code, and polls until the issuer answers with
// tokens, refuses, or the code ends.
func (a *app) deviceTokens(ctx context.Context, prov *provider, c *client, limit time.Duration) (*tokenResponse, error) {
	if _, err := checkEndpoint(prov.DeviceAuthorizationEndpoint); err != nil {
		return nil, refused("discovery.device_authorization_endpoint")
	}
	ask := &client{hc: c.hc, id: c.id, secret: c.secret, endpoint: prov.DeviceAuthorizationEndpoint}
	body, err := ask.send(ctx, "device authorization endpoint", url.Values{"scope": {"openid"}})
	if err != nil {
		return nil, tokenError(err, "login.device_authorization")
	}
	var d deviceAnswer
	if err := json.Unmarshal(body, &d); err != nil || d.DeviceCode == "" || d.ExpiresIn <= 0 || !printableCode(d.UserCode) {
		return nil, errors.New("device authorization endpoint: the answer is not a device authorization")
	}
	page, err := checkEndpoint(d.VerificationURI)
	if err != nil {
		return nil, refused("login.verification_uri")
	}
	_, _ = fmt.Fprintf(a.stderr, "To sign in, open this address in a browser:\n%s\nand enter this code:\n%s\nEnter it only there. Nobody needs you to send it to them.\n", page.String(), d.UserCode)

	life := min(time.Duration(min(d.ExpiresIn, int64(deviceLifeMax/time.Second)))*time.Second, deviceLifeMax)
	if limit > 0 {
		life = min(life, limit)
	}
	interval := deviceInterval
	if d.Interval > 0 {
		interval = time.Duration(min(d.Interval, int64(deviceIntervalMax/time.Second))) * time.Second
	}
	end := a.now().Add(life)
	for {
		if err := a.pause(ctx, interval); err != nil {
			return nil, err
		}
		if !a.now().Before(end) {
			return nil, refused("login.expired_token")
		}
		tr, err := c.post(ctx, url.Values{"grant_type": {deviceGrantType}, "device_code": {d.DeviceCode}})
		if err == nil {
			return tr, nil
		}
		var oe *oauthError
		if errors.As(err, &oe) && oe.status < 500 {
			switch oe.code {
			case "authorization_pending":
				continue
			case "slow_down":
				interval += deviceInterval
				continue
			case "access_denied", "expired_token":
				return nil, refused("login." + oe.code)
			}
			return nil, tokenError(err, "login.token")
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Section 3.5: a client that gets no answer polls less often.
		interval = min(2*interval, deviceIntervalMax)
	}
}

// pause waits for d, or until the context ends.
func (a *app) pause(ctx context.Context, d time.Duration) error {
	if a.sleep != nil {
		return a.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
