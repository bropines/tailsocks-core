// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package local

// TailSocks desktop: edits with a condition, see ipn/tailsocks_prefs_if.go.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
)

// EditPrefsIf is EditPrefs that tailscaled makes only if cond holds. If it
// does not, the error wraps ipn.ErrPrefsChanged and nothing was changed.
// checked is false if this tailscaled knows no condition: then it has made
// the edit without one, as EditPrefs.
func (lc *Client) EditPrefsIf(ctx context.Context, mp *ipn.MaskedPrefs, cond *ipn.PrefsIf) (p *ipn.Prefs, checked bool, err error) {
	return lc.sendPrefsIf(ctx, "PATCH", "/localapi/v0/prefs", jsonBody(mp), cond)
}

// SetUseExitNodeIf is SetUseExitNode with a condition, as EditPrefsIf. It
// also says what the prefs are after it.
func (lc *Client) SetUseExitNodeIf(ctx context.Context, on bool, cond *ipn.PrefsIf) (p *ipn.Prefs, checked bool, err error) {
	return lc.sendPrefsIf(ctx, "POST", "/localapi/v0/set-use-exit-node-enabled?enabled="+strconv.FormatBool(on), nil, cond)
}

func (lc *Client) sendPrefsIf(ctx context.Context, method, path string, body io.Reader, cond *ipn.PrefsIf) (p *ipn.Prefs, checked bool, err error) {
	h := http.Header{}
	if reason := apitype.RequestReasonKey.Value(ctx); reason != "" {
		h.Set(apitype.RequestReasonHeader, base64.StdEncoding.EncodeToString([]byte(reason)))
	}
	if cond != nil {
		j, err := json.Marshal(cond)
		if err != nil {
			return nil, false, err
		}
		h.Set(ipn.PrefsIfHeader, string(j))
	}
	slurp, answer, err := lc.sendWithHeaders(ctx, method, path, http.StatusOK, body, h)
	var pe *PreconditionsFailedError
	if errors.As(err, &pe) && strings.HasPrefix(pe.err.Error(), "tailsocks-prefs-changed") {
		return nil, true, fmt.Errorf("%w%s", ipn.ErrPrefsChanged, strings.TrimPrefix(pe.err.Error(), ipn.ErrPrefsChanged.Error()))
	}
	if err != nil {
		return nil, false, err
	}
	checked = cond != nil && answer.Get(ipn.PrefsIfAnswer) == "checked"
	p, err = decodeJSON[*ipn.Prefs](slurp)
	return p, checked, err
}
