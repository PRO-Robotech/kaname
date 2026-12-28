// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package restfront

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
)

func configureIdentityProviderJSON(mux *runtime.ServeMux) {
	fallback, _ := runtime.MarshalerForRequest(mux, &http.Request{})
	runtime.WithMarshalerOption(runtime.MIMEWildcard, identityProviderJSON{fallback})(mux)
}

type identityProviderJSON struct{ runtime.Marshaler }

func (m identityProviderJSON) NewDecoder(body io.Reader) runtime.Decoder {
	fallback := m.Marshaler.NewDecoder(body)
	reader := json.NewDecoder(body)
	return runtime.DecoderFunc(func(dst any) error {
		switch dst.(type) {
		case *iamv1.TestIdentityProviderRequest, *iamv1.PrepareIdentityProviderPolicyRequest, *iamv1.RevokeIdentityProviderKeyRequest,
			*iamv1.UpdateIdentityProviderConfigRequest, *iamv1.EnableIdentityProviderRequest,
			*iamv1.DisableIdentityProviderRequest, *iamv1.RetireIdentityProviderRequest:
			// These commands select the existing registration by ID. The default
			// protobuf decoder would silently drop a purpose supplied in the body.
			var raw json.RawMessage
			if err := reader.Decode(&raw); err != nil {
				return err
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				return err
			}
			if _, present := fields["purpose"]; present {
				return errors.New("purpose is immutable and is only accepted at creation")
			}
			return m.Marshaler.Unmarshal(raw, dst)
		default:
			return fallback.Decode(dst)
		}
	})
}
