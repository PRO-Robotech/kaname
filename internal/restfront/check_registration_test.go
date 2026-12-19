// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package restfront

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

func TestCheckRegistrationHasNoInternalRESTRoute(t *testing.T) {
	front, err := NewInternal(t.Context(), "127.0.0.1:1", dialOpts(), func(*tls.ConnectionState) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, iamv1.InternalIAMService_CheckRegistration_FullMethodName, strings.NewReader("{}"))
	reply := httptest.NewRecorder()
	front.ServeHTTP(reply, request)
	if reply.Code != http.StatusNotFound {
		t.Fatalf("REST CheckRegistration = %d, want %d", reply.Code, http.StatusNotFound)
	}
}
