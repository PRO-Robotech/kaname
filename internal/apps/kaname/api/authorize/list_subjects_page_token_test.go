// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authorize

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/kaname/internal/service"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const listSubjectsPageTokenPrefix = "ks2."

// Only the wire shape is relevant when the authority gate refuses the request.
func encodeListSubjectsPageToken(after string) string {
	if after == "" {
		return ""
	}
	return listSubjectsPageTokenPrefix + strings.Repeat("A", 43) + "." + base64.RawURLEncoding.EncodeToString([]byte(after))
}

func decodeListSubjectsPageToken(raw string) (string, bool) {
	if _, err := service.ParseListSubjectsPageToken(raw); err != nil {
		return "", false
	}
	if raw == "" {
		return "", true
	}
	body := raw[strings.LastIndexByte(raw, '.')+1:]
	data, err := base64.RawURLEncoding.DecodeString(body)
	return string(data), err == nil
}

func requireListSubjectsPageTokenViolation(t *testing.T, st *status.Status) {
	t.Helper()
	require.Equal(t, codes.InvalidArgument, st.Code())
	details := st.Details()
	require.Len(t, details, 1)
	badRequest, ok := details[0].(*errdetails.BadRequest)
	require.True(t, ok)
	require.Len(t, badRequest.GetFieldViolations(), 1)
	require.Equal(t, "page_token", badRequest.GetFieldViolations()[0].GetField())
}

func TestListSubjectsRejectsInvalidPageTokensBeforeAuthority(t *testing.T) {
	body := pagetoken.Encode(pagetoken.Cursor{ID: "user:alice"})
	cases := []struct {
		name  string
		token string
	}{
		{"старый ключ", "user:alice"},
		{"без префикса", body},
		{"другой вид курсора", "kv1." + body},
		{"прежняя версия", "ks1." + body},
		{"другая версия", "ks3." + body},
		{"без тела", listSubjectsPageTokenPrefix},
		{"не base64", listSubjectsPageTokenPrefix + "!"},
		{"лишний перенос строки", listSubjectsPageTokenPrefix + body[:4] + "\n" + body[4:]},
		{"прежнее тело", listSubjectsPageTokenPrefix + body},
		{"пустой ключ", listSubjectsPageTokenPrefix + strings.Repeat("A", 43) + "."},
		{"недопустимый UTF-8", encodeListSubjectsPageToken(string([]byte{0xff}))},
		{"нулевой байт", encodeListSubjectsPageToken("user:alice\x00")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			source := &holderSource{}
			authority := &authorityStub{}
			handler := newHandlerWithAuthorizer(source).WithCallerAuthority(authority)

			resp, err := handler.ListSubjects(userCtx(lspCaller), &iamv1.ListSubjectsRequest{
				Resource:  &iamv1.ResourceRef{Type: "account", Id: lspAccountB},
				Action:    "iam.account.get",
				PageToken: tc.token,
			})

			require.Nil(t, resp)
			requireListSubjectsPageTokenViolation(t, status.Convert(err))
			require.Zero(t, authority.calls)
			require.Zero(t, source.listCalls)
		})
	}
}

func TestListSubjectsLegacyPageTokenHTTPBadRequest(t *testing.T) {
	handler := newHandlerWithAuthorizer(&holderSource{})
	mux := runtime.NewServeMux()
	require.NoError(t, iamv1.RegisterAuthorizeServiceHandlerServer(context.Background(), mux, handler))

	body := `{"resource":{"type":"account","id":"acc-lsp-b"},"action":"iam.account.get","pageToken":"user:alice"}`
	req := httptest.NewRequest(http.MethodPost, "/iam/v1/authorize:listSubjects", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	mux.ServeHTTP(resp, req)

	require.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())
	var rpcStatus statuspb.Status
	require.NoError(t, protojson.Unmarshal(resp.Body.Bytes(), &rpcStatus))
	requireListSubjectsPageTokenViolation(t, status.FromProto(&rpcStatus))
}

type pagedHolderSource struct {
	stubVerdict
	cursors []string
}

func (s *pagedHolderSource) ListSubjects(_ context.Context, _, _, _ string, _ int, after string) ([]string, string, error) {
	s.cursors = append(s.cursors, after)
	switch after {
	case "":
		return []string{"group:team"}, "group:team", nil
	case "group:team":
		return []string{"user:alice"}, "user:alice", nil
	case "user:alice":
		return []string{"user:bob"}, "", nil
	default:
		return nil, "", fmt.Errorf("неожиданный ключ страницы %q", after)
	}
}

func TestListSubjectsPageTokenContinuesAfterFilteredEmptyPage(t *testing.T) {
	source := &pagedHolderSource{}
	handler := newHandlerWithAuthorizer(source)
	ctx := moduleCertCtx()
	req := &iamv1.ListSubjectsRequest{
		Resource:          &iamv1.ResourceRef{Type: "account", Id: lspAccountA},
		Action:            "iam.account.get",
		PageSize:          1,
		SubjectTypeFilter: "user",
	}

	first, err := handler.ListSubjects(ctx, req)
	require.NoError(t, err)
	require.Empty(t, first.GetSubjects())
	require.True(t, strings.HasPrefix(first.GetNextPageToken(), listSubjectsPageTokenPrefix))

	req.PageToken = first.GetNextPageToken()
	req.SubjectTypeFilter = "group"
	_, err = handler.ListSubjects(ctx, req)
	requireListSubjectsPageTokenViolation(t, status.Convert(err))
	require.Equal(t, []string{""}, source.cursors, "a changed filter must stop before reading the continuation")
	req.SubjectTypeFilter = "user"
	second, err := handler.ListSubjects(ctx, req)
	require.NoError(t, err)
	require.Equal(t, []string{"user:alice"}, second.GetSubjects())
	require.True(t, strings.HasPrefix(second.GetNextPageToken(), listSubjectsPageTokenPrefix))

	req.PageToken = second.GetNextPageToken()
	last, err := handler.ListSubjects(ctx, req)
	require.NoError(t, err)
	require.Equal(t, []string{"user:bob"}, last.GetSubjects())
	require.Empty(t, last.GetNextPageToken())
	require.Equal(t, []string{"", "group:team", "user:alice"}, source.cursors)
}

func FuzzListSubjectsPageToken(f *testing.F) {
	f.Add("")
	f.Add("user:участник|alias")
	f.Add("group:ключ\x00")
	f.Add("ks1.!")
	f.Add(encodeListSubjectsPageToken("user:участник|alias"))

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) <= 700 && utf8.ValidString(input) && !strings.ContainsRune(input, 0) {
			after, ok := decodeListSubjectsPageToken(encodeListSubjectsPageToken(input))
			require.True(t, ok)
			require.Equal(t, input, after)
		}
		if after, ok := decodeListSubjectsPageToken(input); ok {
			if input != "" {
				require.NotEmpty(t, after)
				require.Equal(t, input[strings.LastIndexByte(input, '.')+1:], base64.RawURLEncoding.EncodeToString([]byte(after)))
			}
		}
	})
}
