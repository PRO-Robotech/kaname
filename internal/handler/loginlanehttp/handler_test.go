// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// handler_test.go — HTTP-контракт полосы формы (фаза Ф3, `kacho#1269`): четыре
// глагола Р2, формы запроса и ответа, печенья Р3, отказы с фиксированными
// текстами, допуск слушателя РОВНО краем (Р16, Ф3-29, Ф3-51), один адрес
// источника (Р10). Варианты использования подставлены дублёрами: предмет проб —
// транспорт.
package loginlanehttp_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registration"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/handler/loginlanehttp"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
)

const (
	trustDomain = "kacho.cloud"
	gatewaySAN  = "spiffe://kacho.cloud/ns/kacho/sa/kacho-api-gateway"
	vpcSAN      = "spiffe://kacho.cloud/ns/kacho/sa/kacho-vpc"
	strangerSAN = "spiffe://kacho.cloud/ns/kacho/sa/kacho-stranger"
)

var base = time.Date(2026, 9, 16, 12, 0, 0, 123456000, time.UTC)

// stubLane — дублёр глаголов: отвечает объявленным исходом и записывает вход.
type stubLane struct {
	// Выдача испытания повышения ключом (kaname#827).
	stepUpBeginIn []humansession.StepUpAccessKeyBeginInput

	loginOut    humansession.LoginOutput
	loginErr    error
	logoutErr   error
	changeOut   humansession.ChangePasswordOutput
	changeErr   error
	registerOut registration.Output
	registerErr error

	loginIn    []humansession.LoginInput
	logoutIn   []domain.SessionBearer
	changeIn   []humansession.ChangePasswordInput
	registerIn []registration.Input
	logoutHit  int

	// Восстановление доступа (Ф5) — методы в recovery_test.go.
	requestErr  error
	completeOut humansession.CompleteRecoveryOutput
	completeErr error
	requestIn   []humansession.RequestRecoveryInput
	completeIn  []humansession.CompleteRecoveryInput

	// Второй фактор (Ф12) — методы в second_factor_test.go.
	enrollOut  humansession.EnrollOutput
	enrollErr  error
	confirmOut humansession.ConfirmOutput
	confirmErr error
	statusOut  humansession.StatusOutput
	statusErr  error
	removeOut  humansession.RemoveSecondFactorOutput
	removeErr  error
	regenOut   humansession.RegenerateBackupCodesOutput
	regenErr   error
	stepUpOut  humansession.StepUpOutput
	stepUpErr  error
	enrollIn   []humansession.EnrollInput
	confirmIn  []humansession.ConfirmInput
	statusIn   []humansession.StatusInput
	removeIn   []humansession.RemoveSecondFactorInput
	regenIn    []humansession.RegenerateBackupCodesInput
	stepUpIn   []humansession.StepUpInput

	// Вход ключом доступа (Ф13).
	akBeginOut humansession.BeginAccessKeyLoginOutput
	akBeginErr error
	akLoginOut humansession.LoginOutput
	akLoginErr error
	akBeginIn  []humansession.BeginAccessKeyLoginInput
	akLoginIn  []humansession.AccessKeyLoginInput

	// Заведение первого пароля (kaname#213).
	enrollPwOut humansession.EnrollPasswordOutput
	enrollPwErr error
	enrollPwIn  []humansession.EnrollPasswordInput

	// Подтверждение адреса (kaname#456).
	verifyOut        humansession.RequestVerificationOutput
	verifyErr        error
	verifyIn         []domain.SessionBearer
	verifyConfirmOut humansession.ConfirmVerificationOutput
	verifyConfirmErr error
	verifyConfirmIn  []humansession.ConfirmVerificationInput
	position         humansession.Position
	positionErr      error

	// Смена адреса почты (kaname#635).
	changeReqOut     humansession.RequestEmailChangeOutput
	changeReqErr     error
	changeReqIn      []humansession.RequestEmailChangeInput
	changeConfirmOut humansession.ConfirmEmailChangeOutput
	changeConfirmErr error
	changeConfirmIn  []humansession.ConfirmEmailChangeInput
	// Свои сессии (kaname#634).
	ownListOut      humansession.ListOwnSessionsOutput
	ownListErr      error
	ownListIn       []humansession.ListOwnSessionsInput
	ownEndErr       error
	ownEndIn        []humansession.EndOwnSessionInput
	ownEndOthersOut humansession.EndOtherOwnSessionsOutput
	ownEndOthersErr error
	ownEndOthersIn  []humansession.EndOtherOwnSessionsInput
}

func (s *stubLane) RequestEmailChange(_ context.Context, in humansession.RequestEmailChangeInput) (humansession.RequestEmailChangeOutput, error) {
	s.changeReqIn = append(s.changeReqIn, in)
	return s.changeReqOut, s.changeReqErr
}

func (s *stubLane) ConfirmEmailChange(_ context.Context, in humansession.ConfirmEmailChangeInput) (humansession.ConfirmEmailChangeOutput, error) {
	s.changeConfirmIn = append(s.changeConfirmIn, in)
	return s.changeConfirmOut, s.changeConfirmErr
}

func (s *stubLane) ListOwnSessions(_ context.Context, in humansession.ListOwnSessionsInput) (humansession.ListOwnSessionsOutput, error) {
	s.ownListIn = append(s.ownListIn, in)
	return s.ownListOut, s.ownListErr
}

func (s *stubLane) EndOwnSession(_ context.Context, in humansession.EndOwnSessionInput) (humansession.EndOwnSessionOutput, error) {
	s.ownEndIn = append(s.ownEndIn, in)
	return humansession.EndOwnSessionOutput{}, s.ownEndErr
}

func (s *stubLane) EndOtherOwnSessions(_ context.Context, in humansession.EndOtherOwnSessionsInput) (humansession.EndOtherOwnSessionsOutput, error) {
	s.ownEndOthersIn = append(s.ownEndOthersIn, in)
	return s.ownEndOthersOut, s.ownEndOthersErr
}

// Подтверждение адреса (kaname#456): дублёр отвечает объявленным исходом;
// положение по умолчанию — «сессии нет», и отказ положения на пути, объявленном
// отказом, не срабатывает: предмет соседних проб — глаголы, а не положение.
func (s *stubLane) EnrollPassword(_ context.Context, in humansession.EnrollPasswordInput) (humansession.EnrollPasswordOutput, error) {
	s.enrollPwIn = append(s.enrollPwIn, in)
	return s.enrollPwOut, s.enrollPwErr
}

func (s *stubLane) BeginAccessKeyLogin(_ context.Context, in humansession.BeginAccessKeyLoginInput) (humansession.BeginAccessKeyLoginOutput, error) {
	s.akBeginIn = append(s.akBeginIn, in)
	return s.akBeginOut, s.akBeginErr
}

func (s *stubLane) AccessKeyLogin(_ context.Context, in humansession.AccessKeyLoginInput) (humansession.LoginOutput, error) {
	s.akLoginIn = append(s.akLoginIn, in)
	return s.akLoginOut, s.akLoginErr
}

// BeginStepUpAccessKey — дублёр выдачи испытания повышения ключом (kaname#827):
// нулевой исход — пустое испытание, и проба, ждущая выдачу, его отличит.
func (s *stubLane) BeginStepUpAccessKey(_ context.Context, in humansession.StepUpAccessKeyBeginInput) (humansession.StepUpAccessKeyBeginOutput, error) {
	s.stepUpBeginIn = append(s.stepUpBeginIn, in)
	return humansession.StepUpAccessKeyBeginOutput{}, nil
}

func (s *stubLane) RequestEmailVerification(_ context.Context, b domain.SessionBearer) (humansession.RequestVerificationOutput, error) {
	s.verifyIn = append(s.verifyIn, b)
	return s.verifyOut, s.verifyErr
}

func (s *stubLane) ConfirmEmailVerification(_ context.Context, in humansession.ConfirmVerificationInput) (humansession.ConfirmVerificationOutput, error) {
	s.verifyConfirmIn = append(s.verifyConfirmIn, in)
	return s.verifyConfirmOut, s.verifyConfirmErr
}

func (s *stubLane) AddressPosition(context.Context, domain.SessionBearer) (humansession.Position, error) {
	return s.position, s.positionErr
}

func (s *stubLane) Register(_ context.Context, in registration.Input) (registration.Output, error) {
	s.registerIn = append(s.registerIn, in)
	return s.registerOut, s.registerErr
}

func (s *stubLane) Login(_ context.Context, in humansession.LoginInput) (humansession.LoginOutput, error) {
	s.loginIn = append(s.loginIn, in)
	return s.loginOut, s.loginErr
}

func (s *stubLane) Logout(_ context.Context, b domain.SessionBearer) (bool, error) {
	s.logoutIn = append(s.logoutIn, b)
	s.logoutHit++
	return s.logoutErr == nil, s.logoutErr
}

func (s *stubLane) ChangePassword(_ context.Context, in humansession.ChangePasswordInput) (humansession.ChangePasswordOutput, error) {
	s.changeIn = append(s.changeIn, in)
	return s.changeOut, s.changeErr
}

func sessionView() humansession.SessionView {
	return humansession.SessionView{
		User: domain.User{ID: "usr-a", Email: "a@example.invalid", DisplayName: "Ann"},
		Session: domain.HumanSession{ID: "hss-1", UserID: "usr-a", AuthenticatedAt: base, LastPresentedAt: base,
			ExpiresAt: base.Add(24 * time.Hour), AssuranceLevel: "1", PresentedMethods: []string{"password"}},
		EmailVerified: true,
	}
}

type testCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	der  []byte
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCA{key: key, cert: parsed, der: der}
}

func (c *testCA) leaf(t *testing.T, san string, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	if san != "" {
		u, err := url.Parse(san)
		require.NoError(t, err)
		tmpl.URIs = []*url.URL{u}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type lane struct {
	srv  *httptest.Server
	ca   *testCA
	stub *stubLane
}

func newLane(t *testing.T, stub *stubLane, legacyCookieDomain string) *lane {
	t.Helper()
	l := newLaneOver(t, stub, legacyCookieDomain)
	l.stub = stub
	return l
}

// newLaneOver — слушатель над ЛЮБЫМИ глаголами: дублёром либо настоящим
// вариантом использования (интеграционная проба входа со вторым фактором).
func newLaneOver(t *testing.T, verbs loginlanehttp.Lane, legacyCookieDomain string) *lane {
	t.Helper()
	ca := newCA(t)
	h := laneHandler(t, verbs, legacyCookieDomain)
	srv := httptest.NewUnstartedServer(h)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{ca.leaf(t, "", x509.ExtKeyUsageServerAuth)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &lane{srv: srv, ca: ca}
}

func laneHandler(t *testing.T, verbs loginlanehttp.Lane, legacyCookieDomain string) *loginlanehttp.Handler {
	t.Helper()
	h, err := loginlanehttp.New(loginlanehttp.Config{
		SessionTTL:         24 * time.Hour,
		LegacyCookieDomain: legacyCookieDomain,
		TrustDomain:        grpcsrv.NewTrustDomain(trustDomain),
		Modules:            laneRoster(t),
		RefusalDomain:      "iam.kaname.cloud",
		Logger:             slog.New(slog.DiscardHandler),
	}, verbs)
	require.NoError(t, err)
	return h
}

func (l *lane) client(t *testing.T, san string) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(l.ca.cert)
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if san != "" {
		cfg.Certificates = []tls.Certificate{l.ca.leaf(t, san, x509.ExtKeyUsageClientAuth)}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
}

type reply struct {
	status  int
	body    string
	cookies []*http.Cookie
	header  http.Header
}

func (l *lane) do(t *testing.T, c *http.Client, method, path string, body any, headers map[string]string, cookies ...*http.Cookie) reply {
	t.Helper()
	var rd io.Reader
	if body != nil {
		if s, ok := body.(string); ok {
			rd = strings.NewReader(s)
		} else {
			b, err := json.Marshal(body)
			require.NoError(t, err)
			rd = bytes.NewReader(b)
		}
	}
	req, err := http.NewRequest(method, l.srv.URL+path, rd)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	resp, err := c.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return reply{status: resp.StatusCode, body: string(b), cookies: resp.Cookies(), header: resp.Header}
}

func cookieNamed(cs []*http.Cookie, name string) *http.Cookie {
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// csrf — признак вида для контекста: контекст берётся из ответа csrf-глагола.
func (l *lane) csrf(t *testing.T, c *http.Client, kind string, ctxCookie *http.Cookie) (string, *http.Cookie) {
	t.Helper()
	var r reply
	if ctxCookie != nil {
		r = l.do(t, c, http.MethodGet, "/iam/v1/auth/csrf?form="+kind, nil, nil, ctxCookie)
	} else {
		r = l.do(t, c, http.MethodGet, "/iam/v1/auth/csrf?form="+kind, nil, nil)
	}
	require.Equal(t, http.StatusOK, r.status, r.body)
	var out struct {
		CSRFToken string `json:"csrfToken"`
	}
	require.NoError(t, json.Unmarshal([]byte(r.body), &out))
	if ck := cookieNamed(r.cookies, "kaname_form"); ck != nil {
		return out.CSRFToken, ck
	}
	return out.CSRFToken, ctxCookie
}

// TestLane_F3_35_CSRFIssuesAContextAndAToken — признак выдаётся держателю
// контекста; печенье контекста без срока и с атрибутами; повтор контекст не
// меняет; вид вне перечня — 400 с полем.
func TestLane_F3_35_CSRFIssuesAContextAndAToken(t *testing.T) {
	l := newLane(t, &stubLane{}, "")
	c := l.client(t, gatewaySAN)
	r := l.do(t, c, http.MethodGet, "/iam/v1/auth/csrf?form=login", nil, nil)
	require.Equal(t, http.StatusOK, r.status, r.body)
	ck := cookieNamed(r.cookies, "kaname_form")
	require.NotNil(t, ck, "Set-Cookie: kaname_form")
	require.True(t, ck.HttpOnly)
	require.True(t, ck.Secure)
	require.Equal(t, http.SameSiteLaxMode, ck.SameSite)
	require.Equal(t, "/", ck.Path)
	require.Zero(t, ck.MaxAge, "без срока — сеансовое")
	require.True(t, ck.Expires.IsZero())
	var out struct {
		CSRFToken string `json:"csrfToken"`
	}
	require.NoError(t, json.Unmarshal([]byte(r.body), &out))
	require.NotEmpty(t, out.CSRFToken)
	require.NotContains(t, out.CSRFToken, ck.Value[:6], "из признака контекст не читается")

	again := l.do(t, c, http.MethodGet, "/iam/v1/auth/csrf?form=login", nil, nil, ck)
	require.Nil(t, cookieNamed(again.cookies, "kaname_form"), "повторный запрос контекст не меняет")

	// Вид вне перечня — значение, которого перечень не несёт by construction
	// (прежде здесь стояло «register»; с Ф4 это законный вид формы).
	bad := l.do(t, c, http.MethodGet, "/iam/v1/auth/csrf?form=no-such-form", nil, nil, ck)
	require.Equal(t, http.StatusBadRequest, bad.status)
	require.Contains(t, bad.body, `"Illegal argument form:`)
}

// TestLane_F3_01_LoginIssuesTheSessionCookieAndANewFormContext — успешный вход:
// тело Ф3-01, `Set-Cookie: kaname_session` с атрибутами Р3 и НОВЫЙ `kaname_form`;
// адрес источника — ровно из `X-Forwarded-For`.
func TestLane_F3_01_LoginIssuesTheSessionCookieAndANewFormContext(t *testing.T) {
	bearer, _ := domain.NewSessionBearer()
	stub := &stubLane{loginOut: humansession.LoginOutput{View: sessionView(), Bearer: bearer}}
	l := newLane(t, stub, "")
	c := l.client(t, gatewaySAN)
	tok, ctxCk := l.csrf(t, c, "login", nil)

	r := l.do(t, c, http.MethodPost, "/iam/v1/auth/login",
		map[string]string{"email": "a@example.invalid", "password": "pw", "csrfToken": tok},
		map[string]string{"X-Forwarded-For": "203.0.113.7"}, ctxCk)
	require.Equal(t, http.StatusOK, r.status, r.body)
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(r.body), &body))
	user := body["user"].(map[string]any)
	require.Equal(t, "usr-a", user["id"])
	require.Equal(t, "a@example.invalid", user["email"])
	require.Equal(t, "Ann", user["displayName"])
	sess := body["session"].(map[string]any)
	require.Equal(t, "1", sess["assuranceLevel"])
	require.Equal(t, true, sess["emailVerified"])
	_, carriesRequirement := sess["passwordChangeRequired"]
	require.False(t, carriesRequirement, "kaname#201: ключа требования сменить пароль в теле сессии нет — поле снято с контракта (kacho#2697)")
	require.Equal(t, base.Add(24*time.Hour).Format(time.RFC3339), sess["expiresAt"], "expiresAt с точностью до секунды")
	require.NotContains(t, r.body, bearer.CookieValue(), "носитель не в теле")

	sc := cookieNamed(r.cookies, "kaname_session")
	require.NotNil(t, sc)
	require.Equal(t, bearer.CookieValue(), sc.Value)
	require.Equal(t, 86400, sc.MaxAge, "Ф3-06: Max-Age=86400")
	require.True(t, sc.HttpOnly)
	require.True(t, sc.Secure)
	require.Equal(t, http.SameSiteLaxMode, sc.SameSite)
	require.Equal(t, "/", sc.Path)
	require.Empty(t, sc.Domain)
	fc := cookieNamed(r.cookies, "kaname_form")
	require.NotNil(t, fc, "Ф3-37: контекст сменён входом")
	require.Empty(t, fc.Domain)
	require.NotEqual(t, ctxCk.Value, fc.Value)

	require.Len(t, stub.loginIn, 1)
	require.Equal(t, "203.0.113.7", stub.loginIn[0].Source, "источник — заголовок допущенного, один адрес")
	require.Equal(t, "a@example.invalid", stub.loginIn[0].Email)
}

// TestLane_F3_07_NoDomainKeyOnAddressPosture — на адресной посадке ключ Domain
// не печатается вовсе (Ф1-10, kacho#1222).
func TestLane_F3_07_NoDomainKeyOnAddressPosture(t *testing.T) {
	bearer, _ := domain.NewSessionBearer()
	stub := &stubLane{loginOut: humansession.LoginOutput{View: sessionView(), Bearer: bearer}}
	l := newLane(t, stub, "")
	c := l.client(t, gatewaySAN)
	tok, ctxCk := l.csrf(t, c, "login", nil)
	r := l.do(t, c, http.MethodPost, "/iam/v1/auth/login",
		map[string]string{"email": "a@example.invalid", "password": "pw", "csrfToken": tok}, nil, ctxCk)
	require.Equal(t, http.StatusOK, r.status, r.body)
	for _, raw := range r.header.Values("Set-Cookie") {
		require.NotContains(t, strings.ToLower(raw), "domain=", "Ф3-07: ключа Domain нет: %s", raw)
	}
}

func TestLane_LegacyCookiesAreReplacedOnLoginAndSessionIsRemovedOnLogout(t *testing.T) {
	console := &url.URL{Scheme: "https", Host: "console.example.invalid"}
	subdomain := &url.URL{Scheme: "https", Host: "other.console.example.invalid"}
	for _, legacyDomain := range []string{console.Host, "example.invalid"} {
		t.Run(legacyDomain, func(t *testing.T) {
			bearer, err := domain.NewSessionBearer()
			require.NoError(t, err)
			stub := &stubLane{loginOut: humansession.LoginOutput{View: sessionView(), Bearer: bearer}}
			h := laneHandler(t, stub, legacyDomain)
			ca := newCA(t)
			cert := ca.leaf(t, gatewaySAN, x509.ExtKeyUsageClientAuth)
			leaf, err := x509.ParseCertificate(cert.Certificate[0])
			require.NoError(t, err)
			jar, err := cookiejar.New(nil)
			require.NoError(t, err)
			serve := func(method, path string, form map[string]string) *httptest.ResponseRecorder {
				body, err := json.Marshal(form)
				require.NoError(t, err)
				req := httptest.NewRequest(method, console.String()+path, bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.TLS.VerifiedChains = [][]*x509.Certificate{{leaf, ca.cert}}
				for _, cookie := range jar.Cookies(console) {
					req.AddCookie(cookie)
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				return rec
			}
			oldForm, err := humansession.NewFormContext()
			require.NoError(t, err)
			jar.SetCookies(console, []*http.Cookie{
				{Name: loginlanehttp.CookieForm, Domain: legacyDomain, Value: oldForm, Path: "/", Secure: true},
				{Name: loginlanehttp.CookieSession, Domain: legacyDomain, Value: "prior-session", Path: "/", Secure: true},
			})
			require.Len(t, jar.Cookies(subdomain), 2)
			if legacyDomain != console.Host {
				form, err := humansession.NewFormContext()
				require.NoError(t, err)
				jar.SetCookies(console, []*http.Cookie{
					{Name: loginlanehttp.CookieForm, Value: form, Path: "/", Secure: true},
					{Name: loginlanehttp.CookieSession, Value: "prior-host-session", Path: "/", Secure: true},
				})
				require.Len(t, jar.Cookies(console), 4, "переход начинается с двух одноимённых копий каждого печенья")
			}

			csrf := serve(http.MethodGet, loginlanehttp.PathCSRF+"?form=login", nil)
			require.Equal(t, http.StatusOK, csrf.Code, csrf.Body.String())
			var token struct {
				CSRFToken string `json:"csrfToken"`
			}
			require.NoError(t, json.Unmarshal(csrf.Body.Bytes(), &token))
			login := serve(http.MethodPost, loginlanehttp.PathLogin,
				map[string]string{"email": "a@example.invalid", "password": "pw", "csrfToken": token.CSRFToken})
			require.Equal(t, http.StatusOK, login.Code, login.Body.String())
			checkCookie := func(cookie *http.Cookie) {
				t.Helper()
				require.Equal(t, "/", cookie.Path)
				require.True(t, cookie.HttpOnly)
				require.True(t, cookie.Secure)
				require.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
			}
			issued := login.Result().Cookies()
			require.Len(t, issued, 4)
			for i := 0; i < len(issued); i += 2 {
				legacy, fresh := issued[i], issued[i+1]
				checkCookie(legacy)
				checkCookie(fresh)
				require.Equal(t, fresh.Name, legacy.Name)
				require.Equal(t, legacyDomain, legacy.Domain)
				require.Empty(t, legacy.Value)
				require.Equal(t, -1, legacy.MaxAge)
				require.Empty(t, fresh.Domain)
				require.NotEmpty(t, fresh.Value)
			}
			jar.SetCookies(console, issued)
			require.Empty(t, jar.Cookies(subdomain))
			cookies := jar.Cookies(console)
			require.Len(t, cookies, 2)
			require.Equal(t, bearer.CookieValue(), cookieNamed(cookies, loginlanehttp.CookieSession).Value)
			form := cookieNamed(cookies, loginlanehttp.CookieForm)
			csrf = serve(http.MethodGet, loginlanehttp.PathCSRF+"?form=logout", nil)
			require.Equal(t, http.StatusOK, csrf.Code, csrf.Body.String())
			require.NoError(t, json.Unmarshal(csrf.Body.Bytes(), &token))
			logout := serve(http.MethodPost, loginlanehttp.PathLogout, map[string]string{"csrfToken": token.CSRFToken})
			require.Equal(t, http.StatusOK, logout.Code, logout.Body.String())
			expired := logout.Result().Cookies()
			require.Len(t, expired, 2)
			for _, cookie := range expired {
				checkCookie(cookie)
				require.Equal(t, loginlanehttp.CookieSession, cookie.Name)
				require.Empty(t, cookie.Value)
				require.Equal(t, -1, cookie.MaxAge)
			}
			require.Equal(t, legacyDomain, expired[0].Domain)
			require.Empty(t, expired[1].Domain)
			require.Len(t, stub.logoutIn, 1)
			require.Equal(t, bearer.CookieValue(), stub.logoutIn[0].CookieValue())
			jar.SetCookies(console, expired)
			require.Equal(t, []*http.Cookie{form}, jar.Cookies(console))
			require.Empty(t, jar.Cookies(subdomain))
		})
	}
}

// TestLane_F3_02_RefusalsAreFixedTextsWithoutSetCookie — 401 authentication
// failed без Set-Cookie; 429 с reason и Retry-After; 400 с полем; лишнее поле
// отвергается; 503 фиксированным текстом; форма без признака — 400, чужой
// признак — 403 FORM_TOKEN_REJECTED и глагол не исполнен.
func TestLane_F3_02_RefusalsAreFixedTextsWithoutSetCookie(t *testing.T) {
	stub := &stubLane{loginErr: humansession.ErrAuthenticationFailed}
	l := newLane(t, stub, "")
	c := l.client(t, gatewaySAN)
	tok, ctxCk := l.csrf(t, c, "login", nil)
	form := map[string]string{"email": "a@example.invalid", "password": "pw", "csrfToken": tok}

	r := l.do(t, c, http.MethodPost, "/iam/v1/auth/login", form, nil, ctxCk)
	require.Equal(t, http.StatusUnauthorized, r.status)
	require.JSONEq(t, `{"code":16,"message":"authentication failed","details":[]}`, r.body)
	require.Empty(t, r.cookies, "без Set-Cookie")
	first := r.body

	stub.loginErr = &humansession.TooManyAttemptsError{Scope: humansession.FailureByAddress, RetryAfter: 90 * time.Second}
	r = l.do(t, c, http.MethodPost, "/iam/v1/auth/login", form, nil, ctxCk)
	require.Equal(t, http.StatusTooManyRequests, r.status)
	require.Equal(t, "90", r.header.Get("Retry-After"))
	require.Contains(t, r.body, `"reason":"TOO_MANY_ATTEMPTS"`)
	require.Contains(t, r.body, `"too many attempts; try again later"`)
	require.Contains(t, r.body, `"domain":"iam.kaname.cloud"`)

	stub.loginErr = humansession.ErrStoreUnavailable
	r = l.do(t, c, http.MethodPost, "/iam/v1/auth/login", form, nil, ctxCk)
	require.Equal(t, http.StatusServiceUnavailable, r.status)
	require.JSONEq(t, `{"code":14,"message":"request not performed; try again later","details":[]}`, r.body)
	require.Empty(t, r.cookies)

	stub.loginErr = humansession.ErrAuthenticationFailed
	hits := len(stub.loginIn)
	r = l.do(t, c, http.MethodPost, "/iam/v1/auth/login", map[string]string{"email": "a@example.invalid", "csrfToken": tok}, nil, ctxCk)
	require.Equal(t, http.StatusBadRequest, r.status)
	require.Contains(t, r.body, `"Illegal argument password: required"`)
	r = l.do(t, c, http.MethodPost, "/iam/v1/auth/login", map[string]string{"email": "a@example.invalid", "password": "pw", "csrfToken": tok, "remember": "yes"}, nil, ctxCk)
	require.Equal(t, http.StatusBadRequest, r.status)
	require.Contains(t, r.body, `remember`, "лишнее поле называется")
	r = l.do(t, c, http.MethodPost, "/iam/v1/auth/login", map[string]string{"email": "a@example.invalid", "password": "pw"}, nil, ctxCk)
	require.Equal(t, http.StatusBadRequest, r.status)
	require.Contains(t, r.body, `"Illegal argument csrfToken: required"`)
	r = l.do(t, c, http.MethodPost, "/iam/v1/auth/login", map[string]string{"email": "a@example.invalid", "password": "pw", "csrfToken": "not-it"}, nil, ctxCk)
	require.Equal(t, http.StatusForbidden, r.status)
	require.Contains(t, r.body, `"reason":"FORM_TOKEN_REJECTED"`)
	require.Contains(t, r.body, `"form token rejected"`)
	require.Equal(t, hits, len(stub.loginIn), "отказы формы глагол не исполняют")
	r = l.do(t, c, http.MethodPost, "/iam/v1/auth/login", "{not json", nil, ctxCk)
	require.Equal(t, http.StatusBadRequest, r.status)

	// Отказ входа — один текст: второй раз тело побайтово то же.
	r = l.do(t, c, http.MethodPost, "/iam/v1/auth/login", form, nil, ctxCk)
	require.Equal(t, first, r.body)
}

// TestLane_F3_15_18_LogoutEndsTheCarrierAndIsTheSameWithoutASession — выход:
// 200 {}, `kaname_session=; Max-Age=0`, контекст формы не тронут; без носителя —
// побайтово тот же ответ; при недоступном хранилище — 503 своим текстом без
// Set-Cookie.
func TestLane_F3_15_18_LogoutEndsTheCarrierAndIsTheSameWithoutASession(t *testing.T) {
	stub := &stubLane{}
	l := newLane(t, stub, "")
	c := l.client(t, gatewaySAN)
	tok, ctxCk := l.csrf(t, c, "logout", nil)
	sess := &http.Cookie{Name: "kaname_session", Value: "opaque-bearer-value"}

	r := l.do(t, c, http.MethodPost, "/iam/v1/auth/logout", map[string]string{"csrfToken": tok}, nil, ctxCk, sess)
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.JSONEq(t, `{}`, r.body)
	sc := cookieNamed(r.cookies, "kaname_session")
	require.NotNil(t, sc)
	require.Empty(t, sc.Value)
	require.Equal(t, -1, sc.MaxAge, "Max-Age=0 на проводе")
	require.True(t, sc.HttpOnly)
	require.True(t, sc.Secure)
	require.Nil(t, cookieNamed(r.cookies, "kaname_form"), "выход контекст не трогает (Р12)")
	require.Equal(t, "opaque-bearer-value", stub.logoutIn[0].CookieValue())
	withSession := r.body
	setCookie := r.header.Get("Set-Cookie")

	r = l.do(t, c, http.MethodPost, "/iam/v1/auth/logout", map[string]string{"csrfToken": tok}, nil, ctxCk)
	require.Equal(t, http.StatusOK, r.status)
	require.Equal(t, withSession, r.body, "Ф3-18: побайтово тот же ответ")
	require.Equal(t, setCookie, r.header.Get("Set-Cookie"))

	stub.logoutErr = humansession.ErrStoreUnavailable
	r = l.do(t, c, http.MethodPost, "/iam/v1/auth/logout", map[string]string{"csrfToken": tok}, nil, ctxCk, sess)
	require.Equal(t, http.StatusServiceUnavailable, r.status)
	require.JSONEq(t, `{"code":14,"message":"logout not performed; try again later","details":[]}`, r.body)
	require.Empty(t, r.cookies, "Ф1-58: носитель цел")
}

// TestLane_F3_19_20_ChangePasswordReissuesTheCarrier — смена: 200 с телом
// {session}, новый kaname_session; отказы: поле, 401, правило пароля с полем.
func TestLane_F3_19_20_ChangePasswordReissuesTheCarrier(t *testing.T) {
	fresh, _ := domain.NewSessionBearer()
	stub := &stubLane{changeOut: humansession.ChangePasswordOutput{View: sessionView(), Bearer: fresh}}
	l := newLane(t, stub, "")
	c := l.client(t, gatewaySAN)
	tok, ctxCk := l.csrf(t, c, "password", nil)
	sess := &http.Cookie{Name: "kaname_session", Value: "old-bearer"}

	r := l.do(t, c, http.MethodPost, "/iam/v1/auth/password",
		map[string]string{"currentPassword": "old", "newPassword": "new passphrase", "csrfToken": tok},
		map[string]string{"X-Forwarded-For": "203.0.113.7"}, ctxCk, sess)
	require.Equal(t, http.StatusOK, r.status, r.body)
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(r.body), &body))
	require.Contains(t, body, "session")
	sc := cookieNamed(r.cookies, "kaname_session")
	require.NotNil(t, sc)
	require.Equal(t, fresh.CookieValue(), sc.Value)
	require.Equal(t, 86400, sc.MaxAge)
	require.Equal(t, "old-bearer", stub.changeIn[0].Bearer.CookieValue())
	require.Equal(t, "203.0.113.7", stub.changeIn[0].Source)

	stub.changeErr = &humansession.FieldError{Field: "newPassword", Rule: humansession.RuleTooShort}
	r = l.do(t, c, http.MethodPost, "/iam/v1/auth/password",
		map[string]string{"currentPassword": "old", "newPassword": "x", "csrfToken": tok}, nil, ctxCk, sess)
	require.Equal(t, http.StatusBadRequest, r.status)
	require.Contains(t, r.body, `"Illegal argument newPassword: shorter than the declared minimum length"`)
	stub.changeErr = humansession.ErrAuthenticationFailed
	r = l.do(t, c, http.MethodPost, "/iam/v1/auth/password",
		map[string]string{"currentPassword": "old", "newPassword": "new passphrase", "csrfToken": tok}, nil, ctxCk)
	require.Equal(t, http.StatusUnauthorized, r.status)
	require.JSONEq(t, `{"code":16,"message":"authentication failed","details":[]}`, r.body)
	require.Empty(t, r.cookies)
}

// TestLane_F3_29_51_OnlyTheGatewayIsAdmitted — пир с сертификатом, чьё имя
// службы не край — из круга (kacho-vpc) и вне его — получает 403 `permission
// denied`, тело не читается и глагол не исполнен; пир без сертификата — отказ
// рукопожатия; край — исполнение. Переданная личность (заголовки x-kacho-*)
// не читается: исход с ними побайтово равен исходу без них.
func TestLane_F3_29_51_OnlyTheGatewayIsAdmitted(t *testing.T) {
	stub := &stubLane{logoutErr: nil}
	l := newLane(t, stub, "")
	gw := l.client(t, gatewaySAN)
	tok, ctxCk := l.csrf(t, gw, "password", nil)
	form := map[string]string{"currentPassword": "old", "newPassword": "new passphrase", "csrfToken": tok}
	sess := &http.Cookie{Name: "kaname_session", Value: "bearer"}

	for name, san := range map[string]string{
		"из круга, не край": vpcSAN, "вне круга": strangerSAN,
		// kaname#984: учётка края в пространстве, которого установка не
		// объявляла, — не край.
		"учётка края в необъявленном пространстве": "spiffe://kacho.cloud/ns/intruder/sa/kacho-api-gateway",
	} {
		t.Run(name, func(t *testing.T) {
			before := len(stub.changeIn)
			r := l.do(t, l.client(t, san), http.MethodPost, "/iam/v1/auth/password", form, nil, ctxCk, sess)
			require.Equal(t, http.StatusForbidden, r.status)
			require.JSONEq(t, `{"code":7,"message":"permission denied","details":[]}`, r.body)
			require.Equal(t, before, len(stub.changeIn), "глагол не исполнен")
			r = l.do(t, l.client(t, san), http.MethodGet, "/iam/v1/auth/csrf?form=login", nil, nil)
			require.Equal(t, http.StatusForbidden, r.status)
		})
	}
	t.Run("без сертификата — отказ рукопожатия", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, l.srv.URL+"/iam/v1/auth/csrf?form=login", nil)
		require.NoError(t, err)
		_, err = l.client(t, "").Do(req)
		require.Error(t, err)
	})
	t.Run("край исполняет; переданная личность не читается", func(t *testing.T) {
		stub.changeOut = humansession.ChangePasswordOutput{View: sessionView(), Bearer: domain.PresentedSessionBearer("fresh")}
		plain := l.do(t, gw, http.MethodPost, "/iam/v1/auth/password", form, nil, ctxCk, sess)
		require.Equal(t, http.StatusOK, plain.status, plain.body)
		withHeaders := l.do(t, gw, http.MethodPost, "/iam/v1/auth/password", form, map[string]string{
			"x-kacho-principal-type": "user", "x-kacho-principal-id": "usr-b",
			"Grpc-Metadata-x-kacho-principal-id": "usr-b",
		}, ctxCk, sess)
		require.Equal(t, plain.status, withHeaders.status)
		require.Equal(t, plain.body, withHeaders.body, "Ф3-51: исход с заголовками принципала чужого субъекта побайтово тот же")
		require.Equal(t, "bearer", stub.changeIn[len(stub.changeIn)-1].Bearer.CookieValue(), "субъект — по носителю, не по заголовку")
	})
}

// TestLane_F3_23_CSRFIsIssuedWithoutASession — признак формы выдаётся и без
// сессии (Р8: шаг смены обязан быть конструируем).
func TestLane_F3_23_CSRFIsIssuedWithoutASession(t *testing.T) {
	l := newLane(t, &stubLane{}, "")
	r := l.do(t, l.client(t, gatewaySAN), http.MethodGet, "/iam/v1/auth/csrf?form=password", nil, nil)
	require.Equal(t, http.StatusOK, r.status)
}

// TestLane_UnknownPathAndMethod — путь семейства вне перечня `Paths()` — 404;
// метод не тот — 405.
func TestLane_UnknownPathAndMethod(t *testing.T) {
	l := newLane(t, &stubLane{}, "")
	c := l.client(t, gatewaySAN)
	r := l.do(t, c, http.MethodGet, "/iam/v1/auth/me", nil, nil)
	require.Equal(t, http.StatusNotFound, r.status, "«кто я» — маршрут края, не службы")
	r = l.do(t, c, http.MethodGet, "/iam/v1/auth/login", nil, nil)
	require.Equal(t, http.StatusMethodNotAllowed, r.status)
}

// laneRoster — перечень личностей проб полосы (kaname#984): край и сосед
// объявлены парами своих SAN; краем слушатель признаёт только объявленную пару.
func laneRoster(t *testing.T) moduleidentity.Roster {
	t.Helper()
	r, err := moduleidentity.Parse([]string{"kacho/kacho-api-gateway=edge", "kacho/kacho-vpc=module-writer"})
	require.NoError(t, err)
	return r
}

// TestLane_UndeclaredModuleRosterRefusesToBuild — слушатель без перечня
// личностей не строится (kaname#984): по пустому перечню край не признаётся, и
// поднятый слушатель отвергал бы каждый запрос молча.
func TestLane_UndeclaredModuleRosterRefusesToBuild(t *testing.T) {
	_, err := loginlanehttp.New(loginlanehttp.Config{
		SessionTTL:  24 * time.Hour,
		TrustDomain: grpcsrv.NewTrustDomain(trustDomain),
	}, &stubLane{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "module identities must be declared")
}
