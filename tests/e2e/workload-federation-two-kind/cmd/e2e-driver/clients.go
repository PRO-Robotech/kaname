// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP uses HMAC-SHA1 per Kaname Login Lane contract.
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type kanameClients struct {
	pkiDir       string
	grpcAddr     string
	issuanceURL  string
	jwksURL      string
	publicURL    string
	internalURL  string
	loginLaneURL string
	sinkURL      string

	caPool        *x509.CertPool
	publicHTTP    *http.Client // server-tls-only (no client cert)
	serviceHTTP   *http.Client // mTLS with srv.crt (JWKS / managed push)
	edgeHTTP      *http.Client // mTLS with edge.crt (Login Lane + internal REST)
	sinkHTTP      *http.Client // plain loopback control API of e2e-sink
	srvTLSConfig  *tls.Config
	edgeTLSConfig *tls.Config
}

func newKanameClients(pkiDir, grpcAddr, issuanceURL, jwksURL, publicURL, internalURL, loginLaneURL, sinkURL string) (*kanameClients, error) {
	caPEM, err := os.ReadFile(filepath.Join(pkiDir, "ca.crt")) // #nosec G304,G703 -- E2E-стенд читает собственный CA из каталога PKI стенда
	if err != nil {
		return nil, fmt.Errorf("read ca.crt: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("ca.crt has no valid certificates")
	}
	srvCert, err := tls.LoadX509KeyPair(filepath.Join(pkiDir, "srv.crt"), filepath.Join(pkiDir, "srv.key"))
	if err != nil {
		return nil, fmt.Errorf("load srv keypair: %w", err)
	}
	edgeCert, err := tls.LoadX509KeyPair(filepath.Join(pkiDir, "edge.crt"), filepath.Join(pkiDir, "edge.key"))
	if err != nil {
		return nil, fmt.Errorf("load edge keypair: %w", err)
	}

	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	pubTLS := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}
	srvTLS := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{srvCert}, ServerName: "localhost", MinVersion: tls.VersionTLS12}
	edgeTLS := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{edgeCert}, ServerName: "localhost", MinVersion: tls.VersionTLS12}

	return &kanameClients{
		pkiDir:        pkiDir,
		grpcAddr:      grpcAddr,
		issuanceURL:   strings.TrimRight(issuanceURL, "/"),
		jwksURL:       strings.TrimRight(jwksURL, "/"),
		publicURL:     strings.TrimRight(publicURL, "/"),
		internalURL:   strings.TrimRight(internalURL, "/"),
		loginLaneURL:  strings.TrimRight(loginLaneURL, "/"),
		sinkURL:       strings.TrimRight(sinkURL, "/"),
		caPool:        pool,
		srvTLSConfig:  srvTLS,
		edgeTLSConfig: edgeTLS,
		publicHTTP: &http.Client{
			Timeout:       30 * time.Second,
			Transport:     &http.Transport{TLSClientConfig: pubTLS},
			CheckRedirect: noRedirect,
		},
		serviceHTTP: &http.Client{
			Timeout:       30 * time.Second,
			Transport:     &http.Transport{TLSClientConfig: srvTLS},
			CheckRedirect: noRedirect,
		},
		edgeHTTP: &http.Client{
			Timeout:       30 * time.Second,
			Transport:     &http.Transport{TLSClientConfig: edgeTLS},
			CheckRedirect: noRedirect,
		},
		sinkHTTP: &http.Client{Timeout: 15 * time.Second},
	}, nil
}

func (c *kanameClients) doJSON(ctx context.Context, client *http.Client, method, fullURL, bearer string, extraHeaders map[string]string, in, out any) (int, []byte, error) {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
	if err != nil {
		return 0, nil, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req) // #nosec G704 -- E2E-драйвер обращается только к локальным конечным точкам стенда
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if out != nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, out)
	}
	return resp.StatusCode, raw, nil
}

type apiOperation struct {
	ID    string `json:"id"`
	Done  bool   `json:"done"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	Response json.RawMessage `json:"response"`
	Metadata json.RawMessage `json:"metadata"`
}

func (c *kanameClients) awaitOp(ctx context.Context, bearer string, op apiOperation) (apiOperation, error) {
	if op.ID == "" {
		return op, errors.New("operation missing id")
	}
	deadline := time.Now().Add(30 * time.Second)
	for !op.Done {
		if time.Now().After(deadline) {
			return op, fmt.Errorf("operation %s timed out", op.ID)
		}
		time.Sleep(150 * time.Millisecond)
		var next apiOperation
		code, raw, err := c.doJSON(ctx, c.publicHTTP, http.MethodGet, c.publicURL+"/operations/"+url.PathEscape(op.ID), bearer, nil, nil, &next)
		if err != nil {
			return op, err
		}
		if code != http.StatusOK {
			return op, fmt.Errorf("poll operation %s: HTTP %d (%s)", op.ID, code, truncateMsg(raw))
		}
		op = next
	}
	if op.Error != nil {
		return op, fmt.Errorf("operation %s failed: code=%d msg=%s", op.ID, op.Error.Code, op.Error.Message)
	}
	return op, nil
}

// bootstrapInteractiveClient mints the bootstrap SA token over mTLS gRPC :9091
// and creates a confidential OAuth interactive client for human ACR2 ceremonies.
func (c *kanameClients) bootstrapInteractiveClient(ctx context.Context, redirectURI string) (bootstrapToken, clientID, clientSecret string, err error) {
	srvConn, err := grpc.NewClient(c.grpcAddr, grpc.WithTransportCredentials(credentials.NewTLS(c.srvTLSConfig.Clone())))
	if err != nil {
		return "", "", "", fmt.Errorf("dial internal grpc (srv): %w", err)
	}
	defer srvConn.Close()

	bootClient := iamv1.NewInternalBootstrapTokenServiceClient(srvConn)
	mintResp, err := bootClient.MintBootstrapToken(ctx, &iamv1.MintBootstrapTokenRequest{})
	if err != nil {
		return "", "", "", fmt.Errorf("MintBootstrapToken: %w", err)
	}
	if mintResp.GetAccessToken() == "" || mintResp.GetPrincipalId() == "" {
		return "", "", "", errors.New("MintBootstrapToken returned empty access token or principal id")
	}

	edgeConn, err := grpc.NewClient(c.grpcAddr, grpc.WithTransportCredentials(credentials.NewTLS(c.edgeTLSConfig.Clone())))
	if err != nil {
		return "", "", "", fmt.Errorf("dial internal grpc (edge): %w", err)
	}
	defer edgeConn.Close()

	icClient := iamv1.NewInternalInteractiveClientServiceClient(edgeConn)
	mdCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		"x-kacho-principal-type", "service_account",
		"x-kacho-principal-id", mintResp.GetPrincipalId(),
	))
	op, err := icClient.Create(mdCtx, &iamv1.CreateInteractiveClientRequest{
		Name:         "r4-two-kind-e2e-client",
		RedirectUris: []string{redirectURI},
	})
	if err != nil {
		return "", "", "", fmt.Errorf("InternalInteractiveClientService.Create: %w", err)
	}
	if !op.GetDone() || op.GetError() != nil {
		return "", "", "", fmt.Errorf("CreateInteractiveClient operation not done or errored: %v", op.GetError())
	}
	var createResp iamv1.CreateInteractiveClientResponse
	if err := op.GetResponse().UnmarshalTo(&createResp); err != nil {
		return "", "", "", fmt.Errorf("unmarshal CreateInteractiveClientResponse: %w", err)
	}
	cid := createResp.GetInteractiveClient().GetClientId()
	csec := createResp.GetClientSecret()
	if cid == "" || csec == "" {
		return "", "", "", errors.New("CreateInteractiveClient returned empty clientId or clientSecret")
	}
	return mintResp.GetAccessToken(), cid, csec, nil
}

type laneResponse struct {
	Status  int
	Cookies map[string]string
	Body    []byte
}

func (c *kanameClients) laneCall(ctx context.Context, method, path string, body any, cookies map[string]string) (laneResponse, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return laneResponse{}, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.loginLaneURL+path, rdr)
	if err != nil {
		return laneResponse{}, err
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.42")
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if len(cookies) > 0 {
		parts := make([]string, 0, len(cookies))
		for k, v := range cookies {
			parts = append(parts, k+"="+v)
		}
		req.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	resp, err := c.edgeHTTP.Do(req) // #nosec G704 -- E2E-драйвер обращается к локальному Login Lane стенда
	if err != nil {
		return laneResponse{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	outCookies := make(map[string]string)
	for _, sc := range resp.Cookies() {
		outCookies[sc.Name] = sc.Value
	}
	return laneResponse{Status: resp.StatusCode, Cookies: outCookies, Body: raw}, nil
}

type verifiedHumanOwner struct {
	Email      string
	Password   string
	TOTPSecret string
	UserID     string
	AccountID  string
	ACR2Token  string
	IssuedAt   time.Time
}

// registerVerifiedACR2Owner creates a real human account owner via Login Lane
// registration, confirms email via the SMTP verification code, enrolls TOTP
// second factor to raise the session to ACR2, and exchanges a PKCE auth code
// for a verified ACR2 Bearer JWT.
func (c *kanameClients) registerVerifiedACR2Owner(
	ctx context.Context,
	email, clientID, clientSecret, redirectURI string,
) (verifiedHumanOwner, error) {
	passphrase := fmt.Sprintf("R4E2e-%s", randomToken(18))

	// 1. CSRF + Register
	csrfResp, err := c.laneCall(ctx, http.MethodGet, "/iam/v1/auth/csrf?form=register", nil, nil)
	if err != nil || csrfResp.Status != http.StatusOK {
		return verifiedHumanOwner{}, fmt.Errorf("register csrf failed: status=%d err=%v", csrfResp.Status, err)
	}
	var csrfDoc struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.Unmarshal(csrfResp.Body, &csrfDoc)
	formCookie := csrfResp.Cookies["kaname_form"]
	if csrfDoc.CSRFToken == "" || formCookie == "" {
		return verifiedHumanOwner{}, errors.New("register csrf missing token or cookie")
	}

	regResp, err := c.laneCall(ctx, http.MethodPost, "/iam/v1/auth/register", map[string]any{
		"email":     email,
		"password":  passphrase,
		"csrfToken": csrfDoc.CSRFToken,
	}, map[string]string{"kaname_form": formCookie})
	if err != nil || regResp.Status != http.StatusOK {
		return verifiedHumanOwner{}, fmt.Errorf("register owner failed: status=%d body=%s err=%v", regResp.Status, truncateMsg(regResp.Body), err)
	}
	sessCookie := regResp.Cookies["kaname_session"]
	if sessCookie == "" {
		return verifiedHumanOwner{}, errors.New("register did not set kaname_session cookie")
	}

	// 2. Wait for SMTP verification code from e2e-sink
	var verifyCode string
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		var mb struct {
			Count int    `json:"count"`
			Code  string `json:"code"`
		}
		code, _, derr := c.doJSON(ctx, c.sinkHTTP, http.MethodGet, c.sinkURL+"/mailbox/latest?to="+url.QueryEscape(email), "", nil, nil, &mb)
		if derr == nil && code == http.StatusOK && mb.Code != "" {
			verifyCode = mb.Code
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if verifyCode == "" {
		return verifiedHumanOwner{}, errors.New("verification code not received from test mailbox")
	}

	// 3. Confirm email
	vCSRF, err := c.laneCall(ctx, http.MethodGet, "/iam/v1/auth/csrf?form=verify-email-confirm", nil, map[string]string{"kaname_session": sessCookie})
	if err != nil || vCSRF.Status != http.StatusOK {
		return verifiedHumanOwner{}, fmt.Errorf("verify csrf failed: status=%d err=%v", vCSRF.Status, err)
	}
	csrfDoc.CSRFToken = ""
	_ = json.Unmarshal(vCSRF.Body, &csrfDoc)
	vConfirm, err := c.laneCall(ctx, http.MethodPost, "/iam/v1/auth/verify-email/confirm", map[string]any{
		"code":      verifyCode,
		"csrfToken": csrfDoc.CSRFToken,
	}, map[string]string{"kaname_form": vCSRF.Cookies["kaname_form"], "kaname_session": sessCookie})
	if err != nil || vConfirm.Status != http.StatusOK {
		return verifiedHumanOwner{}, fmt.Errorf("verify-email confirm failed: status=%d body=%s err=%v", vConfirm.Status, truncateMsg(vConfirm.Body), err)
	}

	// 3b. Re-authenticate via /iam/v1/auth/login to obtain a fresh verified ACR1 session.
	loginCSRF, err := c.laneCall(ctx, http.MethodGet, "/iam/v1/auth/csrf?form=login", nil, nil)
	if err != nil || loginCSRF.Status != http.StatusOK {
		return verifiedHumanOwner{}, fmt.Errorf("login csrf failed: status=%d err=%v", loginCSRF.Status, err)
	}
	csrfDoc.CSRFToken = ""
	_ = json.Unmarshal(loginCSRF.Body, &csrfDoc)
	loginResp, err := c.laneCall(ctx, http.MethodPost, "/iam/v1/auth/login", map[string]any{
		"email":     email,
		"password":  passphrase,
		"csrfToken": csrfDoc.CSRFToken,
	}, map[string]string{"kaname_form": loginCSRF.Cookies["kaname_form"]})
	if err != nil || loginResp.Status != http.StatusOK {
		return verifiedHumanOwner{}, fmt.Errorf("login after verify failed: status=%d body=%s err=%v", loginResp.Status, truncateMsg(loginResp.Body), err)
	}
	if fresh := loginResp.Cookies["kaname_session"]; fresh != "" {
		sessCookie = fresh
	}

	// 4. Enroll TOTP second factor -> ACR2 session
	sfCSRF, err := c.laneCall(ctx, http.MethodGet, "/iam/v1/auth/csrf?form=second-factor", nil, map[string]string{"kaname_session": sessCookie})
	if err != nil || sfCSRF.Status != http.StatusOK {
		return verifiedHumanOwner{}, fmt.Errorf("second-factor csrf failed: status=%d err=%v", sfCSRF.Status, err)
	}
	csrfDoc.CSRFToken = ""
	_ = json.Unmarshal(sfCSRF.Body, &csrfDoc)
	sfCookies := map[string]string{"kaname_form": sfCSRF.Cookies["kaname_form"], "kaname_session": sessCookie}
	enrollResp, err := c.laneCall(ctx, http.MethodPost, "/iam/v1/auth/second-factor/enroll", map[string]any{
		"csrfToken": csrfDoc.CSRFToken,
	}, sfCookies)
	if err != nil || enrollResp.Status != http.StatusOK {
		return verifiedHumanOwner{}, fmt.Errorf("second-factor enroll failed: status=%d body=%s err=%v", enrollResp.Status, truncateMsg(enrollResp.Body), err)
	}
	var enrollDoc struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(enrollResp.Body, &enrollDoc)
	if enrollDoc.Secret == "" {
		return verifiedHumanOwner{}, errors.New("second-factor enroll returned empty secret")
	}

	totpCode, err := computeTOTP(enrollDoc.Secret, time.Now().UTC())
	if err != nil {
		return verifiedHumanOwner{}, fmt.Errorf("compute TOTP: %w", err)
	}
	confirmResp, err := c.laneCall(ctx, http.MethodPost, "/iam/v1/auth/second-factor/confirm", map[string]any{
		"code":      totpCode,
		"csrfToken": csrfDoc.CSRFToken,
	}, sfCookies)
	if err != nil || confirmResp.Status != http.StatusOK {
		return verifiedHumanOwner{}, fmt.Errorf("second-factor confirm failed: status=%d body=%s err=%v", confirmResp.Status, truncateMsg(confirmResp.Body), err)
	}
	acr2Sess := confirmResp.Cookies["kaname_session"]
	if acr2Sess == "" {
		return verifiedHumanOwner{}, errors.New("second-factor confirm did not re-issue kaname_session")
	}

	// 5. OAuth Authorization Code + PKCE -> ACR2 access token
	verifier := randomToken(32)
	state := randomToken(24)
	chalSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(chalSum[:])
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid"},
		"state":                 {state},
		"code_challenge_method": {"S256"},
		"code_challenge":        {challenge},
	}
	authReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.issuanceURL+"/iam/v1/authorize?"+q.Encode(), nil)
	authReq.Header.Set("Cookie", "kaname_session="+acr2Sess)
	authResp, err := c.publicHTTP.Do(authReq) // #nosec G704 -- E2E-драйвер обращается к локальному issuance-порту стенда
	if err != nil {
		return verifiedHumanOwner{}, fmt.Errorf("authorize request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, authResp.Body)
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusFound {
		return verifiedHumanOwner{}, fmt.Errorf("authorize expected 302, got %d", authResp.StatusCode)
	}
	loc, err := url.Parse(authResp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" || loc.Query().Get("state") != state {
		return verifiedHumanOwner{}, errors.New("authorize redirect missing code or state mismatch")
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {loc.Query().Get("code")},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	tokReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.issuanceURL+"/iam/v1/token", strings.NewReader(form.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	basic := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID) + ":" + url.QueryEscape(clientSecret)))
	tokReq.Header.Set("Authorization", "Basic "+basic)
	tokResp, err := c.publicHTTP.Do(tokReq) // #nosec G704 -- E2E-драйвер обращается к локальному issuance-порту стенда
	if err != nil {
		return verifiedHumanOwner{}, fmt.Errorf("auth-code token exchange failed: %w", err)
	}
	tokRaw, _ := io.ReadAll(io.LimitReader(tokResp.Body, 1<<20))
	_ = tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		return verifiedHumanOwner{}, fmt.Errorf("auth-code token exchange HTTP %d", tokResp.StatusCode)
	}
	var tokDoc struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(tokRaw, &tokDoc)
	if tokDoc.AccessToken == "" {
		return verifiedHumanOwner{}, errors.New("auth-code exchange returned empty access_token")
	}

	// 6. Verify identity via /iam/v1/me and resolve personal account created at registration
	var meDoc struct {
		UserID string `json:"userId"`
	}
	meCode, _, err := c.doJSON(ctx, c.publicHTTP, http.MethodGet, c.publicURL+"/iam/v1/me", tokDoc.AccessToken, nil, nil, &meDoc)
	if err != nil || meCode != http.StatusOK || meDoc.UserID == "" {
		return verifiedHumanOwner{}, fmt.Errorf("/iam/v1/me verification failed: status=%d err=%v", meCode, err)
	}

	var accountID string
	acctDeadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(acctDeadline) {
		var listDoc struct {
			Accounts []struct {
				ID          string `json:"id"`
				OwnerUserID string `json:"ownerUserId"`
			} `json:"accounts"`
		}
		code, _, lerr := c.doJSON(ctx, c.publicHTTP, http.MethodGet, c.publicURL+"/iam/v1/accounts?pageSize=100", tokDoc.AccessToken, nil, nil, &listDoc)
		if lerr == nil && code == http.StatusOK {
			for _, a := range listDoc.Accounts {
				if a.OwnerUserID == meDoc.UserID {
					accountID = a.ID
					break
				}
			}
		}
		if accountID != "" {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if accountID == "" {
		return verifiedHumanOwner{}, fmt.Errorf("could not resolve personal account for user %s", meDoc.UserID)
	}

	return verifiedHumanOwner{
		Email:      email,
		Password:   passphrase,
		TOTPSecret: enrollDoc.Secret,
		UserID:     meDoc.UserID,
		AccountID:  accountID,
		ACR2Token:  tokDoc.AccessToken,
		IssuedAt:   time.Now().UTC(),
	}, nil
}

// refreshOwnerACR2 performs a fresh Login Lane password + TOTP login and PKCE
// exchange so protected trust-control commands remain inside Kaname's 15m
// SelfServiceFreshness window even after long kubelet rotation waits.
func (c *kanameClients) refreshOwnerACR2(
	ctx context.Context,
	owner *verifiedHumanOwner,
	clientID, clientSecret, redirectURI string,
) error {
	loginCSRF, err := c.laneCall(ctx, http.MethodGet, "/iam/v1/auth/csrf?form=login", nil, nil)
	if err != nil || loginCSRF.Status != http.StatusOK {
		return fmt.Errorf("refresh login csrf failed: status=%d err=%v", loginCSRF.Status, err)
	}
	var csrfDoc struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.Unmarshal(loginCSRF.Body, &csrfDoc)
	totpCode, err := computeTOTP(owner.TOTPSecret, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("refresh compute TOTP: %w", err)
	}
	type secondFactorBody struct {
		Method string `json:"method"`
		Code   string `json:"code"`
	}
	type loginRefreshBody struct {
		Email        string           `json:"email"`
		Password     string           `json:"password"`
		CSRFToken    string           `json:"csrfToken"`
		SecondFactor secondFactorBody `json:"secondFactor"`
	}
	loginResp, err := c.laneCall(ctx, http.MethodPost, "/iam/v1/auth/login", loginRefreshBody{
		Email:        owner.Email,
		Password:     owner.Password,
		CSRFToken:    csrfDoc.CSRFToken,
		SecondFactor: secondFactorBody{Method: "totp", Code: totpCode},
	}, map[string]string{"kaname_form": loginCSRF.Cookies["kaname_form"]})
	if err != nil || loginResp.Status != http.StatusOK {
		return fmt.Errorf("refresh login with TOTP failed: status=%d body=%s err=%v", loginResp.Status, truncateMsg(loginResp.Body), err)
	}
	acr2Sess := loginResp.Cookies["kaname_session"]
	if acr2Sess == "" {
		return errors.New("refresh login did not issue kaname_session cookie")
	}

	verifier := randomToken(32)
	state := randomToken(24)
	chalSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(chalSum[:])
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid"},
		"state":                 {state},
		"code_challenge_method": {"S256"},
		"code_challenge":        {challenge},
	}
	authReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.issuanceURL+"/iam/v1/authorize?"+q.Encode(), nil)
	authReq.Header.Set("Cookie", "kaname_session="+acr2Sess)
	authResp, err := c.publicHTTP.Do(authReq) // #nosec G704 -- E2E-драйвер обновляет свежую ACR2-сессию на стенде
	if err != nil {
		return fmt.Errorf("refresh authorize failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, authResp.Body)
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusFound {
		return fmt.Errorf("refresh authorize expected 302, got %d", authResp.StatusCode)
	}
	loc, err := url.Parse(authResp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" || loc.Query().Get("state") != state {
		return errors.New("refresh authorize redirect missing code or state mismatch")
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {loc.Query().Get("code")},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	tokReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.issuanceURL+"/iam/v1/token", strings.NewReader(form.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	basic := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID) + ":" + url.QueryEscape(clientSecret)))
	tokReq.Header.Set("Authorization", "Basic "+basic)
	tokResp, err := c.publicHTTP.Do(tokReq) // #nosec G704 -- E2E-драйвер обменивает PKCE-код на свежий ACR2 токен
	if err != nil {
		return fmt.Errorf("refresh token exchange failed: %w", err)
	}
	tokRaw, _ := io.ReadAll(io.LimitReader(tokResp.Body, 1<<20))
	_ = tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		return fmt.Errorf("refresh token exchange HTTP %d", tokResp.StatusCode)
	}
	var tokDoc struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(tokRaw, &tokDoc)
	if tokDoc.AccessToken == "" {
		return errors.New("refresh token exchange returned empty access_token")
	}
	owner.ACR2Token = tokDoc.AccessToken
	owner.IssuedAt = time.Now().UTC()
	return nil
}

func (c *kanameClients) internalCheck(ctx context.Context, subjectID, relation, object string) (bool, error) {
	var resp struct {
		Allowed bool `json:"allowed"`
	}
	code, raw, err := c.doJSON(ctx, c.edgeHTTP, http.MethodPost, c.internalURL+"/iam/v1/internal/iam:check", "", nil, map[string]any{
		"subjectId": subjectID,
		"relation":  relation,
		"object":    object,
	}, &resp)
	if err != nil {
		return false, err
	}
	if code != http.StatusOK {
		return false, fmt.Errorf("InternalIAMService.Check HTTP %d: %s", code, truncateMsg(raw))
	}
	return resp.Allowed, nil
}

func computeTOTP(secretB32 string, now time.Time) (string, error) {
	norm := strings.ToUpper(strings.TrimSpace(secretB32))
	if rem := len(norm) % 8; rem != 0 {
		norm += strings.Repeat("=", 8-rem)
	}
	key, err := base32.StdEncoding.DecodeString(norm)
	if err != nil {
		return "", err
	}
	step := uint64(now.Unix() / 30) // #nosec G115 -- текущая эпоха Unix неотрицательна
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], step)
	mac := hmac.New(sha1.New, key) // #nosec G401 -- RFC 6238 TOTP требует HMAC-SHA1
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code), nil
}

func randomToken(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func truncateMsg(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 220 {
		return s[:220] + "..."
	}
	return s
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type kubeCluster struct {
	Name       string
	Kubeconfig string
}

func (k kubeCluster) kubectl(ctx context.Context, stdin string, args ...string) (string, error) {
	full := append([]string{"--kubeconfig", k.Kubeconfig}, args...)
	cmd := exec.CommandContext(ctx, "kubectl", full...) // #nosec G204 -- E2E-драйвер вызывает kubectl к локальным кластерам kind без оболочки
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("kubectl [%s] %v failed: %w (stderr: %s)", k.Name, args, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func (k kubeCluster) serverVersion(ctx context.Context) (string, error) {
	out, err := k.kubectl(ctx, "", "version", "-o", "json")
	if err != nil {
		return "", err
	}
	var doc struct {
		ServerVersion struct {
			GitVersion string `json:"gitVersion"`
		} `json:"serverVersion"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return "", err
	}
	return doc.ServerVersion.GitVersion, nil
}

func (k kubeCluster) fetchOIDCAndJWKS(ctx context.Context) (issuer string, jwksRaw []byte, thumbprints []string, err error) {
	discOut, err := k.kubectl(ctx, "", "get", "--raw", "/.well-known/openid-configuration")
	if err != nil {
		return "", nil, nil, err
	}
	var disc struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal([]byte(discOut), &disc); err != nil || disc.Issuer == "" {
		return "", nil, nil, fmt.Errorf("parse OIDC discovery for %s: %v", k.Name, err)
	}
	jwksOut, err := k.kubectl(ctx, "", "get", "--raw", "/openid/v1/jwks")
	if err != nil {
		return "", nil, nil, err
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal([]byte(jwksOut), &set); err != nil || len(set.Keys) == 0 {
		return "", nil, nil, fmt.Errorf("parse JWKS for %s: %v", k.Name, err)
	}
	for _, rawKey := range set.Keys {
		var m map[string]any
		if err := json.Unmarshal(rawKey, &m); err != nil {
			continue
		}
		kid, _ := m["kid"].(string)
		thumbprints = append(thumbprints, fmt.Sprintf("kid=%s sha256=%s", kid, sha256Hex(rawKey)[:16]))
	}
	return disc.Issuer, []byte(jwksOut), thumbprints, nil
}

func (k kubeCluster) applyNamespaceAndCA(ctx context.Context, ns, caPEM string) error {
	nsYAML := fmt.Sprintf("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n", ns)
	if _, err := k.kubectl(ctx, nsYAML, "apply", "-f", "-"); err != nil {
		return err
	}
	cmArgs := []string{"-n", ns, "create", "configmap", "kaname-ca", "--from-literal=ca.crt=" + caPEM, "--dry-run=client", "-o", "yaml"}
	cmYAML, err := k.kubectl(ctx, "", cmArgs...)
	if err != nil {
		return err
	}
	_, err = k.kubectl(ctx, cmYAML, "apply", "-f", "-")
	return err
}

func (k kubeCluster) ensureServiceAccount(ctx context.Context, ns, name string) (string, error) {
	saYAML := fmt.Sprintf("apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: %s\n  namespace: %s\nautomountServiceAccountToken: false\n", name, ns)
	if _, err := k.kubectl(ctx, saYAML, "apply", "-f", "-"); err != nil {
		return "", err
	}
	uid, err := k.kubectl(ctx, "", "-n", ns, "get", "sa", name, "-o", "jsonpath={.metadata.uid}")
	if err != nil {
		return "", err
	}
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return "", fmt.Errorf("empty UID for %s/%s/%s", k.Name, ns, name)
	}
	return uid, nil
}

func (k kubeCluster) deployProbePod(ctx context.Context, ns, podName, saName, audience string, expSeconds int) error {
	podYAML := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: %s
spec:
  serviceAccountName: %s
  automountServiceAccountToken: false
  restartPolicy: Always
  containers:
    - name: probe
      image: kaname-r4-probe:local
      imagePullPolicy: Never
      args: ["serve"]
      env:
        - name: PROBE_TOKEN_FILE
          value: /var/run/secrets/r4/token
        - name: PROBE_CA_FILE
          value: /etc/kaname-ca/ca.crt
        - name: PROBE_ISSUANCE_URL
          value: https://kaname.e2e.internal:9096
        - name: PROBE_PUBLIC_API_URL
          value: https://kaname.e2e.internal:9098
        - name: PROBE_AUDIENCE
          value: https://kaname.local
      volumeMounts:
        - name: r4-token
          mountPath: /var/run/secrets/r4
          readOnly: true
        - name: kaname-ca
          mountPath: /etc/kaname-ca
          readOnly: true
  volumes:
    - name: r4-token
      projected:
        sources:
          - serviceAccountToken:
              audience: %q
              expirationSeconds: %d
              path: token
    - name: kaname-ca
      configMap:
        name: kaname-ca
`, podName, ns, saName, audience, expSeconds)
	if _, err := k.kubectl(ctx, podYAML, "apply", "-f", "-"); err != nil {
		return err
	}
	_, err := k.kubectl(ctx, "", "-n", ns, "wait", "--for=condition=Ready", "pod/"+podName, "--timeout=120s")
	return err
}

func (k kubeCluster) probeCall(ctx context.Context, ns, podName, method, path string, in, out any) error {
	args := []string{"-n", ns, "exec", podName, "--", "/usr/local/bin/workload-probe", "call", method, path}
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		args = append(args, string(raw))
	}
	stdout, err := k.kubectl(ctx, "", args...)
	if err != nil {
		return err
	}
	if out != nil {
		if err := json.Unmarshal([]byte(stdout), out); err != nil {
			return fmt.Errorf("parse probe response from %s/%s %s: %w (raw=%s)", k.Name, podName, path, err, truncateMsg([]byte(stdout)))
		}
	}
	return nil
}
