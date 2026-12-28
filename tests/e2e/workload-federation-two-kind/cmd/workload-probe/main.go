// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command workload-probe runs inside kind Pods during the R4 two-cluster
// workload federation E2E test. It reads only the kubelet-projected
// ServiceAccount token and the mounted Kaname CA bundle, exchanges tokens over
// strict TLS (no redirects), holds the active Kaname access token strictly in
// RAM, and answers sanitized control queries on loopback 127.0.0.1:18080.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultListenAddr    = "127.0.0.1:18080"
	defaultProjectedPath = "/var/run/secrets/r4/token"
	defaultCAFile        = "/etc/kaname-ca/ca.crt"
	defaultIssuanceURL   = "https://kaname.e2e.internal:9096"
	defaultPublicAPIURL  = "https://kaname.e2e.internal:9098"
	defaultAudience      = "https://kaname.local"

	rfc8693GrantExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	rfc8693SubjectJWT    = "urn:ietf:params:oauth:token-type:jwt"
)

var errRedirectForbidden = errors.New("http redirects are forbidden")

type probeState struct {
	tokenFile    string
	caFile       string
	issuanceURL  string
	publicAPIURL string
	audience     string
	client       *http.Client

	mu                sync.RWMutex
	activeAccessToken string
	activeJTI         string
	activeSub         string
	activeExp         int64
	snapshotProjJWT   string
	snapshotProjHash  string
}

type tokenMetaResp struct {
	SHA256Prefix string   `json:"sha256_prefix"`
	Issuer       string   `json:"iss"`
	Subject      string   `json:"sub"`
	Audience     []string `json:"aud"`
	IAT          int64    `json:"iat"`
	EXP          int64    `json:"exp"`
	K8sNamespace string   `json:"k8s_namespace,omitempty"`
	K8sSAName    string   `json:"k8s_sa_name,omitempty"`
	K8sSAUID     string   `json:"k8s_sa_uid,omitempty"`
}

type exchangeReq struct {
	Store       *bool  `json:"store,omitempty"`
	Audience    string `json:"audience,omitempty"`
	EndpointURL string `json:"endpoint_url,omitempty"`
}

type exchangeResp struct {
	HTTPStatus          int      `json:"http_status"`
	ErrorCode           string   `json:"error_code,omitempty"`
	ErrorDescription    string   `json:"error_description,omitempty"`
	ProjectedSHA256     string   `json:"projected_sha256_prefix,omitempty"`
	AccessSHA256Prefix  string   `json:"access_sha256_prefix,omitempty"`
	TokenType           string   `json:"token_type,omitempty"`
	IssuedTokenType     string   `json:"issued_token_type,omitempty"`
	ExpiresIn           int      `json:"expires_in,omitempty"`
	JTI                 string   `json:"jti,omitempty"`
	Subject             string   `json:"sub,omitempty"`
	PrincipalType       string   `json:"principal_type,omitempty"`
	Audience            []string `json:"aud,omitempty"`
	EXP                 int64    `json:"exp,omitempty"`
	FedMode             string   `json:"kaname_fed_mode,omitempty"`
	FedProvider         string   `json:"kaname_fed_provider,omitempty"`
	FedPolicyVersion    int64    `json:"kaname_fed_policy_version,omitempty"`
	FedSourceKeyID      string   `json:"kaname_fed_source_key_id,omitempty"`
	StoredAsActiveToken bool     `json:"stored_as_active_token"`
}

type projectGetReq struct {
	ProjectID string `json:"project_id"`
}

type projectGetResp struct {
	HTTPStatus  int    `json:"http_status"`
	ProjectID   string `json:"project_id,omitempty"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	ActiveJTI   string `json:"active_jti,omitempty"`
	ErrorMsg    string `json:"error_message,omitempty"`
}

type projectUpdateReq struct {
	ProjectID   string `json:"project_id"`
	Description string `json:"description"`
}

type projectUpdateResp struct {
	HTTPStatus     int    `json:"http_status"`
	OperationID    string `json:"operation_id,omitempty"`
	OperationDone  bool   `json:"operation_done"`
	OperationError int    `json:"operation_error_code,omitempty"`
	ActiveJTI      string `json:"active_jti,omitempty"`
	ErrorMsg       string `json:"error_message,omitempty"`
}

type transportNegReq struct {
	TargetURL string `json:"target_url"`
}

type transportNegResp struct {
	Rejected   bool   `json:"rejected"`
	HTTPStatus int    `json:"http_status,omitempty"`
	ErrClass   string `json:"err_class,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: workload-probe <serve|call>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		if err := runServe(); err != nil {
			fmt.Fprintf(os.Stderr, "workload-probe serve error: %v\n", err)
			os.Exit(1)
		}
	case "call":
		if err := runCall(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "workload-probe call error: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		os.Exit(2)
	}
}

func runCall(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: workload-probe call <METHOD> <PATH> [JSON_BODY]")
	}
	method := args[0]
	path := args[1]
	var body io.Reader
	if len(args) >= 3 && args[2] != "" {
		body = strings.NewReader(args[2])
	}
	req, err := http.NewRequest(method, "http://"+defaultListenAddr+path, body) // #nosec G704 -- E2E-зонд обращается только к локальному loopback-контроллеру 127.0.0.1:18080
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req) // #nosec G704 -- E2E-зонд обращается к локальному loopback-контроллеру 127.0.0.1:18080
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	_, _ = os.Stdout.Write(raw)
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		_, _ = os.Stdout.Write([]byte{'\n'})
	}
	if resp.StatusCode >= 500 {
		return fmt.Errorf("probe control HTTP %d", resp.StatusCode)
	}
	return nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func runServe() error {
	st := &probeState{
		tokenFile:    envOr("PROBE_TOKEN_FILE", defaultProjectedPath),
		caFile:       envOr("PROBE_CA_FILE", defaultCAFile),
		issuanceURL:  strings.TrimRight(envOr("PROBE_ISSUANCE_URL", defaultIssuanceURL), "/"),
		publicAPIURL: strings.TrimRight(envOr("PROBE_PUBLIC_API_URL", defaultPublicAPIURL), "/"),
		audience:     envOr("PROBE_AUDIENCE", defaultAudience),
	}
	caPEM, err := os.ReadFile(st.caFile) // #nosec G304,G703 -- E2E-зонд читает смонтированный ConfigMap CA стенда
	if err != nil {
		return fmt.Errorf("read CA bundle %s: %w", st.caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("CA bundle contains no valid certificates")
	}
	st.client = &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			Proxy:                 nil,
			TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errRedirectForbidden
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("/token-meta", st.handleTokenMeta)
	mux.HandleFunc("/snapshot-projected", st.handleSnapshotProjected)
	mux.HandleFunc("/exchange", st.handleExchange)
	mux.HandleFunc("/exchange-snapshot", st.handleExchangeSnapshot)
	mux.HandleFunc("/test-rfc8693-contract", st.handleRFC8693Contract)
	mux.HandleFunc("/project-get", st.handleProjectGet)
	mux.HandleFunc("/project-update", st.handleProjectUpdate)
	mux.HandleFunc("/test-untrusted-tls", st.handleTransportNegative)
	mux.HandleFunc("/test-redirect-refusal", st.handleTransportNegative)

	srv := &http.Server{
		Addr:              defaultListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv.ListenAndServe()
}

func (s *probeState) readProjectedToken() (string, string, error) {
	raw, err := os.ReadFile(s.tokenFile) // #nosec G304,G703 -- E2E-зонд читает смонтированный projected ServiceAccount token
	if err != nil {
		return "", "", err
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", "", errors.New("projected token file is empty")
	}
	return tok, sha256Prefix(tok), nil
}

func (s *probeState) handleTokenMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	tok, prefix, err := s.readProjectedToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	claims, err := parseJWTClaims(tok)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	resp := tokenMetaResp{
		SHA256Prefix: prefix,
		Issuer:       stringClaim(claims, "iss"),
		Subject:      stringClaim(claims, "sub"),
		Audience:     audClaim(claims),
		IAT:          int64Claim(claims, "iat"),
		EXP:          int64Claim(claims, "exp"),
	}
	if k8s, ok := claims["kubernetes.io"].(map[string]any); ok {
		resp.K8sNamespace = stringClaim(k8s, "namespace")
		if sa, ok := k8s["serviceaccount"].(map[string]any); ok {
			resp.K8sSAName = stringClaim(sa, "name")
			resp.K8sSAUID = stringClaim(sa, "uid")
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *probeState) handleExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	var req exchangeReq
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
	}
	storeToken := true
	if req.Store != nil {
		storeToken = *req.Store
	}
	targetAud := s.audience
	if strings.TrimSpace(req.Audience) != "" {
		targetAud = strings.TrimSpace(req.Audience)
	}
	endpoint := s.issuanceURL + "/iam/v1/token"
	if strings.TrimSpace(req.EndpointURL) != "" {
		endpoint = strings.TrimSpace(req.EndpointURL)
	}

	projJWT, projPrefix, err := s.readProjectedToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	form := url.Values{
		"grant_type":         {rfc8693GrantExchange},
		"subject_token_type": {rfc8693SubjectJWT},
		"subject_token":      {projJWT},
		"audience":           {targetAud},
	}
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	httpResp, err := s.client.Do(httpReq) // #nosec G704 -- E2E-зонд обращается к стенду Kaname без редиректов
	if err != nil {
		writeJSON(w, http.StatusOK, exchangeResp{
			HTTPStatus:      0,
			ErrorCode:       "transport_error",
			ProjectedSHA256: projPrefix,
		})
		return
	}
	defer httpResp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))

	if httpResp.StatusCode != http.StatusOK {
		var errDoc struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(raw, &errDoc)
		writeJSON(w, http.StatusOK, exchangeResp{
			HTTPStatus:       httpResp.StatusCode,
			ErrorCode:        errDoc.Error,
			ErrorDescription: errDoc.ErrorDescription,
			ProjectedSHA256:  projPrefix,
		})
		return
	}

	var okDoc struct {
		AccessToken     string `json:"access_token"`
		IssuedTokenType string `json:"issued_token_type"`
		TokenType       string `json:"token_type"`
		ExpiresIn       int    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &okDoc); err != nil || okDoc.AccessToken == "" {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "malformed token response"})
		return
	}
	claims, err := parseJWTClaims(okDoc.AccessToken)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot parse issued JWT claims"})
		return
	}

	jti := stringClaim(claims, "jti")
	sub := stringClaim(claims, "sub")
	exp := int64Claim(claims, "exp")
	if storeToken {
		s.mu.Lock()
		s.activeAccessToken = okDoc.AccessToken
		s.activeJTI = jti
		s.activeSub = sub
		s.activeExp = exp
		s.mu.Unlock()
	}

	writeJSON(w, http.StatusOK, exchangeResp{
		HTTPStatus:          httpResp.StatusCode,
		ProjectedSHA256:     projPrefix,
		AccessSHA256Prefix:  sha256Prefix(okDoc.AccessToken),
		TokenType:           okDoc.TokenType,
		IssuedTokenType:     okDoc.IssuedTokenType,
		ExpiresIn:           okDoc.ExpiresIn,
		JTI:                 jti,
		Subject:             sub,
		PrincipalType:       stringClaim(claims, "kaname_principal_type"),
		Audience:            audClaim(claims),
		EXP:                 exp,
		FedMode:             stringClaim(claims, "kaname_fed_mode"),
		FedProvider:         stringClaim(claims, "kaname_fed_provider_id"),
		FedPolicyVersion:    int64Claim(claims, "kaname_fed_policy_version"),
		FedSourceKeyID:      stringClaim(claims, "kaname_fed_source_key_id"),
		StoredAsActiveToken: storeToken,
	})
}

func (s *probeState) getActiveToken() (string, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeAccessToken, s.activeJTI
}

func (s *probeState) handleProjectGet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	var req projectGetReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || req.ProjectID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "project_id required"})
		return
	}
	tok, jti := s.getActiveToken()
	if tok == "" {
		writeJSON(w, http.StatusPreconditionFailed, map[string]string{"error": "no active token in memory"})
		return
	}
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, s.publicAPIURL+"/iam/v1/projects/"+url.PathEscape(req.ProjectID), nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	httpReq.Header.Set("Authorization", "Bearer "+tok)
	httpResp, err := s.client.Do(httpReq) // #nosec G704 -- E2E-зонд обращается к стенду Kaname без редиректов
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "project get transport error"})
		return
	}
	defer httpResp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))

	out := projectGetResp{
		HTTPStatus: httpResp.StatusCode,
		ActiveJTI:  jti,
	}
	if httpResp.StatusCode == http.StatusOK {
		var prj struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		_ = json.Unmarshal(raw, &prj)
		out.ProjectID = prj.ID
		out.Name = prj.Name
		out.Description = prj.Description
	} else {
		var errDoc struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &errDoc)
		out.ErrorMsg = errDoc.Message
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *probeState) handleProjectUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	var req projectUpdateReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || req.ProjectID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "project_id required"})
		return
	}
	tok, jti := s.getActiveToken()
	if tok == "" {
		writeJSON(w, http.StatusPreconditionFailed, map[string]string{"error": "no active token in memory"})
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"updateMask":  "description",
		"description": req.Description,
	})
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodPatch,
		s.publicAPIURL+"/iam/v1/projects/"+url.PathEscape(req.ProjectID), bytes.NewReader(payload))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	httpReq.Header.Set("Authorization", "Bearer "+tok)
	httpReq.Header.Set("Content-Type", "application/json")
	httpResp, err := s.client.Do(httpReq) // #nosec G704 -- E2E-зонд обращается к стенду Kaname без редиректов
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "project update transport error"})
		return
	}
	defer httpResp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))

	out := projectUpdateResp{
		HTTPStatus: httpResp.StatusCode,
		ActiveJTI:  jti,
	}
	if httpResp.StatusCode != http.StatusOK {
		var errDoc struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &errDoc)
		out.ErrorMsg = errDoc.Message
		writeJSON(w, http.StatusOK, out)
		return
	}
	var op struct {
		ID    string `json:"id"`
		Done  bool   `json:"done"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &op)
	out.OperationID = op.ID
	out.OperationDone = op.Done
	if op.Error != nil {
		out.OperationError = op.Error.Code
		out.ErrorMsg = op.Error.Message
	}
	if op.ID != "" && !op.Done {
		pollCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		for !out.OperationDone {
			select {
			case <-pollCtx.Done():
				writeJSON(w, http.StatusOK, out)
				return
			case <-time.After(150 * time.Millisecond):
			}
			pReq, _ := http.NewRequestWithContext(pollCtx, http.MethodGet, s.publicAPIURL+"/operations/"+url.PathEscape(op.ID), nil)
			pReq.Header.Set("Authorization", "Bearer "+tok)
			pResp, perr := s.client.Do(pReq) // #nosec G704 -- E2E-зонд опрашивает операцию на стенде Kaname без редиректов
			if perr != nil {
				break
			}
			pRaw, _ := io.ReadAll(io.LimitReader(pResp.Body, 1<<20))
			_ = pResp.Body.Close()
			if pResp.StatusCode != http.StatusOK {
				break
			}
			op.Error = nil
			_ = json.Unmarshal(pRaw, &op)
			out.OperationDone = op.Done
			if op.Error != nil {
				out.OperationError = op.Error.Code
				out.ErrorMsg = op.Error.Message
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *probeState) handleTransportNegative(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	var req transportNegReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || req.TargetURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_url required"})
		return
	}
	projJWT, _, err := s.readProjectedToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	form := url.Values{
		"grant_type":         {rfc8693GrantExchange},
		"subject_token_type": {rfc8693SubjectJWT},
		"subject_token":      {projJWT},
		"audience":           {s.audience},
	}
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, req.TargetURL, strings.NewReader(form.Encode()))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.client.Do(httpReq) // #nosec G704 -- негативный E2E-тест транспорта (проверка отказа на недоверенный TLS и редирект)
	if err != nil {
		class := "transport_rejected"
		if errors.Is(err, errRedirectForbidden) {
			class = "redirect_forbidden"
		} else {
			var certErr x509.UnknownAuthorityError
			var hostErr x509.HostnameError
			if errors.As(err, &certErr) || errors.As(err, &hostErr) {
				class = "tls_untrusted_certificate"
			}
		}
		writeJSON(w, http.StatusOK, transportNegResp{
			Rejected: true,
			ErrClass: class,
		})
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	writeJSON(w, http.StatusOK, transportNegResp{
		Rejected:   false,
		HTTPStatus: resp.StatusCode,
	})
}

func (s *probeState) handleSnapshotProjected(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	tok, prefix, err := s.readProjectedToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.snapshotProjJWT = tok
	s.snapshotProjHash = prefix
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"sha256_prefix": prefix,
	})
}

func (s *probeState) handleExchangeSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	s.mu.RLock()
	projJWT := s.snapshotProjJWT
	projPrefix := s.snapshotProjHash
	s.mu.RUnlock()
	if projJWT == "" {
		writeJSON(w, http.StatusPreconditionFailed, map[string]string{"error": "no snapshot projected token in memory"})
		return
	}
	form := url.Values{
		"grant_type":         {rfc8693GrantExchange},
		"subject_token_type": {rfc8693SubjectJWT},
		"subject_token":      {projJWT},
		"audience":           {s.audience},
	}
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.issuanceURL+"/iam/v1/token", strings.NewReader(form.Encode()))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpResp, err := s.client.Do(httpReq) // #nosec G704 -- E2E-зонд проверяет отказ по старому projected JWT после отзыва
	if err != nil {
		writeJSON(w, http.StatusOK, exchangeResp{HTTPStatus: 0, ErrorCode: "transport_error", ProjectedSHA256: projPrefix})
		return
	}
	defer httpResp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
	var errDoc struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &errDoc)
	writeJSON(w, http.StatusOK, exchangeResp{
		HTTPStatus:       httpResp.StatusCode,
		ErrorCode:        errDoc.Error,
		ErrorDescription: errDoc.ErrorDescription,
		ProjectedSHA256:  projPrefix,
	})
}

type rfc8693ContractResp struct {
	Passed                   bool   `json:"passed"`
	PositiveHTTPStatus       int    `json:"positive_http_status"`
	CacheControl             string `json:"cache_control"`
	Pragma                   string `json:"pragma"`
	TokenType                string `json:"token_type"`
	IssuedTokenType          string `json:"issued_token_type"`
	ExpiresIn                int    `json:"expires_in"`
	UnsupportedGrantStatus   int    `json:"unsupported_grant_status"`
	UnsupportedGrantError    string `json:"unsupported_grant_error"`
	AssertionSmuggleStatus   int    `json:"assertion_smuggle_status"`
	AssertionSmuggleError    string `json:"assertion_smuggle_error"`
	ForbiddenParamStatus     int    `json:"forbidden_param_status"`
	ForbiddenParamError      string `json:"forbidden_param_error"`
	InvalidTargetStatus      int    `json:"invalid_target_status"`
	InvalidTargetError       string `json:"invalid_target_error"`
	QueryParamSmuggleStatus  int    `json:"query_param_smuggle_status"`
	QueryParamSmuggleError   string `json:"query_param_smuggle_error"`
	DiscoveryAdvertisesGrant bool   `json:"discovery_advertises_grant"`
	FailureDetail            string `json:"failure_detail,omitempty"`
}

func (s *probeState) handleRFC8693Contract(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	projJWT, _, err := s.readProjectedToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	endpoint := s.issuanceURL + "/iam/v1/token"
	postForm := func(targetURL string, form url.Values) (int, http.Header, []byte, error) {
		req, rerr := http.NewRequestWithContext(r.Context(), http.MethodPost, targetURL, strings.NewReader(form.Encode()))
		if rerr != nil {
			return 0, nil, nil, rerr
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, derr := s.client.Do(req) // #nosec G704 -- E2E-зонд проверяет HTTP-контракт RFC 8693 стенда Kaname без редиректов
		if derr != nil {
			return 0, nil, nil, derr
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, resp.Header, body, nil
	}
	parseErrCode := func(raw []byte) string {
		var d struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &d)
		return d.Error
	}

	var out rfc8693ContractResp

	// 1. Discovery advertises token-exchange grant when enabled.
	if discReq, derr := http.NewRequestWithContext(r.Context(), http.MethodGet, s.issuanceURL+"/.well-known/oauth-authorization-server", nil); derr == nil {
		if discResp, cerr := s.client.Do(discReq); cerr == nil { // #nosec G704 -- E2E-зонд читает OAuth discovery стенда Kaname
			discBody, _ := io.ReadAll(io.LimitReader(discResp.Body, 1<<20))
			_ = discResp.Body.Close()
			var discDoc struct {
				GrantTypesSupported []string `json:"grant_types_supported"`
			}
			if json.Unmarshal(discBody, &discDoc) == nil {
				for _, gt := range discDoc.GrantTypesSupported {
					if gt == rfc8693GrantExchange {
						out.DiscoveryAdvertisesGrant = true
					}
				}
			}
		}
	}

	// 2. Positive raw HTTP RFC 8693 exchange (headers + exact JSON contract, zero SDK).
	posCode, posHdr, posRaw, err := postForm(endpoint, url.Values{
		"grant_type":           {rfc8693GrantExchange},
		"subject_token_type":   {rfc8693SubjectJWT},
		"subject_token":        {projJWT},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"audience":             {s.audience},
	})
	if err != nil {
		out.FailureDetail = "positive exchange transport error"
		writeJSON(w, http.StatusOK, out)
		return
	}
	out.PositiveHTTPStatus = posCode
	out.CacheControl = posHdr.Get("Cache-Control")
	out.Pragma = posHdr.Get("Pragma")
	var posDoc struct {
		AccessToken     string `json:"access_token"`
		IssuedTokenType string `json:"issued_token_type"`
		TokenType       string `json:"token_type"`
		ExpiresIn       int    `json:"expires_in"`
	}
	_ = json.Unmarshal(posRaw, &posDoc)
	out.TokenType = posDoc.TokenType
	out.IssuedTokenType = posDoc.IssuedTokenType
	out.ExpiresIn = posDoc.ExpiresIn

	// 3. Unsupported grant_type -> 400 unsupported_grant_type.
	c1, _, r1, err := postForm(endpoint, url.Values{
		"grant_type":         {"urn:example:unsupported"},
		"subject_token_type": {rfc8693SubjectJWT},
		"subject_token":      {projJWT},
	})
	if err == nil {
		out.UnsupportedGrantStatus = c1
		out.UnsupportedGrantError = parseErrCode(r1)
	}

	// 4. assertion instead of subject_token -> 400 invalid_request.
	c2, _, r2, err := postForm(endpoint, url.Values{
		"grant_type":         {rfc8693GrantExchange},
		"subject_token_type": {rfc8693SubjectJWT},
		"assertion":          {projJWT},
		"audience":           {s.audience},
	})
	if err == nil {
		out.AssertionSmuggleStatus = c2
		out.AssertionSmuggleError = parseErrCode(r2)
	}

	// 5. Forbidden RFC 8693 parameters (actor_token / scope) -> 400 invalid_request.
	c3, _, r3, err := postForm(endpoint, url.Values{
		"grant_type":         {rfc8693GrantExchange},
		"subject_token_type": {rfc8693SubjectJWT},
		"subject_token":      {projJWT},
		"audience":           {s.audience},
		"scope":              {"admin"},
	})
	if err == nil {
		out.ForbiddenParamStatus = c3
		out.ForbiddenParamError = parseErrCode(r3)
	}

	// 6. Disallowed output audience -> 400 invalid_target.
	c4, _, r4, err := postForm(endpoint, url.Values{
		"grant_type":         {rfc8693GrantExchange},
		"subject_token_type": {rfc8693SubjectJWT},
		"subject_token":      {projJWT},
		"audience":           {"https://disallowed-target.example.invalid"},
	})
	if err == nil {
		out.InvalidTargetStatus = c4
		out.InvalidTargetError = parseErrCode(r4)
	}

	// 7. Query parameter smuggling -> 400 invalid_request.
	c5, _, r5, err := postForm(endpoint+"?audience="+url.QueryEscape(s.audience), url.Values{
		"grant_type":         {rfc8693GrantExchange},
		"subject_token_type": {rfc8693SubjectJWT},
		"subject_token":      {projJWT},
	})
	if err == nil {
		out.QueryParamSmuggleStatus = c5
		out.QueryParamSmuggleError = parseErrCode(r5)
	}

	out.Passed = out.DiscoveryAdvertisesGrant &&
		out.PositiveHTTPStatus == http.StatusOK &&
		strings.Contains(strings.ToLower(out.CacheControl), "no-store") &&
		strings.Contains(strings.ToLower(out.Pragma), "no-cache") &&
		out.TokenType == "Bearer" &&
		out.IssuedTokenType == "urn:ietf:params:oauth:token-type:access_token" &&
		out.ExpiresIn > 0 && out.ExpiresIn <= 300 &&
		posDoc.AccessToken != "" &&
		out.UnsupportedGrantStatus == http.StatusBadRequest && out.UnsupportedGrantError == "unsupported_grant_type" &&
		out.AssertionSmuggleStatus == http.StatusBadRequest && out.AssertionSmuggleError == "invalid_request" &&
		out.ForbiddenParamStatus == http.StatusBadRequest && out.ForbiddenParamError == "invalid_request" &&
		out.InvalidTargetStatus == http.StatusBadRequest && out.InvalidTargetError == "invalid_target" &&
		out.QueryParamSmuggleStatus == http.StatusBadRequest && out.QueryParamSmuggleError == "invalid_request"
	if !out.Passed {
		out.FailureDetail = "one or more RFC 8693 HTTP contract assertions failed"
	}
	writeJSON(w, http.StatusOK, out)
}

func parseJWTClaims(rawJWT string) (map[string]any, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a 3-part JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func sha256Prefix(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func stringClaim(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}

func int64Claim(m map[string]any, k string) int64 {
	switch v := m[k].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	default:
		return 0
	}
}

func audClaim(m map[string]any) []string {
	switch v := m["aud"].(type) {
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
