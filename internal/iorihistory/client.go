// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package iorihistory verifies the installation owner's live PostgreSQL admission.
package iorihistory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	path           = "/v1/kaname/iori-history/confirm"
	signatureScope = "kaname.iori-history.confirm.v1\x00"
	maxBody        = 8 << 10
	maxAge         = 5 * time.Second
	clockSkew      = time.Second
)

var (
	ErrUnavailable = errors.New("no current installation admission for Iori registration history")
	installationID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	timeline       = regexp.MustCompile(`^[0-9A-F]{8}$`)
	checkpoint     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	lsnPattern     = regexp.MustCompile(`^[0-9A-F]{1,8}/[0-9A-F]{1,8}$`)
)

// Primary is read from the same PostgreSQL connection as the IAM decision.
type Primary struct {
	SystemIdentifier  string    `json:"systemIdentifier"`
	DatabaseOID       uint32    `json:"databaseOid"`
	BootstrapTimeline string    `json:"bootstrapTimeline"`
	BootstrappedAt    time.Time `json:"bootstrappedAt"`
	Timeline          string    `json:"timeline"`
	StartedAt         time.Time `json:"startedAt"`
}

// Fence names the immutable active record in the owner's independent store.
// The owner must replace its revision on any admission change.
type Fence struct {
	Active           bool    `json:"active"`
	Generation       string  `json:"generation"`
	Revision         string  `json:"revision"`
	Primary          Primary `json:"primary"`
	CheckpointDigest string  `json:"checkpointDigest"`
	MinimumFlushLSN  string  `json:"minimumFlushLsn"`
}

type challenge struct {
	InstallationID string  `json:"installationId"`
	Nonce          string  `json:"nonce"`
	Primary        Primary `json:"primary"`
}

type proof struct {
	Fence      Fence     `json:"fence"`
	ObservedAt time.Time `json:"observedAt"`
	Signature  string    `json:"signature"`
}

type Config struct {
	InstallationID string
	Origin         string
	SigningKey     ed25519.PublicKey
	TLS            *tls.Config
	Timeout        time.Duration
}

type Client struct {
	installation string
	endpoint     string
	key          ed25519.PublicKey
	http         *http.Client
}

func NewClient(cfg Config) (*Client, error) {
	origin, err := url.Parse(cfg.Origin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Path != "" || origin.RawPath != "" || origin.ForceQuery || origin.RawQuery != "" ||
		origin.Fragment != "" || origin.String() != cfg.Origin || strings.ContainsAny(cfg.Origin, "\\#") ||
		!installationID.MatchString(cfg.InstallationID) || len(cfg.SigningKey) != ed25519.PublicKeySize ||
		cfg.TLS == nil || cfg.TLS.InsecureSkipVerify || cfg.TLS.RootCAs == nil ||
		(cfg.TLS.MaxVersion != 0 && cfg.TLS.MaxVersion < tls.VersionTLS13) ||
		(len(cfg.TLS.Certificates) != 1 && cfg.TLS.GetClientCertificate == nil) ||
		cfg.Timeout <= 0 || cfg.Timeout > maxAge {
		return nil, ErrUnavailable
	}
	tlsConfig := cfg.TLS.Clone()
	tlsConfig.MinVersion = tls.VersionTLS13
	tlsConfig.ServerName = origin.Hostname()
	transport := &http.Transport{
		TLSClientConfig: tlsConfig, DisableCompression: true, TLSHandshakeTimeout: cfg.Timeout,
		ResponseHeaderTimeout: cfg.Timeout, MaxResponseHeaderBytes: 16 << 10,
		MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second,
	}
	return &Client{installation: cfg.InstallationID, endpoint: cfg.Origin + path, key: bytes.Clone(cfg.SigningKey),
		http: &http.Client{Transport: transport, Timeout: cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Confirm requires a fresh challenge-bound response to one read of the
// independent admission store. The PostgreSQL flush must cover its checkpoint.
func (c *Client) Confirm(ctx context.Context, primary Primary, flushLSN string) (Fence, error) {
	var denied Fence
	_, ok := readLSN(flushLSN)
	if c == nil || ctx.Err() != nil || !primary.valid() || !ok {
		return denied, ErrUnavailable
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return denied, ErrUnavailable
	}
	query := challenge{InstallationID: c.installation, Nonce: base64.RawURLEncoding.EncodeToString(nonce[:]), Primary: primary}
	raw, err := json.Marshal(query)
	if err != nil {
		return denied, ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(raw))
	if err != nil {
		return denied, ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	started := time.Now()
	res, err := c.http.Do(req)
	if err != nil {
		return denied, ErrUnavailable
	}
	defer res.Body.Close()
	mediaType, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" ||
		res.Header.Get("Content-Encoding") != "" || res.ContentLength > maxBody {
		return denied, ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil || len(body) > maxBody || ctx.Err() != nil {
		return denied, ErrUnavailable
	}
	answer, ok := verify(query, body, c.key, started, time.Now())
	if !ok || !answer.Covers(primary, flushLSN) || ctx.Err() != nil {
		return denied, ErrUnavailable
	}
	return answer, nil
}

func (f Fence) Covers(primary Primary, flushLSN string) bool {
	flush, localValid := readLSN(flushLSN)
	minimum, proofValid := readLSN(f.MinimumFlushLSN)
	return f.Active && f.Primary == primary && localValid && proofValid && flush >= minimum
}

func verify(query challenge, body []byte, key ed25519.PublicKey, started, now time.Time) (Fence, bool) {
	var response proof
	if err := json.Unmarshal(body, &response); err != nil {
		return Fence{}, false
	}
	canonical, err := json.Marshal(response)
	if err != nil || !bytes.Equal(bytes.TrimSpace(body), canonical) {
		return Fence{}, false
	}
	fence := response.Fence
	if !fence.Active || fence.Primary != query.Primary || !positiveDecimal(fence.Generation) ||
		!positiveDecimal(fence.Revision) || !checkpoint.MatchString(fence.CheckpointDigest) ||
		!isUTC(response.ObservedAt) || response.ObservedAt.Before(started.Add(-clockSkew)) ||
		response.ObservedAt.After(now.Add(clockSkew)) || now.Sub(response.ObservedAt) > maxAge {
		return Fence{}, false
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(response.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return Fence{}, false
	}
	message, err := signingBytes(query, fence, response.ObservedAt)
	// Require the Iori frame at the signature boundary. Its opening JSON quote
	// is byte 32, where a valid WebAuthn assertion must set the presence bit.
	return fence, err == nil && bytes.HasPrefix(message, []byte(signatureScope+`{"`)) &&
		ed25519.Verify(key, message, signature)
}

func signingBytes(query challenge, fence Fence, observedAt time.Time) ([]byte, error) {
	raw, err := json.Marshal(struct {
		Challenge  challenge `json:"challenge"`
		Fence      Fence     `json:"fence"`
		ObservedAt time.Time `json:"observedAt"`
	}{query, fence, observedAt})
	if err != nil {
		return nil, err
	}
	return append([]byte(signatureScope), raw...), nil
}

func (p Primary) valid() bool {
	return positiveDecimal(p.SystemIdentifier) && p.DatabaseOID != 0 && validTimeline(p.Timeline) &&
		validTimeline(p.BootstrapTimeline) && isUTC(p.BootstrappedAt) && isUTC(p.StartedAt)
}

func validTimeline(value string) bool { return timeline.MatchString(value) && value != "00000000" }

func isUTC(t time.Time) bool { return !t.IsZero() && t.Location() == time.UTC }

func positiveDecimal(value string) bool {
	n, err := strconv.ParseUint(value, 10, 64)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == value
}

func readLSN(value string) (uint64, bool) {
	if !lsnPattern.MatchString(value) {
		return 0, false
	}
	high, low, _ := strings.Cut(value, "/")
	hi, _ := strconv.ParseUint(high, 16, 32)
	lo, _ := strconv.ParseUint(low, 16, 32)
	lsn := hi<<32 | lo
	return lsn, lsn > 0
}
