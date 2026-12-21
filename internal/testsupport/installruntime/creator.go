// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package installruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// StandingCreator записывает три штатные успешные Operation, создающие
// C, выдающие ему полномочия и постоянный ключ. Помощник не получает
// механизма записи БД. Фикстура fullserve отдельно проверяет все сохранённые идентичности.
type StandingCreator struct {
	ID, AccountID, ClientID, KeyID, CredentialFile string
	CreateOperation, GrantOperation, KeyOperation  Operation
	privateKey                                     string
	ExpiresAt                                      time.Time
}

const (
	issuedKindField   = "credentialKind"
	issuedKeypairKind = "CREDENTIAL_KIND_KEYPAIR"
)

func (c *StandingCreator) SecretMaterial() []string { return []string{c.privateKey} }

func (w *Wire) createOperation(ctx context.Context, operator *VerifiedOperator, path string, body any) (Operation, error) {
	var op Operation
	code, err := w.JSON(ctx, http.MethodPost, path, operator.Bearer(), body, &op)
	if err != nil {
		return op, err
	}
	if code != http.StatusOK {
		return op, fmt.Errorf("ordinary creation API returned HTTP %d", code)
	}
	return w.AwaitOperation(ctx, operator.Bearer(), op)
}

// Ключ приходит только в непосредственном ответе. Не подменяем его
// результатом последующего Get даже при ошибочном асинхронном ответе.
func (w *Wire) issueKeypair(ctx context.Context, operator *VerifiedOperator, path string, body any) (Operation, error) {
	var op Operation
	code, err := w.JSON(ctx, http.MethodPost, path, operator.Bearer(), body, &op)
	if err != nil || code != http.StatusOK || !op.Done || op.ID == "" || op.Error != nil || len(op.Response) == 0 {
		return Operation{}, errors.New("normal key Issue requires a successful terminal reply")
	}
	if err := w.ConfirmPublicReceipt(ctx, operator.Bearer(), op.ID); err != nil {
		return Operation{}, err
	}
	return op, nil
}

// ConfirmPublicReceipt always reads the durable outcome. A synchronous
// GrantAdmin or Issue reply cannot substitute for a fresh public Get.
func (w *Wire) ConfirmPublicReceipt(ctx context.Context, bearer, id string) error {
	if id == "" || bearer == "" {
		return errors.New("operator and operation required")
	}
	var got map[string]any
	code, err := w.JSON(ctx, http.MethodGet, "/operations/"+url.PathEscape(id), bearer, nil, &got)
	want := map[string]any{
		"id": id, "description": "", "createdAt": nil, "createdBy": "", "modifiedAt": nil,
		"done": true, "metadata": nil, "principalType": "", "principalId": "", "principalDisplayName": "",
		"response": map[string]any{"@type": "type.googleapis.com/google.protobuf.Empty", "value": map[string]any{}},
	}
	if err != nil || code != http.StatusOK || !reflect.DeepEqual(got, want) {
		return errors.New("public Get did not confirm the same minimal receipt")
	}
	return nil
}

// The base serve can change issuer policy while its startup projections run.
// An exhausted Create ends with a durable Aborted status after the rollback.
// A new Create gets its own server-assigned Operation and service account IDs.
func (w *Wire) createStandingServiceAccount(ctx context.Context, operator *VerifiedOperator, accountID string) (Operation, error) {
	const attempts = 4
	delay := 500 * time.Millisecond
	body := map[string]any{
		"accountId": accountID, "name": "rid-native-standing-creator", "description": "Generic installation acceptance creator",
	}
	seen := make(map[string]struct{}, attempts)
	var op Operation
	var err error
	for i := range attempts {
		op, err = w.createOperation(ctx, operator, "/iam/v1/serviceAccounts", body)
		if op.ID != "" {
			if _, reused := seen[op.ID]; reused {
				return op, errors.New("standing creator retry reused an Operation ID")
			}
			seen[op.ID] = struct{}{}
		}
		if i == attempts-1 || !confirmedNotApplied(op, err) {
			break
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return op, errors.Join(err, ctx.Err())
		case <-timer.C:
		}
		delay *= 2
	}
	return op, err
}

// ProvisionStandingCreator требует настоящего токена церемонии O. GrantAdmin идёт
// через настоящий слушатель за шлюзом mTLS только с проверенными метаданными O;
// этот слушатель должен независимо обеспечивать текущие полномочия и ACR.
func (w *Wire) ProvisionStandingCreator(ctx context.Context, operator *VerifiedOperator, systemAccountID, credentialFile string) (*StandingCreator, error) {
	return w.ProvisionStandingCreatorWithKeyTTL(ctx, operator, systemAccountID, credentialFile, 7200)
}

// ProvisionStandingCreatorWithKeyTTL выбирает заявленный штатный срок Issue.
// Проверка и истечение остаются за производственным API ключей и настоящими часами.
func (w *Wire) ProvisionStandingCreatorWithKeyTTL(ctx context.Context, operator *VerifiedOperator, systemAccountID, credentialFile string, ttlSeconds int64, observers ...func(string)) (*StandingCreator, error) {
	if ttlSeconds <= 0 {
		return nil, errors.New("positive declared standing-key lifetime required")
	}
	if operator == nil || operator.userID == "" || systemAccountID == "" || !filepath.IsAbs(credentialFile) {
		return nil, errors.New("verified O, canonical system account and private absolute credential path are required")
	}
	create, err := w.createStandingServiceAccount(ctx, operator, systemAccountID)
	if err != nil {
		return nil, fmt.Errorf("standing creator ServiceAccount.Create: %w", err)
	}
	saID, err := w.createdServiceAccountID(ctx, operator.Bearer(), create, systemAccountID, "rid-native-standing-creator")
	if err != nil {
		return nil, err
	}
	conn, err := w.Gateway("localhost:9091")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	client := iamv1.NewInternalClusterServiceClient(conn)
	granted, err := client.GrantAdmin(operator.GatewayContext(ctx), &iamv1.GrantClusterAdminRequest{
		SubjectType: iamv1.ClusterGrantSubjectType_SERVICE_ACCOUNT, SubjectId: saID})
	if err != nil {
		return nil, fmt.Errorf("normal gateway GrantAdmin failed: %w", err)
	}
	raw, err := protojson.Marshal(granted)
	if err != nil {
		return nil, errors.New("gateway Operation is not serializable")
	}
	var grant Operation
	if json.Unmarshal(raw, &grant) != nil {
		return nil, errors.New("gateway Operation shape is invalid")
	}
	if !grant.Done || grant.Error != nil || len(grant.Response) == 0 {
		return nil, errors.New("gateway GrantAdmin did not finish synchronously")
	}
	err = w.ConfirmPublicReceipt(ctx, operator.Bearer(), grant.ID)
	if err != nil {
		return nil, fmt.Errorf("standing creator Cluster.GrantAdmin: %w", err)
	}
	admins, err := client.ListAdmins(operator.GatewayContext(ctx), &iamv1.ListClusterAdminsRequest{})
	if err != nil {
		return nil, fmt.Errorf("read standing creator grant: %w", err)
	}
	active, independent := false, false
	for _, admin := range admins.Admins {
		if admin.SubjectType == iamv1.ClusterGrantSubjectType_SERVICE_ACCOUNT && admin.SubjectId == saID {
			active = true
		}
		if admin.SubjectType == iamv1.ClusterGrantSubjectType_USER && admin.SubjectId == operator.UserID() {
			independent = true
		}
	}
	if !active || !independent {
		return nil, errors.New("standing creator or operator grant not active")
	}
	issued, err := w.issueKeypair(ctx, operator, "/iam/v1/serviceAccounts/"+saID+"/keys", map[string]any{
		issuedKindField: issuedKeypairKind, "description": "RID durable standing creator", "ttlSeconds": ttlSeconds})
	if err != nil {
		return nil, fmt.Errorf("standing creator SAKey.Issue: %w", err)
	}
	var key struct {
		ClientID      string `json:"clientId"`
		KeyID         string `json:"keyId"`
		PrivateKeyPEM string `json:"privateKeyPem"`
		Algorithm     string `json:"algorithm"`
	}
	decodeErr := json.Unmarshal(issued.Response, &key)
	issued.Response = nil
	for _, observe := range observers {
		if observe != nil {
			observe(key.PrivateKeyPEM)
		}
	}
	if decodeErr != nil || key.ClientID == "" || key.KeyID == "" || key.PrivateKeyPEM == "" || key.Algorithm != "ES256" {
		return nil, errors.New("normal key Issue did not return a complete ES256 standing key")
	}
	material, err := json.Marshal(map[string]string{"clientId": key.ClientID, "keyId": key.KeyID, "privateKeyPem": key.PrivateKeyPEM})
	if err != nil {
		return nil, errors.New("standing credential cannot be serialized")
	}
	for _, observe := range observers {
		if observe != nil {
			observe(string(material))
		}
	}
	file, err := os.OpenFile(credentialFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600) // #nosec G304 -- новый закрытый файл в собственном каталоге фикстуры; существующий файл не перезаписывается.
	if err != nil {
		return nil, err
	}
	_, writeErr := file.Write(material)
	closeErr := file.Close()
	if writeErr != nil {
		return nil, writeErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return &StandingCreator{ID: saID, AccountID: systemAccountID, ClientID: key.ClientID, KeyID: key.KeyID,
		CredentialFile: credentialFile, CreateOperation: create, GrantOperation: grant, KeyOperation: issued, privateKey: key.PrivateKeyPEM}, nil
}
