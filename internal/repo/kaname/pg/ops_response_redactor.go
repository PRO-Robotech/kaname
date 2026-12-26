// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// OpsResponseRedactor clears named protobuf fields in the response_data of
// finished operations. Corelib stores the Any's type URL and payload separately.
type OpsResponseRedactor struct {
	pool   *pgxpool.Pool
	schema string
}

func NewOpsResponseRedactor(pool *pgxpool.Pool, schema string) *OpsResponseRedactor {
	return &OpsResponseRedactor{pool: pool, schema: schema}
}

type operationResponse struct {
	id         string
	typeURL    string
	modifiedAt time.Time
	data       []byte
}

// RedactResponseField clears the named top-level protobuf fields. A missing
// operation or successful response is a no-op.
func (r *OpsResponseRedactor) RedactResponseField(ctx context.Context, opID string, fieldPath []string) error {
	_, err := r.RedactResponseFields(ctx, opID, fieldPath)
	return err
}

// RedactResponseFields reports whether it changed the stored response. On a
// concurrent edit it retries against the latest payload of the same response
// so that independent redactions do not undo each other.
func (r *OpsResponseRedactor) RedactResponseFields(ctx context.Context, opID string, fieldPath []string) (bool, error) {
	if len(fieldPath) == 0 {
		return false, errors.New("ops redact: empty field path")
	}
	if r.pool == nil {
		return false, errors.New("ops redact: nil pool")
	}

	table := pgx.Identifier{r.schema, "operations"}.Sanitize()
	selectSQL := fmt.Sprintf(`
		SELECT response_type, modified_at, response_data
		FROM %s
		WHERE id = $1 AND done AND response_type <> '' AND response_data IS NOT NULL`, table)
	updateSQL := fmt.Sprintf(`
		UPDATE %s
		SET response_data = $5
		WHERE id = $1 AND done AND response_type = $2 AND modified_at = $3
		  AND pg_catalog.sha256(response_data) = $4`, table)

	var original operationResponse
	const maxAttempts = 3
	for attempt := range maxAttempts {
		var current operationResponse
		err := r.pool.QueryRow(ctx, selectSQL, opID).Scan(&current.typeURL, &current.modifiedAt, &current.data)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("ops redact: read response: %w", err)
		}
		if attempt > 0 && (current.typeURL != original.typeURL || !current.modifiedAt.Equal(original.modifiedAt)) {
			return false, nil
		}
		original = current

		cleaned, err := redactOperationResponse(current.typeURL, current.data, fieldPath)
		if err != nil || cleaned == nil {
			return false, err
		}
		digest := sha256.Sum256(current.data)
		tag, err := r.pool.Exec(ctx, updateSQL, opID, current.typeURL, current.modifiedAt, digest[:], cleaned)
		if err != nil {
			return false, fmt.Errorf("ops redact: update response: %w", err)
		}
		if tag.RowsAffected() == 1 {
			return true, nil
		}
	}
	return false, errors.New("ops redact: response changed repeatedly")
}

// redactOperationResponse returns nil if no fields needed clearing. A
// non-nil empty slice represents an updated protobuf with no remaining fields.
func redactOperationResponse(typeURL string, data []byte, fields []string) ([]byte, error) {
	fullName := typeURL
	if i := strings.LastIndex(fullName, "/"); i >= 0 {
		fullName = fullName[i+1:]
	}
	messageType, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(fullName))
	if err != nil {
		return nil, errors.New("ops redact: unknown protobuf response type")
	}
	message := messageType.New().Interface()
	if err := proto.Unmarshal(data, message); err != nil {
		return nil, errors.New("ops redact: invalid protobuf response")
	}

	reflected := message.ProtoReflect()
	descriptor := reflected.Descriptor()
	changed := false
	for _, name := range fields {
		field := descriptor.Fields().ByName(protoreflect.Name(name))
		if field == nil {
			field = descriptor.Fields().ByJSONName(name)
		}
		if field != nil && reflected.Has(field) {
			reflected.Clear(field)
			changed = true
		}
	}
	if !changed {
		return nil, nil
	}

	updated, err := proto.Marshal(message)
	if err != nil {
		return nil, errors.New("ops redact: cannot encode redacted protobuf response")
	}
	if updated == nil {
		updated = []byte{}
	}
	return updated, nil
}
