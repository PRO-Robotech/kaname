// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package shared — proto.go: общие helper'ы для конверсии domain ↔ proto.
//
// Заменяет:
//   - 7 копий `tsProto(t)` truncate-to-seconds timestamp helper'ов
//     (account/handler.go, project/handler.go, user/handler.go,
//     role/helpers.go, group/helpers.go, service_account/helpers.go,
//     access_binding/helpers.go);
//   - копии `operationToProto(op)` corelib.Operation → proto.Operation
//     mapping функций (account, access_binding, group, sa_keys,
//     internal_authorize, project, user, conditions, role, service_account).
//
// Все копии — bit-for-bit идентичны; разные имена per-package — единственное
// отличие.
package shared

import (
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	operationpb "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/operations/operationspb"
)

// TimestampProto конвертирует time.Time в *timestamppb.Timestamp с truncate'ом
// до секунд (конвенция Kachō: timestamp precision = seconds, не nanoseconds).
// Zero-time → nil (parity с handler-стиль омитом null timestamp полей).
func TimestampProto(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}
	return timestamppb.New(t.Truncate(time.Second))
}

// OperationToProto — прослойка к общему слою: перевод строки операции в контракт
// объявлен в дереве ОДИН раз (`pkg/operations/operationspb`, задача kacho#1369).
//
// До сведения объявлений было двенадцать, а смысловых версий — пять; расходились
// они именем помощника усечения времени и охраной пустого значения, то есть там,
// где расхождение не ломает сборку и видно только тому, кто сравнит копии.
func OperationToProto(op *operations.Operation) *operationpb.Operation {
	return operationspb.ToProto(op)
}

// InlineOperationToProto формирует непосредственный ответ выдачи удостоверения.
func InlineOperationToProto(op *operations.Operation) *operationpb.Operation {
	out := OperationToProto(op)
	// RunSync хранит в op.Error отдельную копию статуса. У терминального
	// ответа должен быть тот же текст, что и у записи через MarkError.
	if failure, ok := out.GetResult().(*operationpb.Operation_Error); ok && out.GetDone() {
		failure.Error = terminalRefusalStatus(failure.Error)
	}
	return out
}
