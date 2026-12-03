// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/hex"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

type resourceGenerationProjection struct {
	fingerprint        *string
	directGroup        bool
	roleRoot           bool
	absentBindingRoots map[string]bool
	requiresGlobal     bool
	outputRefs         []string
	externalRoots      []domain.ResourceRef
}

// Читаем только координаты и хеш в том же RR, что отбор носителей.
// Хеш служит для сравнения снимков, разрешение на закрытие выдаёт владелец SQL.
func captureResourceGeneration(ctx context.Context, parents *resourceParentCapture, model, id string, requireRoleOrBinding bool) (resourceGenerationProjection, error) {
	budget := parents.source.budget
	remaining := budget.RemainingReads()
	if remaining == 0 {
		return resourceGenerationProjection{}, kaname.ErrSourceReadLimit
	}
	var fingerprint *string
	var roots, outputs [][]string
	var rows, reads int
	err := parents.tx.QueryRow(ctx, `SELECT fingerprint,roots,outputs,logical_rows,logical_reads
 FROM kaname.authority_resource_generation_observe_v1($1,$2,$3,$4)`,
		model, id, budget.RemainingRows(), remaining).Scan(&fingerprint, &roots, &outputs, &rows, &reads)
	if err != nil {
		return resourceGenerationProjection{}, resourceOpenError(ctx, err)
	}
	if reads < 1 {
		return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
	}
	if err = chargeNativePolicyBudget(budget, rows, reads); err != nil {
		return resourceGenerationProjection{}, err
	}
	if roots == nil || outputs == nil {
		return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
	}
	if fingerprint == nil {
		if len(roots) != 0 || len(outputs) != 0 {
			return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
		}
		return resourceGenerationProjection{}, nil
	}
	hash, err := hex.DecodeString(*fingerprint)
	if err != nil || len(hash) != 32 || hex.EncodeToString(hash) != *fingerprint || len(roots) == 0 {
		return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
	}
	if len(roots) > rows || len(outputs) > rows {
		return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
	}
	// The background generation preprobe selects a route using only the closed RR projection.
	// Other producers keep their ordinary handler when this snapshot has no
	// Role or AccessBinding root. Once selected, the fingerprint covers every overlapping root.
	roleRoot, bindingRoot := false, false
	for _, root := range roots {
		if len(root) != 2 || !nativeQuestionToken(root[0]) || !nativeQuestionToken(root[1]) {
			return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
		}
		module, resource, ok := strings.Cut(root[0], ".")
		if !ok || module == "" || resource == "" || strings.Contains(resource, ".") {
			return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
		}
		switch root[0] {
		case "iam.role":
			roleRoot = true
		case "iam.accessBinding":
			bindingRoot = true
		case "iam.account", "iam.group", "iam.project", "iam.serviceAccount", "iam.user":
		default:
			if module == "iam" {
				return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
			}
		}
	}
	for _, output := range outputs {
		if len(output) != 2 || !nativeQuestionToken(output[0]) || !nativeQuestionToken(output[1]) || strings.Contains(output[0], ".") {
			return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
		}
	}
	if requireRoleOrBinding && !roleRoot && !bindingRoot {
		return resourceGenerationProjection{}, ctx.Err()
	}
	out := resourceGenerationProjection{fingerprint: fingerprint, roleRoot: roleRoot, outputRefs: make([]string, 0, len(outputs))}
	nativeRefs := make(map[string]bool)
	for _, root := range roots {
		switch root[0] {
		case "iam.group", "iam.accessBinding", "iam.role", "iam.user":
			// При пересчёте чужого выхода нативный корень тоже входит в граф.
			var nativeModel string
			switch root[0] {
			case "iam.group":
				nativeModel = "iam_group"
			case "iam.accessBinding":
				nativeModel = "iam_access_binding"
			case "iam.role":
				nativeModel = "iam_role"
			case "iam.user":
				nativeModel = "iam_user"
			}
			capture, err := parents.catalog(ctx, nativeModel)
			if err != nil {
				return resourceGenerationProjection{}, err
			}
			resource, ok := capture.selected()
			expected := domain.CatalogTypeIdentity{Dotted: root[0], Module: "iam", ObjectType: nativeModel}
			if !ok || len(capture.rows) != 1 || !resource.live || resource.identity != expected {
				return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
			}
			nativeRefs[nativeModel+":"+root[1]] = true
			if root[0] == "iam.group" && model == nativeModel && id == root[1] {
				out.directGroup = true
			}
			if root[0] == "iam.accessBinding" {
				binding, present, err := parents.captureObjectProjection(ctx, root[0], root[1])
				if err != nil {
					return resourceGenerationProjection{}, err
				}
				if !present {
					if out.absentBindingRoots == nil {
						out.absentBindingRoots = make(map[string]bool)
					}
					out.absentBindingRoots[root[1]] = true
				}
				// The owner checks the durable delete witness before retiring a missing root.
				out.requiresGlobal = out.requiresGlobal || !present ||
					(binding.ParentProjectID == "" && len(binding.ParentAccountIDs) == 0)
			}
			if root[0] == "iam.user" {
				// SQL lifecycle validation compares the User and the complete
				// membership predicate, including a physically empty result.
				user, present, err := parents.captureObjectProjection(ctx, root[0], root[1])
				if err != nil {
					return resourceGenerationProjection{}, err
				}
				if !present {
					return resourceGenerationProjection{}, kaname.ErrAccessLabelReconcilePending
				}
				out.requiresGlobal = out.requiresGlobal || len(user.ParentAccountIDs) == 0
			}
			if root[0] == "iam.role" {
				rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: resourceSourceIAMObject, typ: root[0], id: root[1]})
				if err != nil {
					return resourceGenerationProjection{}, err
				}
				if len(rows) > 1 {
					return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
				}
				// A deleted role has no live scope. Its persisted generation
				// must be reconciled under the global fence.
				out.requiresGlobal = out.requiresGlobal || len(rows) == 0
			}
			continue
		case "iam.account", "iam.project", "iam.serviceAccount":
			continue
		}
		// Полное точечное имя понадобится для чтения снятого ресурса.
		// Принадлежность каталогу проверяет тот же снимок при сборе графа.
		out.externalRoots = append(out.externalRoots, domain.ResourceRef{Type: root[0], ID: root[1]})
	}
	for _, output := range outputs {
		if out.roleRoot && !out.requiresGlobal {
			catalog, err := parents.catalog(ctx, output[0])
			if err != nil {
				return resourceGenerationProjection{}, err
			}
			resource, ok := catalog.selected()
			if !ok || resource.identity.ObjectType != output[0] {
				return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
			}
			kind := resourceSourceMirror
			if domain.FeedSourceForType(resource.identity.Dotted) == domain.FeedIAMDirect {
				kind = resourceSourceIAMObject
			}
			rows, err := parents.source.read(ctx, parents.tx, resourceSourceKey{kind: kind, typ: resource.identity.Dotted, id: output[1]})
			if err != nil {
				return resourceGenerationProjection{}, err
			}
			if len(rows) > 1 {
				return resourceGenerationProjection{}, kaname.ErrSourceUnconfirmed
			}
			// An absent output cannot supply a live scope for the Role's
			// generation. Confirm it under the global fence.
			out.requiresGlobal = len(rows) == 0
		}
		ref := output[0] + ":" + output[1]
		out.outputRefs = append(out.outputRefs, ref)
		delete(nativeRefs, ref)
	}
	out.outputRefs = append(out.outputRefs, resourceSortedSet(nativeRefs)...)
	return out, ctx.Err()
}
