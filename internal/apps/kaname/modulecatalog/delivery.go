// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package modulecatalog

import (
	"errors"
	"fmt"

	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/modelcompose"
)

// LoadDelivery checks the exact bytes that the service or migrator will use.
// On failure the census is diagnostic only and no documents are returned.
func LoadDelivery(dir string, contract manifest.Contract) ([]manifest.DeliveredDocument, manifest.CheckReport, error) {
	if err := contract.Validate(); err != nil {
		return nil, manifest.CheckReport{}, err
	}
	var opts []manifest.LoadOption
	if contract == manifest.ContractCurrent {
		opts = append(opts, manifest.RequireRevision())
	}
	docs, report, err := manifest.LoadDeliveredDocumentsWithReport(dir, opts...)
	if err != nil {
		return nil, report, err
	}
	if contract == manifest.ContractCurrent {
		for i, doc := range docs {
			if err := modelcompose.RequireCurrentRegistry(doc.Manifest); err != nil {
				finding := fmt.Errorf("%s: %w", doc.Path, err)
				report.Findings = append(report.Findings, finding.Error())
				report.InputViolations = append(report.InputViolations, fmt.Sprintf("manifests[%d].resources", i))
				return nil, report, finding
			}
		}
	}
	return docs, report, nil
}

// WithDeliveryContract also covers manifests constructed directly in Go.
func (a *Applier) WithDeliveryContract(contract manifest.Contract) *Applier {
	a.contract = contract
	return a
}

func (v *VerbApplier) WithDeliveryContract(contract manifest.Contract) *VerbApplier {
	v.core.WithDeliveryContract(contract)
	return v
}

func (a *Applier) checkDelivery(m *manifest.Manifest) error {
	if err := a.contract.Validate(); err != nil {
		return err
	}
	if a.contract != manifest.ContractCurrent {
		return nil
	}
	if m == nil || DeclaredEdition(m) == nil {
		return errors.New("modulecatalog: manifest revision is not declared")
	}
	return modelcompose.RequireCurrentRegistry(m)
}
