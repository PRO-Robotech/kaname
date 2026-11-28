// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations

import "bytes"

const RegistryDeliveryFile = "20261130153500_registry_delivery.sql"

const registryDeliverySourceMarker = "\n-- #1043 source: "
const registryDeliveryEndMarker = "\n-- #1043 end source sections\n"

type RegistryDeliverySection struct {
	Name string
	Body []byte
}

// RegistryDeliverySections lists the original source sections for one direction.
// The unnamed first and last sections hold the shared migration SQL.
func RegistryDeliverySections(source []byte, up bool) []RegistryDeliverySection {
	body := registryDeliveryDirection(source, up)
	body, footer, ok := bytes.Cut(body, []byte(registryDeliveryEndMarker))
	if !ok {
		return nil
	}
	parts := bytes.Split(body, []byte(registryDeliverySourceMarker))
	sections := []RegistryDeliverySection{{Body: parts[0]}}
	for _, part := range parts[1:] {
		name, body, ok := bytes.Cut(part, []byte("\n"))
		if !ok || len(name) == 0 {
			return nil
		}
		sections = append(sections, RegistryDeliverySection{Name: string(name), Body: body})
	}
	sections = append(sections, RegistryDeliverySection{Body: footer})
	return sections
}

// RegistryDeliveryUpSection returns the Up source under a unique section marker.
// The original filename is a source label inside the combined migration.
func RegistryDeliveryUpSection(source []byte, name string) []byte {
	up := registryDeliveryDirection(source, true)
	up, _, ok := bytes.Cut(up, []byte(registryDeliveryEndMarker))
	if !ok {
		return nil
	}
	label := []byte(registryDeliverySourceMarker + name + "\n")
	_, section, ok := bytes.Cut(up, label)
	if !ok || bytes.Contains(section, label) {
		return nil
	}
	section, _, _ = bytes.Cut(section, []byte(registryDeliverySourceMarker))
	return section
}

func registryDeliveryDirection(source []byte, up bool) []byte {
	_, body, ok := bytes.Cut(source, []byte("\n-- +goose Up\n"))
	if !ok {
		return nil
	}
	upBody, downBody, ok := bytes.Cut(body, []byte("\n-- +goose Down\n"))
	if !ok {
		return nil
	}
	if up {
		return upBody
	}
	return downBody
}
