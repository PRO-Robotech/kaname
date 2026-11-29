// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package migrations

import (
	"bytes"
	"regexp"
)

const RegistryDeliveryFile = "20261130153500_registry_delivery.sql"

const registryDeliverySourceLabel = "source: "

var registryDeliveryTitle = regexp.MustCompile(`(?m)^-- (#[0-9]+): Registry delivery\.$`)

type RegistryDeliverySection struct {
	Name string
	Body []byte

	annotationPrefix string
}

// CutAtAnnotation splits body at a complete annotation from this delivery.
func (section RegistryDeliverySection) CutAtAnnotation(body []byte, label string) (before, after []byte, found bool) {
	return bytes.Cut(body, []byte(section.annotationPrefix+label+"\n"))
}

// RegistryDeliverySections lists the original source sections for one direction.
// The unnamed first and last sections hold the shared migration SQL.
func RegistryDeliverySections(source []byte, up bool) []RegistryDeliverySection {
	prefix, body, footer, ok := registryDeliverySourceSections(source, up)
	if !ok {
		return nil
	}
	parts := bytes.Split(body, []byte(prefix+registryDeliverySourceLabel))
	sections := []RegistryDeliverySection{{Body: parts[0], annotationPrefix: prefix}}
	for _, part := range parts[1:] {
		name, body, ok := bytes.Cut(part, []byte("\n"))
		if !ok || len(name) == 0 {
			return nil
		}
		sections = append(sections, RegistryDeliverySection{Name: string(name), Body: body, annotationPrefix: prefix})
	}
	sections = append(sections, RegistryDeliverySection{Body: footer, annotationPrefix: prefix})
	return sections
}

// RegistryDeliveryUpSection returns the Up source under a unique section marker.
// The original filename is a source label inside the combined migration.
func RegistryDeliveryUpSection(source []byte, name string) []byte {
	prefix, up, _, ok := registryDeliverySourceSections(source, true)
	if !ok {
		return nil
	}
	marker := prefix + registryDeliverySourceLabel
	label := []byte(marker + name + "\n")
	_, section, ok := bytes.Cut(up, label)
	if !ok || bytes.Contains(section, label) {
		return nil
	}
	section, _, _ = bytes.Cut(section, []byte(marker))
	return section
}

func registryDeliverySourceSections(source []byte, up bool) (prefix string, sections, footer []byte, found bool) {
	header, upBody, downBody, ok := migrationSectionBodies(source)
	if !ok {
		return "", nil, nil, false
	}
	// The header declares the issue tag that prefixes each delivery annotation.
	title := registryDeliveryTitle.FindSubmatch(header)
	if title == nil {
		return "", nil, nil, false
	}
	prefix = "\n-- " + string(title[1]) + " "
	body := downBody
	if up {
		body = upBody
	}
	sections, footer, found = bytes.Cut(body, []byte(prefix+"end source sections\n"))
	return prefix, sections, footer, found
}
