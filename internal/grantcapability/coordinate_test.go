// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantcapability_test

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
)

func TestGrantCoordinate_ExactAxesRoundTrip(t *testing.T) {
	seen := map[grantcapability.Reference]bool{}
	for _, anchor := range []domain.ScopeAnchor{{Type: "cluster", ID: "cluster_root"}, {Type: "account", ID: "dlputi1u"}, {Type: "account", ID: "acc0123456789abcdefg"}, {Type: "project", ID: "prjP"}, {Type: "project", ID: "prjQ"}} {
		for _, role := range []domain.RoleID{"", "rolA", "rolB"} {
			c := grantcapability.Coordinate{Kind: domain.GrantCapabilityCreateBinding, Anchor: anchor}
			if role != "" {
				c.Kind, c.RoleID = domain.GrantCapabilityBindRole, role
			}
			r, err := grantcapability.Encode(c)
			if err != nil {
				t.Fatal(err)
			}
			back, err := grantcapability.Decode(r)
			if err != nil || back != c || seen[r] {
				t.Fatalf("разные координаты слились или не пережили round-trip: %+v %+v %v", c, back, err)
			}
			seen[r] = true
		}
	}
	if len(seen) != 15 {
		t.Fatal("потеряна ось scope/role/kind")
	}
}

func TestGrantCoordinate_TypeAndRelationCannotBeSubstituted(t *testing.T) {
	c := grantcapability.Coordinate{Kind: domain.GrantCapabilityBindRole, Anchor: domain.ScopeAnchor{Type: "project", ID: "prjP"}, RoleID: "rolA"}
	r, err := grantcapability.Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, changed := range []grantcapability.Reference{
		{ObjectType: grantcapability.ScopeObjectType, Relation: grantcapability.CreateRelation, ObjectID: r.ObjectID},
		{ObjectType: r.ObjectType, Relation: grantcapability.CreateRelation, ObjectID: r.ObjectID},
		{ObjectType: "iam_role", Relation: r.Relation, ObjectID: r.ObjectID},
	} {
		if _, err := grantcapability.Decode(changed); !errors.Is(err, grantcapability.ErrInvalidCoordinate) {
			t.Fatalf("подмена вида/отношения принята: %+v %v", changed, err)
		}
	}
}

func TestGrantCoordinate_NoncanonicalAndTruncatedPayloadsAreErrors(t *testing.T) {
	r, err := grantcapability.Encode(grantcapability.Coordinate{Kind: domain.GrantCapabilityCreateBinding, Anchor: domain.ScopeAnchor{Type: "account", ID: "dlputi1u"}})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := base64.RawURLEncoding.DecodeString(r.ObjectID)
	if err != nil {
		t.Fatal(err)
	}
	bad := []string{"", r.ObjectID + "=", r.ObjectID + "\n", " " + r.ObjectID, base64.RawURLEncoding.EncodeToString(append(append([]byte{}, wire...), 0))}
	for i := range wire {
		bad = append(bad, base64.RawURLEncoding.EncodeToString(wire[:i]))
	}
	for _, index := range []int{0, 1, 2, 3} {
		changed := append([]byte{}, wire...)
		changed[index] = 255
		bad = append(bad, base64.RawURLEncoding.EncodeToString(changed))
	}
	for _, id := range bad {
		changed := r
		changed.ObjectID = id
		if _, err := grantcapability.Decode(changed); !errors.Is(err, grantcapability.ErrInvalidCoordinate) {
			t.Fatalf("неканонический ввод принят: %v", err)
		}
	}
}

func TestGrantCoordinate_InvalidTypedInputsFailBeforeEncoding(t *testing.T) {
	valid := grantcapability.Coordinate{Kind: domain.GrantCapabilityCreateBinding, Anchor: domain.ScopeAnchor{Type: "account", ID: "dlputi1u"}}
	for _, changed := range []grantcapability.Coordinate{
		{},
		{Kind: "other", Anchor: valid.Anchor},
		{Kind: valid.Kind, Anchor: domain.ScopeAnchor{Type: "iam.account", ID: "dlputi1u"}},
		{Kind: valid.Kind, Anchor: domain.ScopeAnchor{Type: "account", ID: "prj0123456789abcdefg"}},
		{Kind: valid.Kind, Anchor: domain.ScopeAnchor{Type: "cluster", ID: "other"}},
		{Kind: valid.Kind, Anchor: valid.Anchor, RoleID: "rolA"},
		{Kind: domain.GrantCapabilityBindRole, Anchor: valid.Anchor},
		{Kind: domain.GrantCapabilityBindRole, Anchor: valid.Anchor, RoleID: "*"},
		{Kind: domain.GrantCapabilityBindRole, Anchor: valid.Anchor, RoleID: "rol A"},
		{Kind: domain.GrantCapabilityBindRole, Anchor: valid.Anchor, RoleID: domain.RoleID("rol\x00A")},
	} {
		if _, err := grantcapability.Encode(changed); !errors.Is(err, grantcapability.ErrInvalidCoordinate) {
			t.Fatalf("некорректная координата принята: %+v %v", changed, err)
		}
	}
}

// Проверяем байты v1 независимо от реализации Decode, для двух форм ID.
// Включая длину в байтах, порядок полей и отсутствие padding.
func TestGrantCoordinate_AccountWire(t *testing.T) {
	for _, tc := range []struct{ id, wire string }{
		{"acc0123456789abcdefg", "\x01\x02\x00\x07account\x00\x14acc0123456789abcdefg\x00\x04rolA"},
		{"dlputi1u", "\x01\x02\x00\x07account\x00\x08dlputi1u\x00\x04rolA"},
	} {
		c := grantcapability.Coordinate{Kind: domain.GrantCapabilityBindRole, Anchor: domain.ScopeAnchor{Type: "account", ID: tc.id}, RoleID: "rolA"}
		r, err := grantcapability.Encode(c)
		if err != nil || r.ObjectID != base64.RawURLEncoding.EncodeToString([]byte(tc.wire)) {
			t.Fatalf("wire для %s: %+v, %v", tc.id, r, err)
		}
		back, err := grantcapability.Decode(r)
		if err != nil || back != c {
			t.Fatalf("декодирование %s: %+v, %v", tc.id, back, err)
		}
	}
}

// AccountID ограничен 30 знаками. Полную границу кодека проверяем на Project.
// kaname#1034: длина поля — байты, не руны; uint16 prefix и версия
// остаются прежними, переполнение не возвращает частичную reference.
func TestGrantCoordinate_FieldByteBoundsPreserveWireFormat(t *testing.T) {
	for _, tc := range []struct {
		name, anchor, role string
		size               uint16
	}{
		{"below", "prj" + strings.Repeat("a", 4092), "rol" + strings.Repeat("r", 4092), 4095},
		{"maximum", "prj" + strings.Repeat("a", 4093), "rol" + strings.Repeat("r", 4093), 4096},
		{"utf8_bytes", "prj" + strings.Repeat("a", 4093), "rol" + strings.Repeat("я", 2046) + "x", 4096},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := grantcapability.Coordinate{Kind: domain.GrantCapabilityBindRole, Anchor: domain.ScopeAnchor{Type: "project", ID: tc.anchor}, RoleID: domain.RoleID(tc.role)}
			r, err := grantcapability.Encode(c)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := base64.RawURLEncoding.DecodeString(r.ObjectID)
			if err != nil {
				t.Fatal(err)
			}
			if len(raw) != 15+2*int(tc.size) {
				t.Fatalf("неверная полная длина wire: %d", len(raw))
			}
			// Независимый известный префикс version=1/kind=bind(2), type=project.
			if string(raw[:11]) != string([]byte{1, 2, 0, 7, 'p', 'r', 'o', 'j', 'e', 'c', 't'}) {
				t.Fatalf("изменён wire prefix: %x", raw[:11])
			}
			if binary.BigEndian.Uint16(raw[11:13]) != tc.size {
				t.Fatal("неверная byte length anchor")
			}
			roleOffset := 13 + int(tc.size)
			if binary.BigEndian.Uint16(raw[roleOffset:roleOffset+2]) != tc.size || len(raw) != roleOffset+2+int(tc.size) {
				t.Fatal("неверная byte length role или лишний хвост")
			}
			back, err := grantcapability.Decode(r)
			if err != nil || back != c {
				t.Fatalf("пограничный round-trip: %v", err)
			}
		})
	}
	for _, n := range []int{4097, 65536} {
		for _, roleOverflow := range []bool{false, true} {
			c := grantcapability.Coordinate{Kind: domain.GrantCapabilityBindRole, Anchor: domain.ScopeAnchor{Type: "project", ID: "prj-a"}, RoleID: "rolA"}
			if roleOverflow {
				c.RoleID = domain.RoleID("rol" + strings.Repeat("r", n-3))
			} else {
				c.Anchor.ID = "prj" + strings.Repeat("a", n-3)
			}
			r, err := grantcapability.Encode(c)
			if !errors.Is(err, grantcapability.ErrInvalidCoordinate) || r != (grantcapability.Reference{}) {
				t.Fatalf("oversized field %d принят или вернул partial result", n)
			}
		}
	}
	// Полный, не усечённый wire с допустимым uint16, но сверх codec budget.
	raw := []byte{1, 2, 0, 7, 'p', 'r', 'o', 'j', 'e', 'c', 't'}
	raw = binary.BigEndian.AppendUint16(raw, 4097)
	raw = append(raw, []byte("prj"+strings.Repeat("a", 4094))...)
	raw = binary.BigEndian.AppendUint16(raw, 4)
	raw = append(raw, []byte("rolA")...)
	_, err := grantcapability.Decode(grantcapability.Reference{ObjectType: grantcapability.RoleObjectType, Relation: grantcapability.BindRelation, ObjectID: base64.RawURLEncoding.EncodeToString(raw)})
	if !errors.Is(err, grantcapability.ErrInvalidCoordinate) {
		t.Fatal("Decode принял поле сверх общего codec budget")
	}
}
