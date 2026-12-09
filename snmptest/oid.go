package snmptest

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// OID is an ASN.1 Object Identifier represented as a slice of numeric arcs.
type OID []uint32

// ParseOID parses a dotted numeric OID string (with an optional single leading dot)
// and validates ASN.1 BER OID constraints (at least two arcs, first arc in 0..2,
// and second arc < 40 when the first arc is 0 or 1).
func ParseOID(s string) (OID, error) {
	if s == "" {
		return nil, errors.New("snmptest: empty OID")
	}
	raw := strings.TrimPrefix(s, ".")
	if raw == "" {
		return nil, fmt.Errorf("snmptest: invalid OID %q", s)
	}
	parts := strings.Split(raw, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("snmptest: OID %q must have at least two arcs", s)
	}

	oid := make(OID, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, fmt.Errorf("snmptest: empty arc in OID %q", s)
		}
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				return nil, fmt.Errorf("snmptest: invalid arc %q in OID %q", part, s)
			}
		}
		v, err := strconv.ParseUint(part, 10, 32)
		if err != nil || v > math.MaxUint32 {
			return nil, fmt.Errorf("snmptest: arc %q out of range in OID %q", part, s)
		}
		oid[i] = uint32(v)
	}

	if err := validateOID(oid); err != nil {
		return nil, fmt.Errorf("snmptest: OID %q: %w", s, err)
	}
	return oid, nil
}

func validateOID(oid OID) error {
	if len(oid) < 2 {
		return errors.New("must have at least two arcs")
	}
	if oid[0] > 2 {
		return fmt.Errorf("first arc %d must be 0, 1, or 2", oid[0])
	}
	if oid[0] < 2 && oid[1] >= 40 {
		return fmt.Errorf("second arc %d must be < 40 when first arc is %d", oid[1], oid[0])
	}
	return nil
}

// MustParseOID parses s with [ParseOID] and panics on error.
func MustParseOID(s string) OID {
	oid, err := ParseOID(s)
	if err != nil {
		panic(err)
	}
	return oid
}

// String returns the canonical dotted numeric form without a leading dot.
func (o OID) String() string {
	if len(o) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(o) * 4)
	for i, arc := range o {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.FormatUint(uint64(arc), 10))
	}
	return b.String()
}

// Compare performs lexicographical comparison, returning -1, 0, or +1.
func (o OID) Compare(other OID) int {
	return slices.Compare(o, other)
}

// Equal reports whether o and other have the exact same arcs.
func (o OID) Equal(other OID) bool {
	return slices.Equal(o, other)
}

// HasPrefix reports whether o starts with all arcs of prefix.
func (o OID) HasPrefix(prefix OID) bool {
	return len(o) >= len(prefix) && slices.Equal(o[:len(prefix)], prefix)
}

// Clone returns an independent copy of o.
func (o OID) Clone() OID {
	return slices.Clone(o)
}
