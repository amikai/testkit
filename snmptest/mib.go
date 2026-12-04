package snmptest

import (
	"slices"
)

const (
	defaultBulkMaxBytes = 8192
	minBulkMaxBytes     = 256
)

type mibEntry struct {
	oid      OID
	value    Value
	readOnly bool
	fn       func() Value
}

func (e mibEntry) eval() Value {
	if e.fn != nil {
		return e.fn().Clone()
	}
	return e.value.Clone()
}

// mibStore holds OID entries sorted lexicographically by OID.Compare.
// Callers serialize mutations with an external mutex.
type mibStore struct {
	entries []mibEntry
}

func (m *mibStore) set(oid OID, v Value, readOnly bool) {
	entry := mibEntry{
		oid:      oid.Clone(),
		value:    v.Clone(),
		readOnly: readOnly,
	}
	m.upsert(entry)
}

func (m *mibStore) setFunc(oid OID, fn func() Value) {
	entry := mibEntry{
		oid:      oid.Clone(),
		readOnly: true,
		fn:       fn,
	}
	m.upsert(entry)
}

func (m *mibStore) upsert(entry mibEntry) {
	idx, found := m.search(entry.oid)
	if found {
		m.entries[idx] = entry
		return
	}
	m.entries = slices.Insert(m.entries, idx, entry)
}

func (m *mibStore) delete(oid OID) {
	idx, found := m.search(oid)
	if !found {
		return
	}
	m.entries = slices.Delete(m.entries, idx, idx+1)
}

func (m *mibStore) getEntry(oid OID) (mibEntry, bool) {
	idx, found := m.search(oid)
	if !found {
		return mibEntry{}, false
	}
	return m.entries[idx], true
}

func (m *mibStore) snapshot() []mibEntry {
	if len(m.entries) == 0 {
		return nil
	}
	out := make([]mibEntry, len(m.entries))
	copy(out, m.entries)
	return out
}

func (m *mibStore) search(oid OID) (int, bool) {
	return searchEntries(m.entries, oid)
}

func searchEntries(entries []mibEntry, oid OID) (int, bool) {
	return slices.BinarySearchFunc(entries, oid, func(e mibEntry, target OID) int {
		return e.oid.Compare(target)
	})
}

func nextEntry(entries []mibEntry, oid OID) (mibEntry, bool) {
	idx, found := searchEntries(entries, oid)
	if found {
		idx++
	}
	if idx >= len(entries) {
		return mibEntry{}, false
	}
	return entries[idx], true
}

// isNoSuchInstance reports whether reqOID addresses an unknown instance of an
// object already present in entries (as opposed to an unknown object).
func isNoSuchInstance(entries []mibEntry, reqOID OID) bool {
	if len(entries) == 0 || len(reqOID) == 0 {
		return false
	}

	// Case 1: sibling instance under the same parent object (e.g. sysDescr.1
	// when sysDescr.0 exists, or ifInOctets.99 when ifInOctets.1 exists).
	if len(reqOID) >= 2 {
		parent := reqOID[:len(reqOID)-1]
		idx, _ := searchEntries(entries, parent)
		for i := idx; i < len(entries); i++ {
			if !entries[i].oid.HasPrefix(parent) {
				break
			}
			if len(entries[i].oid) == len(reqOID) {
				return true
			}
		}
	}

	// Case 2: object OID without instance arc (e.g. sysDescr when sysDescr.0 exists).
	idx, _ := searchEntries(entries, reqOID)
	for i := idx; i < len(entries); i++ {
		if !entries[i].oid.HasPrefix(reqOID) {
			break
		}
		if len(entries[i].oid) == len(reqOID)+1 {
			return true
		}
	}

	// Case 3: extra sub-identifier after an existing instance (e.g. sysDescr.0.1).
	for i := idx - 1; i >= 0; i-- {
		e := entries[i]
		if len(e.oid) < len(reqOID) && reqOID.HasPrefix(e.oid) {
			return true
		}
		if len(e.oid) < 2 || e.oid[0] != reqOID[0] || e.oid[1] != reqOID[1] {
			break
		}
	}

	return false
}

func evalGet(entries []mibEntry, ver Version, reqVars []VarBind) ([]VarBind, ErrorStatus, int32) {
	if ver == Version1 {
		out := make([]VarBind, len(reqVars))
		for i, vb := range reqVars {
			idx, found := searchEntries(entries, vb.OID)
			if !found {
				return cloneVarBinds(reqVars), ErrNoSuchName, int32(i + 1)
			}
			val := entries[idx].eval()
			if isExceptionValue(val.Type()) {
				return cloneVarBinds(reqVars), ErrNoSuchName, int32(i + 1)
			}
			out[i] = VarBind{OID: vb.OID.Clone(), Value: val}
		}
		return out, ErrNoError, 0
	}

	out := make([]VarBind, len(reqVars))
	for i, vb := range reqVars {
		idx, found := searchEntries(entries, vb.OID)
		if found {
			out[i] = VarBind{OID: vb.OID.Clone(), Value: entries[idx].eval()}
			continue
		}
		if isNoSuchInstance(entries, vb.OID) {
			out[i] = VarBind{OID: vb.OID.Clone(), Value: NoSuchInstance()}
		} else {
			out[i] = VarBind{OID: vb.OID.Clone(), Value: NoSuchObject()}
		}
	}
	return out, ErrNoError, 0
}

func evalGetNext(entries []mibEntry, ver Version, reqVars []VarBind) ([]VarBind, ErrorStatus, int32) {
	if ver == Version1 {
		out := make([]VarBind, len(reqVars))
		for i, vb := range reqVars {
			next, ok := nextEntry(entries, vb.OID)
			if !ok {
				return cloneVarBinds(reqVars), ErrNoSuchName, int32(i + 1)
			}
			out[i] = VarBind{OID: next.oid.Clone(), Value: next.eval()}
		}
		return out, ErrNoError, 0
	}

	out := make([]VarBind, len(reqVars))
	for i, vb := range reqVars {
		next, ok := nextEntry(entries, vb.OID)
		if !ok {
			out[i] = VarBind{OID: vb.OID.Clone(), Value: EndOfMibView()}
			continue
		}
		out[i] = VarBind{OID: next.oid.Clone(), Value: next.eval()}
	}
	return out, ErrNoError, 0
}

func evalGetBulk(entries []mibEntry, nonRepeaters, maxRepetitions int32, maxBytes int, reqVars []VarBind) []VarBind {
	if maxBytes < minBulkMaxBytes {
		maxBytes = defaultBulkMaxBytes
	}

	n := int(max(nonRepeaters, 0))
	if n > len(reqVars) {
		n = len(reqVars)
	}
	m := int(max(maxRepetitions, 0))
	r := len(reqVars) - n

	out := make([]VarBind, 0, n+min(r*m, 64))
	totalBytes := 0

	for i := 0; i < n; i++ {
		next, ok := nextEntry(entries, reqVars[i].OID)
		var vb VarBind
		if ok {
			vb = VarBind{OID: next.oid.Clone(), Value: next.eval()}
		} else {
			vb = VarBind{OID: reqVars[i].OID.Clone(), Value: EndOfMibView()}
		}
		out = append(out, vb)
		totalBytes += encodedVarBindLen(vb)
	}

	if r == 0 || m == 0 {
		return out
	}

	cursors := make([]OID, r)
	for j := 0; j < r; j++ {
		cursors[j] = reqVars[n+j].OID
	}
	ended := make([]bool, r)

	for rep := 0; rep < m; rep++ {
		row := make([]VarBind, r)
		rowBytes := 0
		allEnded := true

		for j := 0; j < r; j++ {
			if ended[j] {
				row[j] = VarBind{OID: cursors[j].Clone(), Value: EndOfMibView()}
				rowBytes += encodedVarBindLen(row[j])
				continue
			}
			next, ok := nextEntry(entries, cursors[j])
			if ok {
				cursors[j] = next.oid
				row[j] = VarBind{OID: next.oid.Clone(), Value: next.eval()}
				allEnded = false
			} else {
				ended[j] = true
				row[j] = VarBind{OID: cursors[j].Clone(), Value: EndOfMibView()}
			}
			rowBytes += encodedVarBindLen(row[j])
		}

		if len(out) > 0 && totalBytes+rowBytes > maxBytes {
			break
		}
		out = append(out, row...)
		totalBytes += rowBytes

		if allEnded {
			break
		}
	}

	return out
}

func validateSet(entries []mibEntry, ver Version, reqVars []VarBind) (ErrorStatus, int32) {
	for i, vb := range reqVars {
		if isExceptionValue(vb.Value.Type()) || vb.Value.Type() == 0 {
			if ver == Version1 {
				return ErrBadValue, int32(i + 1)
			}
			return ErrWrongType, int32(i + 1)
		}
		idx, found := searchEntries(entries, vb.OID)
		if found && (entries[idx].readOnly || entries[idx].fn != nil) {
			if ver == Version1 {
				return ErrReadOnly, int32(i + 1)
			}
			return ErrNotWritable, int32(i + 1)
		}
	}
	return ErrNoError, 0
}

func isExceptionValue(t ValueType) bool {
	return t == TypeNoSuchObject || t == TypeNoSuchInstance || t == TypeEndOfMibView
}

func cloneVarBinds(vbs []VarBind) []VarBind {
	if vbs == nil {
		return nil
	}
	out := make([]VarBind, len(vbs))
	for i, vb := range vbs {
		out[i] = vb.Clone()
	}
	return out
}

func encodedVarBindLen(vb VarBind) int {
	b, err := marshalVarBinds([]VarBind{vb})
	if err != nil {
		return 32
	}
	return len(b)
}
