package snmptest

import (
	"errors"
	"fmt"
	"slices"
)

const (
	defaultBulkMaxBytes = 8192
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

// read is eval for a request from the wire. It returns an error if the callback
// panics, calls runtime.Goexit, or returns a value that has no encoding. The
// callback runs on its own goroutine, because Goexit cannot be stopped on the
// goroutine that calls it.
func (e mibEntry) read() (Value, error) {
	if e.fn == nil {
		return e.eval(), nil
	}
	var v Value
	err := errors.New("exited via runtime.Goexit")
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if rec := recover(); rec != nil {
				err = fmt.Errorf("panicked: %v", rec)
			}
		}()
		v = e.eval()
		err = nil
	}()
	<-done
	if err == nil {
		_, err = appendBERValue(nil, v)
	}
	if err != nil {
		return Value{}, fmt.Errorf("snmptest: SetFunc callback for %v: %w", e.oid, err)
	}
	return v, nil
}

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

func isNoSuchInstance(entries []mibEntry, reqOID OID) bool {
	if len(entries) == 0 || len(reqOID) == 0 {
		return false
	}
	if hasSiblingInstance(entries, reqOID) {
		return true
	}
	idx, _ := searchEntries(entries, reqOID)
	return hasChildInstance(entries, idx, reqOID) || hasAncestorInstance(entries, idx, reqOID)
}

func hasSiblingInstance(entries []mibEntry, reqOID OID) bool {
	if len(reqOID) < 2 {
		return false
	}
	parent := reqOID[:len(reqOID)-1]
	idx, _ := searchEntries(entries, parent)
	for i := idx; i < len(entries); i++ {
		if !entries[i].oid.HasPrefix(parent) {
			return false
		}
		if len(entries[i].oid) == len(reqOID) {
			return true
		}
	}
	return false
}

func hasChildInstance(entries []mibEntry, idx int, reqOID OID) bool {
	for i := idx; i < len(entries); i++ {
		if !entries[i].oid.HasPrefix(reqOID) {
			return false
		}
		if len(entries[i].oid) == len(reqOID)+1 {
			return true
		}
	}
	return false
}

func hasAncestorInstance(entries []mibEntry, idx int, reqOID OID) bool {
	for i := idx - 1; i >= 0; i-- {
		e := entries[i]
		if len(e.oid) < len(reqOID) && reqOID.HasPrefix(e.oid) {
			return true
		}
		if len(e.oid) < 2 || e.oid[0] != reqOID[0] || e.oid[1] != reqOID[1] {
			return false
		}
	}
	return false
}

// evalGet, evalGetNext, and evalGetBulk return the response varbinds,
// error-status, and error-index. The error is non-nil if a SetFunc callback
// failed, which they answer with genErr.
func evalGet(entries []mibEntry, ver Version, reqVars []VarBind) ([]VarBind, ErrorStatus, int32, error) {
	if ver == Version1 {
		out := make([]VarBind, len(reqVars))
		for i, vb := range reqVars {
			idx, found := searchEntries(entries, vb.OID)
			if !found {
				return cloneVarBinds(reqVars), ErrNoSuchName, int32(i + 1), nil
			}
			val, err := entries[idx].read()
			if err != nil {
				return cloneVarBinds(reqVars), ErrGenErr, int32(i + 1), err
			}
			if isExceptionValue(val.Type()) || val.Type() == TypeCounter64 {
				return cloneVarBinds(reqVars), ErrNoSuchName, int32(i + 1), nil
			}
			out[i] = VarBind{OID: vb.OID.Clone(), Value: val}
		}
		return out, ErrNoError, 0, nil
	}

	out := make([]VarBind, len(reqVars))
	for i, vb := range reqVars {
		idx, found := searchEntries(entries, vb.OID)
		if found {
			val, err := entries[idx].read()
			if err != nil {
				return cloneVarBinds(reqVars), ErrGenErr, int32(i + 1), err
			}
			out[i] = VarBind{OID: vb.OID.Clone(), Value: val}
			continue
		}
		if isNoSuchInstance(entries, vb.OID) {
			out[i] = VarBind{OID: vb.OID.Clone(), Value: NoSuchInstance()}
		} else {
			out[i] = VarBind{OID: vb.OID.Clone(), Value: NoSuchObject()}
		}
	}
	return out, ErrNoError, 0, nil
}

func evalGetNext(entries []mibEntry, ver Version, reqVars []VarBind) ([]VarBind, ErrorStatus, int32, error) {
	if ver == Version1 {
		out := make([]VarBind, len(reqVars))
		for i, vb := range reqVars {
			next, val, err := nextV1(entries, vb.OID)
			if err != nil {
				return cloneVarBinds(reqVars), ErrGenErr, int32(i + 1), err
			}
			if val.Type() == TypeEndOfMibView {
				return cloneVarBinds(reqVars), ErrNoSuchName, int32(i + 1), nil
			}
			out[i] = VarBind{OID: next.Clone(), Value: val}
		}
		return out, ErrNoError, 0, nil
	}

	out := make([]VarBind, len(reqVars))
	for i, vb := range reqVars {
		next, ok := nextEntry(entries, vb.OID)
		if !ok {
			out[i] = VarBind{OID: vb.OID.Clone(), Value: EndOfMibView()}
			continue
		}
		val, err := next.read()
		if err != nil {
			return cloneVarBinds(reqVars), ErrGenErr, int32(i + 1), err
		}
		out[i] = VarBind{OID: next.oid.Clone(), Value: val}
	}
	return out, ErrNoError, 0, nil
}

// nextV1 returns the first successor of oid that SNMPv1 can express, or
// EndOfMibView. RFC 3584 section 4.2.2.1 excludes Counter64 objects from the
// view. A stored noSuchObject or noSuchInstance marks an object that is absent.
func nextV1(entries []mibEntry, oid OID) (OID, Value, error) {
	for {
		next, ok := nextEntry(entries, oid)
		if !ok {
			return oid, EndOfMibView(), nil
		}
		val, err := next.read()
		if err != nil {
			return nil, Value{}, err
		}
		switch val.Type() {
		case TypeCounter64, TypeNoSuchObject, TypeNoSuchInstance:
			oid = next.oid
		default:
			return next.oid, val, nil
		}
	}
}

// evalGetBulk stops before the repetition that would exceed maxBytes. It always
// returns the non-repeaters and at least one VarBind if the request has any, even
// if they exceed maxBytes; limitResponse applies the hard limit.
func evalGetBulk(entries []mibEntry, nonRepeaters, maxRepetitions int32, maxBytes int, reqVars []VarBind) ([]VarBind, ErrorStatus, int32, error) {
	n := int(max(nonRepeaters, 0))
	if n > len(reqVars) {
		n = len(reqVars)
	}
	m := int(max(maxRepetitions, 0))
	r := len(reqVars) - n

	out := make([]VarBind, 0, n+min(min(r, 64)*min(m, 64), 64))
	totalBytes := 0

	for i := 0; i < n; i++ {
		next, ok := nextEntry(entries, reqVars[i].OID)
		var vb VarBind
		if ok {
			val, err := next.read()
			if err != nil {
				return cloneVarBinds(reqVars), ErrGenErr, int32(i + 1), err
			}
			vb = VarBind{OID: next.oid.Clone(), Value: val}
		} else {
			vb = VarBind{OID: reqVars[i].OID.Clone(), Value: EndOfMibView()}
		}
		out = append(out, vb)
		totalBytes += encodedVarBindLen(vb)
	}

	if r == 0 || m == 0 {
		return out, ErrNoError, 0, nil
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
				val, err := next.read()
				if err != nil {
					return cloneVarBinds(reqVars), ErrGenErr, int32(n + j + 1), err
				}
				row[j] = VarBind{OID: next.oid.Clone(), Value: val}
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

	return out, ErrNoError, 0, nil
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
		// RFC 3416 section 3 allows an unspecified (NULL) value only in retrieval
		// requests.
		if vb.Value.Type() == TypeNull {
			if ver == Version1 {
				return ErrBadValue, int32(i + 1)
			}
			return ErrWrongType, int32(i + 1)
		}
	}
	return ErrNoError, 0
}

func hasCounter64(vbs []VarBind) bool {
	return slices.ContainsFunc(vbs, func(vb VarBind) bool { return vb.Value.Type() == TypeCounter64 })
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
