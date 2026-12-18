package snmptest

import "testing"

func TestParseOID(t *testing.T) {
	valid := []struct {
		in   string
		want OID
		str  string
	}{
		{"1.3.6.1.2.1.1.1.0", OID{1, 3, 6, 1, 2, 1, 1, 1, 0}, "1.3.6.1.2.1.1.1.0"},
		{".1.3.6.1.2.1.1.1.0", OID{1, 3, 6, 1, 2, 1, 1, 1, 0}, "1.3.6.1.2.1.1.1.0"},
		{"0.0", OID{0, 0}, "0.0"},
		{"0.39", OID{0, 39}, "0.39"},
		{"1.39", OID{1, 39}, "1.39"},
		{"2.0", OID{2, 0}, "2.0"},
		{"2.40", OID{2, 40}, "2.40"},
		{"2.4294967295.0", OID{2, 4294967295, 0}, "2.4294967295.0"},
	}
	for _, tc := range valid {
		got, err := ParseOID(tc.in)
		if err != nil {
			t.Fatalf("ParseOID(%q) unexpected error: %v", tc.in, err)
		}
		if !got.Equal(tc.want) {
			t.Errorf("ParseOID(%q) = %v, want %v", tc.in, got, tc.want)
		}
		if got.String() != tc.str {
			t.Errorf("ParseOID(%q).String() = %q, want %q", tc.in, got.String(), tc.str)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"..1.3",
		"1.3.",
		"1",
		".1",
		"3.0",
		"0.40",
		"1.40",
		"1..3",
		"1.-3",
		"1.+3",
		"1.3_6",
		"1.3/6",
		"1.3:6",
		"1.3.abc",
		"1.3.4294967296",
		" 1.3",
		"1.3 ",
	}
	for _, in := range invalid {
		if got, err := ParseOID(in); err == nil {
			t.Errorf("ParseOID(%q) succeeded with %v, want error", in, got)
		}
	}
}

func TestMustParseOID(t *testing.T) {
	got := MustParseOID(".1.3.6.1")
	if got.String() != "1.3.6.1" {
		t.Fatalf("MustParseOID = %q, want 1.3.6.1", got)
	}

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("MustParseOID(invalid) did not panic")
		}
	}()
	_ = MustParseOID("invalid")
}

func TestOIDOperations(t *testing.T) {
	if (OID(nil)).String() != "" {
		t.Errorf("nil OID.String() = %q, want empty", (OID(nil)).String())
	}
	if (OID{}).String() != "" {
		t.Errorf("empty OID.String() = %q, want empty", (OID{}).String())
	}

	a := MustParseOID("1.3.6.1.2")
	b := MustParseOID("1.3.6.1.2.1")
	c := MustParseOID("1.3.6.1.10")

	if a.Compare(a) != 0 {
		t.Errorf("a.Compare(a) = %d, want 0", a.Compare(a))
	}
	if a.Compare(b) >= 0 {
		t.Errorf("a.Compare(b) = %d, want < 0", a.Compare(b))
	}
	if b.Compare(a) <= 0 {
		t.Errorf("b.Compare(a) = %d, want > 0", b.Compare(a))
	}
	if b.Compare(c) >= 0 {
		t.Errorf("b.Compare(c) = %d, want < 0", b.Compare(c))
	}

	if !b.HasPrefix(a) {
		t.Errorf("%s should have prefix %s", b, a)
	}
	if a.HasPrefix(b) {
		t.Errorf("%s should not have prefix %s", a, b)
	}
	if !a.HasPrefix(a) {
		t.Errorf("%s should have itself as prefix", a)
	}
	if c.HasPrefix(a) {
		t.Errorf("%s should not have prefix %s", c, a)
	}

	cloned := a.Clone()
	if !cloned.Equal(a) {
		t.Fatalf("Clone() = %v, want %v", cloned, a)
	}
	cloned[0] = 2
	if a[0] != 1 {
		t.Fatal("mutating Clone() modified original OID")
	}
}
