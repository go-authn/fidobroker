// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"bytes"
	"errors"
	"testing"
)

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func nest(depth int, leaf []byte) []byte {
	out := leaf
	for i := 0; i < depth; i++ {
		out = cat([]byte{0x81}, out)
	}
	return out
}

func TestValidate(t *testing.T) {
	bigMap := func(n int) []byte {
		m := map[uint64][]byte{}
		for i := 0; i < n; i++ {
			m[uint64(i)] = cu(0)
		}
		return cmapU(m)
	}
	valid := map[string][]byte{
		"zero":                    {0x00},
		"23":                      {0x17},
		"24":                      {0x18, 0x18},
		"255":                     {0x18, 0xff},
		"256":                     {0x19, 0x01, 0x00},
		"65535":                   {0x19, 0xff, 0xff},
		"65536":                   {0x1a, 0x00, 0x01, 0x00, 0x00},
		"2^32-1":                  {0x1a, 0xff, 0xff, 0xff, 0xff},
		"2^32":                    {0x1b, 0, 0, 0, 1, 0, 0, 0, 0},
		"negative":                {0x20},
		"negative 24":             {0x38, 0x18},
		"empty bytes":             {0x40},
		"empty text":              {0x60},
		"text":                    ct("héllo"),
		"bytes":                   cb([]byte{0xff, 0xfe, 0x00}),
		"false":                   {0xf4},
		"true":                    {0xf5},
		"null":                    {0xf6},
		"float16":                 {0xf9, 0x3c, 0x00},
		"float32":                 {0xfa, 0, 0, 0, 0},
		"float64":                 {0xfb, 0, 0, 0, 0, 0, 0, 0, 0},
		"empty array":             {0x80},
		"empty map":               {0xa0},
		"array of one":            {0x81, 0x00},
		"map of one":              {0xa1, 0x00, 0x00},
		"nested to the limit":     nest(maxDepth, cu(0)),
		"array of maxArray":       cat(hdr(4, maxArray), fill(maxArray, 0)),
		"map of maxPairs":         bigMap(maxPairs),
		"text key map":            cmapT(ct("a"), cu(1), ct("b"), cu(2)),
		"string exactly fills":    cat(hdr(2, 3), []byte{1, 2, 3}),
		"long text uses 2 bytes":  ct(string(fill(300, 'x'))),
		"long bytes uses 4 bytes": cb(fill(70000, 1)),
	}
	for name, b := range valid {
		if err := Validate(b); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	invalid := map[string][]byte{
		"empty":                     {},
		"truncated 24":              {0x18},
		"truncated 25":              {0x19, 0x01},
		"truncated 26":              {0x1a, 0, 0, 1},
		"truncated 27":              {0x1b, 0, 0, 0, 1, 0, 0, 0},
		"24 in two bytes":           {0x18, 0x17},
		"255 in three bytes":        {0x19, 0x00, 0xff},
		"65535 in five bytes":       {0x1a, 0x00, 0x00, 0xff, 0xff},
		"2^32-1 in nine bytes":      {0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff},
		"zero in nine bytes":        {0x1b, 0, 0, 0, 0, 0, 0, 0, 0},
		"indefinite bytes":          {0x5f, 0xff},
		"indefinite text":           {0x7f, 0xff},
		"indefinite array":          {0x9f, 0xff},
		"indefinite map":            {0xbf, 0xff},
		"reserved 28":               {0x1c},
		"reserved 30":               {0x1e},
		"break":                     {0xff},
		"string past the end":       {0x43, 1, 2},
		"string length is huge":     {0x5b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"string length wraps":       {0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"text not utf-8":            {0x62, 0xc3, 0x28},
		"nested too deep":           nest(maxDepth+1, cu(0)),
		"array over maxArray":       cat(hdr(4, maxArray+1), fill(maxArray+1, 0)),
		"array longer than bytes":   {0x84, 0x00},
		"map over maxPairs":         bigMap(maxPairs + 1),
		"map longer than bytes":     {0xa4, 0x00},
		"map count wraps":           {0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"map missing value":         {0xa1, 0x00},
		"truncated key":             {0xa1, 0x18},
		"truncated value":           {0xa1, 0x00, 0x18},
		"truncated array element":   {0x82, 0x00, 0x18},
		"duplicate key":             {0xa2, 0x01, 0x00, 0x01, 0x01},
		"duplicate text key":        cmapT(ct("a"), cu(1), ct("a"), cu(2)),
		"keys out of order":         {0xa2, 0x02, 0x00, 0x01, 0x00},
		"longer key first":          cmapT(ct("ab"), cu(1), ct("b"), cu(2)),
		"text keys out of order":    cmapT(ct("b"), cu(1), ct("a"), cu(2)),
		"tag":                       {0xc0, 0x00},
		"big tag":                   {0xd8, 0x18, 0x00},
		"simple 0":                  {0xe0},
		"simple 19":                 {0xf3},
		"undefined":                 {0xf7},
		"simple one byte":           {0xf8, 0x20},
		"truncated float16":         {0xf9, 0x3c},
		"truncated float64":         {0xfb, 0, 0, 0},
		"trailing byte":             {0x00, 0x00},
		"trailing after container":  {0x80, 0x00},
		"array holding a bad thing": {0x81, 0x1c},
		"map holding a bad value":   {0xa1, 0x00, 0x1c},
		"map holding a bad key":     {0xa1, 0x1c, 0x00},
	}
	for name, b := range invalid {
		err := Validate(b)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if !errors.Is(err, ErrCBOR) {
			t.Errorf("%s: %v is not ErrCBOR", name, err)
		}
	}
}

func TestCanonicalKeyOrderIsAccepted(t *testing.T) {
	for name, b := range map[string][]byte{
		"ascending uint keys":    {0xa2, 0x01, 0x00, 0x02, 0x00},
		"short text before long": cmapT(ct("b"), cu(1), ct("ab"), cu(2)),
		"same length bytewise":   cmapT(ct("a"), cu(1), ct("b"), cu(2)),
		"uint before 1-byte int": {0xa2, 0x17, 0x00, 0x18, 0x18, 0x00},
	} {
		if err := Validate(b); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNonCanonicalLengthsAreRefusedInsideContainers(t *testing.T) {
	// A longer-than-shortest string length inside an array.
	if err := Validate([]byte{0x81, 0x58, 0x01, 0xaa}); err == nil {
		t.Error("non-shortest string length accepted")
	}
	if err := Validate([]byte{0x98, 0x01, 0x00}); err == nil {
		t.Error("non-shortest array length accepted")
	}
}

func TestEntriesAndMaps(t *testing.T) {
	if _, err := entries(cu(1)); err == nil {
		t.Error("an integer is not a map")
	}
	if _, err := entries([]byte{0x81, 0x00}); err == nil {
		t.Error("an array is not a map")
	}
	if _, err := entries([]byte{0xa1, 0x00}); err == nil {
		t.Error("a bad map was read")
	}
	ps, err := entries(cmapU(map[uint64][]byte{1: ct("x"), 2: carr(cu(1), cu(2))}))
	if err != nil || len(ps) != 2 {
		t.Fatalf("%v %v", ps, err)
	}
	if !bytes.Equal(ps[0].key, cu(1)) || !bytes.Equal(ps[0].val, ct("x")) {
		t.Errorf("first pair %x", ps[0])
	}
	if !bytes.Equal(ps[1].key, cu(2)) || !bytes.Equal(ps[1].val, carr(cu(1), cu(2))) {
		t.Errorf("second pair %x", ps[1])
	}

	m, err := uintMap(cmapU(map[uint64][]byte{7: cu(9), 300: ct("y")}))
	if err != nil || len(m) != 2 || !bytes.Equal(m[7], cu(9)) || !bytes.Equal(m[300], ct("y")) {
		t.Fatalf("uintMap: %v %v", m, err)
	}
	if _, err := uintMap(cmapT(ct("a"), cu(1))); err == nil {
		t.Error("text key accepted by uintMap")
	}
	if _, err := uintMap(cmapU(map[uint64][]byte{1: cu(1)})[:2]); err == nil {
		t.Error("bad map accepted by uintMap")
	}
	if _, err := uintMap([]byte{0xa1, 0x20, 0x00}); err == nil {
		t.Error("negative key accepted by uintMap")
	}
	tm, err := textMap(cmapT(ct("a"), cu(1), ct("bb"), ctrue))
	if err != nil || len(tm) != 2 || !bytes.Equal(tm["a"], cu(1)) || !bytes.Equal(tm["bb"], ctrue) {
		t.Fatalf("textMap: %v %v", tm, err)
	}
	if _, err := textMap(cmapU(map[uint64][]byte{1: cu(1)})); err == nil {
		t.Error("uint key accepted by textMap")
	}
	if _, err := textMap([]byte{0xa1, 0x61}); err == nil {
		t.Error("bad map accepted by textMap")
	}
}

func TestScalarReaders(t *testing.T) {
	if v, ok := asUint(cu(300)); !ok || v != 300 {
		t.Errorf("asUint: %d %v", v, ok)
	}
	if _, ok := asUint(append(cu(1), 0)); ok {
		t.Error("asUint accepted trailing bytes")
	}
	if _, ok := asUint([]byte{0x20}); ok {
		t.Error("asUint accepted a negative")
	}
	if _, ok := asUint(ct("a")); ok {
		t.Error("asUint accepted text")
	}
	if _, ok := asUint(nil); ok {
		t.Error("asUint accepted nothing")
	}
	if _, ok := asUint([]byte{0x18, 0x01}); ok {
		t.Error("asUint accepted a non-shortest integer")
	}

	if s, ok := asText(ct("hey")); !ok || s != "hey" {
		t.Errorf("asText: %q %v", s, ok)
	}
	if _, ok := asText(append(ct("hey"), 'x')); ok {
		t.Error("asText accepted trailing bytes")
	}
	if _, ok := asText([]byte{0x63, 'a'}); ok {
		t.Error("asText accepted a short string")
	}
	if _, ok := asText(cb([]byte("a"))); ok {
		t.Error("asText accepted bytes")
	}
	if _, ok := asText(nil); ok {
		t.Error("asText accepted nothing")
	}

	if v, ok := asBytes(cb([]byte{1, 2})); !ok || !bytes.Equal(v, []byte{1, 2}) {
		t.Errorf("asBytes: %x %v", v, ok)
	}
	if _, ok := asBytes(append(cb([]byte{1, 2}), 3)); ok {
		t.Error("asBytes accepted trailing bytes")
	}
	if _, ok := asBytes([]byte{0x43, 1}); ok {
		t.Error("asBytes accepted a short string")
	}
	if _, ok := asBytes(ct("a")); ok {
		t.Error("asBytes accepted text")
	}
	if _, ok := asBytes(nil); ok {
		t.Error("asBytes accepted nothing")
	}

	if v, ok := asBool(cfalse); !ok || v {
		t.Error("asBool(false)")
	}
	if v, ok := asBool(ctrue); !ok || !v {
		t.Error("asBool(true)")
	}
	for _, b := range [][]byte{{0xf6}, {0xf5, 0x00}, nil, {0x01}} {
		if _, ok := asBool(b); ok {
			t.Errorf("asBool accepted %x", b)
		}
	}
}

func TestCBORErrorMessage(t *testing.T) {
	err := Validate([]byte{0xc0})
	if err == nil || !errors.Is(err, ErrCBOR) {
		t.Fatal(err)
	}
	if got := err.Error(); got != ErrCBOR.Error()+": tag" {
		t.Errorf("message %q", got)
	}
	if errors.Is(err, ErrPolicy) {
		t.Error("a CBOR error is not a policy error")
	}
}

func FuzzValidate(f *testing.F) {
	for _, s := range [][]byte{
		{0x00}, {0xa0}, {0xa1, 0x00, 0x00}, {0x9f, 0xff}, {0xc0, 0x00}, {0xf9, 0x3c, 0x00},
		cmapU(map[uint64][]byte{1: cb(fill(32, 1)), 2: cmapT(ct("id"), ct("example.org"))}),
		nest(maxDepth+1, cu(0)),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		err := Validate(b)
		if err != nil && !errors.Is(err, ErrCBOR) {
			t.Fatalf("%x: %v is not ErrCBOR", b, err)
		}
		// Whatever Validate accepts, every reader must handle without panic,
		// and the map readers must agree with it.
		if err == nil {
			uintMap(b)
			textMap(b)
			asUint(b)
			asText(b)
			asBytes(b)
			asBool(b)
		}
		if _, err := uintMap(b); err == nil {
			if Validate(b) != nil {
				t.Fatalf("%x: uintMap accepted what Validate refuses", b)
			}
		}
	})
}
