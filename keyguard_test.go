package fidobroker

import "testing"

// A map whose key is invalid is refused at the key: the entry is not
// remembered and its value is not read. The refusal allocates no more than the
// key table itself, which is what tells this guard from a later failure on the
// same bytes.
func TestValidateStopsAtABadKey(t *testing.T) {
	in := []byte{0xA1, 0xC1, 0x00, 0x00}
	allocs := testing.AllocsPerRun(100, func() {
		if Validate(in) == nil {
			t.Fatal("accepted")
		}
	})
	if allocs > 1 {
		t.Errorf("%v allocations for a refused key", allocs)
	}
}
