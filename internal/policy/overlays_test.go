package policy

import "testing"

func TestOverlayCompositionCommutativeAssociativeAndMonotonic(t *testing.T) {
	names := []string{"base", "fintech", "telecom", "govos", "healthcare", "b2b", "b2c", "developer"}
	for _, n1 := range names {
		for _, n2 := range names {
			a, b := BuiltinOverlays[n1], BuiltinOverlays[n2]
			ab, err := MergeStrictest(a, b)
			if err != nil {
				t.Fatal(err)
			}
			ba, err := MergeStrictest(b, a)
			if err != nil {
				t.Fatal(err)
			}
			if ab != ba {
				t.Fatalf("commutativity failed for %s and %s: %+v vs %+v", n1, n2, ab, ba)
			}
			// Monotonicity: merged overlay is at least as strict as both inputs.
			if ab.MaxAccessTTLSec > a.MaxAccessTTLSec || ab.MaxAccessTTLSec > b.MaxAccessTTLSec {
				t.Fatal("monotonicity violated on MaxAccessTTLSec")
			}
			if ab.MinAuditRetainDays < a.MinAuditRetainDays || ab.MinAuditRetainDays < b.MinAuditRetainDays {
				t.Fatal("monotonicity violated on MinAuditRetainDays")
			}
			if ab.RequiredAAL < a.RequiredAAL || ab.RequiredAAL < b.RequiredAAL {
				t.Fatal("monotonicity violated on RequiredAAL")
			}
			for _, n3 := range names[:4] {
				c := BuiltinOverlays[n3]
				abc1, _ := MergeStrictest(ab, c)
				bc, _ := MergeStrictest(b, c)
				abc2, _ := MergeStrictest(a, bc)
				if abc1 != abc2 {
					t.Fatalf("associativity failed for (%s,%s,%s)", n1, n2, n3)
				}
			}
		}
	}
}
