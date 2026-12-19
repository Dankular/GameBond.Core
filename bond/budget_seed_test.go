package bond

import "testing"

func TestSeedFromPolicy(t *testing.T) {
	b, _ := NewBudget(1, 100)
	b.SeedFromPolicy(80, 0)
	if b.RateMbps() != 1 {
		t.Fatalf("frac 0 must be off, got %v", b.RateMbps())
	}
	b.SeedFromPolicy(80, .5)
	if b.RateMbps() != 40 {
		t.Fatalf("want 40 Mbit/s, got %v", b.RateMbps())
	}
	b.SeedFromPolicy(10, .5) // never lowers
	if b.RateMbps() != 40 {
		t.Fatalf("seed lowered the rate to %v", b.RateMbps())
	}
	c, _ := NewBudget(1, 30)
	c.SeedFromPolicy(80, .5) // capped by the maximum
	if c.RateMbps() != 30 {
		t.Fatalf("want cap 30, got %v", c.RateMbps())
	}
	d, _ := NewBudget(1, 100)
	d.SeedFromPolicy(-5, .5)
	if d.RateMbps() != 1 {
		t.Fatalf("bad policy must be ignored, got %v", d.RateMbps())
	}
}
