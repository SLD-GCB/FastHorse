package govern

import (
	"testing"

	"skyhorse.local/kuaima/internal/config"
)

func TestResolveTargetPolicy(t *testing.T) {
	g := New(config.ServerConfig{Policy: config.Policy{
		DeniedCIDRs: []string{"203.0.113.0/24"},
	}})

	if _, err := g.ResolveTarget("127.0.0.1:80"); err == nil {
		t.Fatal("loopback should be denied")
	}
	if _, err := g.ResolveTarget("10.0.0.1:80"); err == nil {
		t.Fatal("private should be denied")
	}
	if _, err := g.ResolveTarget("203.0.113.7:443"); err == nil {
		t.Fatal("denied cidr should be denied")
	}

	target, err := g.ResolveTarget("8.8.8.8:443")
	if err != nil {
		t.Fatal(err)
	}
	if target != "8.8.8.8:443" {
		t.Fatalf("target=%q", target)
	}
}

func TestResolveTargetAllowsConfiguredPrivate(t *testing.T) {
	g := New(config.ServerConfig{Policy: config.Policy{
		AllowLoopback: true,
		AllowPrivate:  true,
	}})

	for _, target := range []string{"127.0.0.1:80", "10.0.0.1:80"} {
		if _, err := g.ResolveTarget(target); err != nil {
			t.Fatalf("%s: %v", target, err)
		}
	}
}
