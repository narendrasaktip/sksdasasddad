package sandbox

import (
	"net"
	"testing"
)

// TestSubnetFor pins the property that fixes "all predefined address pools have
// been fully subnetted": every task network gets an explicit /24 outside
// Docker's default pools, and the same name always maps to the same subnet.
func TestSubnetFor(t *testing.T) {
	b := NewDockerBackend(DockerConfig{TaskNetPrefix: "artex-task-"})

	seen := map[string]string{}
	for _, id := range []string{"t1", "t2", "conv-42", "abc-def-123"} {
		name := b.cfg.TaskNetPrefix + id
		s := b.subnetFor(name)
		if s == "" {
			t.Fatalf("%s: no subnet derived", name)
		}
		_, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatalf("%s: bad CIDR %q: %v", name, s, err)
		}
		if ones, _ := ipnet.Mask.Size(); ones != 24 {
			t.Fatalf("%s: want /24, got /%d", name, ones)
		}
		ip := ipnet.IP.To4()
		if ip == nil || ip[0] != 10 || ip[1] != 213 {
			t.Fatalf("%s: %s outside 10.213.0.0/16", name, s)
		}
		if prev, ok := seen[s]; ok {
			t.Fatalf("%s and %s collide on %s", prev, name, s)
		}
		seen[s] = name
		if again := b.subnetFor(name); again != s {
			t.Fatalf("%s: not deterministic: %s then %s", name, s, again)
		}
	}

	// egress-net is created once and never churns; leave it to Docker.
	if s := b.subnetFor("egress-net"); s != "" {
		t.Fatalf("egress-net should not get a derived subnet, got %s", s)
	}
	// A collision retries on a different deterministic /24 while attempt 0 stays stable.
	name := b.cfg.TaskNetPrefix + "collision"
	a, c := b.subnetForAttempt(name, 0), b.subnetForAttempt(name, 1)
	if a != b.subnetFor(name) || a == c || c == "" {
		t.Fatalf("subnetForAttempt retry = %q / %q (base %q)", a, c, b.subnetFor(name))
	}
}
