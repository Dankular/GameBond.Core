package bond

import (
	"testing"
	"time"
)

func TestDNSIsPriorityAndReplicated(t *testing.T) {
	c, err := NewClassifier(nil, nil, DefaultQoSSettings())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDNSPriority(true)
	now := time.Unix(1000, 0)
	query := IPv4Info{Protocol: 17, HasPorts: true, SourcePort: 40000, DestinationPort: 53, Length: 72, PolicyFlow: "dns-a"}
	got := c.Classify(query, now)
	if got.Tag != DNSTag || !got.Policy.Priority || !got.Policy.Replicate || got.Reason != "dns" {
		t.Fatalf("dns query not priority: %+v", got)
	}
	reply := IPv4Info{Protocol: 17, HasPorts: true, SourcePort: 53, DestinationPort: 40000, Length: 120, PolicyFlow: "dns-b"}
	if got := c.Classify(reply, now); got.Tag != DNSTag || !got.Policy.Priority {
		t.Fatalf("dns reply not priority: %+v", got)
	}
}

func TestDNSDoesNotCaptureOtherTraffic(t *testing.T) {
	c, err := NewClassifier(nil, nil, DefaultQoSSettings())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDNSPriority(true)
	now := time.Unix(1000, 0)
	cases := map[string]IPv4Info{
		"tcp 53":          {Protocol: 6, HasPorts: true, DestinationPort: 53, Length: 72},
		"oversize udp 53": {Protocol: 17, HasPorts: true, DestinationPort: 53, Length: 1200},
		"other udp":       {Protocol: 17, HasPorts: true, DestinationPort: 443, Length: 72},
		"no ports (frag)": {Protocol: 17, Length: 72},
	}
	for name, info := range cases {
		if got := c.Classify(info, now); got.Tag == DNSTag || got.Policy.Priority {
			t.Fatalf("%s was classified as DNS priority: %+v", name, got)
		}
	}
}

func TestConfiguredDNSPolicyWins(t *testing.T) {
	custom := QueuePolicy{Priority: true, Replicate: false, MaxAgeMS: 40, Capacity: 16}
	c, err := NewClassifier(map[byte]QueuePolicy{DNSTag: custom}, nil, DefaultQoSSettings())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDNSPriority(true)
	got := c.Classify(IPv4Info{Protocol: 17, HasPorts: true, DestinationPort: 53, Length: 72}, time.Unix(1000, 0))
	if got.Policy != custom {
		t.Fatalf("configured policy ignored: %+v", got.Policy)
	}
}

func TestDNSPriorityIsOffByDefault(t *testing.T) {
	c, err := NewClassifier(nil, nil, DefaultQoSSettings())
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Classify(IPv4Info{Protocol: 17, HasPorts: true, DestinationPort: 53, Length: 72}, time.Unix(1000, 0)); got.Tag != 0 {
		t.Fatalf("dns promoted without opt-in: %+v", got)
	}
}
