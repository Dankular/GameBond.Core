package bond

import "testing"

// Independent exits: every exit is its own primary and DHCP authority for the same topology and segment, with the
// same link profile. The client applies whichever exit it is on without any other exit in the path.
func TestIndependentExitsProvisionAsTheirOwnPrimary(t *testing.T) {
	for _, exit := range []string{"ionos-exit", "apps-exit", "netcup-exit"} {
		p := GatewayProvisioning{Revision: 7, TopologyID: "home", SegmentID: "home-lan", ExitID: exit, Mode: GatewayPrimary, DHCPAuthorityID: exit,
			Link: GatewayLinkProvisioning{ClientAddress: "10.78.0.2/24", ExitAddress: "10.78.0.1", MTU: 1400}}
		if err := p.Validate(); err != nil {
			t.Fatalf("%s: %v", exit, err)
		}
		body, err := encodeGatewayProvisioning(&p)
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeGatewayProvisioning(body)
		if err != nil || got.DHCPAuthorityID != exit || got.Mode != GatewayPrimary {
			t.Fatalf("%s did not round trip: %v %+v", exit, err, got)
		}
	}
	// An independent exit must still not claim another exit's DHCP authority.
	p := GatewayProvisioning{Revision: 7, TopologyID: "home", SegmentID: "home-lan", ExitID: "apps-exit", Mode: GatewayPrimary, DHCPAuthorityID: "ionos-exit",
		Link: GatewayLinkProvisioning{ClientAddress: "10.78.0.2/24", ExitAddress: "10.78.0.1", MTU: 1400}}
	if p.Validate() == nil {
		t.Fatal("a primary naming another exit's authority must be rejected")
	}
}
