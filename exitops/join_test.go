package exitops

import (
	"strings"
	"testing"
)

func TestPatchJoinConfigAddsOnlyMissingPeers(t *testing.T) {
	raw := []byte(`{"session":"s","exit_backbone":{"router_id":"10.79.255.1","peers":[{"id":"apps","x":1}]},"l2":{"a":1}}`)
	out, changed, err := PatchJoinConfig(raw, []map[string]any{{"id": "apps", "x": 2}, {"id": "netcup", "x": 3}})
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	s := string(out)
	if strings.Count(s, `"id": "apps"`) != 1 || !strings.Contains(s, `"netcup"`) || !strings.Contains(s, `"session"`) || !strings.Contains(s, `"l2"`) {
		t.Fatalf("unexpected config: %s", s)
	}
	again, changed, _ := PatchJoinConfig(out, []map[string]any{{"id": "netcup"}})
	if changed || string(again) != s {
		t.Fatal("second apply must be a no-op")
	}
	if _, _, err := PatchJoinConfig([]byte(`{}`), nil); err == nil {
		t.Fatal("config without exit_backbone must be refused")
	}
}

func TestPatchMembersIdempotent(t *testing.T) {
	raw := []byte(`[{"identity":"a","token_hex":"1"}]`)
	out, changed, err := PatchMembers(raw, map[string]any{"identity": "b", "token_hex": "2"})
	if err != nil || !changed || !strings.Contains(string(out), `"b"`) {
		t.Fatalf("%v %v %s", changed, err, out)
	}
	if _, changed, _ := PatchMembers(out, map[string]any{"identity": "b"}); changed {
		t.Fatal("duplicate identity added")
	}
}

func TestPatchFirewallPeers(t *testing.T) {
	in := "x\n    for peer in 1.1.1.1 2.2.2.2; do\n      y\n    done\n  for peer in 1.1.1.1 2.2.2.2; do\n"
	out, changed := PatchFirewallPeers(in, "3.3.3.3")
	if !changed || strings.Count(out, "for peer in 1.1.1.1 2.2.2.2 3.3.3.3; do") != 2 || !strings.Contains(out, "\n    for peer") {
		t.Fatalf("bad patch:\n%s", out)
	}
	if _, changed := PatchFirewallPeers(out, "3.3.3.3"); changed {
		t.Fatal("second patch must be a no-op")
	}
}

func TestBGPEstablished(t *testing.T) {
	s := "Neighbor        V         AS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc\n" +
		"10.79.0.2       4 4200013801      1883      1883        0    0    0 00:31:20            1        2 N/A\n" +
		"10.79.0.6       4 4200019501         0         0        0    0    0    never      Connect        0 N/A\n"
	if !BGPEstablished(s, "10.79.0.2") || BGPEstablished(s, "10.79.0.6") || BGPEstablished(s, "10.79.0.9") {
		t.Fatal("wrong BGP state parsing")
	}
}
