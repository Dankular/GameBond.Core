// Package pppoe is a userspace PPPoE (RFC 2516) client and access concentrator
// with the PPP layers it needs: LCP, PAP, CHAP-MD5, MS-CHAPv2, IPCP (with the
// RFC 1877 DNS options) and IPv6CP. It speaks raw Ethernet frames through a
// FrameIO and exposes the resulting session as IP packets, so a platform only
// has to supply a raw-frame socket.
package pppoe

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Ethertypes and fixed header sizes.
const (
	EtherDiscovery = 0x8863
	EtherSession   = 0x8864
	etherVLAN      = 0x8100
	ethHeaderLen   = 14
	pppoeHeaderLen = 6
)

// PPPoE discovery codes (RFC 2516 section 5).
const (
	CodeSession = 0x00
	CodePADI    = 0x09
	CodePADO    = 0x07
	CodePADR    = 0x19
	CodePADS    = 0x65
	CodePADT    = 0xa7
)

// PPPoE tag types.
const (
	TagEnd            = 0x0000
	TagServiceName    = 0x0101
	TagACName         = 0x0102
	TagHostUniq       = 0x0103
	TagACCookie       = 0x0104
	TagVendorSpecific = 0x0105
	TagRelaySessionID = 0x0110
	TagPPPMaxPayload  = 0x0120 // RFC 4638
	TagServiceNameErr = 0x0201
	TagACSystemErr    = 0x0202
	TagGenericErr     = 0x0203
)

// Broadcast is the Ethernet broadcast address.
var Broadcast = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// Tag is one PPPoE discovery tag.
type Tag struct {
	Type  uint16
	Value []byte
}

// Frame is a decoded Ethernet frame carrying PPPoE.
type Frame struct {
	Dst, Src  [6]byte
	EtherType uint16
	VLAN      uint16 // 0 when untagged
	Code      byte
	SessionID uint16
	Payload   []byte // tag area for discovery, PPP frame for session
}

var (
	errShort   = errors.New("pppoe: short frame")
	errNotPPPo = errors.New("pppoe: not a PPPoE frame")
	errVersion = errors.New("pppoe: bad version/type")
	errLength  = errors.New("pppoe: bad payload length")
)

// ParseFrame decodes an Ethernet frame (optionally 802.1Q tagged) carrying PPPoE.
func ParseFrame(b []byte) (Frame, error) {
	var f Frame
	if len(b) < ethHeaderLen {
		return f, errShort
	}
	copy(f.Dst[:], b[0:6])
	copy(f.Src[:], b[6:12])
	et := binary.BigEndian.Uint16(b[12:14])
	off := ethHeaderLen
	if et == etherVLAN {
		if len(b) < ethHeaderLen+4 {
			return f, errShort
		}
		f.VLAN = binary.BigEndian.Uint16(b[14:16]) & 0x0fff
		et = binary.BigEndian.Uint16(b[16:18])
		off += 4
	}
	if et != EtherDiscovery && et != EtherSession {
		return f, errNotPPPo
	}
	f.EtherType = et
	if len(b) < off+pppoeHeaderLen {
		return f, errShort
	}
	if b[off] != 0x11 {
		return f, errVersion
	}
	f.Code = b[off+1]
	f.SessionID = binary.BigEndian.Uint16(b[off+2 : off+4])
	n := int(binary.BigEndian.Uint16(b[off+4 : off+6]))
	if off+pppoeHeaderLen+n > len(b) {
		return f, errLength
	}
	f.Payload = b[off+pppoeHeaderLen : off+pppoeHeaderLen+n]
	return f, nil
}

// Marshal encodes the frame, adding an 802.1Q tag when VLAN is non-zero.
func (f Frame) Marshal() []byte {
	hdr := ethHeaderLen
	if f.VLAN != 0 {
		hdr += 4
	}
	out := make([]byte, hdr+pppoeHeaderLen+len(f.Payload))
	copy(out[0:6], f.Dst[:])
	copy(out[6:12], f.Src[:])
	o := 12
	if f.VLAN != 0 {
		binary.BigEndian.PutUint16(out[o:], etherVLAN)
		binary.BigEndian.PutUint16(out[o+2:], f.VLAN&0x0fff)
		o += 4
	}
	binary.BigEndian.PutUint16(out[o:], f.EtherType)
	o += 2
	out[o] = 0x11
	out[o+1] = f.Code
	binary.BigEndian.PutUint16(out[o+2:], f.SessionID)
	binary.BigEndian.PutUint16(out[o+4:], uint16(len(f.Payload)))
	copy(out[o+pppoeHeaderLen:], f.Payload)
	return out
}

// ParseTags decodes the tag area of a discovery packet.
func ParseTags(b []byte) ([]Tag, error) {
	var tags []Tag
	for len(b) >= 4 {
		t := binary.BigEndian.Uint16(b[0:2])
		l := int(binary.BigEndian.Uint16(b[2:4]))
		if t == TagEnd {
			return tags, nil
		}
		if 4+l > len(b) {
			return tags, fmt.Errorf("pppoe: tag 0x%04x overruns packet", t)
		}
		tags = append(tags, Tag{Type: t, Value: append([]byte(nil), b[4:4+l]...)})
		b = b[4+l:]
	}
	if len(b) != 0 {
		return tags, errors.New("pppoe: trailing bytes in tag area")
	}
	return tags, nil
}

// MarshalTags encodes tags back to back.
func MarshalTags(tags []Tag) []byte {
	var out []byte
	for _, t := range tags {
		var h [4]byte
		binary.BigEndian.PutUint16(h[0:], t.Type)
		binary.BigEndian.PutUint16(h[2:], uint16(len(t.Value)))
		out = append(out, h[:]...)
		out = append(out, t.Value...)
	}
	return out
}

func findTag(tags []Tag, typ uint16) ([]byte, bool) {
	for _, t := range tags {
		if t.Type == typ {
			return t.Value, true
		}
	}
	return nil, false
}

// PPP protocol numbers.
const (
	ProtoIP     = 0x0021
	ProtoIPv6   = 0x0057
	ProtoIPCP   = 0x8021
	ProtoIPv6CP = 0x8057
	ProtoLCP    = 0xc021
	ProtoPAP    = 0xc023
	ProtoCHAP   = 0xc223
)

// LCP/NCP codes (RFC 1661).
const (
	CodeConfReq    = 1
	CodeConfAck    = 2
	CodeConfNak    = 3
	CodeConfRej    = 4
	CodeTermReq    = 5
	CodeTermAck    = 6
	CodeCodeRej    = 7
	CodeProtoRej   = 8
	CodeEchoReq    = 9
	CodeEchoRep    = 10
	CodeDiscardReq = 11
)

// Option is one LCP/NCP configuration option.
type Option struct {
	Type  byte
	Value []byte
}

// Control is a decoded LCP/NCP packet (code, identifier, data).
type Control struct {
	Code, ID byte
	Data     []byte
}

func parseControl(b []byte) (Control, error) {
	if len(b) < 4 {
		return Control{}, errShort
	}
	l := int(binary.BigEndian.Uint16(b[2:4]))
	if l < 4 || l > len(b) {
		return Control{}, errLength
	}
	return Control{Code: b[0], ID: b[1], Data: b[4:l]}, nil
}

func (c Control) marshal() []byte {
	out := make([]byte, 4+len(c.Data))
	out[0], out[1] = c.Code, c.ID
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	copy(out[4:], c.Data)
	return out
}

func parseOptions(b []byte) ([]Option, error) {
	var opts []Option
	for len(b) > 0 {
		if len(b) < 2 || int(b[1]) < 2 || int(b[1]) > len(b) {
			return nil, errors.New("pppoe: malformed option")
		}
		opts = append(opts, Option{Type: b[0], Value: append([]byte(nil), b[2:b[1]]...)})
		b = b[b[1]:]
	}
	return opts, nil
}

func marshalOptions(opts []Option) []byte {
	var out []byte
	for _, o := range opts {
		out = append(out, o.Type, byte(2+len(o.Value)))
		out = append(out, o.Value...)
	}
	return out
}

// pppFrame wraps a PPP payload with its 2-byte protocol field (no address or
// control field: PPPoE never carries them).
func pppFrame(proto uint16, payload []byte) []byte {
	out := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(out, proto)
	copy(out[2:], payload)
	return out
}

// parsePPP splits a session payload into protocol and body. It tolerates the
// 0xff03 address/control prefix and a one-byte (compressed) protocol field,
// which RFC 2516 forbids but some concentrators still send.
func parsePPP(b []byte) (uint16, []byte, error) {
	if len(b) >= 4 && b[0] == 0xff && b[1] == 0x03 {
		b = b[2:]
	}
	if len(b) < 1 {
		return 0, nil, errShort
	}
	if b[0]&1 == 1 {
		return uint16(b[0]), b[1:], nil
	}
	if len(b) < 2 {
		return 0, nil, errShort
	}
	return binary.BigEndian.Uint16(b[0:2]), b[2:], nil
}
