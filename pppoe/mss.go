package pppoe

import "encoding/binary"

// ClampMSS lowers the MSS option of an IPv4 TCP SYN or SYN-ACK so segments fit
// an interface with the given MTU (40 bytes of IP+TCP headers are reserved).
// It rewrites pkt in place, fixes the TCP checksum, and reports whether it
// changed the packet. Anything that is not a plain unfragmented IPv4 TCP SYN
// with an MSS option is left alone.
func ClampMSS(pkt []byte, mtu int) bool {
	if len(pkt) < 40 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+20 || binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
		return false
	}
	tcp := pkt[ihl:]
	if tcp[13]&0x02 == 0 { // not SYN
		return false
	}
	doff := int(tcp[12]>>4) * 4
	if doff < 20 || doff > len(tcp) {
		return false
	}
	limit := mtu - 40
	opts := tcp[20:doff]
	for i := 0; i < len(opts); {
		switch opts[i] {
		case 0:
			return false
		case 1:
			i++
			continue
		}
		if i+1 >= len(opts) || opts[i+1] < 2 || i+int(opts[i+1]) > len(opts) {
			return false
		}
		if opts[i] == 2 && opts[i+1] == 4 {
			if int(binary.BigEndian.Uint16(opts[i+2:])) <= limit {
				return false
			}
			binary.BigEndian.PutUint16(opts[i+2:], uint16(limit))
			tcp[16], tcp[17] = 0, 0
			end := min(len(tcp), int(binary.BigEndian.Uint16(pkt[2:4]))-ihl)
			var ph [12]byte
			copy(ph[0:4], pkt[12:16])
			copy(ph[4:8], pkt[16:20])
			ph[9] = 6
			binary.BigEndian.PutUint16(ph[10:], uint16(end))
			binary.BigEndian.PutUint16(tcp[16:], ipChecksum(append(ph[:], tcp[:end]...)))
			return true
		}
		i += int(opts[i+1])
	}
	return false
}
