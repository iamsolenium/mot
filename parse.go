package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Packet is the subset of an IP packet the inspector needs.
type Packet struct {
	Proto    uint8
	Src      netip.Addr
	Dst      netip.Addr
	SrcPort  uint16
	DstPort  uint16
	TCPFlags uint8
	Payload  []byte
}

var errShort = errors.New("short packet")

// parsePacket decodes an IPv4/IPv6 packet with a TCP/UDP/ICMP payload.
func parsePacket(b []byte) (Packet, error) {
	var p Packet
	if len(b) < 1 {
		return p, errShort
	}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return p, errShort
		}
		ihl := int(b[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(b[2:4]))
		if ihl < 20 || len(b) < ihl || total < ihl {
			return p, errShort
		}
		if total < len(b) {
			b = b[:total]
		}
		p.Proto = b[9]
		p.Src = netip.AddrFrom4([4]byte(b[12:16]))
		p.Dst = netip.AddrFrom4([4]byte(b[16:20]))
		if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			return p, nil // non-first fragment: no L4 header
		}
		l4 = b[ihl:]
	case 6:
		if len(b) < 40 {
			return p, errShort
		}
		p.Src = netip.AddrFrom16([16]byte(b[8:24]))
		p.Dst = netip.AddrFrom16([16]byte(b[24:40]))
		next, off := b[6], 40
	hdrs:
		for {
			switch next {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if len(b) < off+2 {
					return p, errShort
				}
				next, off = b[off], off+(int(b[off+1])+1)*8
				continue
			case 44: // fragment
				if len(b) < off+8 {
					return p, errShort
				}
				if binary.BigEndian.Uint16(b[off+2:off+4])&0xfff8 != 0 {
					p.Proto = b[off]
					return p, nil
				}
				next, off = b[off], off+8
				continue
			}
			break hdrs
		}
		if off > len(b) {
			return p, errShort
		}
		p.Proto = next
		l4 = b[off:]
	default:
		return p, errors.New("not IP")
	}

	switch p.Proto {
	case protoTCP:
		if len(l4) < 20 {
			return p, errShort
		}
		p.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		p.DstPort = binary.BigEndian.Uint16(l4[2:4])
		p.TCPFlags = l4[13]
		doff := int(l4[12]>>4) * 4
		if doff < 20 || doff > len(l4) {
			return p, errShort
		}
		p.Payload = l4[doff:]
	case protoUDP:
		if len(l4) < 8 {
			return p, errShort
		}
		p.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		p.DstPort = binary.BigEndian.Uint16(l4[2:4])
		p.Payload = l4[8:]
	}
	return p, nil
}

// ClientHelloInfo is what MoT extracts from a TLS ClientHello.
type ClientHelloInfo struct {
	SNI string
	ECH bool // encrypted_client_hello extension present: SNI is only the outer name
}

var (
	errNotTLS     = errors.New("not a TLS handshake")
	errIncomplete = errors.New("incomplete ClientHello")
)

// parseClientHello parses a (possibly multi-record) TLS ClientHello from the
// start of a TCP stream. It returns errIncomplete when more data is needed.
func parseClientHello(b []byte) (ClientHelloInfo, error) {
	var info ClientHelloInfo
	// Reassemble handshake bytes from consecutive TLS records.
	var hs []byte
	for len(b) > 0 {
		if len(b) < 5 {
			return info, errIncomplete
		}
		if b[0] != 0x16 || b[1] != 0x03 {
			if hs == nil {
				return info, errNotTLS
			}
			break
		}
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if len(b) < 5+n {
			hs = append(hs, b[5:]...)
			b = nil
			break
		}
		hs = append(hs, b[5:5+n]...)
		b = b[5+n:]
		if len(hs) >= 4 && len(hs) >= 4+int(uint32(hs[1])<<16|uint32(hs[2])<<8|uint32(hs[3])) {
			break
		}
	}
	if len(hs) < 4 {
		return info, errIncomplete
	}
	if hs[0] != 0x01 { // ClientHello
		return info, errNotTLS
	}
	n := int(uint32(hs[1])<<16 | uint32(hs[2])<<8 | uint32(hs[3]))
	if len(hs) < 4+n {
		return info, errIncomplete
	}
	ch := hs[4 : 4+n]

	// version(2) random(32)
	if len(ch) < 34 {
		return info, errNotTLS
	}
	ch = ch[34:]
	skip := func(lenBytes int) bool {
		if len(ch) < lenBytes {
			return false
		}
		l := 0
		for i := 0; i < lenBytes; i++ {
			l = l<<8 | int(ch[i])
		}
		if len(ch) < lenBytes+l {
			return false
		}
		ch = ch[lenBytes+l:]
		return true
	}
	if !skip(1) || !skip(2) || !skip(1) { // session id, cipher suites, compression
		return info, errNotTLS
	}
	if len(ch) < 2 {
		return info, nil // no extensions
	}
	ext := ch[2:]
	if el := int(binary.BigEndian.Uint16(ch[:2])); el < len(ext) {
		ext = ext[:el]
	}
	for len(ext) >= 4 {
		typ := binary.BigEndian.Uint16(ext[0:2])
		l := int(binary.BigEndian.Uint16(ext[2:4]))
		if len(ext) < 4+l {
			break
		}
		data := ext[4 : 4+l]
		ext = ext[4+l:]
		switch typ {
		case 0x0000: // server_name
			if len(data) < 2 {
				continue
			}
			list := data[2:]
			for len(list) >= 3 {
				nt := list[0]
				nl := int(binary.BigEndian.Uint16(list[1:3]))
				if len(list) < 3+nl {
					break
				}
				if nt == 0 {
					info.SNI = strings.ToLower(string(list[3 : 3+nl]))
				}
				list = list[3+nl:]
			}
		case 0xfe0d: // encrypted_client_hello
			info.ECH = true
		}
	}
	return info, nil
}

var httpMethods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("DELETE "),
	[]byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT "),
}

// parseHTTPHost returns the Host header of a plaintext HTTP request.
func parseHTTPHost(b []byte) (string, bool) {
	isHTTP := false
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, m) {
			isHTTP = true
			break
		}
	}
	if !isHTTP {
		return "", false
	}
	for _, line := range bytes.Split(b, []byte("\r\n"))[1:] {
		if len(line) == 0 {
			break
		}
		k, v, ok := bytes.Cut(line, []byte(":"))
		if ok && bytes.EqualFold(bytes.TrimSpace(k), []byte("host")) {
			h := strings.ToLower(string(bytes.TrimSpace(v)))
			if hh, _, ok := strings.Cut(h, ":"); ok && !strings.Contains(hh, "]") {
				h = hh
			}
			return h, true
		}
	}
	return "", true
}

// DNSInfo is the result of parsing a DNS message.
type DNSInfo struct {
	Response bool
	Question string
	NX       bool
	Answers  []DNSAnswer
}

type DNSAnswer struct {
	Name string
	IP   netip.Addr
	TTL  time.Duration
}

// parseDNS decodes a DNS message. For TCP, pass the payload without the
// 2-byte length prefix.
func parseDNS(b []byte) (DNSInfo, error) {
	var info DNSInfo
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		return info, err
	}
	info.Response = h.Response
	info.NX = h.RCode == dnsmessage.RCodeNameError
	if q, err := p.Question(); err == nil {
		info.Question = strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	}
	if !h.Response {
		return info, nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return info, nil
	}
	// CNAME chains: answers carry the final name; attribute IPs to the
	// question name, which is what the client asked for.
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			break
		}
		ttl := time.Duration(ah.TTL) * time.Second
		switch ah.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return info, nil
			}
			info.Answers = append(info.Answers, DNSAnswer{info.Question, netip.AddrFrom4(r.A), ttl})
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return info, nil
			}
			info.Answers = append(info.Answers, DNSAnswer{info.Question, netip.AddrFrom16(r.AAAA), ttl})
		default:
			if err := p.SkipAnswer(); err != nil {
				return info, nil
			}
		}
	}
	return info, nil
}
