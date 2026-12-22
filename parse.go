package main

import (
	"encoding/binary"
	"net"
)

func port(b []byte) int { return int(b[0])<<8 | int(b[1]) }

func parse4(b []byte) (r []Conn) {
	n := int(binary.LittleEndian.Uint32(b))
	for i := 0; i < n && 4+(i+1)*24 <= len(b); i++ {
		e := b[4+i*24:]
		s := binary.LittleEndian.Uint32(e)
		r = append(r, Conn{Listen: s == 2, Estab: s == 5, LIP: net.IP(e[4:8:8]), LPort: port(e[8:]),
			RIP: net.IP(e[12:16:16]), RPort: port(e[16:]), PID: binary.LittleEndian.Uint32(e[20:])})
	}
	return
}

func parse6(b []byte) (r []Conn) {
	n := int(binary.LittleEndian.Uint32(b))
	for i := 0; i < n && 4+(i+1)*56 <= len(b); i++ {
		e := b[4+i*56:]
		s := binary.LittleEndian.Uint32(e[48:])
		r = append(r, Conn{Listen: s == 2, Estab: s == 5, LIP: net.IP(e[0:16:16]), LPort: port(e[20:]),
			RIP: net.IP(e[24:40:40]), RPort: port(e[44:]), PID: binary.LittleEndian.Uint32(e[52:])})
	}
	return
}

// MIB_UDPROW_OWNER_PID: endereco 4, porta 4, PID 4.
func parseUDP4(b []byte) []Conn { return parseUDP(b, 12, 4, 4) }

// MIB_UDP6ROW_OWNER_PID: endereco 16, escopo 4, porta 4, PID 4.
func parseUDP6(b []byte) []Conn { return parseUDP(b, 28, 16, 20) }

func parseUDP(b []byte, row, addr, portAt int) (r []Conn) {
	if len(b) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(b))
	for i := 0; i < n && 4+(i+1)*row <= len(b); i++ {
		e := b[4+i*row:]
		r = append(r, Conn{LIP: net.IP(e[0:addr:addr]), LPort: port(e[portAt:]),
			PID: binary.LittleEndian.Uint32(e[portAt+4:])})
	}
	return
}
