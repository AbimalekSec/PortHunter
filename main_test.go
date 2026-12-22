package main

import (
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestPainel(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<title>Remote</title><script src="/a.js"></script>`))
	})
	mux.HandleFunc("/a.js", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`x="Aimbot";y="NoClip";new WebSocket("ws://x")`))
	})
	for _, mk := range []func(http.Handler) *httptest.Server{httptest.NewServer, httptest.NewTLSServer} {
		s := mk(mux)
		p := s.Listener.Addr().(*net.TCPAddr).Port
		pg := probe([]string{"127.0.0.1"}, p)
		if pg == nil || pg.Title != "Remote" || !pg.WS || pg.Status != 200 {
			t.Fatalf("%+v", pg)
		}
		if !slices.Contains(scanAll(p-50, min(p+50, 65535)), p) {
			t.Fatal("varredura nao achou")
		}
		lan := []Conn{{Estab: true, LIP: net.IP{192, 168, 0, 5}, RIP: net.IP{192, 168, 0, 9}, LPort: p, RPort: 5000, PID: 77}}
		h := analyze(p, 77, []net.IP{{0, 0, 0, 0}}, lan, Proc{PID: 77, Name: "x.exe", Path: `C:\Users\a\AppData\x.exe`, Exists: true}, pg, func(uint32) string { return "" })
		if h.Score != 100 {
			t.Fatal(h)
		}
		t.Log(pg.URL, h.Why)
		s.Close()
	}
	ok := analyze(445, 900, []net.IP{{0, 0, 0, 0}}, nil, Proc{Name: "svchost.exe", Path: `C:\Windows\System32\svchost.exe`, InWindows: true, Sig: Signature{State: SigCatalog}, Exists: true}, nil, nil)
	if ok.Score != 0 {
		t.Fatal(ok)
	}
}

func TestNaoHTTP(t *testing.T) {
	l, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer l.Close()
	if probe([]string{"127.0.0.1"}, l.Addr().(*net.TCPAddr).Port) != nil {
		t.Fatal()
	}
}

func TestParse(t *testing.T) {
	b := make([]byte, 4+24)
	b[0] = 1
	b[4] = 2
	copy(b[8:], []byte{127, 0, 0, 1})
	binary.BigEndian.PutUint16(b[12:], 8080)
	b[24] = 42
	c := parse4(b)[0]
	if !c.Listen || c.LPort != 8080 || c.PID != 42 || !c.LIP.IsLoopback() {
		t.Fatal(c)
	}
	d := make([]byte, 4+56)
	d[0] = 1
	d[4+15] = 1
	binary.BigEndian.PutUint16(d[4+20:], 3000)
	d[4+48] = 2
	d[4+52] = 7
	c = parse6(d)[0]
	if !c.Listen || c.LPort != 3000 || c.PID != 7 || !c.LIP.IsLoopback() {
		t.Fatal(c)
	}
}
