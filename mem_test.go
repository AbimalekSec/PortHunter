package main

import (
	"net"
	"strings"
	"testing"
)

const gta = `C:\Users\a\AppData\Local\FiveM\FiveM.app\data\cache\subprocess\FiveM_b3889_GTAProcess.exe`

// FiveM limpo como medido no Windows: 11 DLLs proprias sem assinatura e 1330 regioes de codigo.
func fivem() Proc {
	p := signed(gta, dll(`C:\Users\a\AppData\Local\FiveM\FiveM.app\bin\libcef.dll`))
	p.Mem = Memory{Read: true, Exec: 1330}
	return p
}

func at(port int, p Proc, ips []net.IP, pg *Page) Hit { return analyze(port, 77, ips, nil, p, pg, nil) }

func TestPortasDoFiveM(t *testing.T) {
	page := &Page{Status: 200, Text: "ok"}
	for _, n := range fivemPorts {
		if h := at(n, fivem(), loop, page); h.Score != 20 {
			t.Error("FiveM limpo mudou de nota", n, h.Score, h.Why)
		}
	}
	for _, c := range []struct {
		port     int
		ips      []net.IP
		pg       *Page
		min, max int
	}{
		{40123, loop, nil, 35, 59},                              // porta extra sozinha: "verificar"
		{40123, loop, page, 35, 59},                             // com pagina comum
		{40123, anyIP, page, 60, 100},                           // painel aberto para a rede dentro do jogo
		{40123, loop, &Page{Text: "Aimbot e NoClip"}, 100, 100}, // painel com palavras de cheat
		{13172, anyIP, page, 35, 59},                            // conhecida, mas aberta para a rede
	} {
		if h := at(c.port, fivem(), c.ips, c.pg); h.Score < c.min || h.Score > c.max || !strings.Contains(strings.Join(h.Why, ";"), "FiveM") {
			t.Error(c.port, h.Score, h.Why)
		}
	}
	// outro programa em porta qualquer nao e afetado
	if h := at(40123, signed(`C:\Program Files\App\app.exe`), loop, nil); h.Score != 0 {
		t.Error(h.Score, h.Why)
	}
}

func TestSinaisDeMemoria(t *testing.T) {
	spots := []memSpot{{Addr: 0x1010, Base: 0x1000, KB: 64}, {Addr: 0x2010, Base: 0x2000, KB: 64}}
	bad := Module{Path: `C:\x\oculta.dll`, SHA: "CD34", Sig: Signature{State: SigMissing}}
	for name, m := range map[string]Memory{
		"thread":    {Read: true, Threads: spots},
		"cabecalho": {Read: true, Headers: spots[:1]},
		"escondida": {Read: true, Hidden: []Module{bad}},
		"todos":     {Read: true, Exec: 1330, Threads: spots, Headers: spots, Hidden: []Module{bad}},
	} {
		p := fivem()
		p.Mem = m
		if h := at(13172, p, loop, &Page{Status: 200}); h.Score != 55 { // 20 do FiveM + 35, abaixo de 60
			t.Error(name, h.Score, h.Why)
		}
		if h := analyzeUDP(77, []Conn{{LPort: 1, LIP: loop[0]}}, p); h.Score != 45 {
			t.Error(name, "UDP", h.Score, h.Why)
		}
		w := signed(`C:\Windows\System32\svchost.exe`)
		w.InWindows, w.Mem = true, m
		if h := score(w, loop, nil); h.Score != 35 {
			t.Error(name, "servico do Windows nao pode zerar", h.Score, h.Why)
		}
	}
	// muito codigo de JIT, DLL escondida mas assinada e memoria nao conferida nao pontuam
	for _, m := range []Memory{{Read: true, Exec: 5000, Blind: 3}, {Read: true, Hidden: []Module{{Path: `C:\x.dll`, Sig: Signature{State: SigCatalog}}}},
		{Err: "nao conferida (acesso negado)"}, {}} {
		p := signed(`C:\Program Files\App\app.exe`)
		p.Mem = m
		if h := score(p, loop, nil); h.Score != 0 {
			t.Error(m, h.Score, h.Why)
		}
	}
	p := fivem()
	p.Mem = Memory{Read: true, Exec: 7, Threads: spots[:1], Headers: spots[1:], Hidden: []Module{bad}}
	var b strings.Builder
	writeItem(&b, at(13172, p, loop, nil))
	writeMemory(&b, []Proc{p, {Name: "b.exe", Mem: Memory{Err: "nao conferida (acesso negado)"}}})
	for _, s := range []string{"possivel manual map", "thread em 0x1010 (alocacao 0x1000, 64 KB)", "cabecalho MZ em 0x2010", "escondida: C:\\x\\oculta.dll",
		"sha256    : CD34", "b.exe (PID 0): nao conferida (acesso negado)", "7 regioes de codigo sem arquivo (so informativo)"} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("falta %q em:\n%s", s, b.String())
		}
	}
}
