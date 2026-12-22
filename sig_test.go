package main

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
)

var anyIP = []net.IP{{0, 0, 0, 0}}
var loop = []net.IP{{127, 0, 0, 1}}

func signed(path string, bad ...Module) Proc {
	return Proc{PID: 77, Name: base(path), Path: path, Exists: true, Sig: Signature{State: SigEmbedded, Signer: "Empresa"},
		Mods: Modules{Read: true, Total: 50, Bad: bad}}
}

func dll(path string) Module {
	return Module{Path: path, SHA: "AB12", Sig: Signature{State: SigMissing}}
}

func score(p Proc, ips []net.IP, pg *Page) Hit { return analyze(5000, 77, ips, nil, p, pg, nil) }

func TestParseUDP(t *testing.T) {
	le, be := binary.LittleEndian, binary.BigEndian
	b := make([]byte, 4+2*12+5) // sobra no fim, como a API devolve
	le.PutUint32(b, 2)
	copy(b[4:], []byte{127, 0, 0, 1})
	be.PutUint16(b[8:], 5353)
	le.PutUint32(b[12:], 70000)
	copy(b[16:], []byte{192, 168, 0, 5})
	be.PutUint16(b[20:], 27036)
	le.PutUint32(b[24:], 9)
	r := parseUDP4(b)
	if len(r) != 2 || r[0].LPort != 5353 || r[0].PID != 70000 || !r[0].LIP.IsLoopback() ||
		r[1].LPort != 27036 || r[1].PID != 9 || r[1].LIP.String() != "192.168.0.5" || r[0].Listen || r[0].Estab {
		t.Fatal(r)
	}
	b = make([]byte, 4+2*28)
	le.PutUint32(b, 2)
	b[4+15] = 1
	le.PutUint32(b[4+16:], 0xFFFFFFFF) // escopo nao pode vazar para porta ou PID
	be.PutUint16(b[4+20:], 3000)
	le.PutUint32(b[4+24:], 7)
	be.PutUint16(b[32+20:], 65535)
	le.PutUint32(b[32+24:], 8)
	r = parseUDP6(b)
	if len(r) != 2 || r[0].LPort != 3000 || r[0].PID != 7 || !r[0].LIP.IsLoopback() ||
		r[1].LPort != 65535 || r[1].PID != 8 || !r[1].LIP.IsUnspecified() {
		t.Fatal(r)
	}
	// contagem maior que os dados, linha cortada e tabela vazia
	le.PutUint32(b, 0xFFFFFFFF)
	if n := len(parseUDP6(b[:len(b)-1])); n != 1 {
		t.Fatal(n)
	}
	if parseUDP4(nil) != nil || parseUDP4([]byte{1, 0}) != nil || parseUDP6(make([]byte, 4)) != nil {
		t.Fatal("tabela vazia")
	}
}

func TestSemAssinaturaNoWindows(t *testing.T) {
	p := Proc{Name: "svchost.exe", Path: `C:\Windows\System32\svchost.exe`, InWindows: true, Exists: true, Sig: Signature{State: SigMissing}}
	h := score(p, anyIP, nil)
	if h.Score < 35 || !strings.Contains(h.Why[0], `C:\Windows sem assinatura valida`) {
		t.Fatal(h.Score, h.Why)
	}
	for _, s := range []SigState{SigEmbedded, SigCatalog} {
		p.Sig.State = s
		if h := score(p, anyIP, nil); h.Score != 0 {
			t.Fatal(s, h.Score, h.Why)
		}
	}
	// assinatura valida fora do Windows nao zera
	p.InWindows = false
	if h := score(p, anyIP, nil); h.Score != 10 {
		t.Fatal(h.Score, h.Why)
	}
	win := `C:\Windows`
	for path, want := range map[string]bool{`c:\windows\system32\a.exe`: true, `C:\Windows\Temp\a.exe`: false,
		`C:\WindowsFalso\a.exe`: false, `D:\Windows\a.exe`: false, `C:\Windows\Temporario\a.exe`: true} {
		if inWindows(path, win) != want {
			t.Error(path)
		}
	}
	if inWindows(`C:\a.exe`, "") {
		t.Error("pasta do Windows desconhecida")
	}
}

func TestErroDeVerificacao(t *testing.T) {
	p := Proc{Name: "a.exe", Path: `D:\App\a.exe`, Exists: true, Sig: Signature{Detail: "acesso negado"}}
	h := score(p, loop, nil)
	missing := p
	missing.Sig = Signature{State: SigMissing}
	if m := score(missing, loop, nil); h.Score == 0 || h.Score >= m.Score {
		t.Fatal("erro deve pesar menos que falta de assinatura", h.Score, m.Score)
	}
	if w := strings.Join(h.Why, ";"); !strings.Contains(w, "nao foi possivel verificar") || strings.Contains(w, "sem assinatura") {
		t.Fatal(w)
	}
	// em C:\Windows, erro tambem nao zera
	p.InWindows = true
	if h := score(p, loop, nil); h.Score == 0 {
		t.Fatal(h.Why)
	}
	for s, want := range map[Signature]string{
		{State: SigEmbedded}:      "valida (embutida)",
		{State: SigCatalog}:       "valida (catalogo)",
		{State: SigMissing}:       "ausente ou invalida",
		{}:                        "nao foi possivel verificar",
		{Detail: "acesso negado"}: "nao foi possivel verificar (acesso negado)",
		{State: SigMissing, Detail: "sem digest"}: "ausente ou invalida (sem digest)",
	} {
		if s.String() != want {
			t.Errorf("%q != %q", s, want)
		}
	}
	for code, want := range map[uint32]SigState{
		0x800B0100: SigMissing, 0x80096010: SigMissing, 0x800B0109: SigMissing, 0x800B010C: SigMissing, 0x800B0112: SigMissing,
		0x80092003: SigUnknown, 0x80096001: SigUnknown, 0x800B0001: SigUnknown, 0x80070005: SigUnknown, 5: SigUnknown,
	} {
		if s, d := trustResult(code); s != want || d == "" {
			t.Errorf("%08X: %v %q", code, s, d)
		}
	}
	if s := (Signature{State: SigMissing, Signer: "Microsoft"}).SignerText(); !strings.Contains(s, "NAO confiavel") {
		t.Error(s)
	}
}

func TestAssinadoComDLLSuspeita(t *testing.T) {
	exe := `C:\Program Files\App\app.exe`
	clean := score(signed(exe), loop, nil).Score
	for _, d := range []string{`C:\Users\a\AppData\Roaming\x\hook.dll`, `C:\Users\a\Downloads\hook.dll`, `C:\Users\a\AppData\Local\Temp\hook.dll`,
		`C:\Users\a\Desktop\hook.dll`, `C:\Users\a\Documents\x\hook.dll`, `C:\Users\a\OneDrive\Área de Trabalho\hook.dll`} {
		h := score(signed(exe, dll(d)), loop, nil)
		if h.Score < clean+35 || !strings.Contains(strings.Join(h.Why, ";"), "hook.dll") {
			t.Error(d, h.Score, h.Why)
		}
	}
	// varias DLLs do mesmo lugar contam uma vez
	one := score(signed(exe, dll(`C:\Users\a\Downloads\1.dll`)), loop, nil).Score
	if n := score(signed(exe, dll(`C:\Users\a\Downloads\1.dll`), dll(`C:\Users\a\Downloads\2.dll`)), loop, nil).Score; n != one {
		t.Error(n, one)
	}
	// servico do Windows assinado perde o zero
	p := signed(`C:\Windows\System32\svchost.exe`, dll(`C:\Windows\Temp\hook.dll`))
	p.InWindows = true
	if h := score(p, anyIP, nil); h.Score < 35 {
		t.Error(h.Score, h.Why)
	}
	// programa solto em Downloads: a DLL ao lado nao e "do proprio programa"
	if h := score(signed(`C:\Users\a\Downloads\app.exe`, dll(`C:\Users\a\Downloads\version.dll`)), loop, nil); h.Score < 35 {
		t.Error(h.Score, h.Why)
	}
	// falha ao verificar a DLL nao e tratada como DLL sem assinatura
	m := dll(`C:\Users\a\Downloads\x.dll`)
	m.Sig.State = SigUnknown
	if h := score(signed(exe, m), loop, nil); h.Score != 10 {
		t.Error(h.Score, h.Why)
	}
}

func TestDLLDoProprioPrograma(t *testing.T) {
	const fivem = `C:\Users\a\AppData\Local\FiveM\FiveM.app\`
	for _, c := range [][2]string{
		{`C:\Program Files\App\app.exe`, `C:\Program Files\App\lib\x.dll`},
		{`C:\Program Files\App\bin\app.exe`, `C:\Program Files\App\lib\x.dll`},
		{`D:\Jogos\App\app.exe`, `d:\jogos\app\x.dll`},
		{`C:\Users\a\AppData\Local\Discord\app-1.0\Discord.exe`, `C:\Users\a\AppData\Local\Discord\app-1.0\modules\x.node`},
		{`C:\Users\a\AppData\Local\Programs\App\app.exe`, `C:\Users\a\AppData\Local\Programs\App\x.dll`},
		{fivem + `data\cache\subprocess\FiveM_GTAProcess.exe`, fivem + `bin\libcef.dll`},
	} {
		h := at(13172, signed(c[0], dll(c[1])), loop, nil) // 13172: porta normal do FiveM
		if h.Score != 5 || dll(c[1]).place(c[0]) != placeOwn {
			t.Error(c, h.Score, h.Why)
		}
	}
	for _, c := range [][2]string{ // vizinhos que nao podem passar por "proprio programa"
		{`C:\Users\a\AppData\Local\Discord\app.exe`, `C:\Users\a\AppData\Local\Outro\x.dll`},
		{`C:\Users\a\AppData\Local\Programs\App\app.exe`, `C:\Users\a\AppData\Local\Programs\Outro\x.dll`},
		{`C:\Users\a\AppData\Local\Temp\app.exe`, `C:\Users\a\AppData\Local\Temp\_MEI1\x.dll`},
		{`C:\Users\a\AppData\Local\Microsoft\OneDrive\o.exe`, `C:\Users\a\AppData\Local\Microsoft\x\x.dll`},
	} {
		if at := dll(c[1]).place(c[0]); at != placeUser {
			t.Error(c, at)
		}
	}
	ni := dll(`C:\Windows\assembly\NativeImages_v4.0.30319_64\System\ab12\System.ni.dll`)
	ni.InWindows = true
	if h := score(signed(`C:\Program Files\App\app.exe`, ni), loop, nil); h.Score != 0 {
		t.Error(h.Score, h.Why)
	}
}

func TestModulosNaoAcessiveis(t *testing.T) {
	p := signed(`C:\Program Files\App\app.exe`)
	want := score(p, anyIP, nil).Score
	p.Mods = Modules{Err: "modulos nao acessiveis (acesso negado)"}
	h := score(p, anyIP, nil)
	if h.Score != want {
		t.Fatal(h.Score, want)
	}
	var b strings.Builder
	writeItem(&b, h)
	writeModules(&b, []Proc{p})
	if strings.Count(b.String(), "modulos nao acessiveis (acesso negado)") != 2 {
		t.Fatal(b.String())
	}
}

func TestUDP(t *testing.T) {
	socks := []Conn{{LPort: 900, LIP: anyIP[0]}, {LPort: 5353, LIP: anyIP[0]}, {LPort: 900, LIP: loop[0]}}
	h := analyzeUDP(77, socks, signed(`C:\Program Files\Jogo\jogo.exe`))
	if h.Score != 5 || h.Page != nil || h.where(0) != "portas 900, 5353/UDP" || h.where(1) != "portas 900, e mais 1/UDP" {
		t.Fatal(h.Score, h.where(0), h.where(1))
	}
	p := signed(`C:\Users\a\Downloads\jogo.exe`)
	p.Sig = Signature{State: SigMissing}
	if h := analyzeUDP(77, socks, p); h.Score >= 35 || h.Score <= 5 {
		t.Fatal("sem assinatura so com UDP deve ficar baixo", h.Score, h.Why)
	}
	if h := analyzeUDP(77, socks, signed(`C:\Program Files\App\a.exe`, dll(`C:\Users\a\Downloads\x.dll`))); h.Score < 35 {
		t.Fatal("DLL suspeita continua valendo em UDP", h.Score, h.Why)
	}
	p = signed(`C:\Windows\System32\svchost.exe`)
	p.InWindows = true
	if h := analyzeUDP(77, socks, p); h.Score != 0 {
		t.Fatal(h.Score, h.Why)
	}
}

// As notas do simulador medidas no Windows antes desta mudanca.
func TestNotasDoSimulador(t *testing.T) {
	p := Proc{PID: 77, Name: "Simulador.exe", Path: `C:\Users\a\Documents\porthunter\Simulador.exe`, Exists: true,
		Sig: Signature{State: SigMissing}, Mods: Modules{Read: true, Total: 11}}
	for _, c := range []struct {
		ips  []net.IP
		pg   *Page
		want int
	}{{anyIP, &Page{Status: 200, Text: "Aimbot NoClip"}, 100}, {loop, &Page{Status: 200, Text: "ok"}, 70}, {loop, nil, 55}} {
		if h := score(p, c.ips, c.pg); h.Score != c.want {
			t.Error(h.Score, c.want, h.Why)
		}
	}
}

func TestRelatorio(t *testing.T) {
	h := score(signed(`C:\Program Files\App\app.exe`, dll(`C:\Users\a\Downloads\hook.dll`)), loop, nil)
	h.UDP = []int{5353}
	var b strings.Builder
	b.WriteString(limits)
	writeItem(&b, h)
	writeModules(&b, []Proc{h.P})
	for _, s := range []string{"porta 5000/TCP", "tambem UDP: 5353", "valida (embutida)", "assinante : Empresa", "INDICIO",
		`C:\Users\a\Downloads\hook.dll`, "sha256    : AB12", "local     : pasta do usuario", "anual map NAO aparece"} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("falta %q em:\n%s", s, b.String())
		}
	}
}

func TestFalhaInternaViraItem(t *testing.T) {
	var mu sync.Mutex
	h := tcpItem(1, 9, []net.IP{{127, 0, 0, 1}}, nil, &mu, func(uint32) Proc { panic("teste") })
	if h.Port != 1 || h.P.PID != 9 || h.Score < 25 || !strings.Contains(h.Why[0], "teste") {
		t.Fatal(h)
	}
	if !mu.TryLock() {
		t.Fatal("mutex ficou preso")
	}
}
