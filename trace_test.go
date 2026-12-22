package main

import (
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf16"
)

const painelTeste = "<html><h1>Painel</h1>Aimbot, NoClip e coração</html>"

func cifrada(texto, chave string) string {
	return `<title>Remote</title><script>var a="` + base64.StdEncoding.EncodeToString(xor([]byte(strings.Repeat(texto, 10)), chave)) +
		`";var b="` + chave + `";document.write(decifra(a,b))</script>`
}

func TestPaginaCifrada(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(cifrada(painelTeste, "chave-Teste123"))) }))
	defer s.Close()
	pg := probe([]string{"127.0.0.1"}, s.Listener.Addr().(*net.TCPAddr).Port)
	if pg == nil || pg.Title != "Remote" || !pg.Scrambled || !strings.Contains(pg.Text, "coração") {
		t.Fatalf("%+v", pg)
	}
	// programa assinado de outra empresa servindo o painel: 15 + 10 + 50 + 10
	if h := score(signed(`C:\Program Files\EA\EAUpdater.exe`), anyIP, pg); h.Score != 85 {
		t.Error(h.Score, h.Why)
	}
	// base64 sem chave e lido, mas nao conta como pagina cifrada
	b := `x="` + base64.StdEncoding.EncodeToString([]byte(strings.Repeat(painelTeste, 10))) + `"`
	if s, x := unscramble(b); x || !strings.Contains(s, "NoClip") {
		t.Error(x, s)
	}
	img := make([]byte, 5000)
	for i := range img {
		img[i] = byte(i * i >> 3)
	}
	for _, p := range []string{"", "<html>oi</html>", `src="data:x" y="` + base64.StdEncoding.EncodeToString(img) + `" k="abc" j="outra chave"`,
		strings.Replace(cifrada(painelTeste, "chave-Teste123"), `b="chave-Teste123"`, `b="chave-errada99"`, 1)} {
		if s, x := unscramble(p); s != "" || x {
			t.Errorf("nao devia decodificar %.60q: %.60q", p, s)
		}
	}
}

func TestValorDoRegistro(t *testing.T) {
	const fivem = `HKEY_USERS\S-1-5-21-1\SOFTWARE\CitizenFX\DownloadCount`
	for _, c := range []struct {
		key        string
		kind, size uint32
		score      int
	}{
		{fivem, regDWORD, 4, 0}, // FiveM limpo, como medido no Windows
		{fivem, 1, 60, 80},
		{strings.ToLower(fivem), 3, 9 << 20, 80},
		{`HKEY_USERS\S-1-5-21-1\SOFTWARE\Outro`, 1, 9 << 20, 35},
		{`HKEY_USERS\S-1-5-21-1\SOFTWARE\Outro`, 1, 100 << 10, 0},
		{fivem + `\Sub`, 1, 60, 0},
	} {
		if x, ok := valueTrace(c.key, "v", c.kind, c.size); x.Score != c.score || ok != (c.score > 0) {
			t.Error(c, x)
		}
	}
}

func tarefa(uri, cmd, args string) []byte {
	u := utf16.Encode([]rune("<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task><RegistrationInfo><URI>" + uri +
		"</URI></RegistrationInfo><Actions><Exec><Command>" + cmd + "</Command><Arguments>" + args + "</Arguments></Exec></Actions></Task>"))
	b := []byte{0xFF, 0xFE}
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

func TestTarefaAgendada(t *testing.T) {
	const net = `\Microsoft\Windows\NetTrace\GatherNetworkInfo`
	for _, c := range []struct {
		path  string
		file  []byte
		score int
	}{
		{net, tarefa(net, `%windir%\system32\gatherNetworkInfo.vbs`, ""), 0},
		{`\App`, tarefa(`\App`, `C:\App\atualiza.exe`, "/s"), 0},
		{`\App`, tarefa(`\App`, "cmd.exe", `/c start C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe &quot;%temp%\a.tmp&quot;`), 60},
		{aoxyTask, tarefa(net, "x.vbs", ""), 80},       // depois da limpeza dele
		{`\Outra\Copia`, tarefa(net, "x.vbs", ""), 35}, // mesma tecnica com outro nome
		{`\Lixo`, []byte("nao e xml"), 0},
	} {
		x, ok := taskTrace(c.path, c.file)
		if x.Score != c.score || ok != (c.score > 0) {
			t.Error(c.path, x)
		}
		if c.score == 60 && !strings.Contains(x.Detail, `"%temp%\a.tmp"`) {
			t.Error(x.Detail)
		}
	}
}

func TestArquivoTemporario(t *testing.T) {
	for _, c := range []struct {
		name, body string
		score      int
	}{
		{"a.tmp", "MZ...\x00ReflectiveLoader\x00", 60},
		{"a.tmp", "MZ instalador comum", 0},
		{"notas.txt", "texto falando de ReflectiveLoader", 0},
		{"b.tmp", `<UsingTask TaskFactory="CodeTaskFactory"> [DllImport("x")]`, 60},
		{"b.tmp", `<UsingTask TaskFactory="CodeTaskFactory">`, 0},
		{"634231D4-u155-1572-a315-s3f96662c9c5.tmp", "", 80},
	} {
		if x, ok := tempTrace(`C:\T\`+c.name, []byte(c.body)); x.Score != c.score || ok != (c.score > 0) {
			t.Error(c, x)
		}
	}
	var b strings.Builder
	var r Traces
	r.add(80, "algo", "onde\x1b[2J", "detalhe")
	r.note("%d nao lidos", 3)
	writeTraces(&b, r)
	writeTraces(&b, Traces{})
	for _, s := range []string{"[80] algo", "detalhe   : detalhe", "AVISO: 3 nao lidos", "nenhum encontrado"} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("falta %q em:\n%s", s, b.String())
		}
	}
	if strings.Contains(b.String(), "\x1b") {
		t.Error("caractere de controle no relatorio")
	}
}

func TestProgramaTrocado(t *testing.T) {
	spots := []memSpot{{Addr: 0x1010, Base: 0x1000, KB: 64}}
	p := signed(`C:\Program Files\EA\EAUpdater.exe`)
	p.Mem = Memory{Read: true, Swapped: "o codigo principal nao veio de arquivo", Headers: spots, Threads: spots}
	h := analyzeIdle(p)
	if h.Score != 60 || h.where(0) != "sem porta" || !h.idle() || !strings.Contains(p.Mem.String(), "PROGRAMA TROCADO") {
		t.Error(h.Score, h.Why, h.where(0))
	}
	if h := score(p, anyIP, &Page{Status: 200}); h.Score != 85 {
		t.Error(h.Score, h.Why)
	}
	// protecao que recarrega o proprio programa, como o Roblox: indicio menor
	p.Mem = Memory{Read: true, Reloaded: true, Headers: spots, Threads: spots}
	if h := analyzeIdle(p); h.Score != 35 || !strings.Contains(strings.Join(h.Why, ";"), "recarregou") {
		t.Error(h.Score, h.Why)
	}
	for _, m := range []Memory{{Read: true, Exec: 900}, {Read: true, Reloaded: true}, {Err: "nao conferida"}} {
		if m.suspicious() {
			t.Error(m)
		}
	}
	// item so com UDP continua sendo UDP
	if h := (Hit{UDP: []int{53}}); h.idle() || h.where(0) != "porta 53/UDP" {
		t.Error(h.where(0))
	}
}

func TestMesmoExecutavel(t *testing.T) {
	pe := func(entry, sum uint32, base uint64) []byte {
		b := make([]byte, 512)
		copy(b, "MZ")
		b[60] = 128
		copy(b[128:], "PE\x00\x00")
		binary.LittleEndian.PutUint32(b[128+40:], entry)
		binary.LittleEndian.PutUint64(b[128+48:], base)
		binary.LittleEndian.PutUint32(b[128+88:], sum)
		return b
	}
	if !samePE(pe(1, 2, 0x140000000), pe(1, 2, 0x7FF000000000)) {
		t.Error("so o endereco base mudou")
	}
	big := pe(1, 2, 0)
	binary.LittleEndian.PutUint32(big[60:], 0xFFFFFFF0)
	for _, b := range [][]byte{pe(9, 2, 0), pe(1, 9, 0), nil, []byte("MZ"), big, pe(1, 2, 0)[:200]} {
		if samePE(pe(1, 2, 0), b) || samePE(b, b) && len(b) != 512 {
			t.Error("nao devia ser igual")
		}
	}
}
