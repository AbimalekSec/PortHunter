// SCXN - PortHunter: acha paineis web locais e mostra o programa por tras.
// Somente leitura: nao fecha, nao apaga e nao altera nada.
// Como administrador, liga SeDebugPrivilege no proprio token por um instante, so para listar
// as DLLs de processos do Windows que negaram o acesso comum (ver mods_windows.go).
package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Conn struct {
	Listen, Estab bool
	LIP, RIP      net.IP
	LPort, RPort  int
	PID           uint32
}

type Proc struct {
	PID, PPID       uint32
	Name, Path, Cmd string
	Parent          string
	InWindows       bool // so a pasta; quem da confianca e trusted()
	Sig             Signature
	SHA             string
	Mods            Modules
	Mem             Memory
	Exists          bool
}

// Estar em C:\Windows nao basta: a assinatura tambem precisa ser valida.
func (p Proc) trusted() bool { return p.InWindows && p.Sig.Valid() }

type Page struct {
	URL, Title, Server string
	Status             int
	WS                 bool
	Scrambled          bool // conteudo cifrado com chave, decodificado so como texto
	Text               string
}

type Hit struct {
	Score, Port int
	UDP         []int // no item UDP, as portas dele; no item TCP, as que o mesmo processo tambem usa
	Addrs       []string
	P           Proc
	Page        *Page
	Why         []string
}

func (h Hit) isUDP() bool { return h.Port == 0 }
func (h Hit) idle() bool  { return h.Port == 0 && len(h.UDP) == 0 }

// where diz porta e protocolo. max limita a lista de portas UDP (0 = todas).
func (h Hit) where(max int) string {
	if !h.isUDP() {
		return fmt.Sprintf("porta %d/TCP", h.Port)
	}
	if h.idle() {
		return "sem porta"
	}
	if len(h.UDP) == 1 {
		return fmt.Sprintf("porta %d/UDP", h.UDP[0])
	}
	return "portas " + ports(h.UDP, max) + "/UDP"
}

func ports(p []int, max int) string {
	var s []string
	for i, n := range p {
		if max > 0 && i == max {
			s = append(s, fmt.Sprintf("e mais %d", len(p)-max))
			break
		}
		s = append(s, strconv.Itoa(n))
	}
	return strings.Join(s, ", ")
}

var strong = words("aimbot", "triggerbot", "silent aim", "silentaim", "wallhack", "noclip", "godmode", "god mode",
	"spinbot", "magic bullet", "no recoil", "norecoil", "lua executor", "spoofer", "aoxy")
var weak = words("esp", "bypass", "hitbox", "aim fov")
var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
var reWS = regexp.MustCompile(`(?i)new\s+WebSocket|wss?://|socket\.io|signalr`)
var reSrc = regexp.MustCompile(`(?i)<script[^>]+src=["']?([^"' >]+)`)
var reUserDir = regexp.MustCompile(`(?i)\\(AppData|Temp|Downloads|Desktop|ProgramData|Public|Documents)\\`)
var reInterp = regexp.MustCompile(`(?i)^(pythonw?|py|node|javaw?|powershell|pwsh|php|ruby|deno|bun|wscript|cscript|mshta)[\d.]*\.exe$`)

func words(w ...string) map[string]*regexp.Regexp {
	m := map[string]*regexp.Regexp{}
	for _, s := range w {
		m[s] = regexp.MustCompile(`(?i)(^|[^a-z0-9])` + regexp.QuoteMeta(s) + `($|[^a-z0-9])`)
	}
	return m
}

func find(m map[string]*regexp.Regexp, t string) (r []string) {
	for k, re := range m {
		if re.MatchString(t) {
			r = append(r, k)
		}
	}
	sort.Strings(r)
	return
}

func client() *http.Client {
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 700 * time.Millisecond}).DialContext,
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
			ResponseHeaderTimeout: 1500 * time.Millisecond,
			DisableKeepAlives:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func get(c *http.Client, u string) (*http.Response, string) {
	r, err := c.Get(u)
	if err != nil {
		return nil, ""
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	return r, string(b)
}

func probe(ips []string, port int) *Page {
	c := client()
	for _, ip := range ips {
		var plain *Page
		for _, sch := range []string{"http", "https"} {
			u := sch + "://" + net.JoinHostPort(ip, strconv.Itoa(port)) + "/"
			r, body := get(c, u)
			if r == nil {
				continue
			}
			p := &Page{URL: u, Status: r.StatusCode, Server: r.Header.Get("Server"), Text: body}
			if m := reTitle.FindStringSubmatch(body); m != nil {
				p.Title = strings.Join(strings.Fields(m[1]), " ")
			}
			// segue so scripts do mesmo endereco, para achar texto de painel em JS
			base, _ := url.Parse(u)
			for i, m := range reSrc.FindAllStringSubmatch(body, 5) {
				if s, err := base.Parse(m[1]); err == nil && s.Host == base.Host && i < 5 {
					_, js := get(c, s.String())
					p.Text += "\n" + js
				}
			}
			if s, x := unscramble(p.Text); s != "" {
				p.Text += "\n" + s
				p.Scrambled = x
			}
			p.WS = r.StatusCode == 426 || reWS.MatchString(p.Text)
			if sch == "http" && r.StatusCode == 400 {
				plain = p // pode ser porta TLS
				continue
			}
			return p
		}
		if plain != nil {
			return plain
		}
	}
	return nil
}

func targets(ips []net.IP) (r []string) {
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			r = append(r, s)
		}
	}
	for _, ip := range ips {
		if ip.IsUnspecified() {
			add("127.0.0.1")
			if ip.To4() == nil {
				add("::1")
			}
		} else {
			add(ip.String())
		}
	}
	return
}

func scanAll(from, to int) (open []int) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, 1000)
	for p := from; p <= to; p++ {
		sem <- struct{}{}
		wg.Add(1)
		go func(p int) {
			defer func() { <-sem; wg.Done() }()
			if dial(p) {
				mu.Lock()
				open = append(open, p)
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	sort.Ints(open)
	return
}

func dial(p int) bool {
	c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(p), 500*time.Millisecond)
	if err != nil {
		return false
	}
	defer c.Close()
	return c.LocalAddr().(*net.TCPAddr).Port != p // ignora auto-conexao
}

func isLAN(ip net.IP) bool { return ip.IsPrivate() || ip.IsLinkLocalUnicast() }

// fileClues pontua o executavel. Vale igual para TCP e UDP.
func fileClues(pid uint32, p Proc, add func(int, string)) {
	if !p.Exists && pid != 4 {
		add(30, "processo dono nao encontrado")
	} else if p.Path == "" && pid != 4 {
		add(5, "sem caminho do executavel")
	}
	if p.Path != "" && !p.Sig.Valid() {
		switch {
		case p.Sig.State == SigUnknown: // falha de leitura nao e falta de assinatura
			add(10, "nao foi possivel verificar a assinatura")
		case p.InWindows:
			add(45, "esta em C:\\Windows sem assinatura valida (nem embutida, nem catalogo)")
		default:
			add(35, "sem assinatura valida")
		}
		if reUserDir.MatchString(p.Path) {
			add(20, "roda de pasta do usuario")
		}
	}
	if reInterp.MatchString(p.Name) {
		add(25, "script em interpretador (ver comando)")
	}
}

// dllClues pontua as DLLs sem assinatura valida, uma vez por tipo de pasta e nao por DLL.
func dllClues(p Proc, add func(int, string)) {
	missing, unknown := map[dllPlace][]string{}, map[dllPlace][]string{}
	for _, m := range p.Mods.Bad {
		at := m.place(p.Path)
		if m.Sig.State == SigMissing {
			missing[at] = append(missing[at], base(m.Path))
		} else {
			unknown[at] = append(unknown[at], base(m.Path))
		}
	}
	signed := p.Sig.Valid()
	if n := missing[placeUser]; n != nil && signed {
		add(35, "programa assinado carregou DLL sem assinatura de pasta do usuario: "+some(n))
	} else if n != nil {
		add(10, "DLL sem assinatura de pasta do usuario: "+some(n))
	}
	if n := missing[placeWindows]; n != nil {
		add(20, "DLL em C:\\Windows sem assinatura valida: "+some(n))
	}
	if n := missing[placeOther]; n != nil {
		add(10, "DLL sem assinatura de outra pasta: "+some(n))
	}
	if n := missing[placeOwn]; n != nil && signed {
		add(5, "DLL sem assinatura na pasta do proprio programa (comum): "+some(n))
	}
	if n := unknown[placeUser]; n != nil {
		add(10, "DLL de pasta do usuario que nao foi possivel verificar: "+some(n))
	}
}

func some(names []string) string {
	if len(names) > 3 {
		return fmt.Sprintf("%s e mais %d", strings.Join(names[:3], ", "), len(names)-3)
	}
	return strings.Join(names, ", ")
}

func (h *Hit) add(n int, s string) { h.Score += n; h.Why = append(h.Why, s) }

func analyze(port int, pid uint32, ips []net.IP, conns []Conn, p Proc, pg *Page, name func(uint32) string) Hit {
	h := Hit{Port: port, P: p, Page: pg}
	outside := false
	for _, ip := range ips {
		h.Addrs = append(h.Addrs, ip.String())
		outside = outside || !ip.IsLoopback()
	}
	add := h.add
	interp := reInterp.MatchString(p.Name)
	fileClues(pid, p, add)
	before := h.Score
	dllClues(p, add)
	memClues(p, add)
	trusted := p.trusted() && h.Score == before // servico do Windows com DLL ou memoria suspeita perde a confianca
	fivemClues(port, outside, p, add)
	if pg != nil {
		add(15, fmt.Sprintf("responde pagina web (HTTP %d)", pg.Status))
		if pg.WS {
			add(10, "usa WebSocket")
		}
		if pg.Scrambled {
			add(10, "pagina com o conteudo cifrado (lido sem executar o script dela)")
		}
		s, w := find(strong, pg.Text), find(weak, pg.Text)
		if len(s) > 1 {
			add(50, "palavras de cheat: "+strings.Join(append(s, w...), ", "))
		} else if len(s) == 1 {
			add(35, "palavra de cheat: "+strings.Join(append(s, w...), ", "))
		} else if len(w) > 0 {
			add(5, "palavra generica: "+strings.Join(w, ", "))
		}
	}
	lan, local := map[string]bool{}, map[string]bool{}
	for _, c := range conns {
		if !c.Estab || c.LPort != port || c.PID != pid {
			continue
		}
		if isLAN(c.RIP) && !c.RIP.Equal(c.LIP) {
			lan[c.RIP.String()] = true
		}
		for _, d := range conns {
			if d.Estab && d.LPort == c.RPort && d.RPort == port && d.LIP.Equal(c.RIP) && d.PID != pid {
				local[name(d.PID)] = true
			}
		}
	}
	if pid != 4 && !trusted {
		if len(lan) > 0 {
			add(30, "aparelho da rede conectado AGORA: "+keys(lan))
		}
		if outside {
			add(10, "aceita conexao de fora do PC")
		}
	}
	if len(local) > 0 {
		add(0, "conectado por: "+keys(local))
	}
	if port == 13172 {
		add(0, "13172 e a porta padrao do devtools da NUI do FiveM")
	}
	if trusted && pg == nil && !interp {
		h.Score = 0
	}
	h.Score = min(h.Score, 100)
	return h
}

// analyzeUDP junta todas as portas UDP de um processo num item so. UDP e comum demais para
// pesar sozinho: o arquivo conta no maximo 25; so DLL ou memoria suspeita passa disso.
func analyzeUDP(pid uint32, socks []Conn, p Proc) Hit {
	h := Hit{P: p}
	seenPort, seenIP := map[int]bool{}, map[string]bool{}
	for _, c := range socks {
		if !seenPort[c.LPort] {
			seenPort[c.LPort] = true
			h.UDP = append(h.UDP, c.LPort)
		}
		if ip := c.LIP.String(); !seenIP[ip] {
			seenIP[ip] = true
			h.Addrs = append(h.Addrs, ip)
		}
	}
	sort.Ints(h.UDP)
	sort.Strings(h.Addrs)
	fileClues(pid, p, h.add)
	if h.Score > 25 {
		h.Score = 25
		h.Why = append(h.Why, "nota do arquivo limitada a 25 por ser so UDP")
	}
	before := h.Score
	dllClues(p, h.add)
	memClues(p, h.add)
	if pid == 4 || p.trusted() && h.Score == before && !reInterp.MatchString(p.Name) {
		h.Score = 0
	} else {
		h.add(5, "usa UDP (comum em jogos, Discord e navegadores)")
	}
	h.Score = min(h.Score, 100)
	return h
}

func keys(m map[string]bool) string {
	var r []string
	for k := range m {
		r = append(r, k)
	}
	sort.Strings(r)
	return strings.Join(r, ", ")
}

func sha(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	s, _ := hashFile(f)
	return s
}

// hashFile devolve vazio em erro: hash de leitura parcial seria um hash errado.
func hashFile(f *os.File) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%X", h.Sum(nil)), nil
}

// level traduz a nota em cor e texto.
func level(score int) (col, tag string) {
	if score >= 60 {
		return "\x1b[91m", "VERIFICAR PRIMEIRO"
	} else if score >= 35 {
		return "\x1b[93m", "verificar"
	}
	return "\x1b[37m", "baixo"
}

func show(h Hit) {
	col, tag := level(h.Score)
	fmt.Printf("%s  [%3d] %s  %s (PID %d) - %s\x1b[0m\n", col, h.Score, h.where(6), h.P.Name, h.P.PID, tag)
	if h.Page != nil {
		fmt.Printf("        pagina : %s  %.80s\n", h.Page.URL, clean(h.Page.Title))
	}
	if h.P.Path != "" {
		fmt.Println("        arquivo:", h.P.Path)
		s := h.P.Sig.String()
		if h.P.Sig.Signer != "" {
			s += " - " + h.P.Sig.SignerText()
		}
		fmt.Println("        assin. :", s)
	}
	if !h.isUDP() && len(h.UDP) > 0 {
		fmt.Println("        UDP    : tambem usa", ports(h.UDP, 6))
	}
	left := 5
	for _, m := range h.P.Mods.Bad {
		if at := m.place(h.P.Path); at == placeOwn || at == placeNative {
			continue
		}
		if left--; left < 0 {
			fmt.Println("        DLL    : ... lista completa no relatorio")
			break
		}
		fmt.Printf("        DLL    : %s [%s]\n", m.Path, m.Sig)
	}
	if m := h.P.Mem; m.suspicious() {
		fmt.Println("        memoria:", m)
	}
	fmt.Printf("\x1b[90m        motivo : %s\x1b[0m\n", strings.Join(h.Why, "; "))
}

// remove caracteres de controle vindos da pagina
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || (r >= 127 && r < 160) {
			return -1
		}
		return r
	}, s)
}

func sortHits(h []Hit) {
	sort.SliceStable(h, func(i, j int) bool {
		a, b := h[i], h[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.isUDP() != b.isUDP() {
			return b.isUDP()
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.P.PID < b.P.PID
	})
}

func writeItem(out io.Writer, h Hit) {
	fmt.Fprintf(out, "[%d] %s  %s (PID %d)\r\n  enderecos : %s\r\n", h.Score, h.where(0), h.P.Name, h.P.PID, strings.Join(h.Addrs, ", "))
	if h.Page != nil {
		fmt.Fprintf(out, "  pagina    : %s | titulo: %s | server: %s\r\n", h.Page.URL, clean(h.Page.Title), clean(h.Page.Server))
	}
	if !h.isUDP() && len(h.UDP) > 0 {
		fmt.Fprintf(out, "  tambem UDP: %s\r\n", ports(h.UDP, 0))
	}
	hash := h.P.SHA
	if hash == "" && h.P.Path != "" {
		hash = "nao foi possivel calcular"
	}
	fmt.Fprintf(out, "  arquivo   : %s\r\n  comando   : %s\r\n  pai       : %s\r\n  assinatura: %s\r\n  assinante : %s\r\n  sha256    : %s\r\n  modulos   : %s\r\n  memoria   : %s\r\n  motivo    : %s\r\n\r\n",
		h.P.Path, h.P.Cmd, h.P.Parent, h.P.Sig, h.P.Sig.SignerText(), hash, h.P.Mods, h.P.Mem, strings.Join(h.Why, "; "))
}

const limits = "A pontuacao e INDICIO, nao prova. Confira a pagina, o arquivo e a DLL antes de decidir.\r\n" +
	"DLL injetada por manual map NAO aparece na lista de modulos: ela nao e registrada no Windows.\r\n" +
	"A secao MEMORIA procura rastros de manual map, mas nao pega todos. Relatorio limpo nao garante\r\n" +
	"que nada foi injetado, e cheat em driver (kernel) fica fora do alcance.\r\n" +
	"O privilegio de depuracao so e usado para ler DLLs de processos em C:\\Windows que negaram o acesso.\r\n"

// writeModules lista cada processo com porta uma vez, com as DLLs sem assinatura confirmada.
func writeModules(out io.Writer, procs []Proc) {
	io.WriteString(out, "===== DLLs SEM ASSINATURA VALIDA (processos com porta aberta) =====\r\n"+
		"Manual map NAO aparece aqui. DLL sem assinatura e comum em programa legitimo.\r\n\r\n")
	for _, p := range procs {
		fmt.Fprintf(out, "%s (PID %d): %s\r\n", p.Name, p.PID, p.Mods)
		for _, m := range p.Mods.Bad {
			hash := m.SHA
			if hash == "" {
				hash = "nao foi possivel calcular"
			}
			fmt.Fprintf(out, "  %s\r\n    local     : %s\r\n    assinatura: %s\r\n", m.Path, m.place(p.Path), m.Sig)
			if s := m.Sig.SignerText(); s != "" {
				fmt.Fprintf(out, "    assinante : %s\r\n", s)
			}
			fmt.Fprintf(out, "    sha256    : %s\r\n", hash)
		}
	}
	io.WriteString(out, "\r\n")
}

// tcpItem sonda e pontua uma porta. Uma falha interna vira item no relatorio em vez de
// derrubar o programa.
func tcpItem(port int, pid uint32, ips []net.IP, conns []Conn, mu *sync.Mutex, get func(uint32) Proc) (h Hit) {
	defer func() {
		if r := recover(); r != nil {
			h = Hit{Score: 25, Port: port, P: Proc{PID: pid, Name: "(falha na analise)"},
				Why: []string{fmt.Sprintf("falha interna ao analisar, confira na mao: %v", r)}}
		}
	}()
	pg := probe(targets(ips), port)
	mu.Lock()
	defer mu.Unlock()
	return analyze(port, pid, ips, conns, get(pid), pg, func(p uint32) string { return get(p).Name })
}

func main() {
	admin := setup()
	in := bufio.NewReader(os.Stdin)
	fmt.Print("\n  \x1b[96mSCXN - PortHunter\x1b[0m\n\n")
	if !admin {
		fmt.Println("  AVISO: sem administrador, alguns programas ficam sem caminho.")
	}
	conns, err := tcpTable()
	if err != nil && len(conns) == 0 {
		fmt.Println("  Erro lendo a tabela de portas:", err)
		in.ReadString('\n')
		return
	}
	udp, udpErr := udpTable()
	warns := ""
	if e := errors.Join(err, udpErr); e != nil { // leitura parcial: continua, mas avisa
		warns = strings.ReplaceAll(e.Error(), "\n", "; ")
		fmt.Println("  \x1b[93mAVISO:", warns, "\x1b[0m")
	}
	procs := newProcs()
	type key struct {
		port int
		pid  uint32
	}
	groups := map[key][]net.IP{}
	known := map[int]bool{}
	tcpPID := map[uint32]bool{}
	for _, c := range conns {
		if c.Listen {
			k := key{c.LPort, c.PID}
			groups[k] = append(groups[k], c.LIP)
			known[c.LPort] = true
			tcpPID[c.PID] = true
		}
	}
	udpBy := map[uint32][]Conn{}
	for _, c := range udp {
		udpBy[c.PID] = append(udpBy[c.PID], c)
	}
	var pids []uint32
	for p := range tcpPID {
		pids = append(pids, p)
	}
	for p := range udpBy {
		if !tcpPID[p] {
			pids = append(pids, p)
		}
	}
	slices.Sort(pids)
	fmt.Printf("  Analisando %d portas TCP e %d processos com UDP...\n", len(groups), len(udpBy))
	fmt.Print("  Conferindo assinaturas, DLLs e memoria...\n\n")
	for _, p := range pids {
		procs.loadModules(p)
	}
	idle, blind := procs.idle(pids)
	traces := findTraces()
	if blind > 0 {
		traces.note("%d processo(s) sem porta nao deixaram ler a memoria", blind)
	}
	udpHits := map[uint32]Hit{}
	for p, socks := range udpBy {
		udpHits[p] = analyzeUDP(p, socks, procs.get(p))
	}
	hits := slices.Clone(idle) // hits e reordenada depois
	var mu, hitsMu sync.Mutex
	var wg sync.WaitGroup
	for k, ips := range groups {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := tcpItem(k.port, k.pid, ips, conns, &mu, procs.get)
			h.UDP = udpHits[k.pid].UDP
			hitsMu.Lock()
			defer hitsMu.Unlock()
			hits = append(hits, h)
		}()
	}
	wg.Wait()
	for _, h := range udpHits {
		hits = append(hits, h)
	}
	sortHits(hits)
	onScreen := func(h Hit) bool { return h.Score >= 25 || h.Page != nil }
	shown := map[uint32]bool{}
	for _, h := range hits {
		if !h.isUDP() && onScreen(h) {
			shown[h.P.PID] = true
		}
	}
	for _, h := range hits {
		if h.isUDP() && shown[h.P.PID] {
			continue // ja aparece no item TCP do mesmo processo
		}
		if onScreen(h) {
			show(h)
		}
	}
	showTraces(traces)

	fmt.Println("\n  Testando as 65535 portas do localhost (cerca de 1 minuto)...")
	open := scanAll(1, 65535)
	if again, err := tcpTable(); err == nil {
		for _, c := range again {
			if c.Listen {
				known[c.LPort] = true
			}
		}
	}
	hidden := 0
	for _, p := range open {
		if known[p] || !dial(p) {
			continue
		}
		hidden++
		h := Hit{Score: 90, Port: p, Addrs: []string{"127.0.0.1"}, P: Proc{Name: "(fora da tabela)"},
			Page: probe([]string{"127.0.0.1"}, p), Why: []string{"aceita conexao mas NAO aparece na tabela do Windows"}}
		hits = append(hits, h)
		show(h)
	}
	fmt.Printf("  %d portas responderam, %d fora da tabela do Windows.\n", len(open), hidden)
	sortHits(hits)

	var out strings.Builder
	fmt.Fprintf(&out, "SCXN - PortHunter\r\nData: %s\r\nAdmin: %v\r\n", time.Now().Format("2006-01-02 15:04:05 -07:00"), admin)
	if warns != "" {
		fmt.Fprintf(&out, "AVISO: %s\r\n", warns)
	}
	out.WriteString("\r\n" + limits + "\r\n")
	writeTraces(&out, traces)
	for _, h := range hits {
		writeItem(&out, h)
	}
	var owners []Proc
	for _, p := range pids {
		owners = append(owners, procs.get(p))
	}
	for _, h := range idle {
		owners = append(owners, h.P)
	}
	writeModules(&out, owners)
	writeMemory(&out, owners)

	out.WriteString("===== CONEXOES ATIVAS =====\r\n")
	cloud := map[string]bool{}
	for _, c := range conns {
		if !c.Estab {
			continue
		}
		p := procs.get(c.PID)
		fmt.Fprintf(&out, "%-28s PID %-6d %s:%d -> %s:%d\r\n", p.Name, c.PID, c.LIP, c.LPort, c.RIP, c.RPort)
		if p.Path != "" && !p.Sig.Valid() && !c.RIP.IsLoopback() {
			cloud[fmt.Sprintf("%s (PID %d) -> %s:%d  %s [%s]", p.Name, c.PID, c.RIP, c.RPort, p.Path, p.Sig)] = true
		}
	}
	if len(cloud) > 0 {
		fmt.Println("\n  \x1b[93mPrograma sem assinatura confirmada conectado para fora (painel na nuvem?):\x1b[0m")
		for _, s := range slices.Sorted(maps.Keys(cloud)) {
			fmt.Println("   ", s)
		}
	}
	out.WriteString("\r\n===== PORTPROXY =====\r\n" + netsh("interface", "portproxy", "show", "all"))
	out.WriteString("\r\n===== HTTP.SYS (paineis em nome do System, PID 4) =====\r\n" + netsh("http", "show", "servicestate", "view=requestq"))

	fn := "PortHunter_" + time.Now().Format("20060102_150405") + ".txt"
	exe, _ := os.Executable()
	dst := filepath.Join(filepath.Dir(exe), fn)
	if err := os.WriteFile(dst, []byte(out.String()), 0o644); err != nil {
		dst = filepath.Join(desktop(), fn)
		err = os.WriteFile(dst, []byte(out.String()), 0o644)
		if err != nil {
			dst = "NAO FOI SALVO: " + err.Error()
		}
	}
	fmt.Println("\n  Relatorio:", dst)
	fmt.Println("  Pontuacao e indicio, nao prova. Confira a pagina e o arquivo.")
	fmt.Println("  A memoria e conferida em busca de manual map, mas nem todo caso deixa rastro.")

	for {
		fmt.Print("\n  Digite a porta para abrir no navegador (ENTER para sair): ")
		s, err := in.ReadString('\n')
		s = strings.TrimSpace(s)
		if s == "" || err != nil {
			return
		}
		n, e := strconv.Atoi(s)
		if e != nil || n < 1 || n > 65535 {
			fmt.Println("  Porta invalida.")
			continue
		}
		u := fmt.Sprintf("http://localhost:%d/", n)
		for _, h := range hits {
			if h.Port == n && h.Page != nil {
				u = h.Page.URL
				break
			}
		}
		openURL(u)
	}
}
