package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// Memory guarda rastros de codigo carregado sem passar pelo Windows (manual map).
// Pega parte dos casos: quem apaga o cabecalho e roda sem thread propria nao aparece aqui.
type Memory struct {
	Read     bool
	Exec     int       // regioes executaveis sem arquivo; JIT (navegador, .NET, jogo) tem muitas, so informa
	Threads  []memSpot // threads iniciadas nessas regioes
	Headers  []memSpot // regioes que comecam com cabecalho de executavel (MZ)
	Hidden   []Module  // arquivo carregado como DLL, com codigo executavel, mas fora da lista de modulos
	Blind    int       // threads que nao puderam ser consultadas
	Swapped  string    // o programa principal na memoria nao e o arquivo do disco; vazio quando confere
	Reloaded bool      // e o mesmo programa do disco, mas em memoria comum: protecao contra cheat faz isso
	Err      string
}

type memSpot struct {
	Addr, Base uintptr // endereco e inicio da alocacao
	KB         uintptr // tamanho da alocacao
}

func (s memSpot) String() string {
	return fmt.Sprintf("0x%X (alocacao 0x%X, %d KB)", s.Addr, s.Base, s.KB)
}

func (m Memory) String() string {
	if m.Err != "" {
		return m.Err
	}
	if !m.Read {
		return "nao conferida"
	}
	s := fmt.Sprintf("%d thread(s) em codigo sem arquivo, %d cabecalho(s) MZ, %d DLL(s) escondida(s); %d regioes de codigo sem arquivo (so informativo)",
		len(m.Threads), len(m.Headers), len(m.Hidden), m.Exec)
	if m.Swapped != "" {
		s = "PROGRAMA TROCADO NA MEMORIA (" + m.Swapped + "); " + s
	}
	if m.Blind > 0 {
		s += fmt.Sprintf(", %d thread(s) sem acesso", m.Blind)
	}
	return s
}

// memClues soma 35 por processo com um ou com todos os sinais de manual map: sozinho, fica em
// "verificar". Programa trocado soma 60, sem acumular, porque programa normal nao faz isso.
func memClues(p Proc, add func(int, string)) {
	var why []string
	if n := len(p.Mem.Threads); n > 0 {
		why = append(why, fmt.Sprintf("%d thread(s) rodando codigo que nao veio de arquivo", n))
	}
	if n := len(p.Mem.Headers); n > 0 {
		why = append(why, fmt.Sprintf("%d executavel(is) inteiro(s) so na memoria", n))
	}
	var hidden []string
	for _, h := range p.Mem.Hidden {
		if !h.Sig.Valid() {
			hidden = append(hidden, base(h.Path))
		}
	}
	if hidden != nil {
		why = append(why, "DLL escondida da lista de modulos: "+some(hidden))
	}
	if p.Mem.Swapped != "" {
		add(60, strings.Join(append([]string{"possivel programa legitimo com o conteudo trocado: " + p.Mem.Swapped}, why...), ", "))
	} else if why != nil {
		if p.Mem.Reloaded {
			why = append(why, "o programa recarregou a si mesmo (protecao de jogo faz isso, mas tambem dificulta conferir)")
		}
		add(35, "possivel manual map: "+strings.Join(why, ", "))
	}
}

// Portas TCP que o jogo limpo abriu, sempre em 127.0.0.1, em todas as medicoes (build b3889).
var fivemPorts = []int{13172, 29200, 32891}

// Nao e lista branca: estar aqui so permite somar pontos, nunca tirar.
var reFiveM = regexp.MustCompile(`(?i)\\FiveM\.app\\data\\cache\\subprocess\\|\\FiveM\\FiveM\.exe$`)

// fivemClues: codigo mapeado dentro do jogo que abre um painel usa uma porta em nome do FiveM.
func fivemClues(port int, outside bool, p Proc, add func(int, string)) {
	if !reFiveM.MatchString(p.Path) {
		return
	}
	if !slices.Contains(fivemPorts, port) {
		add(30, "porta que o FiveM normal nao abre (as conhecidas sao "+ports(fivemPorts, 0)+")")
	} else if outside {
		add(20, "porta do FiveM aberta para a rede (o normal e so 127.0.0.1)")
	}
}

func writeMemory(out io.Writer, procs []Proc) {
	io.WriteString(out, "===== MEMORIA (sinais de manual map) =====\r\n"+
		"Programa protegido ou empacotado tambem pode dar estes sinais. E nem todo manual map deixa rastro.\r\n\r\n")
	for _, p := range procs {
		fmt.Fprintf(out, "%s (PID %d): %s\r\n", p.Name, p.PID, p.Mem)
		for _, t := range p.Mem.Threads {
			fmt.Fprintf(out, "  thread em %s\r\n", t)
		}
		for _, h := range p.Mem.Headers {
			fmt.Fprintf(out, "  cabecalho MZ em %s\r\n", h)
		}
		for _, h := range p.Mem.Hidden {
			hash := h.SHA
			if hash == "" && !h.Sig.Valid() {
				hash = "nao foi possivel calcular"
			}
			fmt.Fprintf(out, "  escondida: %s\r\n    assinatura: %s\r\n    sha256    : %s\r\n", h.Path, h.Sig, hash)
		}
	}
	io.WriteString(out, "\r\n")
}

// suspicious diz se ha algo na memoria que valha mostrar num processo sem porta aberta.
func (m Memory) suspicious() bool {
	n := 0
	memClues(Proc{Mem: m}, func(s int, _ string) { n += s })
	return n > 0
}

// analyzeIdle pontua um processo sem porta, so pela memoria: e onde fica o carregador que
// espera um atalho de teclado para abrir o painel.
func analyzeIdle(p Proc) Hit {
	h := Hit{P: p}
	memClues(p, h.add)
	h.add(0, "nao tem porta aberta agora")
	return h
}

// samePE diz se dois inicios de executavel sao do mesmo programa. Ignora o endereco base, que o
// Windows troca ao carregar.
func samePE(a, b []byte) bool {
	x, y := peID(a), peID(b)
	return x != nil && bytes.Equal(x, y)
}

// peID junta os campos que identificam o programa: maquina, secoes, data, tamanhos, inicio do
// codigo e soma de verificacao.
func peID(b []byte) []byte {
	if len(b) < 64 || b[0] != 'M' || b[1] != 'Z' {
		return nil
	}
	pe := int64(binary.LittleEndian.Uint32(b[60:]))
	if pe+24+68 > int64(len(b)) || string(b[pe:pe+4]) != "PE\x00\x00" {
		return nil
	}
	h := b[pe:]
	return slices.Concat(h[4:24], h[24:44], h[24+56:24+68]) // COFF; codigo e entrada; imagem, cabecalhos e soma
}
