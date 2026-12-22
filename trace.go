package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"html"
	"io"
	"regexp"
	"strings"
	"unicode/utf16"
)

// Trace e um rastro fora dos processos: registro, tarefa agendada ou arquivo temporario.
// Serve para o caso em que o cheat esta instalado, mas ainda nao abriu o painel.
type Trace struct {
	Score               int
	What, Where, Detail string
}

type Traces struct {
	Items []Trace
	Notes []string // o que nao pode ser conferido
}

func (t *Traces) add(score int, what, where, detail string) {
	t.Items = append(t.Items, Trace{score, what, where, detail})
}

func (t *Traces) note(format string, a ...any) { t.Notes = append(t.Notes, fmt.Sprintf(format, a...)) }

const (
	regDWORD  = 4
	hugeValue = 1 << 20 // configuracao normal nao guarda 1 MB num valor so; executavel guarda
	// Nomes fixos do metodo Aoxy, vistos no launcher e no payload.
	aoxyTask = `\Microsoft\Windows\NetTrace\PerformRemediationUploader`
)

var aoxyTemp = map[string]bool{
	"634231d4-u155-1572-a315-s3f96662c9c5.tmp": true,
	"543172d4-t673-3212-e420-u3f9suv2c9c4.tmp": true,
}

var reFiveMCount = regexp.MustCompile(`(?i)\\SOFTWARE\\CitizenFX\\DownloadCount$`)

// valueTrace avalia um valor do registro. O FiveM limpo cria a chave DownloadCount, mas so com
// numeros (DWORD): a existencia da chave nao indica nada, e texto ou binario dentro dela indica.
func valueTrace(key, name string, kind, size uint32) (Trace, bool) {
	where := key + " -> " + name
	detail := fmt.Sprintf("tipo %s, %d KB", regKind(kind), size>>10)
	switch {
	case reFiveMCount.MatchString(key) && kind != regDWORD:
		return Trace{80, "dado escondido na chave de contagem do FiveM, que so deveria ter numeros", where, detail}, true
	case size >= hugeValue:
		return Trace{35, "valor grande demais para configuracao (o registro pode esconder um executavel)", where, detail}, true
	}
	return Trace{}, false
}

func regKind(k uint32) string {
	switch k {
	case 1, 2:
		return "texto"
	case 3:
		return "binario"
	case regDWORD:
		return "numero"
	}
	return fmt.Sprintf("%d", k)
}

var (
	reCommand = regexp.MustCompile(`(?is)<Command>(.*?)</Command>`)
	reArgs    = regexp.MustCompile(`(?is)<Arguments>(.*?)</Arguments>`)
	reURI     = regexp.MustCompile(`(?is)<URI>(.*?)</URI>`)
	reMSBuild = regexp.MustCompile(`(?i)\bmsbuild(\.exe)?\b`)
)

// taskTrace avalia o arquivo de uma tarefa agendada. path e o nome dela, como \Pasta\Tarefa.
func taskTrace(path string, file []byte) (Trace, bool) {
	x := decodeXML(file)
	one := func(re *regexp.Regexp) string {
		if m := re.FindStringSubmatch(x); m != nil {
			return strings.TrimSpace(html.UnescapeString(m[1]))
		}
		return ""
	}
	var run []string
	args := reArgs.FindAllStringSubmatch(x, -1)
	for i, m := range reCommand.FindAllStringSubmatch(x, -1) {
		s := strings.TrimSpace(html.UnescapeString(m[1]))
		if i < len(args) {
			s += " " + strings.TrimSpace(html.UnescapeString(args[i][1]))
		}
		run = append(run, s)
	}
	action := "executa: " + strings.Join(run, " | ")
	uri := one(reURI)
	switch {
	case strings.EqualFold(path, aoxyTask):
		return Trace{80, "tarefa agendada com o nome usado pelo metodo Aoxy (nao vem no Windows)", path, action}, true
	case reMSBuild.MatchString(action):
		return Trace{60, "tarefa agendada que roda o MSBuild (ele compila e executa codigo de um arquivo de texto)", path, action}, true
	case uri != "" && !strings.EqualFold(uri, path):
		return Trace{35, "tarefa agendada com o conteudo de outra (pode ter sido trocada para apagar rastro)", path, "diz ser " + uri + "; " + action}, true
	}
	return Trace{}, false
}

// decodeXML le UTF-16 com BOM, o formato em que o Windows grava as tarefas, ou UTF-8.
func decodeXML(b []byte) string {
	var o binary.ByteOrder = binary.LittleEndian
	switch {
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		o = binary.BigEndian
	default:
		return string(b)
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 2; i+1 < len(b); i += 2 {
		u = append(u, o.Uint16(b[i:]))
	}
	return string(utf16.Decode(u))
}

// tempTrace avalia um arquivo da pasta temporaria pelo conteudo; o nome so confirma.
func tempTrace(path string, b []byte) (Trace, bool) {
	pe := bytes.HasPrefix(b, []byte("MZ"))
	switch {
	case aoxyTemp[strings.ToLower(base(path))]:
		return Trace{80, "arquivo temporario com o nome usado pelo metodo Aoxy", path, ""}, true
	case pe && bytes.Contains(b, []byte("ReflectiveLoader")):
		return Trace{60, "DLL feita para ser injetada direto na memoria (ReflectiveLoader)", path, ""}, true
	case !pe && bytes.Contains(b, []byte("CodeTaskFactory")) && bytes.Contains(b, []byte("DllImport")):
		return Trace{60, "projeto do MSBuild com codigo que chama o Windows direto", path, ""}, true
	}
	return Trace{}, false
}

func showTraces(t Traces) {
	if len(t.Items) > 0 {
		fmt.Println("\n  \x1b[93mRastros fora dos processos (indicio, confira na mao):\x1b[0m")
	}
	for _, x := range t.Items {
		col, tag := level(x.Score)
		fmt.Printf("%s  [%3d] %s - %s\x1b[0m\n        onde   : %s\n", col, x.Score, clean(x.What), tag, clean(x.Where))
		if x.Detail != "" {
			fmt.Println("        detalhe:", clean(x.Detail))
		}
	}
	for _, n := range t.Notes {
		fmt.Println("  \x1b[93mAVISO:", clean(n), "\x1b[0m")
	}
}

func writeTraces(out io.Writer, t Traces) {
	io.WriteString(out, "===== RASTROS (registro, tarefas agendadas e pasta temporaria) =====\r\n"+
		"Quem limpou o PC pode nao deixar rastro. Lista vazia nao garante nada.\r\n\r\n")
	for _, x := range t.Items {
		fmt.Fprintf(out, "[%d] %s\r\n  onde      : %s\r\n", x.Score, clean(x.What), clean(x.Where))
		if x.Detail != "" {
			fmt.Fprintf(out, "  detalhe   : %s\r\n", clean(x.Detail))
		}
	}
	if len(t.Items) == 0 {
		io.WriteString(out, "nenhum encontrado\r\n")
	}
	for _, n := range t.Notes {
		fmt.Fprintf(out, "AVISO: %s\r\n", clean(n))
	}
	io.WriteString(out, "\r\n")
}
