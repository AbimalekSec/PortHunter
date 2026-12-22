// Simulador de painel remoto para testar o PortHunter.
// Inofensivo: so mostra uma pagina falsa. Nao toca em jogo, memoria ou outro processo.
package main

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

const facil = `<!doctype html><meta name=viewport content="width=device-width"><title>Remote Panel (TESTE)</title>
<h1>PAINEL FALSO - TESTE</h1><label><input type=checkbox> Aimbot</label><br><label><input type=checkbox> NoClip</label>
<p>Os botoes nao fazem nada.</p><script>new EventSource("/vivo")</script>`

const discreto = `<!doctype html><title>Home</title><p>ok</p><script>new EventSource("/vivo")</script>`

func main() {
	in := bufio.NewReader(os.Stdin)
	fmt.Print("Simulador de painel remoto (TESTE)\n\n" +
		" 1 - Facil: pagina com palavras de cheat, acessivel pelo celular\n" +
		" 2 - Discreto: so localhost, pagina sem nenhuma palavra suspeita\n" +
		" 3 - Dificil: porta aberta que nao responde como pagina\n\nModo: ")
	m, _ := in.ReadString('\n')
	m = strings.TrimSpace(m)
	addr, page := "127.0.0.1:0", discreto
	switch m {
	case "1":
		addr, page = "0.0.0.0:0", facil
	case "2", "3":
	default:
		fmt.Println("Modo invalido.")
		return
	}
	l, err := net.Listen("tcp4", addr) // porta 0 = o Windows sorteia
	if err != nil {
		fmt.Println("Erro:", err)
		in.ReadString('\n')
		return
	}
	if m == "3" {
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				time.AfterFunc(5*time.Second, func() { c.Close() })
			}
		}()
	} else {
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, page)
		})
		// mantem a conexao aberta, como um painel de verdade
		mux.HandleFunc("/vivo", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			for {
				fmt.Fprint(w, "data: ok\n\n")
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
					return
				case <-time.After(2 * time.Second):
				}
			}
		})
		go http.Serve(l, mux)
	}
	port := l.Addr().(*net.TCPAddr).Port
	fmt.Printf("\nRodando (PID %d). Agora abra o PortHunter e tente achar.\nENTER para revelar a porta. ", os.Getpid())
	in.ReadString('\n')
	fmt.Println("Porta:", port)
	if m != "3" {
		fmt.Printf("No PC: http://localhost:%d/\n", port)
	}
	if m == "1" {
		as, _ := net.InterfaceAddrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
				fmt.Printf("No celular (mesma rede): http://%s:%d/\n", n.IP, port)
			}
		}
	}
	fmt.Print("ENTER para encerrar. ")
	in.ReadString('\n')
}
