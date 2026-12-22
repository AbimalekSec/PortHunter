# SCXN - PortHunter

Ferramenta de telagem para servidor de FiveM. Ela encontra **cheat remoto**: aquele em que o painel abre no navegador ou no celular, e não na tela do jogo.

O PortHunter lista as portas abertas do Windows, mostra qual programa está por trás de cada uma e dá uma nota de suspeita. É um único `.exe`, sem instalação.

> **Somente leitura.** Não fecha processo, não apaga, não altera, não injeta nada e não envia dados para fora do PC. A única coisa que grava é o relatório.
>
> **Use só com o consentimento do dono do PC.**

## Como usar

1. Baixe o `PortHunter.exe` em **Releases** ou [compile](#compilar).
2. Com o FiveM aberto e conectado, execute o arquivo e aceite o pedido de administrador.
3. Veja os itens na tela, do mais suspeito para o menos suspeito.
4. Abra o relatório `PortHunter_DATA_HORA.txt`, salvo ao lado do `.exe`.
5. Se quiser, digite uma porta para abrir a página dela no navegador.

**Rode o PortHunter antes das outras ferramentas.** Alguns cheats vigiam o título das janelas e se apagam ao ver palavras como "Telagem", "Scanner" ou "AnyDesk". Evite essas palavras também no nome da pasta.

Sem administrador ele funciona, mas não lê as tarefas agendadas e vários processos negam acesso.

## Como ler a nota

| Nota | Na tela | O que fazer |
|---|---|---|
| 60 a 100 | VERIFICAR PRIMEIRO | Abrir a página e conferir o arquivo |
| 35 a 59 | verificar | Ler o motivo e conferir |
| 0 a 34 | baixo | Normalmente é programa comum |

**A nota é indício, não prova.** Cada item mostra o motivo dos pontos. Confira na mão antes de punir alguém.

## O que ele confere

| Verificação | O que procura |
|---|---|
| Portas TCP e UDP | Programa dono, caminho, comando, processo pai e quem está conectado |
| Portas escondidas | Testa as 65535 portas e acusa as que não aparecem na tabela do Windows |
| Página web | Palavras de cheat, WebSocket e páginas com o conteúdo cifrado |
| Celular na rede | Aparelho conectado ao painel naquele momento |
| Assinatura digital | Embutida e por catálogo, no programa e nas DLLs carregadas |
| Memória | Sinais de manual map e de programa legítimo com o conteúdo trocado |
| Processos sem porta | Carregador que ainda espera um atalho para abrir o painel |
| FiveM | Porta que o jogo limpo não costuma abrir |
| Registro | Dados escondidos na chave do FiveM e valores grandes demais |
| Tarefas agendadas | Tarefa que roda o MSBuild ou que copia o conteúdo de outra |
| Pasta temporária | DLL feita para injeção e projeto do MSBuild com código suspeito |

As três últimas vieram da análise de um cheat remoto real, o **Aoxy**. Ele se esconde dentro de programas legítimos e guarda o cheat no registro.

## Limites

- Nem todo manual map deixa rastro. **Relatório limpo não garante que o PC está limpo.**
- Cheat em driver (kernel) fica fora do alcance.
- O Roblox aberto aparece com nota 35, porque a proteção dele se recarrega na memória.
- Não existe lista branca por nome de programa, porque nome é fácil de falsificar.
- A detecção do Aoxy foi testada por partes, com os arquivos dele apenas lidos. Falta testar contra o cheat em execução.

O privilégio de depuração do Windows é ligado por um instante, só para listar as DLLs de processos do próprio Windows que negaram o acesso comum. Processos protegidos continuam negando, e o programa não tenta contornar isso.

## Demonstração

O `Simulador.exe` abre um painel falso e inofensivo para testar o PortHunter:

| Modo | O que simula | Nota esperada |
|---|---|---|
| 1 | Página com palavras de cheat, acessível pelo celular | 100 |
| 2 | Só no próprio PC, sem palavra suspeita | 70 |
| 3 | Porta aberta que não responde como página | 55 |

As notas valem para o simulador rodando de uma pasta do usuário, como Documentos ou Downloads. Deixe o simulador aberto e execute o PortHunter.

## Compilar

Precisa do [Go](https://go.dev/dl/) 1.27.5 ou mais novo. As dependências já estão no repositório.

```bat
build.bat
```

Isso gera `PortHunter.exe` e `Simulador.exe`.

Para rodar os testes:

```bat
go vet ./...
go test ./...
```

Os testes criam processos de curta duração e uma chave temporária no registro do usuário, apagada no fim.

## Organização do código

| Arquivo | Conteúdo |
|---|---|
| `main.go` | Fluxo principal, pontuação, tela e relatório |
| `decode.go` | Leitura de páginas cifradas, sem executar o script delas |
| `sig.go`, `sig_windows.go` | Assinatura digital |
| `mods_windows.go` | DLLs carregadas |
| `mem.go`, `mem_windows.go` | Sinais na memória |
| `trace.go`, `trace_windows.go` | Registro, tarefas agendadas e pasta temporária |
| `parse.go`, `win_windows.go` | Tabelas de portas e processos |
| `simulador/` | Painel falso para teste |
| `third/sys` | Cópia de `golang.org/x/sys`, com licença própria |
