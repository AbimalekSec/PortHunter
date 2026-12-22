package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi    = windows.NewLazySystemDLL("iphlpapi.dll")
	getTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
	getUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	tcpTableOwnerPIDAll = 5 // TCP_TABLE_OWNER_PID_ALL
	udpTableOwnerPID    = 1 // UDP_TABLE_OWNER_PID
)

func setup() bool {
	h, _ := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	var m uint32
	if windows.GetConsoleMode(h, &m) == nil {
		windows.SetConsoleMode(h, m|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
	}
	windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleOutputCP").Call(65001)
	// titulo neutro: ha cheat que se apaga ao ver nome de ferramenta ou de pasta no titulo da janela
	if s, err := windows.UTF16PtrFromString("Console"); err == nil {
		windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleTitleW").Call(uintptr(unsafe.Pointer(s)))
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		return true
	}
	if len(os.Args) > 1 {
		return false // ja tentou uma vez, nao repete
	}
	// pede administrador pela janela normal do Windows (UAC)
	exe, _ := os.Executable()
	v, _ := windows.UTF16PtrFromString("runas")
	arg, _ := windows.UTF16PtrFromString("elevado")
	f, _ := windows.UTF16PtrFromString(exe)
	if windows.ShellExecute(0, v, f, arg, nil, windows.SW_SHOWNORMAL) == nil {
		os.Exit(0)
	}
	return false
}

func rawTable(p *windows.LazyProc, af, class uintptr) ([]byte, error) {
	if err := p.Find(); err != nil {
		return nil, err
	}
	size := uint32(64 << 10)
	for i := 0; i < 8; i++ {
		b := make([]byte, size)
		r, _, _ := p.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, af, class, 0)
		if r == 0 {
			return b, nil
		}
		if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil, fmt.Errorf("%s: %s", p.Name, errPT(syscall.Errno(r)))
		}
		size += 16 << 10
	}
	return nil, fmt.Errorf("tabela mudando rapido demais")
}

func tcpTable() ([]Conn, error) {
	return bothTables("TCP", getTCPTable, tcpTableOwnerPIDAll, parse4, parse6)
}

func udpTable() ([]Conn, error) {
	return bothTables("UDP", getUDPTable, udpTableOwnerPID, parseUDP4, parseUDP6)
}

// bothTables junta IPv4 e IPv6. Se uma falhar, devolve a outra junto com o erro.
func bothTables(proto string, p *windows.LazyProc, class uintptr, p4, p6 func([]byte) []Conn) (r []Conn, err error) {
	b, e4 := rawTable(p, windows.AF_INET, class)
	if e4 == nil {
		r = p4(b)
	} else {
		e4 = fmt.Errorf("tabela %s IPv4 nao lida: %w", proto, e4)
	}
	b, e6 := rawTable(p, windows.AF_INET6, class)
	if e6 == nil {
		r = append(r, p6(b)...)
	} else {
		e6 = fmt.Errorf("tabela %s IPv6 nao lida: %w", proto, e6)
	}
	return r, errors.Join(e4, e6)
}

type fileCheck struct {
	sig Signature
	sha string // vazio quando a assinatura e valida
}

type procTable struct {
	snap   map[uint32]windows.ProcessEntry32
	cache  map[uint32]Proc
	files  map[string]fileCheck // por caminho, dividido entre executaveis e DLLs
	win    string
	drives map[string]string // \Device\HarddiskVolumeN -> letra
}

func newProcs() *procTable {
	t := &procTable{snap: map[uint32]windows.ProcessEntry32{}, cache: map[uint32]Proc{},
		files: map[string]fileCheck{}, drives: drives()}
	t.win, _ = windows.GetSystemWindowsDirectory()
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return t
	}
	defer windows.CloseHandle(h)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		t.snap[e.ProcessID] = e
	}
	return t
}

// Chamado so em sequencia (antes das goroutines ou dentro do mutex).
func (t *procTable) get(pid uint32) Proc {
	if p, ok := t.cache[pid]; ok {
		return p
	}
	e, ok := t.snap[pid]
	p := Proc{PID: pid, PPID: e.ParentProcessID, Name: windows.UTF16ToString(e.ExeFile[:]), Exists: ok}
	if !ok {
		p.Name = "(processo nao encontrado)"
	}
	if q, ok := t.snap[p.PPID]; ok && p.Exists {
		p.Parent = fmt.Sprintf("%s (%d)", windows.UTF16ToString(q.ExeFile[:]), p.PPID)
	}
	if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid); err == nil && pid > 4 {
		buf := make([]uint16, 32768)
		n := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
			p.Path = windows.UTF16ToString(buf[:n])
		}
		cb := make([]uint64, 8300) // UNICODE_STRING + texto, alinhado em 8
		var got uint32
		if windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&cb[0]), uint32(len(cb)*8), &got) == nil {
			p.Cmd = (*windows.NTUnicodeString)(unsafe.Pointer(&cb[0])).String()
		}
		windows.CloseHandle(h)
	}
	if p.Path != "" {
		c := t.check(p.Path)
		p.Sig, p.SHA = c.sig, c.sha
		if p.SHA == "" {
			p.SHA = sha(p.Path)
		}
		p.InWindows = inWindows(p.Path, t.win)
	} else if pid == 4 {
		p.Sig.Detail = "o System nao tem executavel proprio"
	} else {
		p.Sig.Detail = "sem caminho do executavel"
	}
	t.cache[pid] = p
	return p
}

// check verifica cada arquivo uma vez so. Tambem so pode ser chamado em sequencia.
func (t *procTable) check(path string) (c fileCheck) {
	key := strings.ToLower(path)
	if c, ok := t.files[key]; ok {
		return c
	}
	defer func() {
		if r := recover(); r != nil {
			c = fileCheck{sig: Signature{Detail: fmt.Sprintf("falha interna: %v", r)}}
		}
		t.files[key] = c
	}()
	c.sig, c.sha = verify(path)
	return c
}

func netsh(a ...string) string {
	w, _ := windows.GetSystemDirectory()
	b, _ := exec.Command(filepath.Join(w, "netsh.exe"), a...).CombinedOutput()
	return string(b)
}

func desktop() string {
	p, _ := windows.KnownFolderPath(windows.FOLDERID_Desktop, 0)
	return p
}

func openURL(u string) {
	v, _ := windows.UTF16PtrFromString("open")
	f, _ := windows.UTF16PtrFromString(u)
	if err := windows.ShellExecute(0, v, f, nil, nil, windows.SW_SHOWNORMAL); err != nil {
		fmt.Println("  Nao abriu, acesse na mao:", u)
	}
}
