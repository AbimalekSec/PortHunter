package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Cria uma chave temporaria e volatil no registro do proprio usuario e apaga no fim.
func TestRastroNoRegistro(t *testing.T) {
	adv := windows.NewLazySystemDLL("advapi32.dll")
	root := fmt.Sprintf(`Software\PortHunterTeste%d`, os.Getpid())
	u := func(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
	t.Cleanup(func() {
		if r, _, _ := adv.NewProc("RegDeleteTreeW").Call(uintptr(windows.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(u(root)))); r != 0 {
			t.Error("chave de teste nao apagada:", root, r)
		}
	})
	set := func(path, name string, kind uint32, data []byte) {
		var h windows.Handle
		if r, _, _ := adv.NewProc("RegCreateKeyExW").Call(uintptr(windows.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(u(root+path))),
			0, 0, 1, windows.KEY_READ|windows.KEY_WRITE, 0, uintptr(unsafe.Pointer(&h)), 0); r != 0 { // 1 = volatil
			t.Fatal(r)
		}
		defer windows.RegCloseKey(h)
		if r, _, _ := adv.NewProc("RegSetValueExW").Call(uintptr(h), uintptr(unsafe.Pointer(u(name))), 0, uintptr(kind),
			uintptr(unsafe.Pointer(&data[0])), uintptr(len(data))); r != 0 {
			t.Fatal(r)
		}
	}
	const count = `\SOFTWARE\CitizenFX\DownloadCount`
	set(count, "AE14687363C0FB5A8B086B4EB24D5A6E2D5161B9", regDWORD, []byte{1, 0, 0, 0})
	set(`\Outro`, "normal", 3, make([]byte, 5000))
	var r Traces
	r.registry(windows.HKEY_CURRENT_USER, root)
	if len(r.Items) != 0 || len(r.Notes) != 0 {
		t.Fatal("registro limpo", r)
	}
	set(count, "F6CD", 1, make([]byte, 3<<20))
	set(`\Outro\Fundo`, "enorme", 3, make([]byte, 2<<20))
	r.registry(windows.HKEY_CURRENT_USER, root)
	if len(r.Items) != 2 || len(r.Notes) != 0 || r.Items[0].Score+r.Items[1].Score != 115 {
		t.Fatal(r)
	}
	for _, x := range r.Items {
		t.Log(x)
		if !strings.Contains(x.Detail, "chave alterada em 20") {
			t.Error(x.Detail)
		}
	}
}

func TestRastroEmArquivos(t *testing.T) {
	d := t.TempDir()
	put := func(name, body string) {
		p := filepath.Join(d, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put(`Microsoft\Windows\NetTrace\GatherNetworkInfo`, string(tarefa(`\Microsoft\Windows\NetTrace\GatherNetworkInfo`, "a.vbs", "")))
	put(`Microsoft\Windows\NetTrace\PerformRemediationUploader`, string(tarefa(`\Microsoft\Windows\NetTrace\GatherNetworkInfo`, "a.vbs", "")))
	var r Traces
	r.tasks(d)
	if len(r.Items) != 1 || r.Items[0].Where != aoxyTask || len(r.Notes) != 0 {
		t.Fatal(r)
	}
	put("x.tmp", "MZ ReflectiveLoader")
	put("y.tmp", "MZ comum")
	r = Traces{}
	r.temp(d)
	if len(r.Items) != 1 || !strings.Contains(r.Items[0].Detail, "sha256 ") || !strings.Contains(r.Items[0].Detail, "alterado em 20") {
		t.Fatal(r)
	}
	r = Traces{}
	r.temp(filepath.Join(d, "nao existe"))
	r.tasks(filepath.Join(d, "nao existe"))
	if len(r.Notes) != 2 {
		t.Fatal("falha sumiu em silencio", r)
	}
}

// Aponta o endereco do programa principal de um processo filho (criado aqui) para outro lugar,
// como fica depois de uma troca de conteudo. O filho e um ping, que nao usa esse campo.
func TestProgramaTrocadoReal(t *testing.T) {
	c := exec.Command(sys32("ping.exe"), "-n", "20", "127.0.0.1")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	time.Sleep(500 * time.Millisecond)
	pid := uint32(c.Process.Pid)
	procs := newProcs()
	if m := procs.memory(pid); !m.Read || m.Swapped != "" || m.Reloaded || m.suspicious() {
		t.Fatal("processo limpo:", m)
	}
	h, err := windows.OpenProcess(windows.PROCESS_ALL_ACCESS, false, pid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	var info windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil); err != nil {
		t.Fatal(err)
	}
	peb := uintptr(unsafe.Pointer(info.PebBaseAddress))
	for name, to := range map[string]uintptr{"nao veio de arquivo": peb, "ntdll.dll": windows.NewLazySystemDLL("ntdll.dll").Handle()} {
		var n uintptr
		if err := windows.WriteProcessMemory(h, peb+unsafe.Offsetof(info.PebBaseAddress.ImageBaseAddress), (*byte)(unsafe.Pointer(&to)), unsafe.Sizeof(to), &n); err != nil {
			t.Fatal(err)
		}
		if m := procs.memory(pid); !strings.Contains(strings.ToLower(m.Swapped), name) || !m.suspicious() {
			t.Error(name, m)
		} else {
			t.Log(m.Swapped)
		}
	}
	hits, _ := procs.idle(nil)
	found := false
	for _, x := range hits {
		found = found || x.P.PID == pid && x.Score == 60 && x.P.Path != ""
	}
	if !found {
		t.Error("nao apareceu entre os processos sem porta")
	}
}
