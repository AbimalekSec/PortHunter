package main

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func selfMemory(t *testing.T) Memory {
	m := newProcs().memory(uint32(os.Getpid()))
	if !m.Read || m.Err != "" {
		t.Fatal(m)
	}
	return m
}

// execPage reserva memoria executavel no proprio processo de teste e copia b para ela.
func execPage(t *testing.T, b []byte) uintptr {
	a, err := windows.VirtualAlloc(0, 4096, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_EXECUTE_READWRITE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.VirtualFree(a, 0, windows.MEM_RELEASE) })
	copy(unsafe.Slice((*byte)(ptr(a)), 4096), b)
	return a
}

func TestMemoriaLimpa(t *testing.T) {
	if m := selfMemory(t); len(m.Threads)+len(m.Headers)+len(m.Hidden) != 0 || m.Blind != 0 {
		t.Fatal(m, m.Hidden)
	}
}

func TestThreadSemArquivo(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("codigo de teste so para x64")
	}
	k := windows.NewLazySystemDLL("kernel32.dll")
	code := []byte{0x48, 0x83, 0xEC, 0x28, // sub rsp, 28h
		0xB9, 0x20, 0x03, 0, 0, // mov ecx, 800
		0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, // mov rax, Sleep
		0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3} // call rax; add rsp, 28h; ret
	binary.LittleEndian.PutUint64(code[11:], uint64(k.NewProc("Sleep").Addr()))
	a := execPage(t, code)
	h, _, err := k.NewProc("CreateThread").Call(0, 0, a, 0, 0, 0)
	if h == 0 {
		t.Fatal(err)
	}
	m := selfMemory(t)
	windows.WaitForSingleObject(windows.Handle(h), 5000) // antes de liberar a pagina
	windows.CloseHandle(windows.Handle(h))
	if len(m.Threads) != 1 || m.Threads[0].Addr != a || m.Threads[0].KB != 4 || len(m.Headers) != 0 {
		t.Fatal(m, m.Threads)
	}
	t.Log(m.Threads[0])
}

func TestCabecalhoSemArquivo(t *testing.T) {
	a := execPage(t, []byte("MZ"))
	m := selfMemory(t)
	if len(m.Headers) != 1 || m.Headers[0].Base != a || len(m.Threads) != 0 {
		t.Fatal(m, m.Headers)
	}
	t.Log(m.Headers[0])
}

// Mapeia uma DLL como imagem sem o carregador do Windows: fica fora da lista de modulos.
func TestDLLEscondida(t *testing.T) {
	path := altered(t, "version.dll", "oculta_teste.dll")
	f, err := openShared(path)
	if err != nil {
		t.Fatal(err)
	}
	const secImage = 0x1000000
	h, err := windows.CreateFileMapping(windows.Handle(f.Fd()), nil, windows.PAGE_READONLY|secImage, 0, 0, nil)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	a, err := windows.MapViewOfFile(h, windows.FILE_MAP_READ, 0, 0, 0)
	windows.CloseHandle(h)
	if err != nil {
		t.Fatal(err)
	}
	procs := newProcs()
	m, list := procs.memory(uint32(os.Getpid())), procs.modules(uint32(os.Getpid()), "")
	windows.UnmapViewOfFile(a)
	for _, b := range list.Bad {
		if strings.EqualFold(filepath.Base(b.Path), "oculta_teste.dll") {
			t.Fatal("deveria estar fora da lista de modulos")
		}
	}
	if len(m.Hidden) != 1 || !strings.EqualFold(filepath.Base(m.Hidden[0].Path), "oculta_teste.dll") ||
		m.Hidden[0].Sig.State != SigMissing || m.Hidden[0].SHA == "" {
		t.Fatal(m, m.Hidden)
	}
	t.Log(m.Hidden[0].Path, m.Hidden[0].Sig)
}

func TestMemoriaNegadaE32Bits(t *testing.T) {
	procs := newProcs()
	for pid, e := range procs.snap {
		if strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), "services.exe") {
			if m := procs.memory(pid); m.Read || !strings.Contains(m.Err, "acesso negado") {
				t.Error(m)
			}
		}
	}
	w, _ := windows.GetSystemWindowsDirectory()
	c := exec.Command(filepath.Join(w, "SysWOW64", "ping.exe"), "-n", "3", "127.0.0.1")
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	defer c.Wait()
	time.Sleep(500 * time.Millisecond)
	if m := procs.memory(uint32(c.Process.Pid)); !m.Read || len(m.Threads)+len(m.Headers)+len(m.Hidden) != 0 {
		t.Error("32 bits:", m, m.Hidden)
	}
}
