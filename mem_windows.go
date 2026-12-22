package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var queryThread = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryInformationThread")

const (
	memImage           = 0x1000000 // MEM_IMAGE: regiao que veio de um executavel em disco
	pageAnyExecute     = 0xF0      // PAGE_EXECUTE, _READ, _READWRITE e _WRITECOPY
	threadStartAddress = 9         // ThreadQuerySetWin32StartAddress
)

// memory procura rastros de manual map. So consulta: nao pausa threads nem escreve. Usa apenas o
// acesso normal; o privilegio de depuracao fica restrito a lista de DLLs (ver modules).
func (t *procTable) memory(pid uint32) (m Memory) {
	defer func() {
		if r := recover(); r != nil {
			m.Err = fmt.Sprintf("falha interna ao conferir a memoria: %v", r)
		}
	}()
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return Memory{Err: "nao conferida (o processo ja encerrou)"}
		}
		return Memory{Err: "nao conferida (" + errPT(err) + ")"}
	}
	defer windows.CloseHandle(h)
	list, err := enumModules(h)
	if err != nil {
		return Memory{Err: "nao conferida (" + errPT(err) + ")"}
	}
	listed := map[uintptr]bool{}
	for _, x := range list {
		listed[uintptr(x)] = true
	}

	seen, hidden := map[uintptr]bool{}, map[uintptr]bool{}
	var mi windows.MemoryBasicInformation
	for a := uintptr(0); windows.VirtualQueryEx(h, a, &mi, unsafe.Sizeof(mi)) == nil; {
		next := mi.BaseAddress + mi.RegionSize
		if mi.State == windows.MEM_COMMIT && mi.Protect&pageAnyExecute != 0 {
			if mi.Type == memImage {
				if !listed[mi.AllocationBase] {
					hidden[mi.AllocationBase] = true
				}
			} else {
				m.Exec++
				if !seen[mi.AllocationBase] {
					seen[mi.AllocationBase] = true
					if hasMZ(h, mi.AllocationBase) {
						m.Headers = append(m.Headers, spot(h, mi.AllocationBase, mi.AllocationBase))
					}
				}
			}
		}
		if next <= a {
			break
		}
		a = next
	}
	if m.Exec == 0 && len(seen) == 0 && len(listed) == 0 {
		return Memory{Err: "nao conferida (o processo nao respondeu)"}
	}
	if len(hidden) > 0 { // pode ter carregado ou saido durante a leitura: confere de novo
		if list, err = enumModules(h); err != nil {
			return Memory{Err: "nao conferida (" + errPT(err) + ")"}
		}
		for _, x := range list {
			delete(hidden, uintptr(x))
		}
	}
	for b := range hidden {
		if windows.VirtualQueryEx(h, b, &mi, unsafe.Sizeof(mi)) != nil || mi.Type != memImage || mi.AllocationBase != b {
			continue
		}
		path, _ := t.modulePath(h, windows.Handle(b))
		if path == "" {
			m.Hidden = append(m.Hidden, Module{Path: fmt.Sprintf("(sem caminho, em 0x%X)", b), Sig: Signature{Detail: "sem caminho"}})
			continue
		}
		c := t.check(path)
		m.Hidden = append(m.Hidden, Module{Path: path, SHA: c.sha, Sig: c.sig, InWindows: inWindows(path, t.win)})
	}
	slices.SortFunc(m.Hidden, func(a, b Module) int { return strings.Compare(a.Path, b.Path) })
	m.Swapped, m.Reloaded = t.swapped(h)
	if err := m.threads(h, pid); err != nil {
		return Memory{Err: "nao conferida (threads: " + errPT(err) + ")"}
	}
	m.Read = true
	return m
}

func (m *Memory) threads(h windows.Handle, pid uint32) error {
	if err := queryThread.Find(); err != nil {
		return err
	}
	s, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(s)
	var e windows.ThreadEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Thread32First(s, &e); err == nil; err = windows.Thread32Next(s, &e) {
		if e.OwnerProcessID != pid {
			continue
		}
		start, ok := threadStart(e.ThreadID)
		if !ok {
			m.Blind++
			continue
		}
		// endereco declarado em memoria livre nao conta: o FiveM limpo tem 2 threads assim
		var mi windows.MemoryBasicInformation
		if windows.VirtualQueryEx(h, start, &mi, unsafe.Sizeof(mi)) == nil && mi.State == windows.MEM_COMMIT &&
			mi.Type != memImage && mi.Protect&pageAnyExecute != 0 {
			m.Threads = append(m.Threads, spot(h, start, mi.AllocationBase))
		}
	}
	return nil
}

func threadStart(id uint32) (uintptr, bool) {
	h, err := windows.OpenThread(windows.THREAD_QUERY_INFORMATION, false, id)
	if err != nil {
		return 0, errors.Is(err, windows.ERROR_INVALID_PARAMETER) // ja terminou: nao e falta de acesso
	}
	defer windows.CloseHandle(h)
	var start uintptr
	r, _, _ := queryThread.Call(uintptr(h), threadStartAddress, uintptr(unsafe.Pointer(&start)), unsafe.Sizeof(start), 0)
	return start, r == 0
}

func hasMZ(h windows.Handle, a uintptr) bool {
	var b [2]byte
	var n uintptr
	return windows.ReadProcessMemory(h, a, &b[0], uintptr(len(b)), &n) == nil && n == 2 && b == [2]byte{'M', 'Z'}
}

func spot(h windows.Handle, addr, base uintptr) memSpot {
	s := memSpot{Addr: addr, Base: base}
	var mi windows.MemoryBasicInformation
	for a := base; windows.VirtualQueryEx(h, a, &mi, unsafe.Sizeof(mi)) == nil && mi.AllocationBase == base && mi.RegionSize > 0; {
		s.KB += mi.RegionSize >> 10
		a = mi.BaseAddress + mi.RegionSize
	}
	return s
}

// swapped compara o programa principal na memoria com o arquivo que o Windows iniciou. Trocar
// esse conteudo (process hollowing) faz o cheat aparecer com o nome e a assinatura de outro.
// Quem altera a imagem original no lugar, sem mudar o endereco, nao aparece aqui.
func (t *procTable) swapped(h windows.Handle) (what string, reloaded bool) {
	var info windows.PROCESS_BASIC_INFORMATION
	if windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil) != nil || info.PebBaseAddress == nil {
		return "", false
	}
	var image, n uintptr
	field := uintptr(unsafe.Pointer(info.PebBaseAddress)) + unsafe.Offsetof(info.PebBaseAddress.ImageBaseAddress)
	if windows.ReadProcessMemory(h, field, (*byte)(unsafe.Pointer(&image)), unsafe.Sizeof(image), &n) != nil || n != unsafe.Sizeof(image) || image == 0 {
		return "", false
	}
	var mi windows.MemoryBasicInformation
	if windows.VirtualQueryEx(h, image, &mi, unsafe.Sizeof(mi)) != nil || mi.State != windows.MEM_COMMIT {
		return "", false // encerrando
	}
	b := make([]uint16, 32768)
	size := uint32(len(b))
	if windows.QueryFullProcessImageName(h, 0, &b[0], &size) != nil {
		return "", false
	}
	exe := windows.UTF16ToString(b[:size])
	if mi.Type != memImage {
		head := make([]byte, 4096)
		disk, err := readMax(exe, int64(len(head)))
		if err != nil {
			return "", false // sem o arquivo nao da para comparar; os outros sinais continuam valendo
		}
		if windows.ReadProcessMemory(h, image, &head[0], uintptr(len(head)), &n) == nil && samePE(head[:n], disk) {
			return "", true
		}
		return fmt.Sprintf("o codigo principal, em 0x%X, nao veio de arquivo", image), false
	}
	if path, declared := t.modulePath(h, windows.Handle(image)); path != "" && !declared && !strings.EqualFold(path, exe) {
		return "o codigo principal veio de " + path, false
	}
	return "", false
}

// idle confere a memoria dos processos sem porta e devolve os suspeitos e quantos negaram acesso.
func (t *procTable) idle(done []uint32) (hits []Hit, blind int) {
	for pid := range t.snap {
		if pid <= 4 || slices.Contains(done, pid) {
			continue
		}
		m := t.memory(pid)
		if !m.Read {
			blind++
			continue
		}
		if m.suspicious() {
			p := t.get(pid)
			p.Mods, p.Mem = t.modules(pid, p.Path), m
			t.cache[pid] = p
			hits = append(hits, analyzeIdle(p))
		}
	}
	return hits, blind
}
