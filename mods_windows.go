package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var mappedName = windows.NewLazySystemDLL("psapi.dll").NewProc("GetMappedFileNameW")

// loadModules preenche Mods e Mem do processo. Como get, so pode ser chamado em sequencia.
func (t *procTable) loadModules(pid uint32) {
	p := t.get(pid)
	if pid <= 4 || !p.Exists {
		return
	}
	p.Mods = t.modules(pid, p.Path)
	p.Mem = t.memory(pid)
	t.cache[pid] = p
}

func (t *procTable) modules(pid uint32, exe string) (m Modules) {
	defer func() {
		if r := recover(); r != nil {
			m.Err = fmt.Sprintf("falha interna ao ler modulos: %v", r)
		}
	}()
	const access = windows.PROCESS_QUERY_INFORMATION | windows.PROCESS_VM_READ
	h, err := windows.OpenProcess(access, false, pid)
	// So para executavel do Windows: programas de fora, como jogo e anti-cheat, nunca sao
	// abertos com esse privilegio. Processo protegido continua negando, e ai para por aqui.
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) && inWindows(exe, t.win) && windows.GetCurrentProcessToken().IsElevated() {
		if e := withPrivilege("SeDebugPrivilege", func() { h, err = windows.OpenProcess(access, false, pid) }); e != nil {
			m.Note = "privilegio de depuracao: " + errPT(e)
		} else if err == nil {
			m.Note = "lidos com privilegio de depuracao"
		} else {
			m.Note = "mesmo com privilegio de depuracao"
		}
	}
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			m.Err = "modulos nao acessiveis (o processo ja encerrou)"
		} else {
			m.Err = "modulos nao acessiveis (" + errPT(err) + ")"
		}
		return m
	}
	defer windows.CloseHandle(h)
	list, err := enumModules(h)
	if err != nil {
		m.Err = "modulos nao acessiveis (" + errPT(err) + ")"
		return m
	}
	m.Read = true
	seen := map[string]bool{strings.ToLower(exe): true}
	for _, x := range list {
		path, declared := t.modulePath(h, x)
		if path == "" {
			m.NoPath++
			continue
		}
		low := strings.ToLower(path)
		if seen[low] {
			continue
		}
		seen[low] = true
		m.Total++
		if declared {
			m.Declared++
		}
		if c := t.check(path); !c.sig.Valid() {
			m.Bad = append(m.Bad, Module{Path: path, SHA: c.sha, Sig: c.sig, InWindows: inWindows(path, t.win)})
		}
	}
	return m
}

func enumModules(h windows.Handle) ([]windows.Handle, error) {
	const size = uint32(unsafe.Sizeof(windows.Handle(0)))
	list := make([]windows.Handle, 512)
	var err error
	for range 6 {
		var need uint32
		err = windows.EnumProcessModulesEx(h, &list[0], uint32(len(list))*size, &need, windows.LIST_MODULES_ALL)
		switch {
		case err == nil && need/size <= uint32(len(list)):
			return list[:need/size], nil
		case err == nil: // a lista cresceu
			list = make([]windows.Handle, need/size+64)
			err = windows.ERROR_INSUFFICIENT_BUFFER
		case errors.Is(err, windows.ERROR_PARTIAL_COPY): // processo iniciando ou mudando a lista
			time.Sleep(30 * time.Millisecond)
		default:
			return nil, err
		}
	}
	return nil, err
}

// modulePath prefere o caminho do kernel. O que vem da lista do processo pode ser alterado por
// ele e, em programa de 32 bits, diz System32 quando o arquivo real esta em SysWOW64.
func (t *procTable) modulePath(h, mod windows.Handle) (path string, declared bool) {
	b := make([]uint16, 32768)
	if mappedName.Find() == nil {
		if n, _, _ := mappedName.Call(uintptr(h), uintptr(mod), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))); n > 0 {
			return t.dosPath(windows.UTF16ToString(b)), false
		}
	}
	if windows.GetModuleFileNameEx(h, mod, &b[0], uint32(len(b))) != nil {
		return "", false
	}
	p := windows.UTF16ToString(b)
	if s, ok := strings.CutPrefix(p, `\\?\UNC\`); ok {
		p = `\\` + s
	}
	return filepath.Clean(strings.TrimPrefix(p, `\\?\`)), true
}

// dosPath troca \Device\HarddiskVolumeN pela letra da unidade.
func (t *procTable) dosPath(p string) string {
	for dev, drive := range t.drives {
		if under(p, dev) {
			return drive + p[len(dev):]
		}
	}
	if s, ok := strings.CutPrefix(p, `\Device\Mup\`); ok {
		return `\\` + s
	}
	return `\\?\GLOBALROOT` + p // unidade sem letra: continua abrivel
}

func drives() map[string]string {
	r := map[string]string{}
	b := make([]uint16, 1024)
	for c := 'A'; c <= 'Z'; c++ {
		d := string(c) + ":"
		s, err := windows.UTF16PtrFromString(d)
		if err != nil {
			continue
		}
		if n, err := windows.QueryDosDevice(s, &b[0], uint32(len(b))); err == nil && n > 0 {
			r[windows.UTF16ToString(b)] = d
		}
	}
	return r
}

// withPrivilege liga um privilegio que o token deste processo ja tem, so enquanto f roda, e
// depois devolve o estado anterior. Nao concede nada que o Windows ja nao permita ao usuario.
func withPrivilege(name string, f func()) (err error) {
	s, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	on := windows.Tokenprivileges{PrivilegeCount: 1}
	on.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	if err := windows.LookupPrivilegeValue(nil, s, &on.Privileges[0].Luid); err != nil {
		return err
	}
	var old windows.Tokenprivileges
	var n uint32
	if err := windows.AdjustTokenPrivileges(tok, false, &on, uint32(unsafe.Sizeof(old)), &old, &n); err != nil {
		return err
	}
	defer func() {
		if old.PrivilegeCount > 0 { // zero: ja estava ligado ou o token nao tem o privilegio
			if e := windows.AdjustTokenPrivileges(tok, false, &old, 0, nil, nil); e != nil {
				err = fmt.Errorf("nao foi desligado: %w", e)
			}
		}
	}()
	f()
	return nil
}
