package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var regEnumValue = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegEnumValueW")

// findTraces procura rastros so lendo. Uma falha vira aviso, nunca some.
func findTraces() (t Traces) {
	defer func() {
		if r := recover(); r != nil {
			t.note("falha interna ao procurar rastros: %v", r)
		}
		sort.SliceStable(t.Items, func(i, j int) bool { return t.Items[i].Score > t.Items[j].Score })
	}()
	temps := map[string]bool{filepath.Clean(os.TempDir()): true}
	for _, sid := range t.users() {
		t.registry(windows.HKEY_USERS, sid+`\SOFTWARE`)
		if p := profile(sid); p != "" {
			temps[filepath.Join(p, `AppData\Local\Temp`)] = true
		}
	}
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		t.note("tarefas agendadas nao conferidas: %s", errPT(err))
	} else {
		t.tasks(filepath.Join(win, `System32\Tasks`))
	}
	seen := map[string]bool{}
	for dir := range temps {
		if k := strings.ToLower(longPath(dir)); !seen[k] {
			seen[k] = true
			t.temp(longPath(dir))
		}
	}
	return t
}

// longPath evita ler a mesma pasta duas vezes quando o TEMP vem no formato curto (NOME~1).
func longPath(p string) string {
	s, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	b := make([]uint16, 1024)
	if n, err := windows.GetLongPathName(s, &b[0], uint32(len(b))); err != nil || n == 0 || n > uint32(len(b)) {
		return p
	}
	return windows.UTF16ToString(b)
}

func openKey(root windows.Handle, path string) (h windows.Handle, err error) {
	s, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	err = windows.RegOpenKeyEx(root, s, 0, windows.KEY_READ, &h)
	return h, err
}

// users lista as contas com o registro carregado (quem esta logado), nao so a do administrador
// que confirmou o UAC.
func (t *Traces) users() (r []string) {
	names, err := subkeys(windows.HKEY_USERS)
	if err != nil {
		t.note("contas do registro nao listadas: %s", errPT(err))
	}
	for _, n := range names {
		if strings.HasPrefix(n, "S-1-5-21-") && !strings.HasSuffix(n, "_Classes") || strings.HasPrefix(n, "S-1-12-1-") && !strings.HasSuffix(n, "_Classes") {
			r = append(r, n)
		}
	}
	return r
}

func subkeys(h windows.Handle) (r []string, err error) {
	b := make([]uint16, 256) // nome de chave tem no maximo 255
	for i := uint32(0); ; i++ {
		n := uint32(len(b))
		switch err := windows.RegEnumKeyEx(h, i, &b[0], &n, nil, nil, nil, nil); {
		case err == nil:
			r = append(r, windows.UTF16ToString(b[:n]))
		case errors.Is(err, windows.ERROR_NO_MORE_ITEMS):
			return r, nil
		default:
			return r, err
		}
	}
}

func profile(sid string) string {
	h, err := openKey(windows.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sid)
	if err != nil {
		return ""
	}
	defer windows.RegCloseKey(h)
	name, _ := windows.UTF16PtrFromString("ProfileImagePath")
	b := make([]uint16, 1024)
	n := uint32(len(b) * 2)
	if windows.RegQueryValueEx(h, name, nil, nil, (*byte)(unsafe.Pointer(&b[0])), &n) != nil {
		return ""
	}
	return os.ExpandEnv(windows.UTF16ToString(b)) // o caminho costuma vir sem variavel
}

// registry percorre a arvore e so olha nome, tipo e tamanho dos valores; o conteudo nao e lido.
func (t *Traces) registry(root windows.Handle, path string) {
	denied := 0
	end := time.Now().Add(20 * time.Second)
	late := false
	var walk func(path string, depth int)
	walk = func(path string, depth int) {
		if late = late || time.Now().After(end); late || depth > 64 {
			return
		}
		h, err := openKey(root, path)
		if err != nil {
			if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) { // apagada durante a leitura
				denied++
			}
			return
		}
		var values, nameLen, dataLen uint32
		var ft windows.Filetime
		err = windows.RegQueryInfoKey(h, nil, nil, nil, nil, nil, nil, &values, &nameLen, &dataLen, nil, &ft)
		if err != nil {
			denied++
		} else if dataLen >= hugeValue || values > 0 && reFiveMCount.MatchString(path) {
			when := "chave alterada em " + time.Unix(0, ft.Nanoseconds()).Format("2006-01-02 15:04:05")
			eachValue(h, nameLen, func(name string, kind, size uint32) {
				if x, ok := valueTrace(`HKEY_USERS\`+path, name, kind, size); ok {
					x.Detail += ", " + when
					t.Items = append(t.Items, x)
				}
			})
		}
		names, err := subkeys(h)
		if err != nil {
			denied++
		}
		windows.RegCloseKey(h)
		for _, n := range names {
			walk(path+`\`+n, depth+1)
		}
	}
	walk(path, 0)
	if denied > 0 {
		t.note("%d chave(s) do registro nao puderam ser lidas em %s", denied, path)
	}
	if late {
		t.note("leitura do registro interrompida por tempo em %s", path)
	}
}

func eachValue(h windows.Handle, nameLen uint32, f func(name string, kind, size uint32)) {
	b := make([]uint16, nameLen+1)
	for i := uint32(0); ; i++ {
		n := uint32(len(b))
		var kind, size uint32
		r, _, _ := regEnumValue.Call(uintptr(h), uintptr(i), uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)),
			0, uintptr(unsafe.Pointer(&kind)), 0, uintptr(unsafe.Pointer(&size)))
		if r != 0 { // fim da lista, ou valor novo com nome maior que o maior de antes
			return
		}
		f(windows.UTF16ToString(b[:n]), kind, size)
	}
}

func (t *Traces) tasks(root string) {
	bad, read := 0, 0
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root {
				t.note("tarefas agendadas nao conferidas (%s): rode como administrador", errPT(err))
				return filepath.SkipAll
			}
			bad++
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		b, err := readMax(p, 4<<20)
		if err != nil {
			bad++
			return nil
		}
		read++
		if x, ok := taskTrace(strings.TrimPrefix(p, root), b); ok {
			x.Detail += modified(p)
			t.Items = append(t.Items, x)
		}
		return nil
	})
	if bad > 0 {
		t.note("%d tarefa(s) agendada(s) nao puderam ser lidas", bad)
	}
}

func (t *Traces) temp(dir string) {
	list, err := os.ReadDir(dir)
	if err != nil {
		t.note("pasta temporaria nao conferida: %s (%s)", dir, errPT(err))
		return
	}
	bad := 0
	for _, d := range list {
		if !d.Type().IsRegular() {
			continue
		}
		p := filepath.Join(dir, d.Name())
		b, err := readMax(p, 32<<20)
		if err != nil {
			bad++
			if !aoxyTemp[strings.ToLower(d.Name())] { // o nome sozinho ainda vale
				continue
			}
		}
		if x, ok := tempTrace(p, b); ok {
			hash := sha(p)
			if hash == "" {
				hash = "nao foi possivel calcular"
			}
			x.Detail = "sha256 " + hash + modified(p)
			t.Items = append(t.Items, x)
		}
	}
	if bad > 0 {
		t.note("%d arquivo(s) nao puderam ser lidos em %s", bad, dir)
	}
}

func readMax(path string, max int64) ([]byte, error) {
	f, err := openShared(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

func modified(p string) string {
	if i, err := os.Stat(p); err == nil {
		return fmt.Sprintf(", alterado em %s", i.ModTime().Format("2006-01-02 15:04:05"))
	}
	return ""
}
