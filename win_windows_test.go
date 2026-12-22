package main

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func sys32(f string) string {
	d, _ := windows.GetSystemDirectory()
	return filepath.Join(d, f)
}

func TestTamanhoDasStructs(t *testing.T) {
	if n := unsafe.Sizeof(catalogFile{}); n != 524 {
		t.Error("CATALOG_INFO", n)
	}
	want := uintptr(72)
	if unsafe.Sizeof(uintptr(0)) == 4 {
		want = 40
	}
	if n := unsafe.Sizeof(winTrustCatalog{}); n != want {
		t.Error("WINTRUST_CATALOG_INFO", n)
	}
	if n := unsafe.Offsetof(providerCert{}.Cert); n != unsafe.Sizeof(uintptr(0)) {
		t.Error("CRYPT_PROVIDER_CERT", n)
	}
}

func TestAssinaturasReais(t *testing.T) {
	for _, f := range []string{"notepad.exe", "spoolsv.exe"} {
		s, sum := verify(sys32(f))
		if s.State != SigCatalog || !strings.HasPrefix(s.Signer, "Microsoft") || sum != "" {
			t.Errorf("%s: %s, assinante %q", f, s, s.Signer)
		}
		t.Logf("%s: %s, assinante %q", f, s, s.Signer)
	}
	// servicos que abrem porta em todo Windows: precisam continuar com nota 0
	procs := newProcs()
	for _, f := range []string{"svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "spoolsv.exe"} {
		c := procs.check(sys32(f))
		p := Proc{Name: f, Path: sys32(f), InWindows: inWindows(sys32(f), procs.win), Sig: c.sig, Exists: true}
		if h := score(p, anyIP, nil); h.Score != 0 {
			t.Errorf("%s: nota %d, %s", f, h.Score, c.sig)
		}
		t.Logf("%s: %s, assinante %q", f, c.sig, c.sig.Signer)
	}
	self, _ := os.Executable()
	for _, f := range []string{self, "Simulador.exe"} {
		if _, err := os.Stat(f); err != nil {
			t.Log("pulado, rode o build.bat antes:", f)
			continue
		}
		s, sum := verify(f)
		if s.State != SigMissing || sum == "" || sum != sha(f) {
			t.Errorf("%s: %s, sha %q", f, s, sum)
		}
		t.Logf("%s: %s", filepath.Base(f), s)
	}
}

// altered copia um arquivo do Windows para a pasta temporaria do teste e troca uma letra do
// aviso "This program cannot be run in DOS mode": continua carregavel, mas a assinatura quebra.
func altered(t *testing.T, src, name string) string {
	b, err := os.ReadFile(sys32(src))
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(b, []byte("DOS mode"))
	if i < 0 {
		t.Skip("sem texto DOS em " + src)
	}
	b[i] = 'X'
	dst := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestArquivoAlterado(t *testing.T) {
	s, _ := verify(altered(t, "svchost.exe", "a.exe")) // assinatura embutida que nao confere
	if s.State != SigMissing || s.Signer == "" || !strings.Contains(s.SignerText(), "NAO confiavel") {
		t.Errorf("%s %q", s, s.Signer)
	}
	t.Log(s, "-", s.SignerText())
	if s, _ := verify(altered(t, "notepad.exe", "b.exe")); s.State != SigMissing { // saiu do catalogo
		t.Error(s)
	}
}

func TestErroDeLeituraReal(t *testing.T) {
	dir := t.TempDir()
	if s, _ := verify(filepath.Join(dir, "nao-existe.exe")); s.State != SigUnknown || !strings.Contains(s.Detail, "nao encontrado") {
		t.Error(s)
	}
	if s, _ := verify(dir); s.State != SigUnknown {
		t.Error("pasta:", s)
	}
	f := filepath.Join(dir, "travado.exe")
	os.WriteFile(f, []byte("MZ"), 0o644)
	n, _ := windows.UTF16PtrFromString(f)
	h, err := windows.CreateFile(n, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0) // sem compartilhar
	if err != nil {
		t.Fatal(err)
	}
	s, sum := verify(f)
	windows.CloseHandle(h)
	if s.State != SigUnknown || !strings.Contains(s.Detail, "travado") || sum != "" {
		t.Error(s, sum)
	}
	if s, sum := verify(f); s.State != SigMissing || sum == "" { // destravado: legivel e sem assinatura
		t.Error(s, sum)
	}
}

func TestSemVazamentoDeHandles(t *testing.T) {
	count := func() (n uint32) {
		windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount").Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&n)))
		return
	}
	bad := altered(t, "svchost.exe", "a.exe")
	procs := newProcs() // com cache de assinaturas: aqui interessam os handles de processo
	run := func(n int) {
		for range n {
			verify(sys32("notepad.exe"))
			verify(sys32("svchost.exe"))
			verify(bad)
			verify(bad + ".nao-existe")
			procs.modules(uint32(os.Getpid()), "")
			procs.modules(4, "") // negado
			procs.memory(uint32(os.Getpid()))
		}
	}
	run(5) // aquece os caches do Windows
	const n = 60
	a := count()
	run(n)
	// threads novas do Go abrem alguns handles; vazamento abriria pelo menos 1 por rodada
	if b := count(); b >= a+n {
		t.Errorf("handles: %d -> %d em %d rodadas", a, b, n)
	} else {
		t.Logf("handles: %d -> %d em %d rodadas", a, b, n)
	}
}

func TestDLLRealCarregada(t *testing.T) {
	path := altered(t, "version.dll", "hook_teste.dll")
	h, err := windows.LoadLibraryEx(path, 0, windows.LOAD_WITH_ALTERED_SEARCH_PATH)
	if err != nil {
		t.Fatal(err)
	}
	procs := newProcs()
	m := procs.modules(uint32(os.Getpid()), sys32("notepad.exe"))
	windows.FreeLibrary(h)
	if m.Err != "" || m.Total < 5 {
		t.Fatal(m)
	}
	for _, b := range m.Bad {
		if strings.EqualFold(filepath.Base(b.Path), "hook_teste.dll") {
			t.Logf("%s | %s | %s | %s", b.Path, b.place(`C:\Program Files\App\app.exe`), b.Sig, b.SHA)
			if b.Sig.State != SigMissing || b.SHA == "" || b.place(`C:\Program Files\App\app.exe`) != placeUser {
				t.Error(b)
			}
			return
		}
	}
	t.Fatal("DLL alterada nao foi listada:", m, m.Bad)
}

func TestProcessoProtegido(t *testing.T) {
	procs := newProcs()
	for pid, e := range procs.snap {
		if strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), "services.exe") {
			procs.loadModules(pid)
			if m := procs.get(pid).Mods; !strings.Contains(m.Err, "modulos nao acessiveis") || len(m.Bad) != 0 {
				t.Fatal(m)
			} else {
				t.Log(m)
			}
			return
		}
	}
	t.Skip("services.exe nao encontrado")
}

// Em processo de 32 bits a lista do proprio processo diz System32; o arquivo real e o de SysWOW64.
func TestCaminhoDe32Bits(t *testing.T) {
	w, _ := windows.GetSystemWindowsDirectory()
	c := exec.Command(filepath.Join(w, "SysWOW64", "ping.exe"), "-n", "3", "127.0.0.1")
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	defer c.Wait()
	time.Sleep(500 * time.Millisecond)
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(c.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	list, err := enumModules(h)
	if err != nil {
		t.Fatal(err)
	}
	procs := newProcs()
	for _, x := range list {
		p, declared := procs.modulePath(h, x)
		if strings.EqualFold(filepath.Base(p), "kernelbase.dll") && strings.Contains(strings.ToLower(p), `\syswow64\`) && !declared {
			return
		}
	}
	t.Fatal("kernelbase.dll de SysWOW64 nao apareceu")
}

func TestTabelaUDPReal(t *testing.T) {
	for _, a := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := net.ListenPacket("udp", a)
		if err != nil {
			t.Log("pulado:", a, err)
			continue
		}
		defer l.Close()
		want := l.LocalAddr().(*net.UDPAddr)
		r, err := udpTable()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, c := range r {
			found = found || c.PID == uint32(os.Getpid()) && c.LPort == want.Port && c.LIP.Equal(want.IP)
		}
		if !found {
			t.Error("nao apareceu na tabela:", want)
		}
	}
}

func privilegeOn(t *testing.T, name string) (has, on bool) {
	s, _ := windows.UTF16PtrFromString(name)
	var id windows.LUID
	if err := windows.LookupPrivilegeValue(nil, s, &id); err != nil {
		t.Fatal(err)
	}
	b := make([]uint64, 512)
	var n uint32
	if err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), windows.TokenPrivileges, (*byte)(unsafe.Pointer(&b[0])), uint32(len(b)*8), &n); err != nil {
		t.Fatal(err)
	}
	for _, p := range (*windows.Tokenprivileges)(unsafe.Pointer(&b[0])).AllPrivileges() {
		if p.Luid == id {
			return true, p.Attributes&windows.SE_PRIVILEGE_ENABLED != 0
		}
	}
	return false, false
}

func TestPrivilegioTemporario(t *testing.T) {
	// SeTimeZonePrivilege existe desligado em todo usuario, entao da para testar sem administrador
	for _, name := range []string{"SeTimeZonePrivilege", "SeDebugPrivilege"} {
		has, before := privilegeOn(t, name)
		ran := false
		err := withPrivilege(name, func() {
			ran = true
			if _, on := privilegeOn(t, name); on != has {
				t.Errorf("%s: existe=%v, ligado durante=%v", name, has, on)
			}
		})
		if _, after := privilegeOn(t, name); err != nil || !ran || after != before {
			t.Errorf("%s: err=%v rodou=%v antes=%v depois=%v", name, err, ran, before, after)
		}
		t.Logf("%s: existe no token=%v, ligado antes=%v", name, has, before)
	}
	// o estado tambem volta se a funcao falhar
	func() {
		defer func() { recover() }()
		withPrivilege("SeTimeZonePrivilege", func() { panic("teste") })
	}()
	if _, on := privilegeOn(t, "SeTimeZonePrivilege"); on {
		t.Error("privilegio ficou ligado depois de panic")
	}
	if withPrivilege("SeNaoExiste", func() { t.Error("nao devia rodar") }) == nil {
		t.Error("privilegio inexistente aceito")
	}
}

// Processo fora de C:\Windows que nega acesso nunca pode acionar o privilegio.
func TestPrivilegioSoParaWindows(t *testing.T) {
	procs := newProcs()
	for pid, e := range procs.snap {
		if strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), "services.exe") {
			if m := procs.modules(pid, `C:\Program Files\Jogo\anticheat.exe`); m.Note != "" || m.Err == "" {
				t.Fatal(m)
			}
			m := procs.modules(pid, sys32("services.exe"))
			if elevated := windows.GetCurrentProcessToken().IsElevated(); m.Err == "" || elevated != (m.Note != "") {
				t.Fatal(elevated, m)
			}
			return
		}
	}
	t.Skip("services.exe nao encontrado")
}
