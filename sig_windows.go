package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wintrust   = windows.NewLazySystemDLL("wintrust.dll")
	catAcquire = wintrust.NewProc("CryptCATAdminAcquireContext2")
	catRelease = wintrust.NewProc("CryptCATAdminReleaseContext")
	catHash    = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	catEnum    = wintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	catFree    = wintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	catInfo    = wintrust.NewProc("CryptCATCatalogInfoFromContext")
	wtProv     = wintrust.NewProc("WTHelperProvDataFromStateData")
	wtSigner   = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	wtCert     = wintrust.NewProc("WTHelperGetProvCertFromChain")
)

// O Windows nao calculou o hash; se o arquivo e legivel, ele nao pode estar em catalogo.
var errNoHash = errors.New("o Windows nao calculou o hash do arquivo")

// DRIVER_ACTION_VERIFY: subsistema onde ficam os catalogos do Windows e de drivers.
var driverActionVerify = windows.GUID{Data1: 0xF750E6C3, Data2: 0x38EE, Data3: 0x11D1,
	Data4: [8]byte{0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}}

// CATALOG_INFO
type catalogFile struct {
	Size uint32
	Path [windows.MAX_PATH]uint16
}

// WINTRUST_CATALOG_INFO
type winTrustCatalog struct {
	Size            uint32
	CatalogVersion  uint32
	CatalogFilePath *uint16
	MemberTag       *uint16
	MemberFilePath  *uint16
	MemberFile      windows.Handle
	Hash            *byte
	HashSize        uint32
	CatalogContext  uintptr
	CatAdmin        windows.Handle
}

// Inicio de CRYPT_PROVIDER_CERT; so o certificado interessa.
type providerCert struct {
	Size uint32
	Cert *windows.CertContext
}

// ptr converte um ponteiro devolvido por DLL (memoria fora do Go, o coletor nao a move).
func ptr(r uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&r)) }

// openShared abre so para leitura e sem impedir que outros usem, renomeiem ou apaguem o arquivo.
func openShared(path string) (*os.File, error) {
	s, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(s, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// verify confere a assinatura embutida e, se ela falhar, a de catalogo. Tudo usa o mesmo
// handle, para o arquivo nao ser trocado entre uma etapa e outra. O SHA256 so vem
// preenchido quando a assinatura nao e valida.
func verify(path string) (Signature, string) {
	f, err := openShared(path)
	if err != nil {
		return Signature{Detail: errPT(err)}, ""
	}
	defer f.Close()
	s, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Signature{Detail: errPT(err)}, ""
	}
	h := windows.Handle(f.Fd())
	emb := embedded(h, s)
	if emb.Valid() {
		return emb, ""
	}
	cat, catErr := catalog(h, s)
	if cat.Valid() {
		return cat, ""
	}
	// "sem assinatura" so e afirmado se o arquivo inteiro pode ser lido
	sum, err := hashFile(f)
	if err != nil {
		return Signature{Detail: "erro de leitura: " + errPT(err)}, ""
	}
	if cat.Detail != "" && emb.Signer == "" {
		cat.Detail = "catalogo: " + cat.Detail
		return cat, sum
	}
	if catErr != nil && !errors.Is(catErr, errNoHash) && emb.State == SigMissing && emb.Signer == "" {
		return Signature{Detail: "catalogo indisponivel: " + errPT(catErr)}, sum
	}
	return emb, sum
}

func embedded(f windows.Handle, path *uint16) Signature {
	fi := &windows.WinTrustFileInfo{FilePath: path, File: f}
	fi.Size = uint32(unsafe.Sizeof(*fi))
	return trust(SigEmbedded, windows.WTD_CHOICE_FILE, unsafe.Pointer(fi))
}

// catalog devolve erro so quando a consulta SHA256 falhou; "nao esta em catalogo" nao e erro.
func catalog(f windows.Handle, path *uint16) (Signature, error) {
	for _, p := range []*windows.LazyProc{catAcquire, catRelease, catHash, catEnum, catFree, catInfo} {
		if err := p.Find(); err != nil {
			return Signature{}, err
		}
	}
	refused, err := catalogAlg(f, path, "SHA256")
	if refused.Valid() {
		return refused, nil
	}
	old, _ := catalogAlg(f, path, "SHA1") // catalogos antigos so tem SHA1
	if old.Valid() || refused.Detail == "" {
		return old, err
	}
	return refused, err
}

func catalogAlg(f windows.Handle, path *uint16, alg string) (sig Signature, err error) {
	name, err := windows.UTF16PtrFromString(alg)
	if err != nil {
		return sig, err
	}
	var admin windows.Handle
	if r, _, e := catAcquire.Call(uintptr(unsafe.Pointer(&admin)), uintptr(unsafe.Pointer(&driverActionVerify)),
		uintptr(unsafe.Pointer(name)), 0, 0); r == 0 {
		return sig, e
	}
	defer catRelease.Call(uintptr(admin), 0)

	if _, err := windows.Seek(f, 0, io.SeekStart); err != nil {
		return sig, err
	}
	hash := make([]byte, 64)
	n := uint32(len(hash))
	if r, _, e := catHash.Call(uintptr(admin), uintptr(f), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&hash[0])), 0); r == 0 {
		return sig, e
	}
	if n == 0 || int(n) > len(hash) {
		return sig, fmt.Errorf("hash de tamanho inesperado: %d", n)
	}
	hash = hash[:n]
	tag, err := windows.UTF16PtrFromString(fmt.Sprintf("%X", hash))
	if err != nil {
		return sig, err
	}

	var cat windows.Handle
	defer func() { // roda antes do catRelease
		if cat != 0 {
			catFree.Call(uintptr(admin), uintptr(cat), 0)
		}
	}()
	for range 16 {
		// a chamada libera e zera o contexto anterior; liberar de novo seria double free
		r, _, e := catEnum.Call(uintptr(admin), uintptr(unsafe.Pointer(&hash[0])), uintptr(n), 0, uintptr(unsafe.Pointer(&cat)))
		cat = windows.Handle(r)
		if cat == 0 {
			if e != nil && !errors.Is(e, windows.ERROR_NOT_FOUND) && !errors.Is(e, syscall.Errno(0)) {
				return sig, e
			}
			return sig, nil
		}
		ci := &catalogFile{}
		ci.Size = uint32(unsafe.Sizeof(*ci))
		if r, _, e := catInfo.Call(uintptr(cat), uintptr(unsafe.Pointer(ci)), 0); r == 0 {
			err = e
			continue
		}
		wc := &winTrustCatalog{CatalogFilePath: &ci.Path[0], MemberTag: tag, MemberFilePath: path,
			MemberFile: f, Hash: &hash[0], HashSize: n, CatAdmin: admin}
		wc.Size = uint32(unsafe.Sizeof(*wc))
		if sig = trust(SigCatalog, windows.WTD_CHOICE_CATALOG, unsafe.Pointer(wc)); sig.Valid() {
			return sig, nil
		}
	}
	return sig, err
}

// trust chama o WinVerifyTrust sem janela e sem rede, e sempre fecha o estado que ele abre.
func trust(ok SigState, choice uint32, info unsafe.Pointer) Signature {
	d := &windows.WinTrustData{
		UIChoice: windows.WTD_UI_NONE, RevocationChecks: windows.WTD_REVOKE_NONE,
		UnionChoice: choice, StateAction: windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: info,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
	}
	d.Size = uint32(unsafe.Sizeof(*d))
	err := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, d)
	defer func() {
		d.StateAction = windows.WTD_STATEACTION_CLOSE
		windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, d)
	}()
	sig := Signature{State: ok, Signer: signerName(d.StateData)}
	if err != nil {
		var code syscall.Errno
		if !errors.As(err, &code) {
			return Signature{Detail: err.Error()}
		}
		sig.State, sig.Detail = trustResult(uint32(code))
	}
	return sig
}

// signerName le o assinante do estado aberto; os ponteiros so valem ate o STATEACTION_CLOSE.
func signerName(state windows.Handle) string {
	if state == 0 || wtProv.Find() != nil || wtSigner.Find() != nil || wtCert.Find() != nil {
		return ""
	}
	prov, _, _ := wtProv.Call(uintptr(state))
	if prov == 0 {
		return ""
	}
	sgnr, _, _ := wtSigner.Call(prov, 0, 0, 0)
	if sgnr == 0 {
		return ""
	}
	cert, _, _ := wtCert.Call(sgnr, 0)
	if cert == 0 {
		return ""
	}
	c := (*providerCert)(ptr(cert)).Cert
	if c == nil {
		return ""
	}
	var b [256]uint16
	windows.CertGetNameString(c, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &b[0], uint32(len(b)))
	return strings.TrimSpace(clean(windows.UTF16ToString(b[:])))
}

func errPT(err error) string {
	switch {
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return "acesso negado"
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return "arquivo nao encontrado"
	case errors.Is(err, windows.ERROR_SHARING_VIOLATION), errors.Is(err, windows.ERROR_LOCK_VIOLATION):
		return "arquivo travado por outro programa"
	}
	var n syscall.Errno
	if errors.As(err, &n) {
		if n > 0xFFFF {
			return fmt.Sprintf("erro 0x%08X do Windows", uint32(n))
		}
		return fmt.Sprintf("erro %d do Windows", uint32(n))
	}
	return err.Error()
}
