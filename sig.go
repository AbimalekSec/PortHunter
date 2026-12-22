package main

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

type SigState uint8

const (
	// Zero de proposito: sem verificacao concluida nunca vira "valida" nem "ausente".
	SigUnknown SigState = iota
	SigMissing
	SigEmbedded
	SigCatalog
)

type Signature struct {
	State  SigState
	Signer string // nome escrito no certificado; so vale como identidade se Valid()
	Detail string // causa, quando nao e valida
}

func (s Signature) Valid() bool { return s.State == SigEmbedded || s.State == SigCatalog }

func (s Signature) String() string {
	r := "nao foi possivel verificar"
	switch s.State {
	case SigEmbedded:
		return "valida (embutida)"
	case SigCatalog:
		return "valida (catalogo)"
	case SigMissing:
		r = "ausente ou invalida"
	}
	if s.Detail != "" {
		r += " (" + s.Detail + ")"
	}
	return r
}

func (s Signature) SignerText() string {
	if s.Signer != "" && !s.Valid() {
		return s.Signer + " (declarado no arquivo, NAO confiavel)"
	}
	return s.Signer
}

// trustResult traduz o retorno (diferente de zero) do WinVerifyTrust. Separa "o Windows
// avaliou e recusou" de "o Windows nao conseguiu avaliar".
func trustResult(code uint32) (SigState, string) {
	switch code {
	case 0x800B0100, 0x800B0003: // TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN
		return SigMissing, "sem assinatura"
	case 0x80096010: // TRUST_E_BAD_DIGEST
		return SigMissing, "arquivo alterado depois de assinado"
	case 0x800B0101: // CERT_E_EXPIRED
		return SigMissing, "certificado vencido"
	case 0x800B0109: // CERT_E_UNTRUSTEDROOT
		return SigMissing, "certificado de raiz nao confiavel"
	case 0x800B010A: // CERT_E_CHAINING
		return SigMissing, "cadeia de certificados incompleta"
	case 0x800B010C, 0x80092010: // CERT_E_REVOKED, CRYPT_E_REVOKED
		return SigMissing, "certificado revogado"
	case 0x800B0004, 0x800B0111: // TRUST_E_SUBJECT_NOT_TRUSTED, TRUST_E_EXPLICIT_DISTRUST
		return SigMissing, "assinatura bloqueada neste Windows"
	case 0x80096001, 0x80092003, 0x800B0001, 0x800B0002: // erro de sistema, de arquivo, de provedor
		return SigUnknown, fmt.Sprintf("erro 0x%08X na verificacao", code)
	}
	if f := code >> 16; f == 0x800B || f == 0x8009 { // demais recusas de certificado/assinatura
		return SigMissing, fmt.Sprintf("recusada pelo Windows, 0x%08X", code)
	}
	return SigUnknown, fmt.Sprintf("erro 0x%08X na verificacao", code)
}

// Module e um modulo (DLL) carregado cuja assinatura nao foi confirmada.
type Module struct {
	Path, SHA string
	Sig       Signature
	InWindows bool
}

type Modules struct {
	Read     bool // a lista foi lida
	Total    int
	Bad      []Module // so os que NAO tem assinatura valida
	NoPath   int      // modulos sem caminho legivel
	Declared int      // caminho veio do proprio processo, o kernel nao confirmou
	Err      string
	Note     string // como o acesso foi obtido, quando nao foi o normal
}

func (m Modules) String() string {
	s := m.summary()
	if m.Note != "" {
		s += " [" + m.Note + "]"
	}
	return s
}

func (m Modules) summary() string {
	if m.Err != "" {
		return m.Err
	}
	if !m.Read {
		return "nao listados"
	}
	missing, unknown := 0, 0
	for _, b := range m.Bad {
		if b.Sig.State == SigMissing {
			missing++
		} else {
			unknown++
		}
	}
	s := fmt.Sprintf("%d lidos, %d sem assinatura valida", m.Total, missing)
	if unknown > 0 {
		s += fmt.Sprintf(", %d nao foi possivel verificar", unknown)
	}
	if m.NoPath > 0 {
		s += fmt.Sprintf(", %d sem caminho legivel", m.NoPath)
	}
	if m.Declared > 0 {
		s += fmt.Sprintf(", %d com caminho apenas declarado pelo processo", m.Declared)
	}
	return s
}

type dllPlace uint8

const (
	placeOther dllPlace = iota
	placeOwn
	placeUser
	placeWindows
	placeNative
)

func (p dllPlace) String() string {
	return [...]string{"outra pasta", "pasta do proprio programa", "pasta do usuario", "dentro de C:\\Windows",
		"imagem nativa .NET, gerada neste PC"}[p]
}

// Com OneDrive em portugues a pasta fisica e "Área de Trabalho"/"Documentos".
var reDLLUser = regexp.MustCompile(`(?i)\\(AppData|Temp|Downloads|Desktop|Documents|Área de Trabalho|Documentos)\\`)
var reNative = regexp.MustCompile(`(?i)\\assembly\\NativeImages_[^\\]+\\.+\.ni\.(dll|exe)$`)
var reInstall = regexp.MustCompile(`(?i)(\\AppData\\(?:Local\\Programs|Local|LocalLow|Roaming)\\|^[a-z]:\\Program Files(?: \(x86\))?\\)([^\\]+)\\`)

// Pastas onde cai qualquer coisa: nao contam como "pasta do proprio programa".
var reGeneric = regexp.MustCompile(`(?i)(^|\\)(AppData|Local|LocalLow|Roaming|Programs|Temp|Tmp|Downloads|Desktop|Documents|Área de Trabalho|Documentos|Public|ProgramData|[a-z]:)$`)
var reShared = regexp.MustCompile(`(?i)^(Temp|Microsoft|Packages|Programs|Common Files|WindowsApps)$`)

// programRoot devolve a pasta de instalacao do executavel, ou "" se ele estiver solto numa
// pasta generica. Usa a raiz e nao a pasta do .exe porque programas legitimos (o FiveM, por
// exemplo) rodam subprocessos de uma subpasta e carregam DLLs de outra.
func programRoot(exe string) string {
	i := strings.LastIndexByte(exe, '\\')
	if i < 0 {
		return ""
	}
	dir := exe[:i]
	if m := reInstall.FindStringSubmatchIndex(exe); m != nil && !reShared.MatchString(exe[m[4]:m[5]]) {
		return exe[:m[5]]
	}
	if reGeneric.MatchString(dir) {
		return ""
	}
	return dir
}

func (m Module) place(exe string) dllPlace {
	if m.InWindows {
		if reNative.MatchString(m.Path) {
			return placeNative
		}
		return placeWindows
	}
	if r := programRoot(exe); r != "" && under(m.Path, r) {
		return placeOwn
	}
	if reDLLUser.MatchString(m.Path) {
		return placeUser
	}
	return placeOther
}

func under(path, dir string) bool {
	return len(path) > len(dir) && strings.EqualFold(path[:len(dir)], dir) && path[len(dir)] == '\\'
}

// inWindows: win e a pasta do Windows, sem barra no fim. A Temp de la e gravavel, nao conta.
func inWindows(path, win string) bool {
	return win != "" && under(path, win) && !under(path, win+`\Temp`)
}

func base(path string) string {
	return filepath.Base(strings.ReplaceAll(path, `\`, "/"))
}
