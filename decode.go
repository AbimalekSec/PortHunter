package main

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode/utf8"
)

var reBlob = regexp.MustCompile("[\"'`]([A-Za-z0-9+/_-]{200,}={0,2})[\"'`]")
var reKey = regexp.MustCompile("[\"'`]([^\"'`\\s]{1,128})[\"'`]")

// unscramble recupera o texto de pagina que se esconde em base64, com ou sem XOR de chave
// repetida (atob + charCodeAt). So trata texto: nenhum JavaScript da pagina e executado.
// xored diz se foi preciso uma chave, o que pagina comum nao faz.
func unscramble(page string) (text string, xored bool) {
	var keys []string
	seen := map[string]bool{}
	blobs := reBlob.FindAllStringSubmatch(page, 8)
	if blobs == nil {
		return "", false
	}
	for _, m := range reKey.FindAllStringSubmatch(reBlob.ReplaceAllString(page, " "), 200) {
		if !seen[m[1]] {
			seen[m[1]] = true
			keys = append(keys, m[1])
		}
	}
	var out []string
	for _, m := range blobs {
		s := strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(m[1], "="))
		b, err := base64.RawStdEncoding.DecodeString(s)
		if err != nil {
			continue
		}
		if readable(b) {
			out = append(out, string(b))
			continue
		}
		for _, k := range keys {
			// a amostra evita decifrar o bloco inteiro com cada chave errada
			if readable(xor(b[:min(len(b), 512)], k)) {
				if d := xor(b, k); readable(d) {
					out, xored = append(out, string(d)), true
					break
				}
			}
		}
	}
	return strings.Join(out, "\n"), xored
}

func xor(b []byte, key string) []byte {
	r := make([]byte, len(b))
	for i := range b {
		r[i] = b[i] ^ key[i%len(key)]
	}
	return r
}

// readable aceita texto e recusa imagem, fonte e bloco decifrado com a chave errada.
func readable(b []byte) bool {
	good, total := 0, 0
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		if r == utf8.RuneError && n <= 1 && len(b) >= utf8.UTFMax {
			total++
		} else if r >= 32 && r != 127 || r == '\n' || r == '\r' || r == '\t' {
			good++
			total++
		} else {
			total++
		}
		b = b[n:]
	}
	return total > 0 && good*100 >= total*98
}
