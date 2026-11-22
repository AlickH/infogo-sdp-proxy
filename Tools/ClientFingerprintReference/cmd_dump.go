package main

import (
	"fmt"
	utls "github.com/metacubex/utls"
)

func main() {
	for _, id := range []struct{ name string; id utls.ClientHelloID }{
		{"firefox", utls.HelloFirefox_Auto},
		{"safari", utls.HelloSafari_Auto},
	} {
		spec, err := utls.UTLSIdToSpec(id.id)
		if err != nil { fmt.Println(id.name, "ERR", err); continue }
		fmt.Printf("=== %s ciphers=%d exts=%d\n", id.name, len(spec.CipherSuites), len(spec.Extensions))
		for _, c := range spec.CipherSuites { fmt.Printf("  cipher 0x%04x\n", c) }
		for i, e := range spec.Extensions {
			fmt.Printf("  ext[%d] %T\n", i, e)
		}
	}
}
