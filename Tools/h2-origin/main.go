// h2-origin：MITM 上游 h2 自检用的最小 h2c 源站。
//
// 不跑 TLS/ALPN：自检只验证 HTTP/2 请求/响应/尾部的帧与 HPACK 语义；
// TLS+ALPN 的接线由生产 MITM 路径单独验证。
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func main() {
	port := flag.Int("port", 0, "监听端口（0 表示随机）")
	cert := flag.String("cert", "", "TLS 证书（设置后启用 TLS+ALPN h2）")
	key := flag.String("key", "", "TLS 私钥")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin", "go-h2")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "hello-h2")
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Origin", "go-h2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/trailers", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Trailer")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		_, _ = io.WriteString(w, "with-trailers")
		w.Header().Set("X-Trailer", "yes")
	})
	mux.HandleFunc("/grpc", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		_, _ = io.WriteString(w, "grpc-body")
		w.Header().Set("Grpc-Status", "0")
		w.Header().Set("Grpc-Message", "ok")
	})
	mux.HandleFunc("/head", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin", "go-h2")
		w.Header().Set("Content-Length", "9")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "head-body")
	})
	mux.HandleFunc("/no-content", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/not-modified", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	})
	mux.HandleFunc("/early", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</x>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("X-Final", "yes")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "early-final")
	})
	mux.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	})
	mux.HandleFunc("/short", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "short-body")
	})
	mux.HandleFunc("/mitm-h2", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Origin", "go-h2")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "H2-ORIGIN-OK proto=%s path=%s hdr=%s ua=%s remote=%s",
			r.Proto, r.URL.Path, r.Header.Get("X-Mitm-Test"),
			r.UserAgent(), r.RemoteAddr)
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin", "go-h2")
		w.WriteHeader(http.StatusCreated)
	})

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		fmt.Println("FAIL listen:", err)
		return
	}
	defer ln.Close()
	fmt.Printf("READY %d\n", ln.Addr().(*net.TCPAddr).Port)

	h2s := &http2.Server{}
	if *cert == "" {
		srv := &http.Server{Handler: h2c.NewHandler(mux, h2s)}
		_ = srv.Serve(ln)
		return
	}
	tlsConfig := &tls.Config{NextProtos: []string{"h2"}}
	srv := &http.Server{Handler: mux, TLSConfig: tlsConfig}
	if err := http2.ConfigureServer(srv, h2s); err != nil {
		fmt.Println("FAIL http2 configure:", err)
		return
	}
	if err := srv.ServeTLS(ln, *cert, *key); err != nil {
		fmt.Println("FAIL serve tls:", err)
	}
}
