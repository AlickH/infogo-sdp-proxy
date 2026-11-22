// h2-origin：MITM 上游 h2 自检用的最小 h2c 源站。
//
// 不跑 TLS/ALPN：自检只验证 HTTP/2 请求/响应/尾部的帧与 HPACK 语义；
// TLS+ALPN 的接线由生产 MITM 路径单独验证。
package main

import (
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
	srv := &http.Server{Handler: h2c.NewHandler(mux, h2s)}
	_ = srv.Serve(ln)
}
