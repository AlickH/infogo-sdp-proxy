package tsbridge

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// 日志文件：Go 侧的日志在 NE 环境里看不到（stderr 不进扩展的诊断文件），
// 排查代理问题时完全瞎眼。这里开一个文件句柄，供代理相关代码直接写。
var (
	logMu   sync.Mutex
	logFile *os.File
)

// SetLogPath 指定写日志的文件。重复调用会切换文件。
func SetLogPath(path string) {
	logMu.Lock()
	defer logMu.Unlock()
	if logFile != nil {
		_ = logFile.Close()
		logFile = nil
	}
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	logFile = f
}

// plogf 写一行代理日志。没有配置路径时退到标准 log（开发时可见）。
func plogf(format string, args ...any) {
	line := fmt.Sprintf("%s [proxy] %s\n",
		time.Now().UTC().Format("2006-01-02T15:04:05Z"), fmt.Sprintf(format, args...))

	logMu.Lock()
	defer logMu.Unlock()
	if logFile != nil {
		_, _ = logFile.WriteString(line)
		return
	}
	log.Print(line)
}

// isNormalClose 判断错误是否只是「连接正常关闭」。
func isNormalClose(err error) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := err.Error()
	for _, pat := range []string{
		"canceled by local",
		"use of closed network connection",
		"connection reset by peer",
		"broken pipe",
	} {
		if strings.Contains(msg, pat) {
			return true
		}
	}
	return false
}
