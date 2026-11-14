package tsbridge

// Snell v4 客户端（自写，兼容 mihomo 的 Snell 服务端）。
//
// 线上格式（v4）：
//   [salt 16][AEAD(header 7B)][padding + AEAD(payload)]...
//   header = [4][0][0][paddingLen u16be][payloadLen u16be]
//   AEAD key = Argon2id(PSK, salt, 3, 8, 1, 32)[:16]，AES-128-GCM
//   nonce 是 12 字节小端计数器（每次 AEAD 自增）
//   第一帧的 payload 是请求头；之后是数据；服务端回自己的 salt/帧。
//
// 只支持 v4 的 plain（不接 v1-v3 的 obfs / v6 的流量整形）。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

type snellConfig struct {
	Server  string
	Port    int
	PSK     string
	Version int
	Mode    string
}

type snellProxy struct {
	cfg snellConfig
}

var (
	snellMu      sync.Mutex
	snellProxies = map[int32]*snellProxy{}
	snellNext    int32 = 1
)

// SnellNew 解析配置并返回句柄。
func SnellNew(configJSON string) (int32, error) {
	var mapping map[string]any
	if err := json.Unmarshal([]byte(configJSON), &mapping); err != nil {
		return -1, fmt.Errorf("配置解析失败: %w", err)
	}
	cfg := snellConfig{
		Server:  stringField(mapping, "server"),
		Port:    intField(mapping, "port"),
		PSK:     firstString(mapping, "psk", "password"),
		Version: intField(mapping, "version"),
		Mode:    strings.ToLower(stringField(mapping, "mode")),
	}
	if cfg.Server == "" || cfg.Port <= 0 || cfg.Port > 65535 {
		return -1, fmt.Errorf("snell 服务器地址无效")
	}
	if cfg.PSK == "" {
		return -1, fmt.Errorf("snell 缺少 psk")
	}
	if obfs := strings.ToLower(stringField(mapping, "obfs")); obfs != "" {
		return -1, fmt.Errorf("snell 原生不支持 obfs=%s，回退 Go", obfs)
	}
	if cfg.Version == 0 {
		cfg.Version = 4
	}
	if cfg.Version < 1 || cfg.Version > 6 {
		return -1, fmt.Errorf("snell 只支持 version=1..6，收到 %d", cfg.Version)
	}
	if cfg.Version == 6 && cfg.Mode != "unshaped" {
		return -1, fmt.Errorf("snell v6 原生只支持 mode=unshaped，收到 %q", cfg.Mode)
	}
	snellMu.Lock()
	id := snellNext
	snellNext++
	snellProxies[id] = &snellProxy{cfg: cfg}
	snellMu.Unlock()
	wgLogf("[snell] 创建 handle=%d %s:%d", id, cfg.Server, cfg.Port)
	return id, nil
}

func SnellClose(handle int32) {
	snellMu.Lock()
	delete(snellProxies, handle)
	snellMu.Unlock()
}

// SnellDial 建立 Snell v4 连接并发送请求头，返回 conn 句柄。
func SnellDial(handle int32, host string, port int32, timeoutMS int32) int32 {
	snellMu.Lock()
	p := snellProxies[handle]
	snellMu.Unlock()
	if p == nil {
		wgLogf("[snell] 句柄 %d 不存在", handle)
		return -1
	}
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	var conn net.Conn
	var err error
	if p.cfg.Version == 6 {
		conn, err = dialSnellV4(p.cfg.Server, strconv.Itoa(p.cfg.Port),
			[]byte(p.cfg.PSK), host, uint16(port), timeout, 0)
	} else if p.cfg.Version >= 4 {
		conn, err = dialSnellV4(p.cfg.Server, strconv.Itoa(p.cfg.Port),
			[]byte(p.cfg.PSK), host, uint16(port), timeout, 0x100)
	} else {
		conn, err = dialSnellLegacy(p.cfg.Server, strconv.Itoa(p.cfg.Port),
			[]byte(p.cfg.PSK), p.cfg.Version, host, uint16(port), timeout)
	}
	if err != nil {
		wgLogf("[snell] 连接 %s:%d 失败: %v", host, port, err)
		return -1
	}
	connMu.Lock()
	id := connNext
	connNext++
	conns[id] = conn
	connClosed[id] = false
	connMu.Unlock()
	wgLogf("[snell] 连接 %s:%d handle=%d conn=%d", host, port, handle, id)
	return id
}

func SnellTest(handle int32, host string, port int32, timeoutMS int32) int64 {
	start := time.Now()
	id := SnellDial(handle, host, port, timeoutMS)
	if id < 0 {
		return -1
	}
	ConnClose(id)
	return time.Since(start).Milliseconds()
}

// MARK: - v4 连接

type snellV4Conn struct {
	net.Conn
	psk       []byte
	sendAEAD  cipher.AEAD
	sendNonce []byte
	recvAEAD  cipher.AEAD
	recvNonce []byte
	readBuf   []byte
	closed    bool
	closeMu   sync.Mutex
}

func dialSnellV4(server, serverPort string, psk []byte,
	host string, port uint16, timeout time.Duration,
	initialPadding int) (*snellV4Conn, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(server, serverPort), timeout)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		conn.Close()
		return nil, err
	}
	aead, err := newSnellAEAD(psk, salt)
	if err != nil {
		conn.Close()
		return nil, err
	}
	nonce := make([]byte, 12)
	request := []byte{1, 1, 0, byte(len(host))} // version, connect, clientID len=0, host len
	request = append(request, host...)
	request = append(request, byte(port>>8), byte(port))
	padding := initialPadding
	if padding == 0x100 {
		padding += int(salt[0])
	}
	if err := snellWriteFrame(conn, aead, nonce, salt, request, padding); err != nil {
		conn.Close()
		return nil, err
	}
	return &snellV4Conn{Conn: conn, psk: psk, sendAEAD: aead, sendNonce: nonce}, nil
}

func newSnellAEAD(psk, salt []byte) (cipher.AEAD, error) {
	key := argon2.IDKey(psk, salt, 3, 8, 1, 32)[:16]
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func snellIncr(n []byte) {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			return
		}
	}
}

func snellSwap(a, b []byte) {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i += 2 {
		a[i], b[i] = b[i], a[i]
	}
}

func snellWriteFrame(w io.Writer, aead cipher.AEAD, nonce, salt, payload []byte, padding int) error {
	header := make([]byte, 7)
	header[0] = 4
	binary.BigEndian.PutUint16(header[3:5], uint16(padding))
	binary.BigEndian.PutUint16(header[5:7], uint16(len(payload)))
	headerCipher := aead.Seal(nil, nonce, header, nil)
	snellIncr(nonce)
	var payloadCipher []byte
	if len(payload) > 0 {
		payloadCipher = aead.Seal(nil, nonce, payload, nil)
		snellIncr(nonce)
	}
	var frame []byte
	if salt != nil {
		frame = append(frame, salt...)
	}
	frame = append(frame, headerCipher...)
	if padding > 0 {
		pad := make([]byte, padding)
		if _, err := rand.Read(pad); err != nil {
			return err
		}
		snellSwap(pad, payloadCipher)
		frame = append(frame, pad...)
	}
	frame = append(frame, payloadCipher...)
	_, err := w.Write(frame)
	return err
}

func snellReadFrame(r io.Reader, aead cipher.AEAD, nonce []byte) ([]byte, error) {
	headerCipher := make([]byte, 7+16)
	if _, err := io.ReadFull(r, headerCipher); err != nil {
		return nil, err
	}
	header, err := aead.Open(nil, nonce, headerCipher, nil)
	snellIncr(nonce)
	if err != nil {
		return nil, err
	}
	if len(header) != 7 || header[0] != 4 {
		return nil, errors.New("snell v4 帧头无效")
	}
	padding := int(binary.BigEndian.Uint16(header[3:5]))
	payloadLength := int(binary.BigEndian.Uint16(header[5:7]))
	if payloadLength == 0 {
		return nil, io.EOF
	}
	frame := make([]byte, padding+payloadLength+16)
	if _, err := io.ReadFull(r, frame); err != nil {
		return nil, err
	}
	if padding > 0 {
		snellSwap(frame[:padding], frame[padding:])
	}
	payload, err := aead.Open(nil, nonce, frame[padding:], nil)
	snellIncr(nonce)
	return payload, err
}

func (c *snellV4Conn) Read(b []byte) (int, error) {
	if c.recvAEAD == nil {
		salt := make([]byte, 16)
		if _, err := io.ReadFull(c.Conn, salt); err != nil {
			return 0, err
		}
		aead, err := newSnellAEAD(c.psk, salt)
		if err != nil {
			return 0, err
		}
		c.recvAEAD = aead
		c.recvNonce = make([]byte, 12)
		payload, err := snellReadFrame(c.Conn, c.recvAEAD, c.recvNonce)
		if err != nil {
			return 0, err
		}
		if len(payload) == 0 || payload[0] != 0 {
			return 0, errors.New("snell 服务端返回错误")
		}
		c.readBuf = payload[1:]
	}
	if len(c.readBuf) == 0 {
		payload, err := snellReadFrame(c.Conn, c.recvAEAD, c.recvNonce)
		if err != nil {
			return 0, err
		}
		c.readBuf = payload
	}
	n := copy(b, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *snellV4Conn) Write(b []byte) (int, error) {
	written := 0
	for written < len(b) {
		n := len(b) - written
		if n > 1200 {
			n = 1200
		}
		if err := snellWriteFrame(c.Conn, c.sendAEAD, c.sendNonce, nil,
			b[written:written+n], 0); err != nil {
			return written, err
		}
		written += n
	}
	return written, nil
}

func (c *snellV4Conn) CloseWrite() error {
	if c.sendAEAD == nil {
		return nil
	}
	return snellWriteFrame(c.Conn, c.sendAEAD, c.sendNonce, nil, nil, 0)
}

// MARK: - v1-v3（shadowaead 流）

type snellLegacyConn struct {
	net.Conn
	psk        []byte
	version    int
	keyLen     int
	sendAEAD   cipher.AEAD
	sendNonce  []byte
	recvAEAD   cipher.AEAD
	recvNonce  []byte
	recvReady  bool
	readBuf    []byte
}

func snellLegacyKey(psk, salt []byte, keyLen int) []byte {
	return argon2.IDKey(psk, salt, 3, 8, 1, 32)[:keyLen]
}

func snellLegacyAEAD(key []byte, version int) (cipher.AEAD, error) {
	if version == 1 {
		return chacha20poly1305.New(key)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func dialSnellLegacy(server, serverPort string, psk []byte, version int,
	host string, port uint16, timeout time.Duration) (*snellLegacyConn, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(server, serverPort), timeout)
	if err != nil {
		return nil, err
	}
	keyLen := 16
	if version == 1 {
		keyLen = 32
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		conn.Close()
		return nil, err
	}
	key := snellLegacyKey(psk, salt, keyLen)
	aead, err := snellLegacyAEAD(key, version)
	if err != nil {
		conn.Close()
		return nil, err
	}
	nonce := make([]byte, 12)
	header := []byte{1, 1, 0, byte(len(host))}
	header = append(header, host...)
	header = append(header, byte(port>>8), byte(port))
	if _, err := conn.Write(salt); err != nil {
		conn.Close()
		return nil, err
	}
	if err := snellLegacyWrite(conn, aead, nonce, header); err != nil {
		conn.Close()
		return nil, err
	}
	return &snellLegacyConn{Conn: conn, psk: psk, version: version, keyLen: keyLen,
		sendAEAD: aead, sendNonce: nonce}, nil
}

func snellLegacyWrite(w io.Writer, aead cipher.AEAD, nonce []byte, payload []byte) error {
	written := 0
	for written < len(payload) || (len(payload) == 0 && written == 0) {
		n := len(payload) - written
		if n > 0x3fff {
			n = 0x3fff
		}
		length := []byte{byte(n >> 8), byte(n)}
		sealedLength := aead.Seal(nil, nonce, length, nil)
		snellIncr(nonce)
		var sealedPayload []byte
		if n > 0 {
			sealedPayload = aead.Seal(nil, nonce, payload[written:written+n], nil)
			snellIncr(nonce)
		}
		if _, err := w.Write(append(sealedLength, sealedPayload...)); err != nil {
			return err
		}
		written += n
		if len(payload) == 0 {
			break
		}
	}
	return nil
}

func snellLegacyReadChunk(r io.Reader, aead cipher.AEAD, nonce []byte) ([]byte, error) {
	lengthCipher := make([]byte, 2+aead.Overhead())
	if _, err := io.ReadFull(r, lengthCipher); err != nil {
		return nil, err
	}
	lengthPlain, err := aead.Open(nil, nonce, lengthCipher, nil)
	snellIncr(nonce)
	if err != nil {
		return nil, err
	}
	if len(lengthPlain) != 2 {
		return nil, errors.New("snell 长度块无效")
	}
	length := int(lengthPlain[0])<<8 | int(lengthPlain[1])
	if length == 0 {
		return nil, io.EOF
	}
	if length > 0x3fff {
		return nil, errors.New("snell 帧过大")
	}
	payloadCipher := make([]byte, length+aead.Overhead())
	if _, err := io.ReadFull(r, payloadCipher); err != nil {
		return nil, err
	}
	payload, err := aead.Open(nil, nonce, payloadCipher, nil)
	snellIncr(nonce)
	return payload, err
}

func (c *snellLegacyConn) Read(b []byte) (int, error) {
	if !c.recvReady {
		salt := make([]byte, 16)
		if _, err := io.ReadFull(c.Conn, salt); err != nil {
			return 0, err
		}
		key := argon2.IDKey(c.psk, salt, 3, 8, 1, 32)[:c.keyLen]
		aead, err := snellLegacyAEAD(key, c.version)
		if err != nil {
			return 0, err
		}
		c.recvAEAD = aead
		c.recvNonce = make([]byte, 12)
		payload, err := snellLegacyReadChunk(c.Conn, c.recvAEAD, c.recvNonce)
		if err != nil {
			return 0, err
		}
		if len(payload) == 0 || payload[0] != 0 {
			return 0, errors.New("snell 服务端返回错误")
		}
		c.readBuf = payload[1:]
		c.recvReady = true
	}
	if len(c.readBuf) == 0 {
		payload, err := snellLegacyReadChunk(c.Conn, c.recvAEAD, c.recvNonce)
		if err != nil {
			return 0, err
		}
		c.readBuf = payload
	}
	n := copy(b, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *snellLegacyConn) Write(b []byte) (int, error) {
	if err := snellLegacyWrite(c.Conn, c.sendAEAD, c.sendNonce, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *snellLegacyConn) CloseWrite() error {
	return snellLegacyWrite(c.Conn, c.sendAEAD, c.sendNonce, nil)
}

var _ = strings.TrimSpace
