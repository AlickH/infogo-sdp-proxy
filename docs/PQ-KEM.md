# 后量子密钥交换（X25519MLKEM768）状态

> 2026-11-23。**只完成了密码学原语与自检，尚未接入 TLS 引擎**。

## 已实现

- `ne/Proxy/Reality/HybridKEM.cc`：
  - 客户端生成 ML-KEM-768 密钥对 + X25519 密钥对，产出 1216 字节
    ClientHello key_share（ML-KEM 公钥 1184 || X25519 公钥 32）。
  - 客户端用服务端 1120 字节 key_share（ML-KEM 密文 1088 || X25519
    公钥 32）解封，得到 64 字节 shared secret（ML-KEM ss 32 ||
    X25519 ss 32）。
  - 服务端封装函数只用于自检/测试。
- 自检 `scripts/run-hybrid-kem-selftest.sh`：两侧 shared secret 逐字节
  一致，长度 64B。

## 尚未做

- TLS 引擎集成：ClientHello 增加 group 0x11ec + 1216 字节 key_share；
  ServerHello 解析 1120 字节 share；key schedule 使用 64 字节 secret。
- 浏览器指纹：现代 Firefox/Safari/Chrome 的完整 ClientHello 形态
  （cipher/扩展/顺序）需要各自的 profile builder；仅加一个 key_share
  不会变成“现代浏览器”。
- 真实服务端 E2E（mihomo/Go 1.24+ 支持 X25519MLKEM768）。

## 参考

- BoringSSL `openssl/mlkem.h`（ML-KEM-768）
- TLS 1.3 hybrid group `X25519MLKEM768`（0x11ec）
