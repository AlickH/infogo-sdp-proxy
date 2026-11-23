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

## 已接入

- TLS 引擎：ClientHello 的 supported_groups 加 0x11ec、key_share 加
  1216B share；ServerHello 解析 1120B share；key schedule 用 64B 混合
  secret。
- `client-fingerprint: chrome-133` 与 `firefox-148`（Trojan / VLESS /
  AnyTLS 的普通 TLS 链路）；REALITY 不能叠加。
- 与 uTLS `HelloChrome_133` / `HelloFirefox_148` 的 cipher/扩展/
  key_share 及随机字段归一化后逐字节一致（Chrome 扩展顺序随机，对比时
  排序；Firefox 顺序稳定）。
- 真实 mihomo（Go 1.27，支持 X25519MLKEM768）E2E：Trojan/VLESS
  tcp/ws，64/1200/8192/65536B 回显全 PASS。

- Safari 26（PQ）也已实现：`client-fingerprint: safari-26`，
  GREASE + X25519MLKEM768（1216B）+ X25519，与 uTLS
  `HelloSafari_26_3` 归一化逐字节一致，真实 mihomo E2E 全 PASS。

- AnyTLS 的 chrome-133 / firefox-148 / safari-26 也有独立 E2E：
  抓包 vs uTLS + 真实 mihomo anytls TLS 的 TCP 1200B 与 UOT 32B，
  全部 PASS（`scripts/run-anytls-fingerprint-selftest.sh`）。

## 尚未做

- Chrome 133 的扩展顺序固定为一个合法排列；真实 Chrome 会随机打乱，
  如需顺序也随机，需要实现 Chrome 的 shuffle 规则。

## 参考

- BoringSSL `openssl/mlkem.h`（ML-KEM-768）
- TLS 1.3 hybrid group `X25519MLKEM768`（0x11ec）
