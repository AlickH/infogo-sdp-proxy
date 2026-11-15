#!/usr/bin/env python3
"""mieru low-entropy 载荷编码的独立参考实现（PDEP/PEXT + mask 旋转）。

输出逐字节向量供 `scripts/run-mieru-udp-selftest.sh` 校验 Swift 实现：
    mode halfmask rotation src_hex encoded_hex
"""
import random
def pdep(x, mask):
    r=0; sb=1
    while mask:
        mb=mask & -mask
        if x & sb: r |= mb
        sb <<= 1; mask &= mask-1
    return r
def pext(x, mask):
    r=0; rb=1
    while mask:
        mb=mask & -mask
        if x & mb: r |= rb
        rb <<= 1; mask &= mask-1
    return r
def rotl(x,k):
    k%=64
    return ((x<<k)|(x>>((64-k)%64))) & ((1<<64)-1)
MASK=(1<<64)-1
per={1:4,2:5,3:6,4:7}
ones={1:16,2:20,3:24,4:28}
def rotate_mask(initial, rotation, idx):
    if rotation==0 or idx==0: return initial
    if rotation<=15: return rotl(initial, -(idx%64)*rotation)
    return rotl(initial, (idx%64)*(rotation//16))
def encode(src, mode, halfmask, rotation, paddingBit=0):
    p=per[mode]; n=len(src)
    chunks=(n+p-1)//p
    initial=((halfmask<<32)|halfmask)&MASK
    out=bytearray()
    for ci in range(chunks):
        off=ci*p; sl=min(p,n-off)
        scratch=bytearray(8); scratch[8-sl:]=src[off:off+sl]
        source=int.from_bytes(scratch,'big')
        mask=rotate_mask(initial,rotation,ci)
        dataMask=pdep((1<<(sl*8))-1 if sl<8 else MASK, mask)
        chunk=pdep(source,mask)
        if paddingBit==1: chunk |= (~dataMask)&MASK
        out += chunk.to_bytes(8,'big')
    return bytes(out)
def decode(encoded, extracted, mode, halfmask, rotation):
    p=per[mode]
    initial=((halfmask<<32)|halfmask)&MASK
    out=bytearray(); pb=None
    for ci in range(0,extracted,p):
        sl=min(p,extracted-ci)
        chunk=int.from_bytes(encoded[(ci//p)*8:(ci//p)*8+8],'big')
        mask=rotate_mask(initial,rotation,ci//p)
        dataMask=pdep((1<<(sl*8))-1, mask)
        paddingMask=(~dataMask)&MASK
        padding=chunk & paddingMask
        if pb is None:
            if padding==0: pb=0
            elif padding==paddingMask: pb=1
            else: return None
        elif (pb==0 and padding!=0) or (pb==1 and padding!=paddingMask): return None
        source=pext(chunk,mask)
        scratch=source.to_bytes(8,'big')
        out += scratch[8-sl:]
    return bytes(out)

# emit vectors: mode halfmask rotation src
random.seed(7)
for mode in [1,2,3,4]:
    for rotation in [0,1,3,15,16,80,240]:
        n=random.randint(1,200)
        src=bytes(random.randrange(256) for _ in range(n))
        # mask with correct popcount
        bits=random.sample(range(32), ones[mode])
        hm=0
        for b in bits: hm|=1<<b
        enc=encode(src,mode,hm,rotation)
        assert decode(enc,n,mode,hm,rotation)==src
        print(f"{mode} {hm} {rotation} {src.hex()} {enc.hex()}")
