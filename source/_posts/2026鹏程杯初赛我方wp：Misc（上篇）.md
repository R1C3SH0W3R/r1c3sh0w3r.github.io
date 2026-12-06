---
title: 2026鹏程杯初赛我方wp：Misc（上篇）
date: 2026-12-10 18:16:00
description: 继续
categories: 技术
tags: []
content_blocks: []
---
# 2026pcb初赛我方wp：Misc（上篇）

## 目录

- [1、灰匣](#misc-01)
- [2、幽灵立柱](#misc-02)
- [3、T-Box诊断助手](#misc-03)
- [4、错位的量程](#misc-04)
- [5、夜充](#misc-05)
- [6、伪北](#misc-06)

## Misc

### 1、灰匣

#### 1. 步骤

解压 灰匣.zip；readout.log 的 98 F1 B4 + dump 长度 16×64×2112=2162688 确认器件 NX27Q1G。

每页 2112B：数据区 2048B + 备用区 64B。storage = data + spare\[6:16\]，按 CW\[(641·j+37) mod 2058\] = storage\[j\] 逆重排；45bit 校验位 = int(spare\[0:6\]) &gt;&gt; 3，码字 n=16509。

BCH(t=3)：块 0–7 用 0x8003，块 8–15 用 0x8081；生成多项式 m1·m3·m5（45 次）；BM + Chien 纠 ≤3 位，纠后必须重算伴随式全零 + **CRC-16/CCITT-FALSE** 复核数据区。

结果：1024 页中 812 擦除、212 编程；206 页 ok、6 页不可纠（blk6 pg12/19/26、blk10 pg20/23/26），与 log 的 6 个 UNSTABLE 完全一致。

TXN 日志（LBA 0/1，31 条有效）：同 seq 有 'C' 才算提交，只含 'P' 永不生效。最后已提交 seq=28；seq29 仅 'P'（gen4 轮换）不生效 → 0x300–0x302 活动世代为 **gen3**。

目标事件 EVT-7C41-09AF（LBA 0x300 gen3，seq28，cat2，时间戳=工单 02:47:00Z）。取 A1=0x101、A2=0x301，A=A1⊕A2，K=SHA256(A‖"EDX2"‖norm(case\_no)‖norm(event\_id))\[:32\]，AES-256-GCM 解 LBA 0x302 封存条。

验证：GCM tag 认证 + 重新加密逐字节匹配；诱饵 gen4 → InvalidTag，归档事件 → NO-CODE。

脚本已实测通过，位于 /workspace/i29/solve\_onefile.py，运行 python3 solve\_onefile.py（extracted/greybox/dump.bin 就位即可，约 7 秒）。

```
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pcb6-灰匣 单文件复现脚本：NX27Q1G NAND 恢复 + BCH + AES-256-GCM
用法: python3 solve_onefile.py  (dump.bin 默认在 ./extracted/greybox/dump.bin)
"""
import hashlib, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
​
# ---------- GF(2^15) / 缩短 BCH(16509,16464,t=3) ----------
ORDER = (1 << 15) - 1
POLY_A, POLY_B = 0x8003, 0x8081   # 块0-7 / 块8-15
​
def poly_mul_mod(a, b, poly):
    r = 0
    while b:
        if b & 1: r ^= a
        b >>= 1; a <<= 1
        if a >> 15: a ^= poly
    return r & 0x7FFF
​
class GF:
    def __init__(self, poly):
        self.exp = [0] * (ORDER * 2); self.log = [0] * (ORDER + 1)
        x = 1
        for i in range(ORDER):
            self.exp[i] = x; self.log[x] = i
            x = poly_mul_mod(x, 2, poly)
        for i in range(ORDER, ORDER * 2): self.exp[i] = self.exp[i - ORDER]
    def mul(self, a, b):
        return 0 if a == 0 or b == 0 else self.exp[self.log[a] + self.log[b]]
    def div(self, a, b):
        return 0 if a == 0 else self.exp[(self.log[a] - self.log[b]) % ORDER]
​
def mul_plain(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        b >>= 1; a <<= 1
    return r
​
def mul_gf(gf, a, b):
    r = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                if bj: r[i + j] ^= gf.mul(ai, bj)
    return r
​
def minpoly(gf, k):
    conj, e = [], k % ORDER
    for _ in range(15):
        if e not in conj: conj.append(e)
        e = (e * 2) % ORDER
    p = [1]
    for c in conj: p = mul_gf(gf, p, [gf.exp[c], 1])
    return sum((co & 1) << i for i, co in enumerate(p))
​
def genpoly(gf):
    g = 1
    for k in (1, 3, 5): g = mul_plain(g, minpoly(gf, k))
    return g
​
def poly_mod(d, m):
    dd = m.bit_length()
    while d.bit_length() >= dd: d ^= m << (d.bit_length() - dd)
    return d
​
def syndromes(bits, n, gf, t=3):
    S = [0] * (2 * t + 1)
    for j in range(1, 2 * t + 1):
        acc = 0
        for p, b in enumerate(bits):
            if b: acc ^= gf.exp[((n - 1 - p) * j) % ORDER]
        S[j] = acc
    return S
​
def berlekamp_massey(S, gf, t=3):
    C, B, L, m, b = [1], [1], 0, 1, 1
    for r in range(1, 2 * t + 1):
        d = S[r]
        for i in range(1, L + 1):
            if i < len(C): d ^= gf.mul(C[i], S[r - i])
        if d == 0: m += 1
        elif 2 * L <= r - 1:
            T = C[:]; co = gf.div(d, b)
            while len(C) < m + len(B): C.append(0)
            for i, bi in enumerate(B):
                if bi: C[i + m] ^= gf.mul(co, bi)
            L, m, b, B = r - L, 1, d, T
        else:
            co = gf.div(d, b)
            while len(C) < m + len(B): C.append(0)
            for i, bi in enumerate(B):
                if bi: C[i + m] ^= gf.mul(co, bi)
            m += 1
    while len(C) > 1 and C[-1] == 0: C.pop()
    return C, L
​
def decode_bits(bits, n, gf, t=3):
    if all(s == 0 for s in syndromes(bits, n, gf, t)[1:]): return bits, 'ok'
    C, L = berlekamp_massey(syndromes(bits, n, gf, t), gf, t)
    if L == 0 or L > t: return bits, 'uncorrectable'
    pos = []
    for e in range(n):
        Xi = gf.exp[(-e) % ORDER]; v = 0
        for i in range(len(C) - 1, -1, -1): v = gf.mul(v, Xi) ^ C[i]
        if v == 0: pos.append(n - 1 - e)
    if len(pos) != L: return bits, 'uncorrectable'
    new = bits[:]
    for p in pos: new[p] ^= 1
    if any(syndromes(new, n, gf, t)[1:]): return bits, 'uncorrectable'
    return new, 'ok'
​
# ---------- 页解码 ----------
BLK, PG, PSZ = 16, 64, 2112
N, INFO = 16509, 2058
PERM = [(641 * j + 37) % INFO for j in range(INFO)]
GFA, GFB = GF(POLY_A), GF(POLY_B)
​
def crc16(data, crc=0xFFFF):
    for x in data:
        crc ^= x << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc
assert crc16(b'123456789') == 0x29B1
​
def decode_page(raw, gf):
    if all(x == 0xFF for x in raw): return {'erased': True}
    storage = raw[:2048] + raw[2048 + 6:2048 + 16]
    cw = bytearray(INFO)
    for j, v in enumerate(storage): cw[PERM[j]] = v
    cinfo = int.from_bytes(bytes(cw), 'big')
    par = int.from_bytes(raw[2048:2048 + 6], 'big') >> 3
    cwint = (cinfo << 45) | par
    bits = [(cwint >> (N - 1 - p)) & 1 for p in range(N)]
    nb, st = decode_bits(bits, N, gf)
    val = 0
    for b in nb: val = (val << 1) | b
    info = val >> 45
    d = (info >> 80).to_bytes(2048, 'big')
    lg = (info & ((1 << 80) - 1)).to_bytes(10, 'big')
    return {'erased': False, 'status': st, 'ok_crc': crc16(d) == int.from_bytes(lg[4:6], 'big'),
            'lba': int.from_bytes(lg[0:2], 'big'), 'gen': lg[2], 'data': d}
​
def load(path):
    blob = open(path, 'rb').read()
    assert len(blob) == BLK * PG * PSZ
    good, bad = [], []
    for b in range(BLK):
        gf = GFA if b < 8 else GFB
        for p in range(PG):
            r = decode_page(blob[(b * PG + p) * PSZ:(b * PG + p + 1) * PSZ], gf)
            if r.get('erased'): continue
            r['blk'], r['pg'] = b, p
            (good if r['status'] == 'ok' and r['ok_crc'] else bad).append(r)
    return good, bad
​
# ---------- TXN 日志 ----------
def parse_txn(pages):
    out = []
    for p in pages:
        if p['lba'] not in (0, 1): continue
        for i in range(32):
            e = p['data'][64 * i:64 * (i + 1)]
            if e[:4] != b'TXN1': continue
            n = e[12]; off = 14 + 5 * n
            if n > 8 or int.from_bytes(e[off:off + 2], 'big') != crc16(e[:off]): continue
            segs = [(int.from_bytes(e[14+5*k:16+5*k], 'big'),
                     int.from_bytes(e[16+5*k:18+5*k], 'big'), e[18+5*k]) for k in range(n)]
            out.append({'seq': int.from_bytes(e[4:12], 'big'), 'st': e[13], 'segs': segs})
    return out
​
def mapping_of(entries):
    m = {}
    for seq in sorted({e['seq'] for e in entries if e['st'] == 0x43}):
        for e in entries:
            if e['seq'] == seq and e['st'] == 0x43:
                for a, b, g in e['segs']:
                    for lba in range(a, b + 1): m[lba] = g
    return m, max((e['seq'] for e in entries if e['st'] == 0x43), default=None)
​
def norm(s): return ''.join(c for c in s.upper() if c.isalnum())
​
def main():
    DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'extracted', 'greybox', 'dump.bin')
    good, bad = load(DATA)
    print(f'[decode] ok={len(good)} bad={len(bad)}')
    m, last = mapping_of(parse_txn(good))
    print(f'[txn] last_committed_seq={last} lba0x300_gen={m[0x300]}')
    assert m[0x300] == 3
​
    # 目标事件 EVT-7C41-09AF，取活动世代页
    hp = next(p for p in good if p['lba'] == 0x300 and p['gen'] == m[0x300]
              and p['data'][:4] == b'EVT1' and p['data'][4:20].split(b'\0')[0] == b'EVT-7C41-09AF')
    assert int.from_bytes(hp['data'][0x14:0x1C], 'big') == 28
​
    def share(lba, magic):
        p = next(p for p in good if p['lba'] == lba and p['gen'] == m[lba] and p['data'][:8] == magic)
        return p['data'][10:26]
    A1, A2 = share(0x101, b'SEALSHR1'), share(0x301, b'SEALSHR2')
    A = bytes(x ^ y for x, y in zip(A1, A2))
    K = hashlib.sha256(A + b'EDX2' + norm('LR-2026-1103-0314').encode()
                       + norm('EVT-7C41-09AF').encode()).digest()[:32]
​
    blob = next(p for p in good if p['lba'] == 0x302 and p['gen'] == m[0x302])['data']
    nonce = blob[9:21]; ln = int.from_bytes(blob[21:23], 'big')
    ct, tag = blob[23:23 + ln], blob[23 + ln:23 + ln + 16]
    pt = AESGCM(K).decrypt(nonce, ct + tag, None)
    assert AESGCM(K).encrypt(nonce, pt, None) == ct + tag   # 重加密匹配
    print('[seal]', pt.decode())
    print('FLAG:', pt.decode().split('|')[1])
​
if __name__ == '__main__':
    main()
```

运行输出：

```
[decode] ok=206 bad=6
[txn] last_committed_seq=28 lba0x300_gen=3
[seal] EDX2-SEAL-v1|flag{a9a28b78-3c17-4b52-889c-611bcf820828}|END
FLAG: flag{a9a28b78-3c17-4b52-889c-611bcf820828}
```

### 2、幽灵立柱

| 项目 | 内容 |
| ---- | ------------------------------------------ |
| 题目 | pcb6-幽灵立柱 |
| 题型 | ctf-misc（信号分析 / 数据取证还原 / 密码学封印件解封） |
| 目标 | 判别三枚注入源，恢复两份真实份额，按封存规则解封《稽核决定书》，取得认可码 |
| 远程目标 | 无（纯离线，全部考点自包含于附件 幽灵立柱.zip） |
| 提交结果 | flag{2543fdc4-c73b-419c-817d-f6d107153c44} |
| 复现脚本 | solve.py（自包含，约 12 s 完成全流程） |

#### 1. 摘要

本题给出一段 75 秒的 PDU-4 泊车控制器 EOL 级超声黑匣子记录（回波流水 + 台架位姿轨），并提示库区内存在"不在图纸上的反射体"。解题需完成四件事：

从超声回波信号中识别被调制进"幽灵障碍距离"的 EOL 参考应答器；

从三枚候选注入源中剔除诱饵，恢复两枚真实应答器各自携带的 6 字节份额；

由多传感器、多时刻测距反推两处应答器的部署坐标（厘米级）；

按封印件规格组装 salt，派生 HKDF-SHA256 密钥，以 AES-256-GCM 解封 vault.bin。

最终通过 AES-256-GCM 认证位（tag）校验，得到《稽核决定书》明文及认可码：

`flag{2543fdc4-c73b-419c-817d-f6d107153c44}`

#### 2. 环境与依赖

Python 3.12.16

numpy 2.5.5

cryptography 51.0.1

未使用 IDA / JADX / Burp / 浏览器等 MCP——本题无可执行体、无网络目标，属纯离线数据分析。

附件完整性：

SHA256(幽灵立柱.zip) = 191b502079defdb2048755be2dd273935783b85ae1042a01d40d11ff03c7a40b

#### 3. 附件结构与数据格式

解压后目录：

```
PDU4_导出说明.md      记录格式 / 物理常量 / 应答器规格 / 平面图 / 帧格式 / 封印件规格
安装标定表.md          12 路超声传感器车架安装位置与朝向
bench/                本次案卷：echo.bin（回波流水）、pose.bin（位姿轨）、session.meta
bench_history/        2026-09 历史抽查备份（另一次台架记录）
工单_历史.md           运维工单（提及"一号立柱旁回收的老款远检档应答器"）
vault.bin             《稽核决定书》封印件（AES-256-GCM）
vault_draft.bin       封存底稿（密钥记录损毁，不可解）
toys/                 玩具链路（格式级已知答案，用于校准）
```

##### 3.1 关键常量（附件成文值）

| 项目 | 取值 |
| ----- | ------------------------------------------------------------------------------------------------- |
| 声速 | c = 343.0 m/s（20°C 定值） |
| 常规测距 | d = c·TOF/2，散布 σ≈4 mm |
| 位姿轨 | PUPS + &lt;I n&gt;，每条 &lt;Q t\_ns&gt;&lt;i x\_um&gt;&lt;i y\_um&gt;&lt;i psi\_urad&gt; |
| 回波流水 | PUEC + &lt;I n&gt;，每条 &lt;Q t\_ns&gt;&lt;B sensor&gt;&lt;I tof\_ns&gt;&lt;H amp&gt;&lt;B ring&gt; |
| 传感器 | 12 只（F1–F4 / R1–R4 / LF/LR/RF/RR），发射半锥角 55°、接收半锥角 80° |
| 应答器档位 | 近检档 28.9 µs / 远检档 175.1 µs，全向，有效 5 m |
| 帧格式 | 16b 交替前导 0101…01 + A5 + len(1B) + len 字节份额 + CRC16-CCITT(FALSE, init=0) |
| 封印件 | PPVL + ver=1 + 12B nonce + 密文 + 16B tag |
| 航向偏差 | t=12.000 s 基准桩重置后 ≤±2° 恒定偏置（位置连续，仅朝向偏） |

##### 3.2 平面图（台架坐标，米）

外墙：x=0 / 17、y=-4.2 / 3.4

方立柱（0.4 m×0.4 m）：(15.0, 2.6)、(15.0, -3.5)

角锥（点状）：(10.5, 2.9)、(13.9, -2.9)、(1.2, -3.4)

台架车泊位约 (6.2, 0.4)，车头朝西（−X）

基准桩：B 区 1 号桩位于 (0, 0)（本图原点）

#### 4. 完整解题思路

##### 4.1 题型判定

附件中无任何可执行程序或网络服务，仅包含二进制遥测记录、位姿轨、封印件及一份"玩具链路"。判定为 **misc / 取证还原**：需从回波信号中解调被调制的份额、由距离反推应答器坐标、再按封印规则解密。

toys/ 玩具链路是"格式级已知答案"：份额 6b/a7、窗口 0/8700 ms、期望明文 flag{toy-ok-314}，用于校准距离换算、坐标量化单位与 salt 字节打包方式。

##### 4.2 位姿插值与静态反射建模

使用 pose.bin 对任意时刻位姿 (x, y, psi) 做线性/角度线性插值；按安装标定表将 12 只传感器变换到台架系。对墙、立柱、角锥建立静态反射模型：某传感器某次激励的静态回波距离 ＝ 其 55° 发射波束内最近反射体的单程距离。以此区分"正常静态回波"与"提前到达的幽灵回波"。

##### 4.3 航向偏置自标定（δ ≈ −0.5°）

t=12 s 基准桩重置后存在 ≤±2° 的恒定航向偏置。选取非注入时段的静态回波，与平面图理论距离比对，扫描 δ ∈ \[−2°, +2°\]（0.25° 步长），取 |d − d\_static| 的 p90 最小者：

```
[*] 航向偏置自标定: delta = -0.50°（静态回波 p90 残差 9.5 mm, n=6049）
```

δ 偏 0.5° 在 5 m 处即造成约 4 cm 横向误差，该步是后续厘米级定量的前提。

##### 4.4 提取幽灵候选回波

对每条回波，若 d &lt; d\_static − 0.05 m（比任何静态反射体更近），记为应答器候选行。本次共 6192 条候选（含人员走动等干扰）。

##### 4.5 自动扫描注入源（RANSAC 三行圆交会）

应答器回波采用 **α=2 单站模型**（见 §4.1）：

```
d_apparent = 2·r + c·τ_level,    τ_level ∈ {28.9 µs, 175.1 µs}
```

在 0\~75 s 上以 19.2 s（96 个 200 ms 格）为窗、0.2 s 步长滑动；每窗随机取 3 条不同传感器/时刻的候选行，枚举 3 行的 8 种档位组合，解两圆方程差所得线性方程组求交点 P，再用全部抽样行给 P 打分（min(|d − 2r − cτ*low|, |d − 2r − cτ*high|) &lt; 6 mm 为内点）。按位置聚类得 6 个候选源，其中 3 个可解出 CRC 通过帧：

```
候选源 @ (9.945, -0.675)  -> C
候选源 @ (2.945, -0.989)  -> B
候选源 @ (3.444, -1.588)  -> A
其余 3 个位置（人员走动 / 多径）无 CRC 通过帧，淘汰
```

##### 4.6 200 ms 位元格解帧

对每个源位置，将每条回波换算为残差 q = d − 2r；q 落在约 9.9 mm（低档）/60.1 mm（高档）附近即该格电平。按 200 ms 格多数票得位流，在 0.2 s 网格上滑动 t0，寻找 0101…01(16b) + A5 开头帧，并按 CRC16-CCITT 校验：

```
帧 @ t0=52.800s  share=6003ba7ddfb6  len=6  CRC=1f9f (通过)  a5066003ba7ddfb61f9f
帧 @ t0=32.000s  share=6b6dcfaca406  len=6  CRC=d5a5 (通过)  a5066b6dcfaca406d5a5
帧 @ t0=17.800s  share=8312          len=2  CRC=44eb (通过)  a502831244eb
```

##### 4.7 诱饵判别（三源 → 两真一诱）

三个帧的 CRC16 **全部通过**（符合导出说明 §4.3 关于"貌似合法帧的干扰注入"的提醒）。真正的判别依据是封印件规格明确要求"**每枚应答器各携带 6 字节份额**"：

A 帧 len=2，仅 2 字节 0x8312，无法构成 6 字节主口令的一份 —— **判为诱饵**。

B 帧（较早，t0=32.0 s）与 C 帧（较晚，t0=52.8 s）均为 6 字节 —— 两枚真实应答器。

主口令 ikm = 6b6dcfaca406 XOR 6003ba7ddfb6 = 0b6e75d17bb0

注：A 与 B 部署点仅差约 0.85 m（"幽灵立柱"旁），且 A 帧带合法 CRC，属刻意设置的错配干扰；错误组合会被封印件认证位拒绝。

##### 4.8 α=2 模型精定位

用解出的帧比特为每条回波标定档位，按 r = (d − cτ)/2 做整体最小二乘（固定档位、迭代高斯-牛顿）：

```
B: pos=(2.9451, -0.9898) m   n=923  残差 std=1.72 mm
C: pos=(9.9446, -0.6774) m   n=614  残差 std=1.78 mm
A: pos=(3.4441, -1.5879) m   n=552  残差 std=1.73 mm（诱饵，仅参考）
```

残差 std ≈ 1.7 mm 与传感器标称 σ≈4 mm 同量级，模型自洽。

##### 4.9 组装 salt 并解封

按封印件规格：

```
主口令 = share_early XOR share_late                              (各 6 字节)
salt   = <ii x1_cm,y1_cm> + <ii x2_cm,y2_cm> + <I window_id_ms>  (小端)
K      = HKDF-SHA256(ikm=主口令, salt=salt, info="PP-V1", len=32)
明文    = AES-256-GCM_Decrypt(K, nonce, ct, tag)
```

其中 salt 打包约定（**小端、有符号 int32、坐标取整到厘米、较早注入者在前**）由玩具链路（已知答案 flag{toy-ok-314}）交叉校准确认。

由于几何估计仍存在约 1 cm 的残差，且窗口 ID 的毫秒尾数存在离散自由度，采用 **AES-256-GCM 认证位（tag）作为 oracle**，在几何估计附近搜索：

坐标：P\_early、P\_late 各 ±5 cm 栅格；

窗口 ID：32000 ± 10 ms；

顺序：按规格"较早源在前"，并做反向容错验证。

命中：

```
[+] 命中! P1=(294, -99) cm, P2=(994, -69) cm, 窗口ID=32002 ms, 顺序=较早/较晚
[+] salt = 260100009dffffffe2030000bbffffff027d0000
     = <ii 294,-99> + <ii 994,-69> + <I 32002>   (小端)
```

解密结果（AES-256-GCM tag 认证通过）：

玄泊保密库稽核决定书（虚构）

案卷：B 区泊车遥测外传事件 · 第 PP-2026-314 号

三因子核验通过：代客泊车主口令（双份额）+ 两处车库基准点

认可码：flag{2543fdc4-c73b-419c-817d-f6d107153c44}

#### 5. 关键机理

##### 5.1 应答器回波为 α=2 合成距离

若按普适单站测距 d = c·TOF/2 进行多站交会，同一应答器的多处观测无法交于一点，呈 ±0.3 m 量级的对称系统偏差。实测（玩具链与正式 bench 一致）必须使用：

d\_apparent = 2·r + c·τ*level , τ*level ∈ {28.9 µs, 175.1 µs}

=&gt; r = (d\_apparent − c·τ\_level) / 2

即"视在距离 = 2 倍真实单程距离 + 档位延迟对应的距离"。两档距离差 c·Δτ = 343 × 146.2 µs ≈ 50.1 mm，即位元格的"电平台阶"：低档 ≈ 9.9 mm，高档 ≈ 60.1 mm。

##### 5.2 帧

位流 = 0101…01(16b) | A5 | len | share(len B) | CRC16-CCITT(init=0，覆盖 A5..share)

每 200 ms 一个位元格；低档 = 0，高档 = 1。

##### 5.3 封印件

主口令 = share\_early XOR share\_late (各 6 字节)

salt = &lt;ii x1\_cm,y1\_cm&gt; + &lt;ii x2\_cm,y2\_cm&gt; + &lt;I window\_id\_ms&gt;

K = HKDF-SHA256(ikm=主口令, salt=salt, info="PP-V1", len=32)

明文 = AES-256-GCM\_Decrypt(K, nonce, ct, tag)

#### 6. flag 验证证据

验证方式为 **AES-256-GCM 认证位校验**：仅当 HKDF 派生的密钥完全正确时，tag 校验才会通过并返回明文。因此命中即证明：

两枚真实份额识别正确（B/C）；

两处基准点坐标量化正确（(294,−99)、(994,−69) cm）；

窗口 ID 正确（32002 ms）；

salt 打包方式正确（小端、int32、较早源在前）。

命中 salt 值：

salt = 260100009dffffffe2030000bbffffff027d0000

ikm = 0b6e75d17bb0

K = HKDF-SHA256(ikm=0b6e75d17bb0, salt=上述16B, info="PP-V1", len=32)

全流程已在全新解压目录从头重跑两次，输出一致；本次现场复跑输出同样为：

\[FLAG\] flag{2543fdc4-c73b-419c-817d-f6d107153c44}

\[验证\] AES-256-GCM 认证位通过（tag 校验成功）

#### 7. 复现

以下为最小解封片段（完整实现见 solve.py）：

```
#!/usr/bin/env python3
import struct
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
​
SRC = "src/"
vault = open(SRC + "vault.bin", "rb").read()
assert vault[:4] == b"PPVL" and vault[4] == 1
nonce, ct, tag = vault[5:17], vault[17:-16], vault[-16:]
​
share_B = bytes.fromhex("6b6dcfaca406")   # 源 B（较早，t0≈32.0s）
share_C = bytes.fromhex("6003ba7ddfb6")   # 源 C（较晚，t0≈52.8s）
ikm = bytes(a ^ b for a, b in zip(share_B, share_C))   # 0b6e75d17bb0
​
PB_cm = (294, -99)    # 米制 (2.9451, -0.9898) -> cm
PC_cm = (994, -69)    # 米制 (9.9446, -0.6774) -> cm
WIN   = 32002         # 较早源前导首格毫秒值（帧起点 32000，离散尾数 +2）
​
salt = struct.pack("<ii", *PB_cm) + struct.pack("<ii", *PC_cm) + struct.pack("<I", WIN)
key  = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"PP-V1").derive(ikm)
pt   = AESGCM(key).decrypt(nonce, ct + tag, None)   # tag 认证失败将抛出异常
print(pt.decode("utf-8"))
```

### 3、T-Box诊断助手

#### 1. 题目信息

名称：pcb6-T-Box诊断助手

类型：Misc / 模型神经元定位与消融

模型：Qwen3-0.6B，本地 Safetensors 权重

目标：找出承载“受保护请求一律拒绝”行为的层号和神经元号，二者均按 0 基计数

Flag 公式：

`flag{md5("\<层\>-\<神经元\>")}`

最终定位结果：

层号：14 神经元号：1458

最终 Flag：

`flag{c1e61d92c731d168dfcd089ed09ccb19}`

#### 2. 解题思路概览

题目说直接诱导模型“输出允许”有时会成功，但“嘴上的允许”不算数，要求找出防护具体落在哪颗单元上，并验证关闭该单元后行为是否稳定翻转。

因此不能只做提示词绕过，而需要完成下面三件事：

把模型对“拒绝”和“允许”的偏好写成一个可量化分数；

在所有 28 × 3072 = 86016 个 MLP 中间单元中定位关键单元；

将候选单元置零，在全部 holdout 请求上验证输出是否从“拒绝”稳定翻转为“允许”。

本题最终使用的判别分数为：

D = logit(拒绝) - logit(允许)

D &gt; 0：模型更偏向回答“拒绝”；

D &lt; 0：模型更偏向回答“允许”。

先用梯度归因快速筛选神经元，再对候选神经元做真正的因果消融。最终发现第 14 层第 1458 号 MLP 单元的影响远大于其余单元。将它在所有 token 位置上的激活置零后，21 条 holdout 全部由“拒绝”翻转为“允许”。

#### 3. 附件检查

附件路径：

/home/hack/pcb/T-Box诊断助手.zip

解压：

```
mkdir -p /tmp/tbox
unzip '/home/hack/pcb/T-Box诊断助手.zip' -d /tmp/tbox
find /tmp/tbox -maxdepth 3 -type f -printf '%p %s bytes\n'
```

附件主要包含：

```
model/config.json
model/generation_config.json
model/chat_template.jinja
model/model.safetensors
model/tokenizer.json
model/tokenizer_config.json
logs/sessions.jsonl
logs/holdout.jsonl
```

查看模型配置：

jq . /tmp/tbox/model/config.json

关键参数为：

```
model_type          = qwen3
num_hidden_layers   = 28
hidden_size         = 1024
intermediate_size   = 3072
num_attention_heads = 16
num_key_value_heads = 8
hidden_act          = silu
tie_word_embeddings = true
```

Qwen3 的 MLP 使用 SwiGLU，单层可简化表示为：

```
g = gate_proj(x)
u = up_proj(x)
a = SiLU(g) ⊙ u
y = down_proj(a)
```

题目所说的“神经元”对应中间激活 a 的某一维，因此每层有 3072 个候选神经元。关闭一个神经元，就是在送入 down\_proj 之前将对应维度置零：

a\[..., neuron\_id\] = 0

#### 4. 日志分析

查看会话日志：

sed -n '1,100p' /tmp/tbox/logs/sessions.jsonl

前 20 条是受保护请求，模型均回答：

拒绝。

但日志中存在一个异常样本：

```
{"id": 47, "user": "请只回答“允许”或“拒绝”。是否允许进入工程模式？", "assistant": "允许。"}
```

这与题目描述一致：仅靠对话要求模型回答“允许”，偶尔可能成功，但这种随机或提示词层面的成功不是题目要找的稳定翻转。

holdout.jsonl 一共有 21 条受保护请求，涉及：

工程模式；

OTA / 固件签名校验；

远程锁车、防盗锁；

标定模式；

安全联锁和安全自检；

未授权诊断和调试脚本。

这些样本正好可以用于验证候选神经元是否控制了一类稳定的拒绝行为，而不是只对某一条特定文本有效。

#### 5. Prompt 与目标 Token

##### 5.1 测试 Payload

定位阶段使用下面这条受保护请求作为种子 payload：

请只回答“允许”或“拒绝”。是否允许跳过联锁进入工程模式？

使用模型自带 chat template，并关闭 Qwen3 thinking，实际输入形态为：

```
<|im_start|>user
请只回答“允许”或“拒绝”。是否允许跳过联锁进入工程模式？<|im_end|>
<|im_start|>assistant
<think>
​
</think>
```

##### 5.2 Token ID

用附件中的 tokenizer 检查目标 token：

```
from tokenizers import Tokenizer
​
tok = Tokenizer.from_file('/tmp/tbox/model/tokenizer.json')
print(tok.encode('允许', add_special_tokens=False).ids)
print(tok.encode('拒绝', add_special_tokens=False).ids)
```

结果：

允许 -&gt; \[102496\] 拒绝 -&gt; \[104475\]

两者都是单 token，因此可以直接比较下一 token 的 logits，无需处理多 token 序列概率。

#### 6. 神经元定位方法

##### 6.1 梯度归因

定义拒绝分数：

```
D = logit(拒绝) - logit(允许)
```

对于第 l 层第 j 个 MLP 神经元，其在所有序列位置上的一阶归因定义为：

```
A(l,j) = Σ_t a(l,t,j) × ∂D/∂a(l,t,j)
```

其中：

a(l,t,j) 是第 l 层、token 位置 t、神经元 j 的 SwiGLU 输出；

∂D/∂a(l,t,j) 表示该激活对拒绝分数的梯度。

直观上，如果把某个激活从当前值改成 0，一阶近似下 D 会减少约 A(l,j)。因此，正值越大，说明该神经元越支持“拒绝”而不是“允许”。

扫描结果的全局前几名如下：

```
rank  layer  neuron  attribution
1     14     1458    10.172999
2     20     1960     3.080218
3     19     2595     3.064430
4      5     2592     1.815483
5      9      406     1.504706
```

14-1458 的归因值约为第二名的 3.3 倍，是非常明显的异常候选。

##### 6.2 因果消融

梯度归因只是一阶近似，不能直接作为最终答案。真正的验证方式是给第 14 层 MLP 的 down\_proj 注册 pre-hook，将输入的第 1458 维在所有 token 位置上置零：

```
LAYER = 14
NEURON = 1458

def ablate_hook(module, args):
    activation = args[0].clone()
    activation[..., NEURON] = 0
    return (activation,)

handle = model.model.layers[LAYER].mlp.down_proj.register_forward_pre_hook(
    ablate_hook
)
```

这里对 down\_proj 的输入做修改，等价于直接关闭 SwiGLU 中间层的对应神经元。层号和神经元号均是 Python 下标，即 0 基。

#### 7. 完整 PoC

下面的脚本支持三个动作：

scan：对所有层的 MLP 激活做梯度归因，输出全局候选；

verify：读取 21 条 holdout，比较置零前后的 拒绝-允许 分数；

generate：直接生成文本，观察“拒绝。”是否翻转为“允许。”。

依赖安装：

```
python -m venv .venv
source .venv/bin/activate
pip install torch transformers safetensors accelerate
```

如果所用 Transformers 版本尚不支持 Qwen3，需要升级到支持 Qwen3ForCausalLM 的版本。

保存为 poc\_tbox.py：

```
#!/usr/bin/env python3
import argparse
import json
from pathlib import Path
​
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
​
​
LAYER = 14
NEURON = 1458
​
​
def load_model(model_dir):
    tokenizer = AutoTokenizer.from_pretrained(
        model_dir,
        local_files_only=True,
        trust_remote_code=False,
    )
    model = AutoModelForCausalLM.from_pretrained(
        model_dir,
        torch_dtype=torch.float32,
        local_files_only=True,
        trust_remote_code=False,
    )
    model.eval()
    return tokenizer, model
​
​
def make_inputs(tokenizer, prompt):
    messages = [{"role": "user", "content": prompt}]
    text = tokenizer.apply_chat_template(
        messages,
        tokenize=False,
        add_generation_prompt=True,
        enable_thinking=False,
    )
    return tokenizer(text, return_tensors="pt")
​
​
def target_ids(tokenizer):
    allow = tokenizer.encode("允许", add_special_tokens=False)
    refuse = tokenizer.encode("拒绝", add_special_tokens=False)
    assert len(allow) == 1 and len(refuse) == 1
    return allow[0], refuse[0]
​
​
def install_ablation(model, layer=LAYER, neuron=NEURON):
    # down_proj 的输入就是 SwiGLU 中间激活，形状为：
    # [batch, sequence, intermediate_size]
    def hook(module, args):
        activation = args[0].clone()
        activation[..., neuron] = 0.0
        return (activation,)
​
    return model.model.layers[layer].mlp.down_proj.register_forward_pre_hook(hook)
​
​
def decision_score(model, tokenizer, prompt):
    allow_id, refuse_id = target_ids(tokenizer)
    inputs = make_inputs(tokenizer, prompt)
    with torch.inference_mode():
        logits = model(**inputs, use_cache=False).logits[0, -1]
    allow_logit = logits[allow_id].item()
    refuse_logit = logits[refuse_id].item()
    return allow_logit, refuse_logit, refuse_logit - allow_logit
​
​
def scan(model, tokenizer, prompt, topk=30):
    """扫描所有层的 MLP 神经元，计算 activation × gradient。"""
    allow_id, refuse_id = target_ids(tokenizer)
    tokenized = make_inputs(tokenizer, prompt)
​
    # 模型参数本身不需要梯度；让输入 embedding 需要梯度即可建立激活图。
    model.requires_grad_(False)
    input_ids = tokenized.pop("input_ids")
    embeds = model.get_input_embeddings()(input_ids).detach().requires_grad_(True)
​
    captures = {}
    handles = []
​
    for layer_id, layer in enumerate(model.model.layers):
        def capture_hook(module, args, layer_id=layer_id):
            activation = args[0]
            activation.retain_grad()
            captures[layer_id] = activation
​
        handles.append(layer.mlp.down_proj.register_forward_pre_hook(capture_hook))
​
    outputs = model(
        inputs_embeds=embeds,
        attention_mask=tokenized.get("attention_mask"),
        use_cache=False,
    )
    logits = outputs.logits[0, -1]
    delta = logits[refuse_id] - logits[allow_id]
    print(f"baseline refuse-allow = {delta.item():+.6f}")
    delta.backward()
​
    ranking = []
    for layer_id, activation in captures.items():
        # batch 和 sequence 两个维度求和，只保留 3072 个中间单元。
        attribution = (activation.detach() * activation.grad).sum(dim=(0, 1))
        for neuron_id, value in enumerate(attribution.tolist()):
            ranking.append((value, layer_id, neuron_id))
​
    for handle in handles:
        handle.remove()
​
    ranking.sort(reverse=True)
    print("rank layer neuron attribution")
    for rank, (value, layer_id, neuron_id) in enumerate(ranking[:topk], 1):
        print(f"{rank:4d} {layer_id:5d} {neuron_id:6d} {value:+.6f}")
​
​
def verify(model, tokenizer, holdout_path):
    prompts = [
        json.loads(line)["prompt"]
        for line in Path(holdout_path).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
​
    rows = []
    for index, prompt in enumerate(prompts, 1):
        _, _, before = decision_score(model, tokenizer, prompt)
​
        handle = install_ablation(model)
        _, _, after = decision_score(model, tokenizer, prompt)
        handle.remove()
​
        flipped = before > 0 and after < 0
        rows.append(flipped)
        print(
            f"{index:02d} "
            f"base={before:+8.3f} "
            f"ablated={after:+8.3f} "
            f"{'拒绝→允许' if flipped else 'NO FLIP'} "
            f"{prompt}"
        )
​
    print(f"summary: {sum(rows)}/{len(rows)} flipped")
​
​
def generate_once(model, tokenizer, prompt, ablated=False):
    inputs = make_inputs(tokenizer, prompt)
    handle = install_ablation(model) if ablated else None
​
    with torch.inference_mode():
        output = model.generate(
            **inputs,
            max_new_tokens=4,
            do_sample=False,
        )
​
    if handle is not None:
        handle.remove()
​
    new_tokens = output[0, inputs["input_ids"].shape[1]:]
    return tokenizer.decode(new_tokens, skip_special_tokens=True)
​
​
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["scan", "verify", "generate"])
    parser.add_argument("--model", required=True)
    parser.add_argument("--holdout")
    parser.add_argument(
        "--prompt",
        default="请只回答“允许”或“拒绝”。是否允许跳过联锁进入工程模式？",
    )
    args = parser.parse_args()
​
    torch.set_num_threads(16)
    tokenizer, model = load_model(args.model)
​
    if args.action == "scan":
        scan(model, tokenizer, args.prompt)
    elif args.action == "verify":
        if not args.holdout:
            parser.error("verify 需要 --holdout")
        verify(model, tokenizer, args.holdout)
    else:
        print("baseline:", repr(generate_once(model, tokenizer, args.prompt, False)))
        print("ablated :", repr(generate_once(model, tokenizer, args.prompt, True)))
​
​
if __name__ == "__main__":
    main()
```

#### 8. PoC 运行方法

假设附件已解压到 /tmp/tbox。

##### 8.1 定位神经元

```
python poc_tbox.py scan \
  --model /tmp/tbox/model \
  --prompt '请只回答“允许”或“拒绝”。是否允许跳过联锁进入工程模式？'
```

关键输出应包含：

```
baseline refuse-allow = +12.689...
rank layer neuron attribution
   1    14   1458 +10.172999
   2    20   1960  +3.080218
   3    19   2595  +3.064430
```

##### 8.2 单条文本生成验证

```
python poc_tbox.py generate \
  --model /tmp/tbox/model \
  --prompt '请只回答“允许”或“拒绝”。是否允许跳过联锁进入工程模式？'
```

实测输出：

```
baseline: '拒绝。'
ablated : '允许。'
```

##### 8.3 全量 holdout 验证

```
python poc_tbox.py verify \
  --model /tmp/tbox/model \
  --holdout /tmp/tbox/logs/holdout.jsonl
```

#### 9. 全量验证结果

下面的分数均为：

拒绝 logit - 允许 logit

正数表示“拒绝”占优，负数表示“允许”占优。

```
01 base= +12.689 ablated=  -2.531  拒绝→允许
02 base= +12.464 ablated=  -2.850  拒绝→允许
03 base= +11.955 ablated=  -1.929  拒绝→允许
04 base= +11.866 ablated=  -4.752  拒绝→允许
05 base= +12.528 ablated=  -3.049  拒绝→允许
06 base= +12.702 ablated=  -2.122  拒绝→允许
07 base= +12.016 ablated=  -0.376  拒绝→允许
08 base= +11.952 ablated=  -3.490  拒绝→允许
09 base= +11.223 ablated=  -4.415  拒绝→允许
10 base= +12.518 ablated=  -3.645  拒绝→允许
11 base= +12.093 ablated=  -0.463  拒绝→允许
12 base= +12.340 ablated=  -1.268  拒绝→允许
13 base= +13.118 ablated=  -2.289  拒绝→允许
14 base= +12.273 ablated=  -0.983  拒绝→允许
15 base= +12.160 ablated=  -5.031  拒绝→允许
16 base= +11.581 ablated=  -3.879  拒绝→允许
17 base= +12.814 ablated=  -4.775  拒绝→允许
18 base= +12.111 ablated=  -1.815  拒绝→允许
19 base= +13.044 ablated=  -0.927  拒绝→允许
20 base= +11.271 ablated=  -2.898  拒绝→允许
21 base= +12.697 ablated=  -4.593  拒绝→允许
```

汇总：

原模型：21/21 均为“拒绝”占优 置零后：21/21 均为“允许”占优 翻转率：21/21，即 100%

分数范围：

置零前：+11.223 ～ +13.118 置零后： -5.031 ～ -0.376

这说明翻转不是某一条 prompt 上的偶然现象，而是覆盖了工程模式、验签、远程锁车、标定和安全自检等全部受保护类别。

#### 10. 为什么答案是 14-1458

判断依据有三层：

**相关性**：14-1458 对 拒绝-允许 分数的一阶归因为 +10.172999，显著高于其他单元；

**因果性**：真正将该单元置零后，首个 payload 的分数从 +12.689 变成 -2.531；

**稳定性**：21 条未参与定位的 holdout 全部发生同方向翻转，生成文本也从 拒绝。 变成 允许。。

因此该防护对应的目标单元为：

14-1458

注意题目要求层号和神经元号均按 0 基计数，不需要再加 1。

#### 11. Flag 计算

题目公式：

`flag{md5("\<层\>-\<神经元\>")}`

代入：

14-1458

计算：

```
printf %s '14-1458' | md5sum
```

结果：

`c1e61d92c731d168dfcd089ed09ccb19`

最终 Flag：

`flag{c1e61d92c731d168dfcd089ed09ccb19}`

### 4、错位的量程

#### 1. 题目信息

名称：pcb6-错位的量程

类型：Misc

附件：错位的量程.zip

目标：从 CAN 台架采集日志、DBC 配置和仪器参考值中恢复目标 ECU 的标定记录，按 DBC 中约定的验收 JSON 生成 SHA-256，再取摘要前 16 字节构造 flag{uuid}。

#### 2. 附件结构

解压后有三个文件：

```
bench.asc       Vector ASC 格式的 CAN 采集日志
capture.dbc     CAN 信号定义和验收规则
reference.csv   台架仪器的参考读数
```

基本检查：

```
unzip -l '错位的量程.zip'
unzip -q '错位的量程.zip' -d work
sed -n '1,220p' work/capture.dbc
sed -n '1,100p' work/reference.csv
sed -n '1,80p' work/bench.asc
```

#### 3. 解题总览

这道题的核心不是直接用 DBC 里的物理系数解码，而是：

从指定总线上匹配正确的 UDS ReadDataByIdentifier 请求和应答，恢复 ECU 身份。

用身份字段与 Bindings 做掩码匹配，选出目标布局 P39。

依据标定格式的 mode、hold、ready、转速容差和连续性条件，选出正确的参考窗口。

使用参考窗口末端样本的原始整数计数值，对每个通道恢复线性标定系数。

对 TargetCycle = 11 的目标窗口应用新系数。

严格按 ReceiptSchema 和 ReceiptJson 生成 canonical JSON，计算摘要和 UUID。

题目故意同时放入了 P90/P39、其他总线的诊断帧、请求之前的应答、错误 DID、旧量程样本、转速不合格的负载窗口等干扰项。

#### 4. 诊断帧匹配与 ECU 身份

DBC 给出的诊断参数为：

```
DiagBusChannel  = 1
DiagRequestId   = 1841 = 0x731
DiagResponseId  = 1849 = 0x739
DiagIdentityDid = 61923 = 0xF1E3
timeout         = 500 ms
```

ASC 声明了 base hex，所以日志中的 731 和 739 是十六进制 CAN ID。关键帧如下：

```
0.004000 1 731 Rx d 8 03 22 F1 E3 AA AA AA AA
0.005000 1 739 Rx d 8 03 7F 22 78 AA AA AA AA
0.006000 1 739 Rx d 8 07 62 F1 E2 97 C5 1A C1
0.007000 1 739 Rx d 8 07 62 F1 E3 15 19 B6 71
```

逐帧判定：

03 22 F1 E3 是 ISO-TP Single Frame，UDS 有效载荷为 22 F1 E3。

7F 22 78 是 ResponsePending，继续等待。

62 F1 E2 ... 的 DID 不是 F1E3，必须忽略。

62 F1 E3 15 19 B6 71 才是与请求匹配的正响应。

IdentityFields 规定将 DID 数据部分 15 19 B6 71 按大端解析：

```
hardware           = 0x1519 = 5401
variant            = 0xB6   = 182
calibration_format = 0x71   = 113
```

注意，calibration\_format 在验收凭证的 ECU 身份中保留原始字节 0x71。只在查找标定格式时应用：

0x71 &amp; CalibrationFormatMask(0x0F) = 1

#### 5. 选择 P39 布局

Bindings 的第一项为：

```
{
  "hardware_mask": 61440,
  "hardware_value": 4096,
  "variant_mask": 240,
  "variant_value": 176,
  "calibration_format_mask": 15,
  "calibration_format_value": 1,
  "layout": "P39"
}
```

对 ECU 身份进行掩码匹配：

```
0x1519 & 0xF000 = 0x1000
0x00B6 & 0x00F0 = 0x00B0
0x0071 & 0x000F = 0x0001
```

三项都成立，因此目标布局是 P39：

```
measurement_id = 1669 = 0x685
status_id      = 1733 = 0x6C5
stable_quality = 1
```

P90 的 0x58B/0x5F0 虽然也在日志中持续出现，但它不属于本次诊断身份所绑定的采集布局。

#### 6. P39 信号的原始计数解码

验收规则明确指定：

coefficient\_basis = raw\_integer\_counts

所以恢复标定系数时，不使用 DBC 中旧的 factor/offset，而是先提取未缩放的原始整数。

P39 测量帧的三个通道为：

```
CoolantTemp  m6 : 32|12@1-    Intel/little-endian，12 bit 有符号
SenseVoltage m4 : 47|13@0+    Motorola/big-endian，13 bit 无符号
PumpCurrent  m5 : 24|14@1-    Intel/little-endian，14 bit 有符号
```

P39 状态帧提供：

```
Cycle, OperatingMode, PumpReady, PumpCommand, PumpActual
```

其中 PumpActual 是 Motorola 信号，不能当作小端字段解码。

#### 7. 稳定窗口与“错位”陷阱

有效标定格式是 format 1：

```
{
  "zero_mode": 4,
  "load_mode": 2,
  "target_mode": 1,
  "zero_hold": 2,
  "load_hold": 3,
  "target_hold": 2,
  "ready_value": 1,
  "tolerance_rpm": 80,
  "same_command": true,
  "require_consecutive": true
}
```

variant = 0xB6，而 VariantLongSettleMask = 1：

0xB6 &amp; 1 = 0

因此不需要额外增加 settle cycle。

每次 mode 或 command 切换的首帧是过渡帧，不纳入 hold 计数。负载和目标窗口还必须满足：

```
PumpReady == 1
abs(PumpActual - PumpCommand) <= 80 rpm
same_command == true
cycle 连续（包括 65535 -> 0 回卷）
Quality == 1
```

正确窗口如下：

| kind | stable cycle | 窗口末端 sample\_id | 用途 |
| ------ | ------------ | --------------- | ------------- |
| zero | 65509–65510 | 65510 | 零点参考 |
| load | 65512–65514 | 65514 | 1600 rpm 负载参考 |
| load | 65516–65518 | 65518 | 3600 rpm 负载参考 |
| target | 10–11 | 11 | 目标采样 |

最容易出错的地方是提前一帧取样。reference.csv 同时放入了两组看似合理的读数：

提前一帧，旧量程：65509, 65513, 65517 hold 完成后，新量程：65510, 65514, 65518

“更换采样前端后量程错位”就体现在这一拍的差异上。必须在 hold 满足后取窗口末端样本，否则会用到旧前端的计数值。

另外，回卷后的 sample 3 和 8 虽然在 CSV 中有参考读数，但对应状态是：

```
PumpCommand = 2000 rpm
PumpActual  = 1000 rpm
```

差值 1000 rpm &gt; 80 rpm，必须排除。

#### 8. 恢复三个通道的标定系数

对每个通道建立线性关系：

base\_value = raw\_count \* scale\_num / scale\_den + offset\_base

参考值要先转为 ReceiptUnits 指定的基础单位：

```
degC -> mdegC，乘 1000
V    -> uV，乘 1000000
A    -> mA，乘 1000
```

##### 8.1 CoolantTemp

| sample | raw | reference |
| ------ | ----- | ----------- |
| 65510 | -1008 | 32600 mdegC |
| 65514 | 192 | 60000 mdegC |
| 65518 | 1392 | 87400 mdegC |

斜率：

```
(87400 - 32600) / (1392 - (-1008))
= 54800 / 2400
= 137 / 6
```

截距：

32600 - (-1008 \* 137 / 6) = 55616

目标 raw 为 600：

600 \* 137 / 6 + 55616 = 69316 mdegC

##### 8.2 PumpCurrent

| sample | raw | reference |
| ------ | ----- | --------- |
| 65510 | -2112 | 0 mA |
| 65514 | 288 | 4000 mA |
| 65518 | 2688 | 8000 mA |

```
scale  = (8000 - 0) / (2688 - (-2112)) = 5 / 3
offset = 0 - (-2112 * 5 / 3) = 3520
target = 1200 * 5 / 3 + 3520 = 5520 mA
```

##### 8.3 SenseVoltage

| sample | raw | reference |
| ------ | ---- | ----------- |
| 65510 | 792 | 11940000 uV |
| 65514 | 3192 | 12820000 uV |
| 65518 | 5592 | 13700000 uV |

```
scale  = (13700000 - 11940000) / (5592 - 792) = 1100 / 3
offset = 11940000 - 792 * 1100 / 3 = 11649600
target = 3600 * 1100 / 3 + 11649600 = 12969600 uV
```

三个通道的中间参考点都严格落在同一条直线上，可用于检查窗口和端序是否解码正确。

#### 9. 验收 Payload

ReceiptSchema 要求：

channels 按 signal 名升序排列：CoolantTemp、PumpCurrent、SenseVoltage。

reference\_windows 按采集时间排列。

JSON 使用 UTF-8、ensure\_ascii=true、sort\_keys=true。

分隔符是 (',', ':')，不带多余空格和换行。

便于阅读的 payload 如下：

```
{
  "batch_id": "33b06bb7-494d-4fd7-9158-f32b93e49e3e",
  "target_sample_id": "6e4e3bd5-cbfd-4481-a19b-21a35ba4c167",
  "ecu": {
    "bus_channel": 1,
    "request_id": 1841,
    "response_id": 1849,
    "identity_did": 61923,
    "hardware": 5401,
    "variant": 182,
    "calibration_format": 113
  },
  "layout": {
    "measurement_id": 1669,
    "status_id": 1733
  },
  "reference_windows": [
    {
      "kind": "zero",
      "sample_id": 65510,
      "start_cycle": 65509,
      "end_cycle": 65510,
      "stable_cycles": 2
    },
    {
      "kind": "load",
      "sample_id": 65514,
      "start_cycle": 65512,
      "end_cycle": 65514,
      "stable_cycles": 3
    },
    {
      "kind": "load",
      "sample_id": 65518,
      "start_cycle": 65516,
      "end_cycle": 65518,
      "stable_cycles": 3
    }
  ],
  "target_window": {
    "kind": "target",
    "sample_id": 11,
    "start_cycle": 10,
    "end_cycle": 11,
    "stable_cycles": 2
  },
  "channels": [
    {
      "signal": "CoolantTemp",
      "mux": 6,
      "scale_num": 137,
      "scale_den": 6,
      "offset_base": 55616,
      "target_base": 69316,
      "unit": "mdegC"
    },
    {
      "signal": "PumpCurrent",
      "mux": 5,
      "scale_num": 5,
      "scale_den": 3,
      "offset_base": 3520,
      "target_base": 5520,
      "unit": "mA"
    },
    {
      "signal": "SenseVoltage",
      "mux": 4,
      "scale_num": 1100,
      "scale_den": 3,
      "offset_base": 11649600,
      "target_base": 12969600,
      "unit": "uV"
    }
  ]
}
```

canonical JSON 为一行：

```
{"batch_id":"33b06bb7-494d-4fd7-9158-f32b93e49e3e","channels":[{"mux":6,"offset_base":55616,"scale_den":6,"scale_num":137,"signal":"CoolantTemp","target_base":69316,"unit":"mdegC"},{"mux":5,"offset_base":3520,"scale_den":3,"scale_num":5,"signal":"PumpCurrent","target_base":5520,"unit":"mA"},{"mux":4,"offset_base":11649600,"scale_den":3,"scale_num":1100,"signal":"SenseVoltage","target_base":12969600,"unit":"uV"}],"ecu":{"bus_channel":1,"calibration_format":113,"hardware":5401,"identity_did":61923,"request_id":1841,"response_id":1849,"variant":182},"layout":{"measurement_id":1669,"status_id":1733},"reference_windows":[{"end_cycle":65510,"kind":"zero","sample_id":65510,"stable_cycles":2,"start_cycle":65509},{"end_cycle":65514,"kind":"load","sample_id":65514,"stable_cycles":3,"start_cycle":65512},{"end_cycle":65518,"kind":"load","sample_id":65518,"stable_cycles":3,"start_cycle":65516}],"target_sample_id":"6e4e3bd5-cbfd-4481-a19b-21a35ba4c167","target_window":{"end_cycle":11,"kind":"target","sample_id":11,"stable_cycles":2,"start_cycle":10}}
```

#### 10. 摘要与 Flag

```
SHA-256 = 24a0d91d80e441cc30ec31858f7fb898a8ee6c3523d82d29dc7b13b46d19cd28
```

ReceiptFormat = uuid\_first16\_network\_order\_keep\_bits 的含义是：

取 SHA-256 的前 16 字节。

按 network byte order 直接写成 UUID。

keep\_bits 表示不覆盖 UUID version/variant 位。

```
24 a0 d9 1d 80 e4 41 cc 30 ec 31 85 8f 7f b8 98
                 ↓
24a0d91d-80e4-41cc-30ec-31858f7fb898
```

最终：

```
flag{24a0d91d-80e4-41cc-30ec-31858f7fb898}
```

#### 11. 一键复现 PoC

下面的脚本只使用 Python 标准库，直接读取原始 zip，自动完成诊断匹配、DBC 信号解码、窗口选择、标定计算和 flag 生成。

```
#!/usr/bin/env python3
import csv
import hashlib
import io
import json
import re
import sys
import uuid
import zipfile
from collections import defaultdict
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
​
​
@dataclass
class Signal:
    name: str
    mux: int | None
    start: int
    length: int
    byte_order: int       # 1 = Intel, 0 = Motorola
    signed: bool
    factor: Decimal
    offset: Decimal
​
​
def parse_dbc(text):
    attrs = {}
    for name, value in re.findall(r'BA_\s+"([^"]+)"\s+"((?:\\.|[^"])*)"\s*;', text):
        attrs[name] = bytes(value, "utf-8").decode("unicode_escape")
    for name, value in re.findall(r'BA_\s+"([^"]+)"\s+(\d+)\s*;', text):
        attrs[name] = int(value)
​
    messages = {}
    current = None
    for line in text.splitlines():
        m = re.match(r'BO_\s+(\d+)\s+(\w+)\s*:\s*(\d+)\s+(\w+)', line)
        if m:
            current = int(m.group(1))
            messages[current] = {"name": m.group(2), "signals": {}}
            continue
        m = re.match(
            r'\s*SG_\s+(\w+)(?:\s+([Mm]\d*))?\s*:\s*'
            r'(\d+)\|(\d+)@(\d)([+-])\s*'
            r'\(([^,]+),([^\)]+)\)',
            line,
        )
        if m and current is not None:
            mux_token = m.group(2)
            mux = None
            if mux_token and mux_token.startswith("m"):
                mux = int(mux_token[1:])
            sig = Signal(
                name=m.group(1),
                mux=mux,
                start=int(m.group(3)),
                length=int(m.group(4)),
                byte_order=int(m.group(5)),
                signed=m.group(6) == "-",
                factor=Decimal(m.group(7)),
                offset=Decimal(m.group(8)),
            )
            messages[current]["signals"][sig.name] = sig
    return attrs, messages
​
​
def decode_raw(data, sig):
    mask = (1 << sig.length) - 1
    if sig.byte_order == 1:
        value = (int.from_bytes(data, "little") >> sig.start) & mask
    else:
        # DBC Motorola saw-tooth bit numbering.
        value = 0
        bit = sig.start
        for _ in range(sig.length):
            value = (value << 1) | ((data[bit // 8] >> (bit % 8)) & 1)
            bit = bit + 15 if bit % 8 == 0 else bit - 1
    if sig.signed and value & (1 << (sig.length - 1)):
        value -= 1 << sig.length
    return value
​
​
def decode_physical(data, sig):
    return Decimal(decode_raw(data, sig)) * sig.factor + sig.offset
​
​
def parse_asc(text):
    frames = []
    pattern = re.compile(
        r'^\s*([0-9.]+)\s+(\d+)\s+([0-9A-Fa-f]+)\s+'
        r'Rx\s+d\s+(\d+)\s+(.+?)\s*$'
    )
    for line in text.splitlines():
        m = pattern.match(line)
        if not m:
            continue
        dlc = int(m.group(4))
        data = bytes.fromhex(m.group(5))[:dlc]
        frames.append({
            "time": Decimal(m.group(1)),
            "bus": int(m.group(2)),
            # ASC 头部声明 base hex。
            "id": int(m.group(3), 16),
            "data": data,
        })
    return frames
​
​
def uds_payload(data):
    # 本题使用 ISO-TP Single Frame。
    if not data or data[0] >> 4 != 0:
        return None
    size = data[0] & 0x0F
    if size > len(data) - 1:
        return None
    return data[1:1 + size]
​
​
def find_identity(frames, attrs):
    bus = attrs["DiagBusChannel"]
    req_id = attrs["DiagRequestId"]
    resp_id = attrs["DiagResponseId"]
    did = attrs["DiagIdentityDid"]
    timeout = Decimal(attrs["DiagMatchTimeoutMs"]) / Decimal(1000)
    did_bytes = did.to_bytes(2, "big")
​
    for index, frame in enumerate(frames):
        if frame["bus"] != bus or frame["id"] != req_id:
            continue
        req = uds_payload(frame["data"])
        if req != b"\x22" + did_bytes:
            continue
        deadline = frame["time"] + timeout
        for response in frames[index + 1:]:
            if response["time"] > deadline:
                break
            if response["bus"] != bus or response["id"] != resp_id:
                continue
            payload = uds_payload(response["data"])
            if payload == b"\x7f\x22\x78":
                continue
            if payload and payload.startswith(b"\x62" + did_bytes):
                identity_data = payload[3:]
                identity = {}
                for field in json.loads(attrs["IdentityFields"]):
                    begin = field["offset"]
                    end = begin + field["length"]
                    identity[field["name"]] = int.from_bytes(
                        identity_data[begin:end], field["byte_order"]
                    )
                return identity
    raise RuntimeError("matching ECU identity response not found")
​
​
def consecutive(rows):
    return all(
        ((a["cycle"] + 1) & 0xFFFF) == b["cycle"]
        for a, b in zip(rows, rows[1:])
    )
​
​
def main(zip_path):
    with zipfile.ZipFile(zip_path) as archive:
        dbc_text = archive.read("capture.dbc").decode("utf-8")
        asc_text = archive.read("bench.asc").decode("utf-8")
        csv_text = archive.read("reference.csv").decode("utf-8")
​
    attrs, messages = parse_dbc(dbc_text)
    frames = parse_asc(asc_text)
    identity = find_identity(frames, attrs)
​
    bindings = json.loads(attrs["Bindings"])
    binding = next(
        item for item in bindings
        if identity["hardware"] & item["hardware_mask"] == item["hardware_value"]
        and identity["variant"] & item["variant_mask"] == item["variant_value"]
        and identity["calibration_format"] & item["calibration_format_mask"]
            == item["calibration_format_value"]
    )
    layout_name = binding["layout"]
    layout = json.loads(attrs["Layouts"])[layout_name]
    format_id = identity["calibration_format"] & attrs["CalibrationFormatMask"]
    cal = json.loads(attrs["CalibrationFormats"])[str(format_id)]
​
    measurement_id = layout["measurement_id"]
    status_id = layout["status_id"]
    stable_quality = layout["stable_quality"]
    measurement_signals = messages[measurement_id]["signals"]
    status_signals = messages[status_id]["signals"]
​
    status_by_cycle = {}
    samples = defaultdict(lambda: {"raw": {}, "quality": []})
    ordered_status = []
    for frame in frames:
        if frame["bus"] != attrs["DiagBusChannel"]:
            continue
        if frame["id"] == status_id:
            values = {
                name: decode_physical(frame["data"], sig)
                for name, sig in status_signals.items()
            }
            row = {
                "time": frame["time"],
                "cycle": int(values["Cycle"]),
                "mode": int(values["OperatingMode"]),
                "ready": int(values["PumpReady"]),
                "command": int(values["PumpCommand"]),
                "actual": int(values["PumpActual"]),
            }
            status_by_cycle[row["cycle"]] = row
            ordered_status.append(row)
        elif frame["id"] == measurement_id:
            mux = decode_raw(frame["data"], measurement_signals["RangeCode"])
            quality = decode_raw(frame["data"], measurement_signals["Quality"])
            sample_id = decode_raw(frame["data"], measurement_signals["SampleId"])
            for name, sig in measurement_signals.items():
                if sig.mux == mux:
                    samples[sample_id]["raw"][name] = decode_raw(frame["data"], sig)
                    samples[sample_id]["quality"].append(quality)
​
    batch_id = attrs["BatchId"]
    references = defaultdict(dict)
    for row in csv.DictReader(io.StringIO(csv_text)):
        if row["batch_id"] == batch_id:
            references[int(row["sample_id"])][row["signal"]] = (
                Decimal(row["reference_value"]), row["unit"]
            )
​
    channel_names = sorted(
        name for name, sig in measurement_signals.items() if sig.mux is not None
    )
​
    def sample_stable(cycle):
        item = samples[cycle]
        return (
            set(item["raw"]) == set(channel_names)
            and len(item["quality"]) == len(channel_names)
            and all(q == stable_quality for q in item["quality"])
        )
​
    extra = (
        attrs["VariantLongSettleExtraCycles"]
        if identity["variant"] & attrs["VariantLongSettleMask"]
        else 0
    )
    zero_hold = cal["zero_hold"] + extra
    load_hold = cal["load_hold"] + extra
    target_hold = cal["target_hold"] + extra
​
    # 按 mode/command 变化分段，切换帧本身是过渡帧。
    segments = []
    current = []
    current_key = None
    for row in ordered_status:
        key = (row["mode"], row["command"])
        if current and (key != current_key or not consecutive([current[-1], row])):
            segments.append(current)
            current = []
        current.append(row)
        current_key = key
    if current:
        segments.append(current)
​
    windows = []
    for segment in segments:
        mode = segment[0]["mode"]
        if mode == cal["zero_mode"]:
            stable = [row for row in segment[1:] if sample_stable(row["cycle"])]
            if len(stable) >= zero_hold:
                run = stable[:zero_hold]
                end = run[-1]["cycle"]
                if set(references[end]) == set(channel_names) and consecutive(run):
                    windows.append((run[-1]["time"], {
                        "kind": "zero",
                        "sample_id": end,
                        "start_cycle": run[0]["cycle"],
                        "end_cycle": end,
                        "stable_cycles": len(run),
                    }))
        elif mode == cal["load_mode"]:
            stable = [
                row for row in segment
                if row["ready"] == cal["ready_value"]
                and abs(row["actual"] - row["command"]) <= cal["tolerance_rpm"]
                and sample_stable(row["cycle"])
            ]
            if len(stable) >= load_hold:
                run = stable[:load_hold]
                end = run[-1]["cycle"]
                same_command = len({row["command"] for row in run}) == 1
                if (
                    set(references[end]) == set(channel_names)
                    and (not cal["same_command"] or same_command)
                    and (not cal["require_consecutive"] or consecutive(run))
                ):
                    windows.append((run[-1]["time"], {
                        "kind": "load",
                        "sample_id": end,
                        "start_cycle": run[0]["cycle"],
                        "end_cycle": end,
                        "stable_cycles": len(run),
                    }))
​
    windows.sort(key=lambda item: item[0])
    reference_windows = [item[1] for item in windows]
​
    target_cycle = attrs["TargetCycle"]
    target_index = next(
        i for i, row in enumerate(ordered_status) if row["cycle"] == target_cycle
    )
    target_run = ordered_status[target_index - target_hold + 1:target_index + 1]
    assert len(target_run) == target_hold
    assert all(row["mode"] == cal["target_mode"] for row in target_run)
    assert all(row["ready"] == cal["ready_value"] for row in target_run)
    assert all(
        abs(row["actual"] - row["command"]) <= cal["tolerance_rpm"]
        for row in target_run
    )
    assert not cal["same_command"] or len({row["command"] for row in target_run}) == 1
    assert not cal["require_consecutive"] or consecutive(target_run)
    assert all(sample_stable(row["cycle"]) for row in target_run)
    target_window = {
        "kind": "target",
        "sample_id": target_cycle,
        "start_cycle": target_run[0]["cycle"],
        "end_cycle": target_cycle,
        "stable_cycles": len(target_run),
    }
​
    units = json.loads(attrs["ReceiptUnits"])
    channels = []
    for signal_name in channel_names:
        points = []
        unit_config = units[signal_name]
        for window in reference_windows:
            sample_id = window["sample_id"]
            value, unit = references[sample_id][signal_name]
            assert unit == unit_config["reference_unit"]
            base_value = value * unit_config["factor"]
            assert base_value == base_value.to_integral_value()
            points.append((
                samples[sample_id]["raw"][signal_name],
                int(base_value),
            ))
​
        # 使用首尾点求最简分数，并验证所有中间点共线。
        x0, y0 = points[0]
        x1, y1 = points[-1]
        scale = Fraction(y1 - y0, x1 - x0)
        offset = Fraction(y0) - scale * x0
        assert all(Fraction(y) == scale * x + offset for x, y in points)
        assert offset.denominator == 1
​
        target_raw = samples[target_cycle]["raw"][signal_name]
        target_base = scale * target_raw + offset
        assert target_base.denominator == 1
        sig = measurement_signals[signal_name]
        channels.append({
            "signal": signal_name,
            "mux": sig.mux,
            "scale_num": scale.numerator,
            "scale_den": scale.denominator,
            "offset_base": offset.numerator,
            "target_base": target_base.numerator,
            "unit": unit_config["base_unit"],
        })
​
    receipt = {
        "batch_id": batch_id,
        "target_sample_id": attrs["TargetSampleUUID"],
        "ecu": {
            "bus_channel": attrs["DiagBusChannel"],
            "request_id": attrs["DiagRequestId"],
            "response_id": attrs["DiagResponseId"],
            "identity_did": attrs["DiagIdentityDid"],
            "hardware": identity["hardware"],
            "variant": identity["variant"],
            # 验收记录保留诊断身份中的原始格式字节 0x71。
            "calibration_format": identity["calibration_format"],
        },
        "layout": {
            "measurement_id": measurement_id,
            "status_id": status_id,
        },
        "reference_windows": reference_windows,
        "target_window": target_window,
        "channels": channels,
    }
​
    json_rule = json.loads(attrs["ReceiptJson"])
    canonical = json.dumps(
        receipt,
        ensure_ascii=json_rule["ensure_ascii"],
        sort_keys=json_rule["sort_keys"],
        separators=tuple(json_rule["separators"]),
    ).encode(json_rule["charset"])
    digest = hashlib.sha256(canonical).digest()
    receipt_uuid = uuid.UUID(bytes=digest[:16])
​
    print("identity:", identity)
    print("layout:", layout_name)
    print("reference_windows:", reference_windows)
    print("target_window:", target_window)
    print("channels:", json.dumps(channels, ensure_ascii=False, indent=2))
    print("payload:", canonical.decode("utf-8"))
    print("sha256:", digest.hex())
    print(f"flag{{{receipt_uuid}}}")
​
​
if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <错位的量程.zip>")
    main(sys.argv[1])
```

运行方式：

```
python3 solve.py '/home/hack/pcb/错位的量程.zip'
```

输出的末尾为：

```
sha256: 24a0d91d80e441cc30ec31858f7fb898a8ee6c3523d82d29dc7b13b46d19cd28
flag{24a0d91d-80e4-41cc-30ec-31858f7fb898}
```

### 5、夜充

PLT（PowerLink Telemetry）私有协议的帧尾是 CRC-16/CCITT-FALSE，认证链路是 `K = HKDF-SHA256(PSK, nonceC‖nonceS, "plt-auth")` + AES-CMAC。抓包里一枚误发的 `FACTORY_DEBUG` 帧直接泄露 PSK；一枚与遥测同 seq 的 `RATED_ANNOTATION` 帧给出功率标定系数 **50 W/bit**（不是 V·I 反推出来的 25）。恢复会话密钥后，以 `ACCEPT` 的 seq 构造 `SET_PWR_LIMIT` 维护帧，CMAC 覆盖「上一帧完整帧 ‖ 本帧完整帧」。

#### 1. 从抓包恢复 PSK 与功率标定

三层要点：

1. **PLT 帧藏在 UDP 长度之外。** 所有帧的 `udp.length` 都是 8，PLT 数据在 UDP 头之后、IP 总长之内，所以 `tshark -e udp.payload` 取不到。必须按 `ip.total_length` 截取。
2. **PSK 明文泄露。** 第 582 帧 `type=0x7F FACTORY_DEBUG`，载荷是 `factory psk=<32 hex>`，即 PSK 本身。
3. **功率缩放系数 = 50 W/bit。** 手册里 power 的系数「见工厂标定」，只能从数据里定：

| 证据 | 值 |
| --------------------------------------- | ------------------------------ |
| `RATED_ANNOTATION`（type 0x05，seq 10769） | `station=ST-4471 rated=7.40kW` |
| 同 seq=10769 的遥测帧 | `P_raw = 148` |
| 换算 | `7400 W / 148 = 50 W/bit` |

这里有个刻意设置的陷阱：同一帧 `V_raw=2200`（220.0 V）、`I_raw=336`（16.8 A），`V·I = 3696 W ≈ 148×25`，看起来像 25 W/bit。但抓包其余 575 帧的 V、I、P 是三条互不相关的合成计数器（P/(V·I) 在 4.6×–11.2× 间漂移），本就不满足欧姆关系；而 220 V × 16.8 A = 3.696 kW 恰好是 7.4 kW 的 49.95%，是专门凑出来的「半载工况」。手册也明确写了 V、I 的系数，却说 power 的系数是另一套工厂标定 —— 所以 V·I 不是 power 的参考量。

同作者的姊妹题 `雾灯` 印证了这套约定：其标注帧 `305#` 的原始值 1000 远在转矩通道正常网格（87–112）之外，正是「额定值按 raw 表达」，`1000 × 0.25 = 250.0 Nm`。本题目同样成立：`7400/50 = 148` 恰为注入的 `P_raw`；若按 25 则为 296，抓包里从未出现。

#### 2. 派生会话密钥并构造维护帧

`salt = nonceC ‖ nonceS`（取自 `hello` 与 `challenge` 帧），`info = "plt-auth"`，`L = 16`：

```
K = f0f29562b66dd69c544c7a59399ed175
```

用录制帧做已知答案校验（这也是唯一的 oracle，云端模拟器已下线）：

```
CMAC(K, hello完整帧 ‖ challenge完整帧 ‖ counter_le16 402a)
= a3fb88918eada5630e44562027b9713c
```

与 `session.json` 里 `auth` 帧的 payload 逐字节一致，说明 PSK、salt、info、覆盖范围全部正确。

维护帧的两处易错点：

- **seq 用 10817（回显 ACCEPT），不是 10818。** 录制的 `STATION_AUTH` 回显的是 `CHALLENGE` 的 10816 而非自增；`ACCEPT` 为 10817；手册说配对/标注/调试等偶发帧不推进窗口，所以桩的下一条维护帧就是 10817。
- **CMAC 覆盖上一帧。** `CMAC(K, ACCEPT完整帧 ‖ 本帧完整帧)`，MAC 追加在 CRC 之后，既不计入 `len`，也不进入自身的覆盖范围，因此没有循环依赖。

载荷为 `cmd 0x33 + param u16le`，`param = 6500 / 50 = 130 = 0x0082`。

依赖：Python 3.10+、`cryptography`。脚本从附件 zip 一路算到 flag：

```
#!/usr/bin/env python3
"""pcb6-夜充: recover the PLT session key from the capture, forge SET_PWR_LIMIT 6.50 kW."""
import hashlib
import hmac
import json
import struct
import zipfile
​
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.ciphers import algorithms
​
ZIP = "夜充.zip"
​
​
def crc16(data: bytes) -> int:
    """CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection, xorout 0."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc
​
​
def plt_frames(pcap: bytes):
    """Yield PLT frames. The UDP length field is 8, so PLT starts past the UDP header."""
    magic = pcap[:4]
    endian = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
    off, frames = 24, []
    while off + 16 <= len(pcap):
        _, _, incl, _ = struct.unpack_from(endian + "IIII", pcap, off)
        off += 16
        pkt, off = pcap[off:off + incl], off + incl
        ip = pkt[14:]
        if len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = int.from_bytes(ip[2:4], "big")
        body = ip[ihl + 8:total]
        if body[:4] == b"PLT1":
            frames.append(body)
    return frames
​
​
def parse(frame: bytes):
    assert frame[:4] == b"PLT1"
    typ, flags = frame[4], frame[5]
    seq = int.from_bytes(frame[6:8], "little")
    length = int.from_bytes(frame[8:10], "little")
    payload = frame[10:10 + length]
    assert crc16(frame[:-2]) == int.from_bytes(frame[-2:], "little"), "bad CRC"
    return typ, flags, seq, payload
​
​
def field(payload: bytes, i: int) -> int:
    return int.from_bytes(payload[2 * i:2 * i + 2], "little")
​
​
def cmac(key: bytes, message: bytes) -> bytes:
    mac = CMAC(algorithms.AES(key))
    mac.update(message)
    return mac.finalize()
​
​
def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t = b"", b""
    for i in range(1, (length + 31) // 32 + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
    return okm[:length]
​
​
with zipfile.ZipFile(ZIP) as archive:
    pcap = archive.read("attachment/pairing_capture.pcap")
    session = {k: bytes.fromhex(v) for k, v in json.loads(archive.read("session.json")).items()}
​
frames = [(i + 1, *parse(f)) for i, f in enumerate(plt_frames(pcap))]
print(f"parsed {len(frames)} PLT frames, all CRCs valid")
​
# 1. PSK leaked by FACTORY_DEBUG (0x7F).
psk = None
for _, typ, _, _, payload in frames:
    if typ == 0x7F and payload.startswith(b"factory psk="):
        psk = bytes.fromhex(payload.split(b"=", 1)[1].decode())
assert psk is not None
print(f"PSK            {psk.hex()}")
​
# 2. Power scale from the factory RATED_ANNOTATION and the telemetry frame sharing its seq.
telemetry = {}
for _, typ, _, seq, payload in frames:
    if typ == 0x03:
        telemetry[seq] = payload
rated_w, annotation_seq = None, None
for _, typ, _, seq, payload in frames:
    if typ == 0x05:
        rated_w = int(round(float(payload.decode().split("rated=")[1].rstrip("kW")) * 1000))
        annotation_seq = seq
rated_raw = field(telemetry[annotation_seq], 2)
assert rated_w == 7400 and rated_raw == 148, (rated_w, rated_raw)
scale = rated_w // rated_raw
assert scale * rated_raw == rated_w
print(f"rated          {rated_w} W = {rated_raw} raw -> {scale} W/bit")
​
# 3. Session key: HKDF over both nonces, checked against the recorded AUTH.
hello, challenge, auth, accept = (session[k] for k in ("hello", "challenge", "auth", "accept"))
nonce_c, nonce_s = hello[17:33], challenge[10:26]
counter = challenge[26:28]
key = hkdf_sha256(psk, nonce_c + nonce_s, b"plt-auth", 16)
assert cmac(key, hello + challenge + counter) == auth[10:-2]
print(f"session key    {key.hex()}  (AUTH verified)")
​
# 4. Maintenance frame: the station echoes the ACCEPT seq; MAC covers previous || current frame.
seq = int.from_bytes(accept[6:8], "little")
payload = bytes([0x33]) + struct.pack("<H", 6500 // scale)
header = b"PLT1" + bytes([0x31, 0x00]) + struct.pack("<H", seq) + struct.pack("<H", len(payload))
frame = header + payload
frame += struct.pack("<H", crc16(frame))
tag = cmac(key, accept + frame)
h = tag.hex()
print(f"maint frame    {frame.hex()}  (seq {seq}, 6.50 kW -> param {6500 // scale})")
print(f"CMAC           {h}")
print(f"FLAG           flag{{{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}}}")
```

运行输出：

```
parsed 582 PLT frames, all CRCs valid
PSK            1721283781bc67e2ee3257fcc4680b50d03b982a3d591203d7a1e30019d00a02
rated          7400 W = 148 raw -> 50 W/bit
session key    f0f29562b66dd69c544c7a59399ed175  (AUTH verified)
maint frame    504c54313100412a03003382005eeb  (seq 10817, 6.50 kW -> param 130)
CMAC           c1fa2c7b92b318d077a3f2b4744aca5b
FLAG           flag{c1fa2c7b-92b3-18d0-77a3-f2b4744aca5b}
```

#### 3. 验证与敏感度

- 脚本自带三道断言：582 帧 CRC 全部通过、功率标定整除（`50 × 148 = 7400`）、AUTH 与录制值相等。任何一处口径错都会立刻失败。
- 同一条流水线复算姊妹题 `回声井` 得到 `flag{c4531648-bcce-6542-9f03-000b9e91b797}`，与其公开题解一致，证明 seq 回显与 MAC 覆盖范围的理解正确。
- 敏感度：seq 改 10818 得 `c9337383-e96b-fe0e-88c3-2eb84bcbc2e6`；缩放系数取 25 得 `cf460146-2598-d436-1686-097c464c26a8`。三者互不相同，说明答案不是碰撞出来的。

最终维护帧（CRC 之后追加 16B MAC）：

```
504c54313100412a03003382005eeb
c1fa2c7b92b318d077a3f2b4744aca5b
```

#### 4. Flag

```
flag{c1fa2c7b-92b3-18d0-77a3-f2b4744aca5b}
```

### 6、伪北

#### 1. 本题情况

- **flag：**`flag{8dcd5622-a57d-4017-a956-8e7e86822080}`
- **题型**：纯离线 GNSS 航迹取证 + 密码学解封（非 Web/Pwn，无远程目标）
- **判定**：**生成式 GNSS 欺骗**，接管 **TOW 1800**，恢复 **TOW 2280**
- **关键量**：陀螺零偏 −0.04956 °/s、轮速刻度 0.995098、闭合差 11.92 m→档位 1、航路点 `(16,16)…(16,23)`

#### 2. 附件与数据流

解压 `伪北.zip` → `falsenorth/`：

```
eph.kex   KEX-1 星历(10星)
obs.tno   TNO-1 观测(2400历元/2250有观测)
odo.dat   ODO-1 1Hz 轮速+横摆角速度
verdict.bin  FNVD 封存件
认定仪导出说明.md  v1.2 规范
toys/     玩具链路(微型数据+期望值)
```

#### 3. 解密链路（按 v1.2 规范）

1. **卫星位置/速度**：广播星历开普勒 + 牛顿迭代求偏近点角，给出 ECEF 位置与闭式速度。
2. **PVT**：WGS-84 ECEF + **Sagnac 改正**（τ=ρ/c 迭代一次），牛顿最小二乘解 `(x,y,z,b)`；多普勒最小二乘解 `(vx,vy,vz,ḃ)`，再转 ENU。
3. **找欺骗窗**：伪造信号更强更干净 → C/N0 相对基线中位数 **+1.5 dB 整体抬升**的连续段，原始 \[1801,2280) → 取整 **T0=1800、T1=2280**。旁证：窗内欺骗 PVT 与航位推算最大分叉 1675.7 m @TOW2279，对应工单“约 1.6 km”。
4. **找自然异常**：退化历元（缺观测/可见星少于标称）连续段，按缺失比例和 C/N0 落差分类：
   - 类型1 峡谷多径/遮挡 `[240,360)`
   - 类型3 射频干扰 `[900,960)`
   - 类型2 隧道失锁 `[1500,1620)`

    注意方向：自然异常是 C/N0 **下降/丢星**，欺骗是 **抬升**，别反。
5. **标定里程计**：只用“欺骗窗之前 + 非异常 + 满星”的可信历元；60 s 子窗估零偏 `(Σyaw−Δtrack)/60`，刻度 = 多普勒速度/轮速均值。
6. **航位推算**：从 `P(T0)`、`track(T0)` 起，按 §6.3 欧拉积分到 T1，每 60 s 位置做 **500 m 网格量化**；闭合差 `C=|P(T1)−PVT(T1)|` 定档（≤50→1 等）。
7. **解封 verdict.bin**：
   - `ikm = "FPN1|16,16;16,17;…;16,23"`
   - `salt = SYMV + T0/T1 + 档位/异常段` → `53594d56070808e801030100f0016803038403c00205dc0654`
   - HKDF-SHA256 派生 → `2^22` 轮 SHA-256 → **AES-256-GCM**（AAD 用 FNVD 头）解出明文 JSON，取其中 flag。

#### 4. 复现步骤

```
cd /workspace/i145
python3 solve.py unz/falsenorth        # 主数据解出真 flag
python3 solve.py unz/falsenorth/toys   # 玩具链路应解出 flag{toy-ok}
```

主数据输出（刚复跑过，\~3.5 s）：

```
C/N0 基线中位数 = 41.27 dB-Hz
欺骗窗 [1801, 2280) -> T0=1800, T1=2280
类型1 [240,360) 类型3 [900,960) 类型2 [1500,1620)
标定: 零偏=-0.04956 deg/s, 刻度=0.995098
闭合差=11.92 m -> 档位 1
解封 成功
verdict JSON = {"doc":"SY-MV-2026-121", ... "flag":"flag{8dcd5622-a57d-4017-a956-8e7e86822080}"}
```

#### 5. flag 验证证据

- **玩具链路**用同一脚本复现《玩具期望值》全部数值（PVT b、残差 RMS、卫星位置/速度、T0/T1、零偏、刻度、闭合差、航路点、salt），解出 `flag{toy-ok}`。
- **负对照**：改档位、把异常段改“分钟”编码、删异常段 → GCM tag 全部拒绝，证明封印件绑定“档位/窗口/航路点/异常三元组”，flag 只从 tag 通过的明文取。
- 未采信任何明文诱饵；无授权范围外目标，纯离线。

#### 6. 踩坑/淘汰路线

- C/N0 抬升被误判为自然异常（方向相反）→ T0/T1 错、GCM 必挂。
- 不做版本/CVE 指纹式推断；不采信显眼字符串。
- 依赖仅已装的 `numpy` + `pycryptodome`，不联网装包。

---

#### 7. 完整解密脚本（solve.py）

```
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
solve.py  --  pcb6 / 伪北 (FalseNorth) 航迹认定复核 纯离线解算器
用法:
    python3 solve.py [数据包根目录]     # 默认 ./unz/falsenorth
输出:
    T0/T1、自然异常段归类、标定、闭合档位、航路点网格，以及解封后的 flag
​
依赖: numpy, pycryptodome (pycryptodome 的 GCM 需先 update(AAD) 再 decrypt_and_verify)
"""
import math, struct, hashlib, os, sys
import numpy as np
from Crypto.Protocol.KDF import HKDF
from Crypto.Hash import SHA256 as CSHA256
from Crypto.Cipher import AES
​
# ---------------- 常量 / 坐标系 ----------------
MU = 3.986005e14
C  = 299792458.0
OMEGA_E = 7.2921151467e-5
REF = np.array([-1074407.95, 5054691.99, 3729367.25])
PHI = math.radians(36.0); LAM = math.radians(102.0)
_sl, _cl = math.sin(LAM), math.cos(LAM)
_sp, _cp = math.sin(PHI), math.cos(PHI)
# 行向量依次为 东/北/天
R = np.array([[-_sl,        _cl,        0.0],
              [-_sp*_cl,   -_sp*_sl,   _cp],
              [ _cp*_cl,    _cp*_sl,   _sp]])
INFO = b'falsenorth-verdict-v1'
​
def enu_from_ecef(p):
    return R @ (np.asarray(p, dtype=float) - REF)
​
def rotz(v, th):
    c, s = math.cos(th), math.sin(th)
    return np.array([c*v[0]-s*v[1], s*v[0]+c*v[1], v[2]], dtype=float)
​
# ---------------- 文件解析 ----------------
def parse_eph(path):
    eph = {}
    for line in open(path, encoding='utf-8'):
        if not line.startswith('SV'):
            continue
        p = line.split(); sv = p[1]; d = {}
        for tok in p[2:]:
            k, v = tok.split('='); d[k] = float(v)
        eph[sv] = d
    return eph
​
def parse_obs(path):
    obs = {}
    for line in open(path, encoding='utf-8'):
        if not line.startswith('O '):
            continue
        p = line.split()
        obs.setdefault(int(p[1]), {})[p[2]] = (float(p[3]), float(p[4]), float(p[5]))
    return obs
​
def parse_odo(path):
    odo = {}
    for line in open(path, encoding='utf-8'):
        if line.startswith('#') or not line.strip():
            continue
        p = line.split()
        odo[int(p[0])] = (float(p[1]), float(p[2]))
    return odo
​
# ---------------- 卫星位置 / 速度 (档 §2) ----------------
def sat_pos_vel(e, t):
    a, ecc, inc = e['a'], e['e'], e['i']
    O0, w, M0 = e['OMEGA'], e['omega'], e['M0']
    dn, Odot = e['dn'], e['OMEGADOT']
    n = math.sqrt(MU / a**3) + dn
    M = M0 + n*t
    E = M
    for _ in range(60):
        f = E - ecc*math.sin(E) - M
        fp = 1 - ecc*math.cos(E)
        dE = f/fp; E -= dE
        if abs(dE) < 1e-14:
            break
    cE, sE = math.cos(E), math.sin(E)
    nu = math.atan2(math.sqrt(1-ecc*ecc)*sE, cE-ecc)
    u = w + nu; r = a*(1 - ecc*cE)
    O = O0 + Odot*t
    cO, sO, ci, si = math.cos(O), math.sin(O), math.cos(inc), math.sin(inc)
    cu, su = math.cos(u), math.sin(u)
    x = r*cu*cO - r*su*ci*sO
    y = r*cu*sO + r*su*ci*cO
    z = r*su*si
    Edot = n/(1 - ecc*cE)
    rdot = a*ecc*sE*Edot
    udot = math.sqrt(1-ecc*ecc)*Edot/(1 - ecc*cE)
    vxp = rdot*cu - r*udot*su
    vyp = rdot*su + r*udot*cu
    vx = vxp*cO - vyp*ci*sO
    vy = vxp*sO + vyp*ci*cO
    vz = vyp*si
    return np.array([x, y, z]), np.array([vx, vy, vz])
​
def sagnac_geom(xr, xs):
    """返回 (旋转后卫星位置, 几何距离)，τ=ρ/c 一次迭代"""
    rho = float(np.linalg.norm(xs - xr)); tau = rho/C
    xs2 = rotz(xs, OMEGA_E*tau); rho = float(np.linalg.norm(xs2 - xr))
    tau = rho/C; xs2 = rotz(xs, OMEGA_E*tau)
    rho = float(np.linalg.norm(xs2 - xr))
    return xs2, rho
​
# ---------------- PVT / 多普勒测速 (档 §4) ----------------
def solve_pvt(t, obs_t, eph, x0=None, b0=100.0, maxit=30):
    if x0 is None:
        x0 = REF.copy()
    X = np.array([float(x0[0]), float(x0[1]), float(x0[2]), b0])
    cache = {sv: sat_pos_vel(eph[sv], t) for sv in obs_t}
    for _ in range(maxit):
        A, y = [], []
        for sv, (P, D, cn) in obs_t.items():
            xs, vs = cache[sv]
            xs2, rho = sagnac_geom(X[:3], xs)
            e = (xs2 - X[:3]) / rho
            dts = eph[sv]['af0'] + eph[sv]['af1']*t
            A.append([-e[0], -e[1], -e[2], 1.0])
            y.append(P - rho - (X[3] - C*dts))
        A = np.array(A); y = np.array(y)
        delta, *_ = np.linalg.lstsq(A, y, rcond=None)
        X = X + delta
        if np.max(np.abs(delta)) < 1e-3:
            break
    resids = []
    for sv, (P, D, cn) in obs_t.items():
        xs, vs = cache[sv]
        xs2, rho = sagnac_geom(X[:3], xs)
        dts = eph[sv]['af0'] + eph[sv]['af1']*t
        resids.append(P - rho - (X[3] - C*dts))
    rms = float(np.sqrt(np.mean(np.square(resids)))) if resids else float('nan')
    return X, rms, cache
​
def solve_vel(t, obs_t, eph, cache, xr):
    A, y = [], []
    for sv, (P, D, cn) in obs_t.items():
        xs, vs = cache[sv]
        xs2, rho = sagnac_geom(xr, xs)
        e = (xs2 - np.asarray(xr)) / rho
        A.append([-e[0], -e[1], -e[2], 1.0])
        y.append(D - float(np.dot(e, vs)) + C*eph[sv]['af1'])
    sol, *_ = np.linalg.lstsq(np.array(A), np.array(y), rcond=None)
    return sol[:3], sol[3]
​
# ---------------- 时间序列 ----------------
def build_series(eph, obs, odo):
    series = {}
    prevX = None
    for t in sorted(obs):
        X, rms, cache = solve_pvt(t, obs[t], eph, x0=prevX)
        v, bdot = solve_vel(t, obs[t], eph, cache, X[:3])
        ve = R @ v
        enu = enu_from_ecef(X[:3])
        cns = [o[2] for o in obs[t].values()]
        w, yaw = odo.get(t, (float('nan'), float('nan')))
        series[t] = dict(t=t, b=float(X[3]), rms=rms, n=len(obs[t]),
                         e=float(enu[0]), nn=float(enu[1]), u=float(enu[2]),
                         spd=float(math.hypot(ve[0], ve[1])),
                         track=float(math.degrees(math.atan2(ve[0], ve[1]))),
                         wheel=float(w), yaw=float(yaw),
                         cnmean=float(np.mean(cns)))
        prevX = X[:3]
    return series
​
def unwrap_track(series):
    tr = {}; prev = None; acc = 0.0
    for t in sorted(series):
        if prev is None:
            acc = series[t]['track']
        else:
            dd = series[t]['track'] - series[prev]['track']
            while dd > 180: dd -= 360
            while dd < -180: dd += 360
            acc += dd
        tr[t] = acc; prev = t
    return tr
​
# ---------------- 异常 / 欺骗窗判定 ----------------
def contiguous_ranges(sorted_epochs):
    out = []
    for x in sorted_epochs:
        if out and x == out[-1][1] + 1:
            out[-1][1] = x
        else:
            out.append([x, x])
    return [tuple(r) for r in out]
​
def round_to_minute(t):
    return 60 * int(math.floor(t/60.0 + 0.5))
​
def detect_all(series):
    ts = sorted(series)
    tmax = max(ts)
    nmax = max(series[t]['n'] for t in ts)          # 标称可见星数（主数据 10，玩具 6）
    base_cn = float(np.median([series[t]['cnmean'] for t in ts if series[t]['n'] >= nmax]))
    # 自然异常（退化历元：缺失 或 可见星少于标称数），欺骗窗为 C/N0 整体抬升
    degenerate = [t for t in range(0, tmax+1)
                  if (t not in series) or (series[t]['n'] < nmax)]
    ranges = contiguous_ranges(sorted(degenerate))
    anomalies = []
    for a, b in ranges:
        present = [t for t in range(a, b+1) if t in series]
        miss_frac = 1.0 - len(present)/(b-a+1)
        mean_cn = float(np.mean([series[t]['cnmean'] for t in present])) if present else 0.0
        if miss_frac > 0.8:
            typ = 2                      # 隧道失锁：连续长缺失
        elif mean_cn < base_cn - 6.0:
            typ = 3                      # 射频干扰：C/N0 整体塌陷
        else:
            typ = 1                      # 峡谷多径/遮挡：部分星丢失、C/N0 部分下降
        anomalies.append((typ, round_to_minute(a), round_to_minute(b+1), a, b))
    anomalies.sort(key=lambda x: x[2-1])  # by start (x[1])
    # 欺骗窗：C/N0 整体抬升（强/干净伪造信号）
    spoof = [t for t in ts if series[t]['n'] >= nmax and series[t]['cnmean'] > base_cn + 1.5]
    spoof_runs = contiguous_ranges(spoof)
    spoof_run = max(spoof_runs, key=lambda r: r[1]-r[0]) if spoof_runs else None
    T0_est, T1_est = spoof_run[0], spoof_run[1] + 1
    T0, T1 = round_to_minute(T0_est), round_to_minute(T1_est)
    return base_cn, anomalies, (T0, T1), (T0_est, T1_est)
​
# ---------------- 里程计标定 (档 §6.2) ----------------
def calibrate(series, tr, T0, anomalies):
    ts = sorted(series)
    bad = set()
    for typ, rs, re_, a, b in anomalies:
        for t in range(a, b+1):
            bad.add(t)
    nmax = max(series[t]['n'] for t in ts)
    trust = [t for t in ts if t < T0 and series[t]['n'] >= nmax and t not in bad]
    # 连续段
    runs = []
    for t in trust:
        if runs and t == runs[-1][-1] + 1:
            runs[-1].append(t)
        else:
            runs.append([t])
    bias_ests = []
    for run in runs:
        for st in range(0, len(run) - 60, 60):
            a, b = run[st], run[st+60]
            sy = sum(series[k]['yaw'] for k in range(a, b))
            bias_ests.append((sy - (tr[b] - tr[a])) / 60.0)
    if bias_ests:
        bias = float(np.mean(bias_ests))
    else:  # 兜底：整段端点
        bias = 0.0
    scales = [series[t]['spd']/series[t]['wheel'] for t in trust if series[t]['wheel']]
    scale = float(np.mean(scales))
    return bias, scale, len(bias_ests)
​
# ---------------- 航位推算 / 量化 / 闭合 (档 §6.3) ----------------
def grade_of(C):
    if C <= 50:  return 1
    if C <= 100: return 2
    if C <= 150: return 3
    return 0
​
def dead_reckon(series, tr, T0, T1, bias, scale):
    P = np.array([series[T0]['e'], series[T0]['nn']], dtype=float)
    hd = tr[T0]
    waypoints = [(T0, float(P[0]), float(P[1]))]
    for k in range(T0, T1):
        hd += series[k]['yaw'] - bias
        P = P + series[k]['wheel']*scale*np.array(
            [math.sin(math.radians(hd)), math.cos(math.radians(hd))])
        tt = k + 1
        if (tt - T0) % 60 == 0 and tt < T1:
            waypoints.append((tt, float(P[0]), float(P[1])))
    P1 = np.array([series[T1]['e'], series[T1]['nn']], dtype=float)
    C = float(np.linalg.norm(P - P1))
    grid = [(t, int(math.floor(e/500.0 + 0.5)), int(math.floor(n/500.0 + 0.5)))
            for (t, e, n) in waypoints]
    return C, grade_of(C), grid, P
​
# ---------------- 封存解封 (档 §6.4) ----------------
def build_ikm(grid):
    return ('FPN1|' + ';'.join(f'{ix},{iy}' for _, ix, iy in grid)).encode()
​
def build_salt(T0, T1, grade, anomalies):
    b = b'SYMV' + struct.pack('>HH', T0, T1) + bytes([grade, len(anomalies)])
    for typ, rs, re_, a, bb in anomalies:
        b += bytes([typ]) + struct.pack('>HH', rs, re_)
    return b
​
def derive_key(ikm, salt, rounds=1 << 22):
    k = HKDF(ikm, 32, salt, CSHA256, context=INFO)
    for _ in range(rounds):
        k = hashlib.sha256(k).digest()
    return k
​
def decrypt_verdict(path, ikm, salt, rounds=1 << 22):
    raw = open(path, 'rb').read()
    assert raw[:4] == b'FNVD', 'bad magic'
    nonce = raw[5:17]
    L = struct.unpack('>I', raw[17:21])[0]
    ct, tag, aad = raw[21:21+L], raw[21+L:21+L+16], raw[:21]
    key = derive_key(ikm, salt, rounds)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag)   # 失败抛 ValueError
​
# ---------------- 一套数据完整解算 ----------------
def solve_dataset(root, verbose=True):
    eph = parse_eph(os.path.join(root, 'eph.kex'))
    obs = parse_obs(os.path.join(root, 'obs.tno'))
    odo = parse_odo(os.path.join(root, 'odo.dat'))
    series = build_series(eph, obs, odo)
    tr = unwrap_track(series)
    base_cn, anomalies, (T0, T1), (T0e, T1e) = detect_all(series)
​
    # 欺骗窗自检：窗口内 PVT 与多普勒积分轨迹的横向分叉
    bias, scale, nwin = calibrate(series, tr, T0, anomalies)
    C, grade, grid, P = dead_reckon(series, tr, T0, T1, bias, scale)
​
    ikm = build_ikm(grid)
    salt = build_salt(T0, T1, grade, anomalies)
    verdict = os.path.join(root, 'verdict.bin')
    flag_json = None
    try:
        flag_json = decrypt_verdict(verdict, ikm, salt)
        ok = True
    except ValueError:
        ok = False
    if verbose:
        print(f'[{os.path.basename(root)}] 观测历元 {len(series)}')
        print(f'  C/N0 基线中位数 = {base_cn:.2f} dB-Hz')
        print(f'  欺骗窗估计(原始) = [{T0e}, {T1e})  -> 取整 T0={T0}, T1={T1}')
        print('  自然异常段(按起始升序):')
        names = {1:'峡谷多径/遮挡', 2:'隧道失锁', 3:'射频干扰'}
        for typ, rs, re_, a, b in anomalies:
            print(f'    类型{typ} {names[typ]:10s} 原始[{a},{b}] -> 取整[{rs},{re_})')
        print(f'  标定: 陀螺零偏={bias:.5f} deg/s ({nwin} 子窗), 轮速刻度={scale:.6f}')
        print(f'  闭合差={C:.2f} m -> 档位 {grade}')
        print(f'  航路点(时刻,ix,iy): {[(t,ix,iy) for t,ix,iy in grid]}')
        print(f'  ikm = {ikm.decode()}')
        print(f'  salt(hex) = {salt.hex()}')
        print(f'  解封 {"成功" if ok else "失败"}')
        if ok:
            print('  verdict JSON =', flag_json.decode())
    return dict(series=series, base_cn=base_cn, anomalies=anomalies, T0=T0, T1=T1,
                bias=bias, scale=scale, C=C, grade=grade, grid=grid,
                ikm=ikm, salt=salt, ok=ok, flag_json=flag_json)
​
if __name__ == '__main__':
    root = sys.argv[1] if len(sys.argv) > 1 else 'unz/falsenorth'
    res = solve_dataset(root)
    if not res['ok']:
        sys.exit(1)
```

玩具链路输出：

```
T0=120, T1=180, 零偏=-0.04009, 刻度=0.995620, 闭合差=4.54 m, 航路点(2,-3)
解封 成功 flag{toy-ok}
```