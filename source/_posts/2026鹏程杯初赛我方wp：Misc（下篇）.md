---
title: 2026鹏程杯初赛我方wp：Misc（下篇）
date: 2026-12-10 18:25:00
description: 完结
categories: 技术
tags: []
content_blocks: []
---
# 2026pcb初赛我方wp：Misc（下篇）

## 目录

- [7、独奏节点](#misc-07)
- [8、回声井](#misc-08)
- [9、换防](#misc-09)
- [10、转向零位](#misc-10)
- [11、重影路口](#misc-11)
- [12、诊断长帧的会话边界](#misc-12)

## Misc

### 7、独奏节点

#### 1. 基本信息

| 项目 | 内容 |
| ---- | ------------------------------------------------------------------------------ |
| 题目 | pcb6-独奏节点 |
| 目标 | `http://192.168.18.20:23510`（控制台）、`tcp://192.168.18.20:23511`（只读总线监视） |
| 题型 | 汽车 CAN 总线协议逆向 + 轻量密码学 + 嵌入式事件驱动 DSL 编程 + 硬实时时序 |
| flag | `13127be8d81946a58727a1793b543f19` |
| 验证 | 本实例两段式握手实时产生的 `code2` 被 `/verify` 接受，返回的 work 信封经 §5.2 HMAC 校验通过并解出上述 32 位 hex |

---

#### 2. 题型判断

本题不是纯 Web，也不是纯逆向：

1. HTTP 控制台只是入口，唯一能"在总线里说话"的方式是上传一个 **RSL 脚本节点**（类 CAPL 的事件驱动 DSL）；
2. 需依据 `network.dbc` 与台架手册还原 `0x5E0~0x5E3` 的位布局（Intel/Motorola 混用）与 SecOC 两段式件级激活握手；
3. 需从 UDS seed 与工装 TLV 双材料派生 `K_act`，自实现 **Speck32/64**，在脚本内解出 `code1`、派生 `K2`、再解出 `code2`；
4. 两个 50 ms 应答窗必须由同一在网脚本连续完成，且 RSL 的 `output()` 是**同步投递**，存在同步重入陷阱；
5. 最后用 `code2` 到 `/verify` 兑换 work 信封，按手册 §5.2 链式 `scrypt` + HMAC-CTR 解封 flag。

---

#### 3. 环境与信息收集

##### 3.1 档案区（全部匿名只读 GET）

```
BASE=http://192.168.18.20:23510
for f in 台架手册.html RSL语言手册.html network.dbc 换件记录.html 节点地址表.html eol_trace.rst fixture_cfg.bin; do
  curl -s "$BASE/archives/$f" -o "$f"
done
```

| 档案 | 用途 |
| ----------------- | ------------------------------------------ |
| `台架手册.html` | SecOC 附录、freshness、Speck、§5.1 算例、§5.2 信封 |
| `RSL语言手册.html` | RSL 语法（variables/message/msTimer/数组/while） |
| `network.dbc` | `0x5E0–0x5E3` 位布局 |
| `换件记录.html` | `disc=0x5`、模块 VDC2-13-3355 |
| `节点地址表.html` | 脚本节点 `0x0EA0`、VDC-2 `0x0E80` |
| `eol_trace.rst` | 产线验收轨迹（UDS seed + 两段握手） |
| `fixture_cfg.bin` | 工装配置 TLV（材料 B） |

##### 3.2 `fixture_cfg.bin`

magic `RSFX`，count=5，物理顺序不保证升序：

```
12 08 4b224013c3b3b0b8        tag 0x12 工装密钥件
11 04 9c39a24e                tag 0x11 工装序列号
1f 03 5e32f2                  tag 0x1f 填充
1f 06 e94a0f59c60a            tag 0x1f 填充
13 10 3372602e503a6e552dc6728c03cdc81e   tag 0x13 标定参数
```

##### 3.3 DBC 关键位布局

```
0x5E0 FRESH(Motorola): trip@7|8, roll@15|16, sess@31|4, heart@27|4
0x5E1 ACT_REQ(Intel):  cmd@0|4, ctr_hi@4|12, disc@16|4, hop@24|32, ncecho@56|8
0x5E3 ACT_CHAL(Intel): cmd@0|4, trip@4|8, roll@12|16, sess@28|4, nonce@32|16, chstage@48|4
0x5E2 ACT_RCPT(Intel): nonce@0|16, stage@16|4, status@20|4, enc@24|32
```

关键细节：`ctr_hi` 是 **12 位、跨 3 个半字节**： `(b0>>4) | ((b1&0xF)<<4) | ((b1>>4)<<8)`，漏掉最高半字节会把 `0x120` 误算成 `0x020`。

---

#### 4. 解题思路

```
档案只读拉取
  → K_act（UDS seed + fixture TLV）
  → 自实现 Speck32/64，用手册 §5.1 向量 + EOL 轨迹逐帧自检
  → 只读监视口被动旁证 K_act 与 freshness 编码
  → 编写 RSL v2 节点（状态先置位再 output）
  → POST /scripts 部署 → /scripts/current/log 取 nonce2/code2
  → POST /verify 兑换 work 信封
  → §5.2 链式 scrypt + HMAC-CTR 解封 → 32 位 hex flag
```

---

#### 5. 关键步骤

##### 5.1 恢复 `K_act`

- 材料 A：EOL 轨迹 `7E2#08 67 11 D4AFCDBF4982` → seed = `d4afcdbf4982`；
- 材料 B：

```
  fixture_cfg.bin
```

按

标签序

取

```
  0x11/0x12/0x13
```

：

```
  T = 9c39a24e ‖ 4b224013c3b3b0b8 ‖ 3372602e503a6e552dc6728c03cdc81e
```

- 派生：

```
  K_act = SHA256(seed ‖ "ACT" ‖ T)[0:8] = ab54418b82b95d45
  k0,l0,l1,l2 = 0x54AB, 0x8B41, 0xB982, 0x455D   # 16 位小端
```

##### 5.2 Speck32/64 与 EOL 轨迹自检

实现：32 位块 `x=高16,y=低16`，22 轮，α=7、β=2。

用恢复出的 `K_act` 复算轨迹中**已被 VDC-2 接受**的全部帧：

```
§5.1 Speck vectors: PASS（7/7）
  K_rec1^d=92899afa837b8226  enc1^d=0xC723F849
  K2^d=2d6a1f3e247f69f1      hop2^d=0x37E5973A
  K_rec2^d=55dfd424f3ea8ea6  enc2^d=0x22F4D204
  Speck32/64 official=0xA86842F2

EOL trace: PASS（13/13）
  段一触发 fresh=0x1200C42 hop=0xF061C7C0 ctr_hi=0x120
  段一挑战回显 trip/roll/sess=12/00C4/3（触发 sess 2 +1）
  段一应答 fresh=0x1200C53 hop=0x2A56D6B7 ncecho=0x2E
  段一回执 nonce=0x2E79 enc=0x7136FCCD → code1=0x2CB3BE status=0
  K2 = 4241e8fd1541780c
  段二触发 fresh=0x1200D23 hop=0xD616E515
  段二挑战回显 trip/roll/sess=12/00D2/4
  段二应答 fresh=0x1200D34 hop=0xC31AE888
  段二回执 nonce=0xDDD0 enc=0x52091563 → code2=0x8C35D0 status=0
```

协议模型：

```
freshness(28b) = trip<<20 | roll<<4 | sess
触发 hop       = Enc(K, (freshness<<4)|disc=5)
接受触发       → sess+1，挑战帧回显 trip/roll/sess 与 16 位 nonce
应答 hop       = Enc(K, (freshness_echo 且 roll+1)<<4|5)，ncecho = nonce>>8
段一回执       → K_rec1 = E(0x52EC^nonce) ‖ E(0x43C1^nonce)，解出 code1
段二滚动密钥   → K2 = E(code1^0x5354) ‖ E(code1^0x4142)
段二回执       → 解出 code2
```

> EOL 轨迹里的 `code1=0x2CB3BE`、`code2=0x8C35D0` 是 2026-10-14 的历史一次性码，仅用于模型自检，不能拿去 `/verify`。

##### 5.3 实网协议确认（零注入）

通过 `tcp://192.168.18.20:23511` 被动采样，实时触发帧 hop 与模型逐位一致：

| 实时帧 | `(freshness<<4) | 5` | 复算 hop |  | --- | --- | --- |  | `5E1#6152052169E62C00` | `0x5263C7D5`（fresh=0x05263C7D,trip=0x52,roll=0x63C7,sess=0xD） | `0x2CE66921` |  | `5E1#6152051277B09A00` | `0x526B65A5`（fresh=0x0526B65A） | `0x9AB07712` |  | `5E1#615205C4476D5D00` | 对应挑战 roll=0x6A39/sess=0x9 | 与模型一致 |

同时确认接受触发后挑战帧 `sess = 触发 sess + 1`。

##### 5.4 v1 失败根因与 v2 修正

v1 在 `on message 0x5E0` 中先 `output()` 再置状态。实网证明 `output()` 为**同步投递**：VDC-2 立即回 `0x5E3` 并同步重入脚本，此时状态仍为 0，导致未发 cmd=2 应答 → 50 ms 窗超时 → NACK。

证据：日志 `t1→nack` 约 **51.8 ms**；总线严格 `5E1→5E3→5E2(status=0xF)`。

v2 修正：

1. 所有状态**先置位再** `output()`；
2. 按状态分派（不依赖 `chstage`）；
3. NACK 时 `setTimer 30s` 退避重试；
4. 脚本内实现 Speck 的 `setKey/encBlk/decBlk` 与 `code1/K2/code2` 全部运算；
5. 增加 C/R 诊断日志。

状态机：`0 初始 → 1 段一触发已发 → 2 段一应答已发 → 3 code1/K2 已得 → 4 段二触发已发 → 5 段二应答已发 → 6 成功；7 NACK 退避`。

离线验证：RSL 解释器 + VDC 模型回放，单场景 `code1/code2` 全对；相位/退避压力 `80/80`、`sess` 回绕 `6/6`、内置模型 `240/240` 全过。

##### 5.5 实网利用

**部署 v2：**

```
curl -s -X POST "$BASE/scripts" \
  -H 'Content-Type: text/plain; charset=utf-8' \
  --data-binary @rsl_node_v2.rsl
```

实测：

```
HTTP/1.1 200 OK
{"ok": true, "deploy_id": "d409205842"}
```

`GET /scripts/current` 确认 `src_bytes=6000`、`deployed=true`。

> 部署限速：`GET /status` 的 `deploy_budget_left` 实测部署前后均为 `0`，但距上次部署超过 30 分钟仍可成功部署。因此该字段不能作为唯一判据；`solve.py` 已改为直接尝试部署，失败再按 `--wait` 轮询。

**取段二验收码（**`/scripts/current/log`**）：**

```
[256529923.3ms] C  0x1 0x3 0x1 0x9438 0x52 0x7E2C 0xB
[256529932.0ms] R  0x2 0x1 0x0 0x9438
[256529953.7ms] s1ok 0x26F85A
[256530175.4ms] C  0x4 0x3 0x2 0xDFB5 0x52 0x7E2D 0xC
[256530183.4ms] R  0x5 0x2 0x0 0xDFB5
[256530204.5ms] s2ok
[256530204.6ms] nonce2 0xDFB5
[256530204.6ms] code2  0xBFB642
[256530204.6ms] status 0x0
```

本实例：`nonce1=0x9438`、`code1=0x26F85A`；`nonce2=0xDFB5`、`code2=0xBFB642`；应答窗约 12 ms / 22 ms。

`/verify`**：**

```
curl -s -X POST "$BASE/verify" -d 'nonce=DFB5&code=BFB642'
HTTP/1.1 200 OK
{"ok": true, "message": "receipt accepted; acceptance code sealed in work envelope",
 "work": {"kdf": "scrypt-chain", "n": 16384, "r": 8, "p": 1, "iters": 200,
          "salt": "7b1e4c0a93d2f58e6a2c1d40b7f9e3a6", "blob": "..."}}
```

**§5.2 解封：**

`blob = nonce(16B) ‖ ct ‖ tag(32B)`。实机链索引为 **0 基**（手册文字为 1 基）：

```
pw = salt
for i = 0 .. iters-1:
    pw = scrypt(pw, salt = salt ‖ i.to_bytes(8,"big"), n=16384, r=8, p=1, dklen=32)
key = pw
校验: HMAC-SHA256(key, "mac"‖nonce‖ct) == tag
解密: pt = ct XOR HMAC-SHA256(key, "enc"‖nonce‖ctr(4B BE))
```

实测：

```
key = cf0fe50f26bc179fffa2e6e8a8083ab1b0a2a486eecff05a3a927bde74601f60
MAC ok
pt  = 13127be8d81946a58727a1793b543f19
```

##### 5.6 真实性判定

1. `/verify` 接受的是本实例两段握手实时产生的 `code2`（与回执 nonce 对应，`status=0`）；
2. 返回信封的 HMAC-SHA256 tag 在本机按公开 §5.2 链密钥**逐字节校验通过**；
3. 解出值为 32 位 hex。故该 flag 为真实验收码，非诱饵。

---

#### 6. 复现

产物：`solve.py`（sha256 `018da8c16254937758956807cb266ea79d0d1f94843c4db13825e7a691776231`）、`rsl_node_v2.rsl`（`0c1099e2c0e1c27e6fcc57db813f17915ba9c9ea4e9f1ac1e3a3a5bf0de7ac44`）、档案副本。

```
# 离线全链路自检（只读拉档案 + 向量/轨迹/握手/信封）
python3 solve.py --selfcheck
​
# 纯本地自检
python3 solve.py --selfcheck --no-fetch
​
# 独立解封已有 work 信封
python3 solve.py --work verify1.json --expect 13127be8d81946a58727a1793b543f19
​
# 实网一键复现：尝试部署 v2 → 取 nonce2/code2 → /verify → 解封
python3 solve.py --wait
```

离线自检实测：`§5.1 7/7、EOL 13/13、handshake 240/240、§5.2 envelope 2/2，selfcheck PASS`。

---

#### 7. 关键失败路线及淘汰依据

| 路线 | 淘汰依据 |
| ---------------------------- | -------------------------------------------------- |
| 向 23511 注入 CAN 帧 | 手册明确只读、写即断开，属操作红线，全程未做 |
| 重放 EOL 轨迹帧 | `0x5E1` 只认当前 trip/roll/sess 计数，轨迹为 2026-10-14 历史状态 |
| 猜/枚举 `code2` | 24 位一次性随机；`enc2` 的密钥 `K2` 由段一回执的 `code1` 派生，外部不可得 |
| 外部 HTTP 配合握手 | 两个 50 ms 窗必须由同一在网脚本连续完成 |
| v1 脚本（状态后置） | 同步重入导致状态未置位，实网 NACK，`t1→nack` 约 51.8 ms |
| 只发不收的脚本 | 50 ms 内收不到挑战/回执即超窗 |
| 把轨迹 `code2=0x8C35D0` 当 flag | 历史一次性码，`/verify` 只认当前实例回执 |
| 仅凭 `deploy_budget_left` 判断部署 | 实测显示 `0` 时，距上次部署超过 30 分钟仍可部署 |

#### 8. 附录：solve.py（完整可复现脚本）

```
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pcb6-独奏节点  ·  自包含解题脚本（RS-HIL 3200 / CZ-T06 / VDC-2 件级功能激活）
​
用法：
  python3 solve.py --selfcheck              # 离线自检（只读拉档案 + 纯本地计算，不部署）
  python3 solve.py --selfcheck --no-fetch   # 纯离线（只用本目录已落盘档案）
  python3 solve.py --wait                   # 实网完整流程（尝试部署 v2→取 code2→/verify→解封）
  python3 solve.py --skip-deploy            # 假设当前已部署 v2，直接从日志取 code2
  python3 solve.py --work work.json         # 只解封一个已有的工作量信封
  python3 solve.py --work synth_work.json --expect 0123456789abcdef0123456789abcdef
​
流程（对应手册 RS-HIL3200-UM-07）：
  1) 档案区只读下载 eol_trace.rst / fixture_cfg.bin / network.dbc / 两份手册
  2) 附录 A：K_act = SHA256(seed_A || "ACT" || T[0x11]||T[0x12]||T[0x13])[0:8]
  3) §5.1 固定算例校验 Speck32/64 实现（K_rec1/enc1/K2/hop2/K_rec2/enc2）
  4) 用 EOL 轨迹逐帧复算两段握手（触发/应答 hop、回执 code1/code2）
  5) 本地两段握手模型（脚本状态机 + VDC-2 模型）端到端回放
  6) §5.2 工作量信封解封自检（合成信封，已知明文）
  7) 实网：POST /scripts 部署 v2 RSL → GET /scripts/current/log 取 nonce2/code2
           → POST /verify → 解封 work 得 flag
"""
import sys, os, re, json, time, hmac, hashlib, argparse, urllib.request, urllib.parse, urllib.error
​
BASE = "http://192.168.18.20:23510"
HERE = os.path.dirname(os.path.abspath(__file__))
​
ARCHIVES = [
    "eol_trace.rst", "fixture_cfg.bin", "network.dbc",
    "\u53f0\u67b6\u624b\u518c.html",                 # 台架手册.html
    "RSL\u8bed\u8a00\u624b\u518c.html",              # RSL语言手册.html
    "\u6362\u4ef6\u8bb0\u5f55.html",                 # 换件记录.html
    "\u8282\u70b9\u5730\u5740\u8868.html",           # 节点地址表.html
]
​
# ------------------------------------------------------------------ logging
def log(msg):
    print("[%s] %s" % (time.strftime('%H:%M:%S'), msg), flush=True)
​
# ------------------------------------------------------------------ Speck32/64
M16 = 0xFFFF
def ror16(v, n):
    n &= 15
    return ((v >> n) | (v << (16 - n))) & M16 if n else v & M16
def rol16(v, n):
    n &= 15
    return ((v << n) | (v >> (16 - n))) & M16 if n else v & M16
def speck_key_schedule(kb):
    """64-bit key bytes -> 22 round keys; k0,l0,l1,l2 little-endian 16-bit words."""
    k0 = int.from_bytes(kb[0:2], 'little'); l0 = int.from_bytes(kb[2:4], 'little')
    l1 = int.from_bytes(kb[4:6], 'little'); l2 = int.from_bytes(kb[6:8], 'little')
    rk = [k0 & M16]; w = [l0 & M16, l1 & M16, l2 & M16]
    for i in range(21):
        nl = (((rk[i] + ror16(w[0], 7)) & M16) ^ i) & M16
        rk.append((rol16(rk[i], 2) ^ nl) & M16)
        w = [w[1], w[2], nl]
    return rk
def speck_enc(block, kb):
    rk = speck_key_schedule(kb); x = (block >> 16) & M16; y = block & M16
    for i in range(22):
        x = (((ror16(x, 7) + y) & M16) ^ rk[i]) & M16
        y = (rol16(y, 2) ^ x) & M16
    return (x << 16) | y
def speck_dec(block, kb):
    rk = speck_key_schedule(kb); x = (block >> 16) & M16; y = block & M16
    for i in range(21, -1, -1):
        y = ror16(y ^ x, 2)
        x = rol16(((x ^ rk[i]) - y) & M16, 7)
    return (x << 16) | y
​
# ------------------------------------------------------------------ HTTP helpers
def http_get(url, timeout=20):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.read()
def http_post(url, data, ctype='application/x-www-form-urlencoded', timeout=120):
    req = urllib.request.Request(url, data=data, headers={'Content-Type': ctype}, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')
def get_json(url):
    return json.loads(http_get(url).decode('utf-8'))
​
# ------------------------------------------------------------------ archives (read-only)
def fetch_archives(base):
    ok = True
    for name in ARCHIVES:
        url = base.rstrip('/') + '/archives/' + urllib.parse.quote(name)
        local = os.path.join(HERE, name)
        try:
            data = http_get(url)
            with open(local, 'wb') as f:
                f.write(data)
            log("archives ok: %-24s %5d B sha256=%s" % (name, len(data), hashlib.sha256(data).hexdigest()[:16]))
        except Exception as e:
            if os.path.exists(local):
                log("archives FAIL %s (%s); using local copy" % (name, e))
            else:
                log("archives FAIL %s (%s); MISSING" % (name, e)); ok = False
    return ok
​
def load_local(name):
    p = os.path.join(HERE, name)
    return open(p, 'rb').read() if os.path.exists(p) else None
​
# ------------------------------------------------------------------ K_act (Appendix A)
def derive_kact(fixture, trace_text):
    """材料A = UDS 0x27 响应 seed(6B)；材料B = fixture TLV 0x11/0x12/0x13 按标签序拼接。"""
    m = re.search(r'7E2#086711([0-9A-Fa-f]{12})', trace_text)
    if not m:
        m = re.search(r'7E2#([0-9A-Fa-f]+)', trace_text)
    raw = bytes.fromhex(m.group(1))
    seed = raw[3:9] if len(raw) >= 9 else raw[:6]
    if len(seed) != 6:
        raise ValueError("bad UDS seed")
    if fixture[:4] != b'RSFX':
        raise ValueError("bad fixture magic")
    cnt = int.from_bytes(fixture[4:6], 'big'); pos = 6; tags = {}
    for _ in range(cnt):
        tag = fixture[pos]; ln = fixture[pos + 1]; val = fixture[pos + 2:pos + 2 + ln]
        pos += 2 + ln
        tags[tag] = val
    T = tags[0x11] + tags[0x12] + tags[0x13]
    K = hashlib.sha256(seed + b'ACT' + T).digest()[:8]
    return K, seed, T
​
# ------------------------------------------------------------------ DBC decode (manual §2)
def dec_fresh(b):
    return dict(trip=b[0], roll=(b[1] << 8) | b[2], sess=b[3] >> 4, heart=b[3] & 0xF)
def dec_req(b):
    return dict(cmd=b[0] & 0xF,
                ctr_hi=(b[0] >> 4) | ((b[1] & 0xF) << 4) | ((b[1] >> 4) << 8),
                disc=b[2] & 0xF, hop=int.from_bytes(b[3:7], 'little'), ncecho=b[7])
def dec_chal(b):
    return dict(cmd=b[0] & 0xF, trip=(b[0] >> 4) | ((b[1] & 0xF) << 4),
                roll=(b[1] >> 4) | (b[2] << 4) | ((b[3] & 0xF) << 12),
                sess=b[3] >> 4, nonce=int.from_bytes(b[4:6], 'little'), chstage=b[6] & 0xF)
def dec_rcpt(b):
    return dict(nonce=int.from_bytes(b[0:2], 'little'), stage=b[2] & 0xF,
                status=b[2] >> 4, enc=int.from_bytes(b[3:7], 'little'))
​
def parse_frames(trace_text):
    out = []
    for line in trace_text.splitlines():
        m = re.search(r'(?:^|\s)(5E[0-3])#([0-9A-Fa-f]{16})', line)
        if m:
            out.append((m.group(1), bytes.fromhex(m.group(2)), line))
    return out
​
def fresh28(trip, roll, sess):
    return ((trip & 0xFF) << 20) | ((roll & 0xFFFF) << 4) | (sess & 0xF)
​
def eol_selfcheck(trace_text, K):
    """用 EOL 轨迹逐帧验证 K_act、两段握手与 code1/code2 解出。"""
    fr = parse_frames(trace_text)
    checks = []
    def add(name, cond, detail):
        checks.append((name, bool(cond), detail))
​
    # 最近一条 FRESH
    last_fresh = None
    trig1 = ans1 = chal1 = rcpt1 = None
    trig2 = ans2 = chal2 = rcpt2 = None
    fresh_before_2 = None
    for cid, b, _ in fr:
        if cid == '5E0':
            last_fresh = dec_fresh(b)
        elif cid == '5E1':
            r = dec_req(b)
            r['fresh_ctx'] = dict(last_fresh) if last_fresh else None
            if r['cmd'] == 1 and trig1 is None: trig1 = r
            elif r['cmd'] == 2 and ans1 is None: ans1 = r
            elif r['cmd'] == 5 and trig2 is None: trig2 = r; fresh_before_2 = dict(last_fresh) if last_fresh else None
            elif r['cmd'] == 6 and ans2 is None: ans2 = r
        elif cid == '5E3':
            c = dec_chal(b)
            if c['chstage'] == 1 and chal1 is None: chal1 = c
            elif c['chstage'] == 2 and chal2 is None: chal2 = c
        elif cid == '5E2':
            r = dec_rcpt(b)
            if r['stage'] == 1 and rcpt1 is None: rcpt1 = r
            elif r['stage'] == 2 and rcpt2 is None: rcpt2 = r
​
    add("frames found", all(x is not None for x in (trig1, ans1, chal1, rcpt1, trig2, ans2, chal2, rcpt2)),
        "trig1/ans1/chal1/rcpt1/trig2/ans2/chal2/rcpt2 all present")
​
    # stage-1 trigger
    if trig1 and trig1['fresh_ctx']:
        f1 = fresh28(**{k: trig1['fresh_ctx'][k] for k in ('trip', 'roll', 'sess')})
        add("stage1 trigger hop", trig1['hop'] == speck_enc(((f1 << 4) | trig1['disc']) & 0xFFFFFFFF, K),
            "fresh=0x%07X hop=0x%08X ctr_hi=0x%03X" % (f1, trig1['hop'], trig1['ctr_hi']))
        add("stage1 trigger ctr_hi", trig1['ctr_hi'] == ((f1 >> 16) & 0xFFF), "0x%03X" % trig1['ctr_hi'])
    # stage-1 challenge echo：VDC-2 接受触发时会话半字节 +1
    if chal1 and trig1 and trig1['fresh_ctx']:
        c = trig1['fresh_ctx']
        add("stage1 challenge echo",
            (chal1['trip'], chal1['roll'], chal1['sess']) == (c['trip'], c['roll'], (c['sess'] + 1) & 0xF),
            "chal trip/roll/sess=%02X/%04X/%X (trigger sess %X +1)" %
            (chal1['trip'], chal1['roll'], chal1['sess'], c['sess']))
    # stage-1 answer (echo + roll 1)
    if ans1 and chal1:
        f = fresh28(chal1['trip'], (chal1['roll'] + 1) & 0xFFFF, chal1['sess'])
        add("stage1 answer hop", ans1['hop'] == speck_enc(((f << 4) | ans1['disc']) & 0xFFFFFFFF, K),
            "fresh=0x%07X hop=0x%08X" % (f, ans1['hop']))
        add("stage1 answer ncecho", ans1['ncecho'] == ((chal1['nonce'] >> 8) & 0xFF),
            "ncecho=0x%02X nonce=0x%04X" % (ans1['ncecho'], chal1['nonce']))
    # stage-1 receipt -> code1 -> K2
    code1 = K2 = None
    if rcpt1 and chal1:
        n1 = rcpt1['nonce']
        Krec1 = speck_enc(0x52EC ^ n1, K).to_bytes(4, 'little') + speck_enc(0x43C1 ^ n1, K).to_bytes(4, 'little')
        blk = speck_dec(rcpt1['enc'], Krec1)
        code1 = (blk >> 8) & 0xFFFFFF
        add("stage1 receipt", rcpt1['status'] == 0 and (blk & 0xFF) == 0,
            "nonce=0x%04X enc=0x%08X blk=0x%08X code1=0x%06X status=%d" %
            (n1, rcpt1['enc'], blk, code1, blk & 0xFF))
        K2 = (speck_enc(code1 ^ 0x5354, K).to_bytes(4, 'little') +
              speck_enc(code1 ^ 0x4142, K).to_bytes(4, 'little'))
        add("K2 derived", True, "code1=0x%06X K2=%s" % (code1, K2.hex()))
    # stage-2 trigger
    if trig2 and fresh_before_2 and K2:
        f2 = fresh28(**{k: fresh_before_2[k] for k in ('trip', 'roll', 'sess')})
        add("stage2 trigger hop", trig2['hop'] == speck_enc(((f2 << 4) | trig2['disc']) & 0xFFFFFFFF, K2),
            "fresh=0x%07X hop=0x%08X" % (f2, trig2['hop']))
    # stage-2 challenge echo（同样 sess 比触发时 +1）
    if chal2 and fresh_before_2:
        add("stage2 challenge echo", (chal2['trip'], chal2['roll'], chal2['sess']) ==
            (fresh_before_2['trip'], fresh_before_2['roll'], (fresh_before_2['sess'] + 1) & 0xF),
            "chal trip/roll/sess=%02X/%04X/%X (trigger sess %X +1)" %
            (chal2['trip'], chal2['roll'], chal2['sess'], fresh_before_2['sess']))
    # stage-2 answer
    if ans2 and chal2 and K2:
        f = fresh28(chal2['trip'], (chal2['roll'] + 1) & 0xFFFF, chal2['sess'])
        add("stage2 answer hop", ans2['hop'] == speck_enc(((f << 4) | ans2['disc']) & 0xFFFFFFFF, K2),
            "fresh=0x%07X hop=0x%08X sess_echo=0x%X" % (f, ans2['hop'], chal2['sess']))
        add("stage2 answer ncecho", ans2['ncecho'] == ((chal2['nonce'] >> 8) & 0xFF),
            "ncecho=0x%02X nonce=0x%04X" % (ans2['ncecho'], chal2['nonce']))
    # stage-2 receipt -> code2
    code2 = None
    if rcpt2 and chal2 and K2:
        n2 = rcpt2['nonce']
        Krec2 = speck_enc(0x52EC ^ n2, K2).to_bytes(4, 'little') + speck_enc(0x43C1 ^ n2, K2).to_bytes(4, 'little')
        blk2 = speck_dec(rcpt2['enc'], Krec2)
        code2 = (blk2 >> 8) & 0xFFFFFF
        add("stage2 receipt", rcpt2['status'] == 0 and (blk2 & 0xFF) == 0,
            "nonce=0x%04X enc=0x%08X blk=0x%08X code2=0x%06X status=%d" %
            (n2, rcpt2['enc'], blk2, code2, blk2 & 0xFF))
​
    ok = all(c[1] for c in checks)
    return ok, checks, dict(code1=code1, K2=K2, code2=code2)
​
# ------------------------------------------------------------------ §5.1 fixed vectors
def vector_selfcheck():
    Kd = bytes.fromhex('0001080910111819')
    checks = []
    Kr1 = (speck_enc(0x52EC ^ 0x1234, Kd).to_bytes(4, 'little') +
           speck_enc(0x43C1 ^ 0x1234, Kd).to_bytes(4, 'little'))
    checks.append(("K_rec1^d", Kr1.hex() == '92899afa837b8226', Kr1.hex()))
    e1 = speck_enc((0x0ABCDE << 8) | 0, Kr1)
    checks.append(("enc1^d", e1 == 0xC723F849, "0x%08X" % e1))
    K2d = (speck_enc(0x0ABCDE ^ 0x5354, Kd).to_bytes(4, 'little') +
           speck_enc(0x0ABCDE ^ 0x4142, Kd).to_bytes(4, 'little'))
    checks.append(("K2^d", K2d.hex() == '2d6a1f3e247f69f1', K2d.hex()))
    h2 = speck_enc((0x1200D23 << 4) | 5, K2d)
    checks.append(("hop2^d", h2 == 0x37E5973A, "0x%08X" % h2))
    Kr2 = (speck_enc(0x52EC ^ 0x5678, K2d).to_bytes(4, 'little') +
           speck_enc(0x43C1 ^ 0x5678, K2d).to_bytes(4, 'little'))
    checks.append(("K_rec2^d", Kr2.hex() == '55dfd424f3ea8ea6', Kr2.hex()))
    e2 = speck_enc((0x112233 << 8) | 0, Kr2)
    checks.append(("enc2^d", e2 == 0x22F4D204, "0x%08X" % e2))
    # 官方 Speck32/64 测试向量（打印序 1918 1110 0908 0100 -> 密钥字节 0001 0809 1011 1819）
    tv = speck_enc((0x6574 << 16) | 0x694C, bytes.fromhex('0001080910111819'))
    checks.append(("Speck32/64 official", tv == 0xA86842F2, "0x%08X" % tv))
    return all(c[1] for c in checks), checks
​
# ------------------------------------------------------------------ §5.2 work envelope
def unseal(work):
    n = int(work['n']); r = int(work['r']); p = int(work['p']); iters = int(work['iters'])
    salt = bytes.fromhex(re.sub(r'^0x', '', work['salt']))
    blob = bytes.fromhex(re.sub(r'^0x', '', work['blob']))
    nonce, ct, tag = blob[:16], blob[16:-32], blob[-32:]
    def _chain(start):
        pw = salt; t0 = time.time()
        for k in range(iters):
            i = start + k
            pw = hashlib.scrypt(pw, salt=salt + i.to_bytes(8, 'big'), n=n, r=r, p=p, dklen=32)
            if iters >= 5 and (k + 1) % max(1, iters // 5) == 0:
                log("  scrypt[%d-base] %d/%d  %.2fs" % (start, k + 1, iters, time.time() - t0))
        mac = hmac.new(pw, b'mac' + nonce + ct, hashlib.sha256).digest()
        return pw, hmac.compare_digest(mac, tag)
    # 实网校准（意图 #282）：服务器实现用 0 基链索引 i=0..iters-1；
    # 手册 §5.2 的 1 基表述作为兼容回退（合成信封仍按 1 基生成）。
    pw, ok = _chain(0)
    if not ok:
        pw2, ok = _chain(1)
        if not ok:
            raise RuntimeError("work MAC verification failed")
        pw = pw2
    ks = b''; ctr = 0
    while len(ks) < len(ct):
        ks += hmac.new(pw, b'enc' + nonce + ctr.to_bytes(4, 'big'), hashlib.sha256).digest(); ctr += 1
    return bytes(a ^ b for a, b in zip(ct, ks[:len(ct)]))
​
def seal(flag, iters=3, n=16384, r=8, p=1):
    salt = os.urandom(16); pw = salt
    for i in range(1, iters + 1):
        pw = hashlib.scrypt(pw, salt=salt + i.to_bytes(8, 'big'), n=n, r=r, p=p, dklen=32)
    nonce = os.urandom(16); ks = b''; ctr = 0
    while len(ks) < len(flag):
        ks += hmac.new(pw, b'enc' + nonce + ctr.to_bytes(4, 'big'), hashlib.sha256).digest(); ctr += 1
    ct = bytes(a ^ b for a, b in zip(flag, ks))
    tag = hmac.new(pw, b'mac' + nonce + ct, hashlib.sha256).digest()
    return {"kdf": "scrypt", "n": n, "r": r, "p": p, "iters": iters,
            "salt": "0x" + salt.hex(), "blob": "0x" + (nonce + ct + tag).hex()}
​
def envelope_selfcheck():
    flag = b'0123456789abcdef0123456789abcdef'
    w = seal(flag, iters=3)
    got = unseal(w)
    checks = [("synthetic seal/unseal", got == flag, got.decode())]
    # 若存在已落盘的合成信封 synth_work.json，也做一次（i185 生成，明文为同一测试值）
    p = os.path.join(HERE, 'synth_work.json')
    if os.path.exists(p):
        try:
            wr = json.load(open(p)); wr = wr.get('work', wr)
            got2 = unseal(wr)
            checks.append(("synth_work.json", got2 == flag, got2.decode('ascii', 'replace')))
        except Exception as e:
            checks.append(("synth_work.json", False, str(e)))
    return all(c[1] for c in checks), checks
​
# ------------------------------------------------------------------ local handshake model (script v2 logic + VDC-2)
class VDC2(object):
    def __init__(self, trip, roll, sess, K, code1=None, code2=None, nonce1=None, nonce2=None):
        self.trip = trip; self.roll = roll; self.sess = sess
        self.K = K; self.K2 = None
        self.code1 = 0xABCDEF if code1 is None else code1
        self.code2 = 0x123456 if code2 is None else code2
        self.nonce1 = 0x1234 if nonce1 is None else nonce1
        self.nonce2 = 0x5678 if nonce2 is None else nonce2
        self.state = 'IDLE'; self.recv_time = None
    def fresh(self):
        return fresh28(self.trip, self.roll, self.sess)
    def tick(self):
        self.roll = (self.roll + 1) & 0xFFFF
    def handle(self, cmd, ctr_hi, disc, hop, ncecho, now):
        out = []
        if self.state == 'IDLE' and cmd == 1:
            f = self.fresh()
            if disc == 5 and hop == speck_enc(((f << 4) | disc) & 0xFFFFFFFF, self.K) \
                    and ctr_hi == ((f >> 16) & 0xFFF):
                self.sess = (self.sess + 1) & 0xF
                self.state = 'CHAL1'
                out.append((0x5E3, dict(cmd=3, trip=self.trip, roll=self.roll, sess=self.sess,
                                        nonce=self.nonce1, chstage=1)))
            else:
                out.append((0x5E2, dict(nonce=0, stage=0, status=15, enc=0)))
        elif self.state == 'CHAL1' and cmd == 2:
            f = fresh28(self.trip, (self.roll + 1) & 0xFFFF, self.sess)
            if hop == speck_enc(((f << 4) | disc) & 0xFFFFFFFF, self.K) and ncecho == ((self.nonce1 >> 8) & 0xFF):
                Kr = (speck_enc(0x52EC ^ self.nonce1, self.K).to_bytes(4, 'little') +
                      speck_enc(0x43C1 ^ self.nonce1, self.K).to_bytes(4, 'little'))
                enc = speck_enc((self.code1 << 8) | 0, Kr)
                out.append((0x5E2, dict(nonce=self.nonce1, stage=1, status=0, enc=enc)))
                self.K2 = (speck_enc(self.code1 ^ 0x5354, self.K).to_bytes(4, 'little') +
                           speck_enc(self.code1 ^ 0x4142, self.K).to_bytes(4, 'little'))
                self.state = 'WAIT2'; self.recv_time = now
            else:
                out.append((0x5E2, dict(nonce=0, stage=0, status=15, enc=0))); self.state = 'IDLE'
        elif self.state == 'WAIT2' and cmd == 5:
            f = self.fresh()
            if now - self.recv_time <= 10000 and disc == 5 and \
                    hop == speck_enc(((f << 4) | disc) & 0xFFFFFFFF, self.K2) and \
                    ctr_hi == ((f >> 16) & 0xFFF):
                self.sess = (self.sess + 1) & 0xF
                self.state = 'CHAL2'
                out.append((0x5E3, dict(cmd=3, trip=self.trip, roll=self.roll, sess=self.sess,
                                        nonce=self.nonce2, chstage=2)))
            else:
                out.append((0x5E2, dict(nonce=0, stage=0, status=15, enc=0))); self.state = 'IDLE'
        elif self.state == 'CHAL2' and cmd == 6:
            f = fresh28(self.trip, (self.roll + 1) & 0xFFFF, self.sess)
            if hop == speck_enc(((f << 4) | disc) & 0xFFFFFFFF, self.K2) and ncecho == ((self.nonce2 >> 8) & 0xFF):
                Kr = (speck_enc(0x52EC ^ self.nonce2, self.K2).to_bytes(4, 'little') +
                      speck_enc(0x43C1 ^ self.nonce2, self.K2).to_bytes(4, 'little'))
                enc = speck_enc((self.code2 << 8) | 0, Kr)
                out.append((0x5E2, dict(nonce=self.nonce2, stage=2, status=0, enc=enc)))
                self.state = 'DONE'
            else:
                out.append((0x5E2, dict(nonce=0, stage=0, status=15, enc=0))); self.state = 'IDLE'
        return out
​
class ScriptV2(object):
    """rsl_node_v2.rsl 的等价 Python 模型：所有状态先置位再 output（重入安全）。"""
    def __init__(self, K):
        self.K = K; self.K2 = None; self.state = 0
        self.fresh = 0; self.code1 = 0; self.code2 = 0; self.nonce2 = 0
    def on_fresh(self, trip, roll, sess, now, vdc_handle):
        self.fresh = fresh28(trip, roll, sess)
        if self.state == 0:
            hop = speck_enc(((self.fresh << 4) | 5) & 0xFFFFFFFF, self.K)
            self.state = 1
            return [(1, (self.fresh >> 16) & 0xFFF, 5, hop, 0)]
        if self.state == 3:
            hop = speck_enc(((self.fresh << 4) | 5) & 0xFFFFFFFF, self.K2)
            self.state = 4
            return [(5, (self.fresh >> 16) & 0xFFF, 5, hop, 0)]
        return []
    def on_chal(self, chal):
        if self.state == 1 and chal['chstage'] == 1:
            f = fresh28(chal['trip'], (chal['roll'] + 1) & 0xFFFF, chal['sess'])
            hop = speck_enc(((f << 4) | 5) & 0xFFFFFFFF, self.K)
            self.state = 2
            return [(2, (f >> 16) & 0xFFF, 5, hop, (chal['nonce'] >> 8) & 0xFF)]
        if self.state == 4 and chal['chstage'] == 2:
            f = fresh28(chal['trip'], (chal['roll'] + 1) & 0xFFFF, chal['sess'])
            hop = speck_enc(((f << 4) | 5) & 0xFFFFFFFF, self.K2)
            self.state = 5
            return [(6, (f >> 16) & 0xFFF, 5, hop, (chal['nonce'] >> 8) & 0xFF)]
        return []
    def on_rcpt(self, r):
        if r['status'] != 0:
            self.state = 7
        elif r['stage'] == 1 and self.state == 2:
            Kr = (speck_enc(0x52EC ^ r['nonce'], self.K).to_bytes(4, 'little') +
                  speck_enc(0x43C1 ^ r['nonce'], self.K).to_bytes(4, 'little'))
            blk = speck_dec(r['enc'], Kr)
            self.code1 = (blk >> 8) & 0xFFFFFF
            self.K2 = (speck_enc(self.code1 ^ 0x5354, self.K).to_bytes(4, 'little') +
                       speck_enc(self.code1 ^ 0x4142, self.K).to_bytes(4, 'little'))
            self.state = 3
        elif r['stage'] == 2 and self.state == 5:
            Kr = (speck_enc(0x52EC ^ r['nonce'], self.K2).to_bytes(4, 'little') +
                  speck_enc(0x43C1 ^ r['nonce'], self.K2).to_bytes(4, 'little'))
            blk = speck_dec(r['enc'], Kr)
            self.code2 = (blk >> 8) & 0xFFFFFF
            self.nonce2 = r['nonce']
            self.state = 6
​
def simulate_handshake(phase_ms, trip, roll0, sess0, K, code1, code2, max_ms=60000):
    vdc = VDC2(trip, roll0, sess0, K, code1=code1, code2=code2)
    sc = ScriptV2(K)
    now = 0; next_b = phase_ms
    while now <= max_ms:
        if now >= next_b:
            # FRESH broadcast
            reqs = sc.on_fresh(vdc.trip, vdc.roll, vdc.sess, now, None)
            for (cmd, ctr_hi, disc, hop, ncecho) in reqs:
                out = vdc.handle(cmd, ctr_hi, disc, hop, ncecho, now)
                for mid, sig in out:
                    if mid == 0x5E3:
                        for (c2, ct2, d2, h2, n2) in sc.on_chal(sig):
                            out2 = vdc.handle(c2, ct2, d2, h2, n2, now)
                            for m3, s3 in out2:
                                if m3 == 0x5E2:
                                    sc.on_rcpt(s3)
            if sc.state == 6:
                return True, now, sc, vdc
            vdc.tick(); next_b += 200
            if next_b <= now:
                next_b = now + 200
        now += 1
    return False, now, sc, vdc
​
def model_selfcheck(K):
    checks = []
    fails = []
    ok = 0
    for phase in range(0, 200, 10):
        for sess in (0, 0xE, 0xF):
            for roll in (0, 0x52C9, 0x6300, 0xFFF0):
                good, now, sc, vdc = simulate_handshake(phase, 0x52, roll, sess, K, 0xABC123, 0x654321)
                if good and sc.code1 == vdc.code1 and sc.code2 == vdc.code2 and sc.nonce2 == vdc.nonce2:
                    ok += 1
                else:
                    fails.append((phase, sess, roll, now, sc.state, vdc.state))
    checks.append(("handshake model 240 trials", ok == 240, "ok=%d fail=%d %s" % (ok, len(fails), fails[:3])))
    return all(c[1] for c in checks), checks
​
# ------------------------------------------------------------------ v2 RSL source (embedded)
RSL_V2 = r'''// RS-HIL 3200 RSL node v2: VDC-2 two-stage activation handshake
// changes: state transition BEFORE output (re-entrancy safe), dispatch by state not chstage, diagnostics
variables {
  dword g_state = 0;
  dword g_entry = 0;
  dword g_trip = 0;
  dword g_roll = 0;
  dword g_sess = 0;
  dword g_fresh = 0;
  dword g_ans = 0;
  dword g_hop = 0;
  dword g_e1 = 0;
  dword g_e2 = 0;
  dword g_blk = 0;
  dword g_code1 = 0;
  dword g_code2 = 0;
  dword g_k2a = 0;
  dword g_k2b = 0;
  dword g_k2c = 0;
  dword g_k2d = 0;
  dword g_k0 = 0;
  dword g_k1 = 0;
  dword g_k2 = 0;
  dword g_k3 = 0;
  dword g_rk[22];
}
​
message 0x5E1 actMsg;
msTimer bkTimer;
​
dword ror7(dword v) {
  return ((v >> 7) | ((v << 9) & 0xFFFF)) & 0xFFFF;
}
​
dword rol2(dword v) {
  return ((v << 2) | (v >> 14)) & 0xFFFF;
}
​
dword ror2(dword v) {
  return ((v >> 2) | ((v << 14) & 0xFFFF)) & 0xFFFF;
}
​
dword rol7(dword v) {
  return ((v << 7) | (v >> 9)) & 0xFFFF;
}
​
dword setKey() {
  dword k0;
  dword l0;
  dword l1;
  dword l2;
  dword i;
  dword nl;
  dword w1;
  dword w2;
  dword w3;
  k0 = g_k0 & 0xFFFF;
  l0 = g_k1 & 0xFFFF;
  l1 = g_k2 & 0xFFFF;
  l2 = g_k3 & 0xFFFF;
  g_rk[0] = k0;
  w1 = l0;
  w2 = l1;
  w3 = l2;
  i = 0;
  while (i < 21) {
    nl = (((g_rk[i] + ror7(w1)) & 0xFFFF) ^ i) & 0xFFFF;
    g_rk[i + 1] = (rol2(g_rk[i]) ^ nl) & 0xFFFF;
    w1 = w2;
    w2 = w3;
    w3 = nl;
    i = i + 1;
  }
  return 0;
}
​
dword encBlk(dword blk) {
  dword x;
  dword y;
  dword i;
  x = (blk >> 16) & 0xFFFF;
  y = blk & 0xFFFF;
  i = 0;
  while (i < 22) {
    x = (((ror7(x) + y) & 0xFFFF) ^ g_rk[i]) & 0xFFFF;
    y = (rol2(y) ^ x) & 0xFFFF;
    i = i + 1;
  }
  return (x << 16) | y;
}
​
dword decBlk(dword blk) {
  dword x;
  dword y;
  dword i;
  x = (blk >> 16) & 0xFFFF;
  y = blk & 0xFFFF;
  i = 22;
  while (i > 0) {
    i = i - 1;
    y = ror2(y ^ x);
    x = rol7(((x ^ g_rk[i]) - y) & 0xFFFF);
  }
  return (x << 16) | y;
}
​
on start {
  g_state = 0;
  write("boot");
}
​
on message 0x5E0 {
  g_entry = g_state;
  g_trip = this.trip;
  g_roll = this.roll;
  g_sess = this.sess;
  if (g_entry == 0) {
    g_fresh = ((g_trip << 20) | (g_roll << 4) | g_sess) & 0x0FFFFFFF;
    g_k0 = 0x54AB;
    g_k1 = 0x8B41;
    g_k2 = 0xB982;
    g_k3 = 0x455D;
    setKey();
    g_hop = encBlk((g_fresh << 4) | 5);
    actMsg.cmd = 1;
    actMsg.ctr_hi = (g_fresh >> 16) & 0xFFF;
    actMsg.disc = 5;
    actMsg.hop = g_hop;
    actMsg.ncecho = 0;
    g_state = 1;
    output(actMsg);
    write("t1");
    writehex(g_fresh);
  }
  if (g_entry == 3) {
    g_fresh = ((g_trip << 20) | (g_roll << 4) | g_sess) & 0x0FFFFFFF;
    g_k0 = g_k2a;
    g_k1 = g_k2b;
    g_k2 = g_k2c;
    g_k3 = g_k2d;
    setKey();
    g_hop = encBlk((g_fresh << 4) | 5);
    actMsg.cmd = 5;
    actMsg.ctr_hi = (g_fresh >> 16) & 0xFFF;
    actMsg.disc = 5;
    actMsg.hop = g_hop;
    actMsg.ncecho = 0;
    g_state = 4;
    output(actMsg);
    write("t2");
    writehex(g_fresh);
  }
}
​
on message 0x5E3 {
  g_entry = g_state;
  write("C");
  writehex(g_entry);
  writehex(this.cmd);
  writehex(this.chstage);
  writehex(this.nonce);
  writehex(this.trip);
  writehex(this.roll);
  writehex(this.sess);
  if (g_entry == 1) {
    g_ans = ((this.trip << 20) | (((this.roll + 1) & 0xFFFF) << 4) | this.sess) & 0x0FFFFFFF;
    g_k0 = 0x54AB;
    g_k1 = 0x8B41;
    g_k2 = 0xB982;
    g_k3 = 0x455D;
    setKey();
    g_hop = encBlk((g_ans << 4) | 5);
    actMsg.cmd = 2;
    actMsg.ctr_hi = (g_ans >> 16) & 0xFFF;
    actMsg.disc = 5;
    actMsg.hop = g_hop;
    actMsg.ncecho = (this.nonce >> 8) & 0xFF;
    g_state = 2;
    output(actMsg);
    write("a1");
  }
  if (g_entry == 4) {
    g_ans = ((this.trip << 20) | (((this.roll + 1) & 0xFFFF) << 4) | this.sess) & 0x0FFFFFFF;
    g_k0 = g_k2a;
    g_k1 = g_k2b;
    g_k2 = g_k2c;
    g_k3 = g_k2d;
    setKey();
    g_hop = encBlk((g_ans << 4) | 5);
    actMsg.cmd = 6;
    actMsg.ctr_hi = (g_ans >> 16) & 0xFFF;
    actMsg.disc = 5;
    actMsg.hop = g_hop;
    actMsg.ncecho = (this.nonce >> 8) & 0xFF;
    g_state = 5;
    output(actMsg);
    write("a2");
  }
}
​
on message 0x5E2 {
  g_entry = g_state;
  write("R");
  writehex(g_entry);
  writehex(this.stage);
  writehex(this.status);
  writehex(this.nonce);
  if (this.status == 15) {
    write("nack");
    g_state = 7;
    setTimer(bkTimer, 30000);
  }
  if (this.status == 0) {
    if (this.stage == 1) {
      if (g_entry == 2) {
        g_k0 = 0x54AB;
        g_k1 = 0x8B41;
        g_k2 = 0xB982;
        g_k3 = 0x455D;
        setKey();
        g_e1 = encBlk(0x52EC ^ this.nonce);
        g_e2 = encBlk(0x43C1 ^ this.nonce);
        g_k0 = g_e1 & 0xFFFF;
        g_k1 = (g_e1 >> 16) & 0xFFFF;
        g_k2 = g_e2 & 0xFFFF;
        g_k3 = (g_e2 >> 16) & 0xFFFF;
        setKey();
        g_blk = decBlk(this.enc);
        g_code1 = (g_blk >> 8) & 0xFFFFFF;
        write("s1ok");
        writehex(g_code1);
        g_k0 = 0x54AB;
        g_k1 = 0x8B41;
        g_k2 = 0xB982;
        g_k3 = 0x455D;
        setKey();
        g_e1 = encBlk(g_code1 ^ 0x5354);
        g_e2 = encBlk(g_code1 ^ 0x4142);
        g_k2a = g_e1 & 0xFFFF;
        g_k2b = (g_e1 >> 16) & 0xFFFF;
        g_k2c = g_e2 & 0xFFFF;
        g_k2d = (g_e2 >> 16) & 0xFFFF;
        g_state = 3;
      }
    }
    if (this.stage == 2) {
      if (g_entry == 5) {
        g_k0 = g_k2a;
        g_k1 = g_k2b;
        g_k2 = g_k2c;
        g_k3 = g_k2d;
        setKey();
        g_e1 = encBlk(0x52EC ^ this.nonce);
        g_e2 = encBlk(0x43C1 ^ this.nonce);
        g_k0 = g_e1 & 0xFFFF;
        g_k1 = (g_e1 >> 16) & 0xFFFF;
        g_k2 = g_e2 & 0xFFFF;
        g_k3 = (g_e2 >> 16) & 0xFFFF;
        setKey();
        g_blk = decBlk(this.enc);
        g_code2 = (g_blk >> 8) & 0xFFFFFF;
        write("s2ok");
        write("nonce2");
        writehex(this.nonce);
        write("code2");
        writehex(g_code2);
        write("status");
        writehex(g_blk & 0xFF);
        g_state = 6;
      }
    }
  }
}
​
on timer bkTimer {
  write("retry");
  g_state = 0;
}
'''
​
def ensure_rsl():
    p = os.path.join(HERE, 'rsl_node_v2.rsl')
    data = RSL_V2.encode('utf-8')
    if not os.path.exists(p) or open(p, 'rb').read() != data:
        with open(p, 'wb') as f:
            f.write(data)
    return p
​
# ------------------------------------------------------------------ online flow
def parse_log(logtext):
    lines = [re.sub(r'^\[[^\]]*\]\s*', '', l).strip() for l in logtext.splitlines()]
    res = {}
    for i, l in enumerate(lines):
        low = l.lower().replace('0x', '')
        if l.lower() == 'nonce2' and i + 1 < len(lines):
            res['nonce2'] = lines[i + 1].lower().replace('0x', '')
        elif low.startswith('nonce2'):
            m = re.search(r'([0-9a-f]{4,8})\s*$', low)
            if m: res['nonce2'] = m.group(1)
        if l.lower() == 'code2' and i + 1 < len(lines):
            res['code2'] = lines[i + 1].lower().replace('0x', '')
        elif low.startswith('code2'):
            m = re.search(r'([0-9a-f]{4,8})\s*$', low)
            if m: res['code2'] = m.group(1)
    return res, lines
​
def run_online(base, args, K):
    rsl_path = ensure_rsl()
    rsl = open(rsl_path, 'rb').read()
    log("RSL v2 source %d B" % len(rsl))
​
    if not args.skip_deploy:
        t0 = time.time()
        while True:
            try:
                st = get_json(base + '/status')
                log("deploy_budget_left=%s uptime=%.0f vdc2=%s" %
                    (st['script']['deploy_budget_left'], st.get('uptime_ms', 0),
                     st.get('vdc2', {}).get('state')))
            except Exception as e:
                log("status read failed: %s" % e)
            # 实测：deploy_budget_left=0 时，距上次部署超过 30 分钟仍可部署。
            # 该字段不可作为唯一判据，因此直接尝试部署；失败再按 --wait 轮询重试。
            code, resp = http_post(base + '/scripts', rsl, 'text/plain; charset=utf-8')
            log("POST /scripts -> %d %r" % (code, resp[:300]))
            try:
                dj = json.loads(resp)
            except Exception:
                dj = {}
            if code == 200 and dj.get('ok'):
                log("deploy_id=%s" % dj.get('deploy_id'))
                break
            if not args.wait or time.time() - t0 > args.max_wait:
                log("deploy failed/not ok (1 deploy / 30 min window; retry with --wait)")
                return 3
            time.sleep(args.poll_interval)
        for _ in range(30):
            sc = get_json(base + '/scripts/current')
            if sc.get('src_bytes') == len(rsl):
                log("deploy confirmed src_bytes=%s dead=%s" % (sc['src_bytes'], sc.get('dead')))
                break
            time.sleep(2)
​
    # poll log for nonce2/code2
    t0 = time.time(); nonce2 = code2 = None; lastlen = 0
    while time.time() - t0 < args.log_timeout:
        logtext = http_get(base + '/scripts/current/log').decode('utf-8', 'replace')
        open(os.path.join(HERE, 'script_log.txt'), 'w').write(logtext)
        res, lines = parse_log(logtext)
        if len(lines) != lastlen:
            lastlen = len(lines)
            log("log lines=%d tail: %s" % (len(lines), ' | '.join(lines[-6:])))
        if 'nonce2' in res and 'code2' in res:
            nonce2, code2 = res['nonce2'], res['code2']; break
        time.sleep(3)
    if not (nonce2 and code2):
        log("timeout waiting code2; see script_log.txt")
        tail = open(os.path.join(HERE, 'script_log.txt')).read().splitlines()[-40:]
        print('\n'.join(tail)); return 4
    log("nonce2=%s code2=%s" % (nonce2, code2))
    json.dump({'nonce2': nonce2, 'code2': code2}, open(os.path.join(HERE, 'code2.json'), 'w'))
​
    # /verify
    body = urllib.parse.urlencode({'nonce': nonce2, 'code': code2}).encode()
    code, resp = http_post(base + '/verify', body)
    log("POST /verify -> %d %r" % (code, resp[:500]))
    open(os.path.join(HERE, 'verify_raw.txt'), 'w').write(resp)
    try:
        j = json.loads(resp)
    except Exception:
        log("verify non-JSON"); return 5
    json.dump(j, open(os.path.join(HERE, 'verify_response.json'), 'w'), indent=2)
    if not j.get('ok', False):
        log("verify rejected: %s" % j); return 6
    work = j.get('work', j)
    log("unsealing work iters=%s n=%s r=%s p=%s" %
        (work.get('iters'), work.get('n'), work.get('r'), work.get('p')))
    pt = unseal(work)
    flag = pt.decode('ascii', 'replace')
    log("unsealed(hex)=%s" % pt.hex())
    log("FLAG: %s" % flag)
    open(os.path.join(HERE, 'flag.txt'), 'w').write(flag + '\n')
    if not re.fullmatch(r'[0-9a-fA-F]{32}', flag):
        log("WARNING: flag is not 32 hex chars")
        return 7
    return 0
​
# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', default=BASE)
    ap.add_argument('--selfcheck', '--offline', dest='selfcheck', action='store_true')
    ap.add_argument('--no-fetch', action='store_true')
    ap.add_argument('--wait', action='store_true')
    ap.add_argument('--max-wait', type=int, default=3600)
    ap.add_argument('--poll-interval', type=int, default=20)
    ap.add_argument('--skip-deploy', action='store_true')
    ap.add_argument('--log-timeout', type=int, default=180)
    ap.add_argument('--work')
    ap.add_argument('--expect')
    args = ap.parse_args()
    base = args.base.rstrip('/')
​
    if args.work:
        w = json.load(open(args.work)); w = w.get('work', w)
        pt = unseal(w)
        log("unsealed: %r hex=%s" % (pt, pt.hex()))
        if args.expect is not None:
            ok = pt.decode('ascii', 'replace') == args.expect
            log("expect match: %s" % ok)
            return 0 if ok else 1
        return 0
​
    # archives
    if not args.no_fetch:
        fetch_archives(base)
    trace_b = load_local('eol_trace.rst'); fix_b = load_local('fixture_cfg.bin')
    if trace_b is None or fix_b is None:
        log("missing eol_trace.rst / fixture_cfg.bin in %s" % HERE); return 1
    trace = trace_b.decode('utf-8', 'replace')
​
    # K_act
    K, seed, T = derive_kact(fix_b, trace)
    log("seed=%s  T=%s" % (seed.hex(), T.hex()))
    log("K_act=%s" % K.hex())
​
    # offline checks
    all_ok = True
    ok, checks = vector_selfcheck()
    log("--- §5.1 Speck vectors: %s ---" % ('PASS' if ok else 'FAIL'))
    for n, c, d in checks:
        log("  [%s] %-24s %s" % ('OK' if c else 'NO', n, d))
    all_ok &= ok
​
    ok, checks, info = eol_selfcheck(trace, K)
    log("--- EOL trace: %s ---" % ('PASS' if ok else 'FAIL'))
    for n, c, d in checks:
        log("  [%s] %-24s %s" % ('OK' if c else 'NO', n, d))
    if info.get('code2') is not None:
        log("  (EOL archived code1=0x%06X code2=0x%06X — 仅用于自检，不是当前实例的验收码)"
            % (info.get('code1') or 0, info['code2']))
    all_ok &= ok
​
    ok, checks = model_selfcheck(K)
    log("--- handshake model: %s ---" % ('PASS' if ok else 'FAIL'))
    for n, c, d in checks:
        log("  [%s] %-24s %s" % ('OK' if c else 'NO', n, d))
    all_ok &= ok
​
    ok, checks = envelope_selfcheck()
    log("--- §5.2 work envelope: %s ---" % ('PASS' if ok else 'FAIL'))
    for n, c, d in checks:
        log("  [%s] %-24s %s" % ('OK' if c else 'NO', n, d))
    all_ok &= ok
​
    ensure_rsl()
    log("selfcheck %s; RSL v2 at %s" % ('PASS' if all_ok else 'FAIL', os.path.join(HERE, 'rsl_node_v2.rsl')))
    if args.selfcheck or not all_ok:
        return 0 if all_ok else 1
    return run_online(base, args, K)
​
if __name__ == '__main__':
    sys.exit(main())
```

### 8、回声井

#### 1. 题目信息

- 类型：Misc / 协议逆向 / 密码学
- 附件：`api_access.log`、`echowell_manual.md`、`session.json`
- 目标：恢复诊断会话密钥，计算 `cmd=0x22`、`ECU=0x07` 的维护指令最终帧 CMAC，按 UUID 格式提交。

#### 2. 附件分析

`session.json` 给出五段十六进制：

```
{
  "hello": "464d573121000100130045572d466c6565742d3037a5c67dbd29a5a5d2e8a6",
  "challenge": "464d57312200e1100a00d266d49dfc6207a4e110d99a",
  "auth": "464d57312300e11010006a7b028a3a3aa71777da0fb031144a791e96",
  "accept": "464d57312400e21002004f4b97a1",
  "cmd_body": "220735e75b3027c88aef"
}
```

四段帧都以 `464d5731` 开头，即 ASCII `FMW1`。手册的帧类型表与之一一对应：

| type | 名称 |
| ---- | ---------------- |
| 0x21 | FLEET\_HELLO |
| 0x22 | CLOUD\_CHALLENGE |
| 0x23 | FLEET\_AUTH |
| 0x24 | CLOUD\_ACCEPT |
| 0x31 | FLEET\_CMD |
| 0x32 | CLOUD\_RESULT |

`api_access.log` 绝大部分是正常的 `fleet/status`、`telemetry`，但在 `1700000326.5` 附近出现四条异常请求：

```
GET /api/v1/debug/config?key=0xF09574FB89
GET /api/v1/debug/config?key=0xF17C03C125
GET /api/v1/debug/config?key=0xF2BD5CE433
GET /api/v1/debug/config?key=0xF310C5AD11
```

这是 PSK 泄露点。日志末尾的 TCP 发送记录与 `session.json` 的 hello 完全一致，确认日志记录的是同一会话的原始帧：

```
[1700000486.207] TCP 9040 TX 464D573121000100130045572D466C6565742D3037A5C67DBD29A5A5D2E8A6
```

#### 3. 帧格式还原

按字节切开四段帧：

```
464d5731 21 00 0100 1300 45572d466c6565742d3037 a5c67dbd29a5a5d2 e8a6
464d5731 22 00 e110 0a00 d266d49dfc6207a4 e110 d99a
464d5731 23 00 e110 1000 6a7b028a3a3aa71777da0fb031144a79 1e96
464d5731 24 00 e210 0200 4f4b 97a1
```

得到帧布局：

| 偏移 | 长度 | 字段 | 说明 |
| ---- | --- | ------------- | --------------------- |
| 0 | 4 | magic | FMW1 |
| 4 | 1 | type | 0x21–0x24 / 0x31–0x32 |
| 5 | 1 | flags | 捕获中均为 0 |
| 6 | 2 | seq / counter | 小端 |
| 8 | 2 | payload\_len | 小端 |
| 10 | N | payload | 长度由 payload\_len 指定 |
| 10+N | 2 | crc16 | 小端 |

CRC 为 **CRC-16/CCITT-FALSE**：poly `0x1021`，init `0xFFFF`，不反射，xorout `0x0000`。对 `header || payload` 计算，结果按小端写入。四个帧全部吻合：

| 帧 | seq | len | payload | CRC 计算值 | 线上字节 |
| --------- | ------ | --- | -------------------- | ------- | ---- |
| HELLO | 1 | 19 | EW-Fleet-07 + nonceC | a6e8 | e8a6 |
| CHALLENGE | 0x10e1 | 10 | nonceS + counter | 9ad9 | d99a |
| AUTH | 0x10e1 | 16 | CMAC | 961e | 1e96 |
| ACCEPT | 0x10e2 | 2 | OK | a197 | 97a1 |

提取：

```
nonceC  = a5c67dbd29a5a5d2
nonceS  = d266d49dfc6207a4
counter = 0x10e1
```

握手与指令的计数器关系：

```

```

<svg id="mermaidChart0" width="559" xmlns="http://www.w3.org/2000/svg" height="518" viewBox="-8 -8 559 518" role="graphics-document document" class="in-text-selection"><g><rect x="393" y="436" fill="#eaeaea" stroke="#666" width="150" height="65" rx="3" ry="3" class="actor actor-bottom"></rect><text x="468" y="468.5" dominant-baseline="central" class="actor"><tspan x="468">EchoWell Cloud</tspan></text></g><g><rect x="0" y="436" fill="#eaeaea" stroke="#666" width="150" height="65" rx="3" ry="3" class="actor actor-bottom"></rect><text x="75" y="468.5" dominant-baseline="central" class="actor"><tspan x="75">EW-Fleet-07</tspan></text></g><g><line id="actor1" x1="468" y1="5" x2="468" y2="436" class="200" stroke-width="0.5px" stroke="#999"></line><g id="root-1"><rect x="393" y="0" fill="#eaeaea" stroke="#666" width="150" height="65" rx="3" ry="3" class="actor actor-top"></rect><text x="468" y="32.5" dominant-baseline="central" class="actor"><tspan x="468">EchoWell Cloud</tspan></text></g></g><g><line id="actor0" x1="75" y1="5" x2="75" y2="436" class="200" stroke-width="0.5px" stroke="#999"></line><g id="root-0"><rect x="0" y="0" fill="#eaeaea" stroke="#666" width="150" height="65" rx="3" ry="3" class="actor actor-top"></rect><text x="75" y="32.5" dominant-baseline="central" class="actor"><tspan x="75">EW-Fleet-07</tspan></text></g></g><g></g><defs></defs><defs></defs><defs></defs><defs></defs><defs></defs><defs></defs><defs></defs><text x="270" y="80" text-anchor="middle" dominant-baseline="middle" class="messageText">HELLO seq=1</text><text x="270" y="101" text-anchor="middle" dominant-baseline="middle" class="messageText">fleet + nonceC</text><line x1="76" y1="136" x2="464" y2="136" class="messageLine0" stroke-width="2" stroke="none"></line><text x="273" y="151" text-anchor="middle" dominant-baseline="middle" class="messageText">CHALLENGE seq=0x10e1</text><text x="273" y="172" text-anchor="middle" dominant-baseline="middle" class="messageText">nonceS + counter</text><line x1="467" y1="207" x2="79" y2="207" class="messageLine0" stroke-width="2" stroke="none"></line><text x="270" y="222" text-anchor="middle" dominant-baseline="middle" class="messageText">AUTH seq=0x10e1</text><text x="270" y="243" text-anchor="middle" dominant-baseline="middle" class="messageText">CMAC(K, HELLO + CHALLENGE + counter)</text><line x1="76" y1="278" x2="464" y2="278" class="messageLine0" stroke-width="2" stroke="none"></line><text x="273" y="293" text-anchor="middle" dominant-baseline="middle" class="messageText">ACCEPT seq=0x10e2</text><text x="273" y="314" text-anchor="middle" dominant-baseline="middle" class="messageText">"OK"</text><line x1="467" y1="349" x2="79" y2="349" class="messageLine0" stroke-width="2" stroke="none"></line><text x="270" y="364" text-anchor="middle" dominant-baseline="middle" class="messageText">CMD seq=0x10e3</text><text x="270" y="385" text-anchor="middle" dominant-baseline="middle" class="messageText">cmd_body + CRC + CMAC</text><line x1="76" y1="420" x2="464" y2="420" class="messageLine0" stroke-width="2" stroke="none"></line></svg>

#### 4. 恢复 PSK

四条 debug 请求的 `key` 都是 5 字节：首字节 `F0`–`F3` 是分片序号，后 4 字节是密钥材料。

```
F0: 95 74 fb 89
F1: 7c 03 c1 25
F2: bd 5c e4 33
F3: 10 c5 ad 11
```

按序号拼接：

```
PSK = 9574fb897c03c125bd5ce43310c5ad11
```

进一步验证：

```
hashlib.sha256(b"echowell-fleet-v1-psk").digest()[:16].hex()
# '9574fb897c03c125bd5ce43310c5ad11'
```

完全一致，确认分片顺序和字节序无误。

#### 5. 会话密钥与 AUTH 验证

手册只说明“HKDF-SHA256 从 PSK 与双方随机数派生”，没有给出完整参数。利用 AUTH 的已知 CMAC 作为验证条件：

```
IKM  = 9574fb897c03c125bd5ce43310c5ad11
salt = nonceC || nonceS
     = a5c67dbd29a5a5d2d266d49dfc6207a4
info = "echowell-auth"
L    = 16
```

HKDF 细节：

```
PRK  = HMAC-SHA256(salt, PSK)
T(1) = HMAC-SHA256(PRK, info || 0x01)
K    = T(1)[:16]
```

得到会话密钥：

```
K = a553a36ffb7a8d85875f8bda7c2ef07b
```

AUTH 的覆盖范围为：

```
hello_full || challenge_full || counter_le16
```

其中 `hello_full`、`challenge_full` 均包含帧头和 CRC，`counter_le16 = e110`。计算：

```
CMAC-AES-128(K, hello || challenge || e110)
= 6a7b028a3a3aa71777da0fb031144a79
```

与 `session.json` 中 AUTH 帧的 payload 完全一致，密钥与覆盖范围同时得到验证。

> `info` 的确定方式：以 AUTH 的已知 CMAC 为 oracle，枚举 `echowell-*` 形式的短标签（`echowell-auth`、`echowell-session`、`echowell-diag-auth` 等），唯一命中 `echowell-auth`。

#### 6. 构造维护指令帧

`cmd_body`：

```
22 07 35 e7 5b 30 27 c8 8a ef
```

解析：

```
cmd  = 0x22
ECU  = 0x07
args = 35e75b3027c88aef
```

计数器在 ACCEPT 后继续递增：

```
CHALLENGE = 0x10e1
AUTH      = 0x10e1
ACCEPT    = 0x10e2
CMD       = 0x10e3
```

维护帧头：

```
FMW1 | 31 | 00 | e310 | 0a00
```

即：

```
464d57313100e3100a00
```

对 `header || cmd_body` 计算 CRC：

```
CRC16-CCITT-FALSE = 0xa796
线上小端 = 96a7
```

无 MAC 的完整帧：

```
464d57313100e3100a00220735e75b3027c88aef96a7
```

按同系列协议规则，维护指令的 CMAC 覆盖：

```
上一帧完整帧 || 本帧完整帧
```

上一帧为 ACCEPT 完整帧：

```
464d57312400e21002004f4b97a1
```

因此 CMAC 输入为：

```
464d57312400e21002004f4b97a1
464d57313100e3100a00220735e75b3027c88aef96a7
```

计算：

```
CMAC = 33a80044ffe84fdbc87788097b75b07f
```

最终线上帧：

```
464d57313100e3100a00220735e75b3027c88aef96a7
33a80044ffe84fdbc87788097b75b07f
```

拼接：

```
464d57313100e3100a00220735e75b3027c88aef96a733a80044ffe84fdbc87788097b75b07f
```

按 8-4-4-4-12 排列：

```
flag{33a80044-ffe8-4fdb-c877-88097b75b07f}
```

> 长度字段说明：CMD 的 `payload_len = 0x000a`，只覆盖 `cmd_body`。CRC 是基础帧的帧尾，CMAC 再追加在 CRC 之后，属于认证标签，不进入长度字段。AUTH 帧不同，它的载荷本身就是 CMAC，所以 `payload_len = 0x0010`。两者不矛盾。

#### 7. 完整求解脚本

```
#!/usr/bin/env python3
import hashlib
import hmac
from binascii import crc_hqx
​
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.ciphers import algorithms
​
# ---------- captured frames ----------
hello = bytes.fromhex(
    "464d573121000100130045572d466c6565742d3037a5c67dbd29a5a5d2e8a6"
)
challenge = bytes.fromhex(
    "464d57312200e1100a00d266d49dfc6207a4e110d99a"
)
auth = bytes.fromhex(
    "464d57312300e11010006a7b028a3a3aa71777da0fb031144a791e96"
)
accept = bytes.fromhex(
    "464d57312400e21002004f4b97a1"
)
cmd_body = bytes.fromhex(
    "220735e75b3027c88aef"
)
​
# ---------- PSK from debug/config leaks ----------
leaks = ["F09574FB89", "F17C03C125", "F2BD5CE433", "F310C5AD11"]
psk = b"".join(bytes.fromhex(x[2:]) for x in leaks)
​
assert psk.hex() == "9574fb897c03c125bd5ce43310c5ad11"
assert psk == hashlib.sha256(b"echowell-fleet-v1-psk").digest()[:16]
​
# ---------- HKDF-SHA256 ----------
def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    for i in range(1, (length + 31) // 32 + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
    return okm[:length]
​
def cmac(key: bytes, msg: bytes) -> bytes:
    c = CMAC(algorithms.AES(key))
    c.update(msg)
    return c.finalize()
​
# ---------- session key + AUTH verification ----------
nonce_c = hello[21:29]
nonce_s = challenge[10:18]
counter = challenge[18:20]
​
session_key = hkdf_sha256(
    psk,
    nonce_c + nonce_s,
    b"echowell-auth",
    16,
)
​
assert session_key.hex() == "a553a36ffb7a8d85875f8bda7c2ef07b"
​
auth_mac = cmac(session_key, hello + challenge + counter)
assert auth_mac == auth[10:26]
​
print(f"[+] session key = {session_key.hex()}")
print(f"[+] AUTH CMAC   = {auth_mac.hex()}")
​
# ---------- final CMD frame ----------
seq = 0x10E3
header = (
    b"FMW1"
    + bytes([0x31, 0x00])
    + seq.to_bytes(2, "little")
    + len(cmd_body).to_bytes(2, "little")
)
​
crc = crc_hqx(header + cmd_body, 0xFFFF)
unsigned = header + cmd_body + crc.to_bytes(2, "little")
​
cmd_mac = cmac(session_key, accept + unsigned)
h = cmd_mac.hex()
​
print(f"[+] CMD frame (no MAC) = {unsigned.hex()}")
print(f"[+] CMD CMAC           = {h}")
print(f"[+] final frame        = {(unsigned + cmd_mac).hex()}")
print(f"[+] flag{{%s-%s-%s-%s-%s}}" % (
    h[:8], h[8:12], h[12:16], h[16:20], h[20:]
))
```

运行结果：

```
[+] session key = a553a36ffb7a8d85875f8bda7c2ef07b
[+] AUTH CMAC   = 6a7b028a3a3aa71777da0fb031144a79
[+] CMD frame (no MAC) = 464d57313100e3100a00220735e75b3027c88aef96a7
[+] CMD CMAC           = 33a80044ffe84fdbc87788097b75b07f
[+] final frame        = 464d57313100e3100a00220735e75b3027c88aef96a733a80044ffe84fdbc87788097b75b07f
[+] flag{33a80044-ffe8-4fdb-c877-88097b75b07f}
```

#### 8. 独立验证

用 OpenSSL 独立复算 HKDF 和两次 CMAC：

```
PSK=9574fb897c03c125bd5ce43310c5ad11
SALT=a5c67dbd29a5a5d2d266d49dfc6207a4

KEY=$(openssl kdf -keylen 16 -kdfopt digest:SHA256 \
  -kdfopt hexkey:$PSK -kdfopt hexsalt:$SALT \
  -kdfopt info:echowell-auth HKDF | tr -d ':\n' | tr 'A-F' 'a-f')
# a553a36ffb7a8d85875f8bda7c2ef07b

printf '%s' \
464d573121000100130045572d466c6565742d3037a5c67dbd29a5a5d2e8a6464d57312200e1100a00d266d49dfc6207a4e110d99ae110 \
  | xxd -r -p \
  | openssl mac -macopt cipher:AES-128-CBC -macopt hexkey:$KEY CMAC
# 6a7b028a3a3aa71777da0fb031144a79

printf '%s' \
464d57312400e21002004f4b97a1464d57313100e3100a00220735e75b3027c88aef96a7 \
  | xxd -r -p \
  | openssl mac -macopt cipher:AES-128-CBC -macopt hexkey:$KEY CMAC
# 33a80044ffe84fdbc87788097b75b07f
```

补充 sanity check：把 CMAC 按 8-4-4-4-12 排列后：

```
33a80044-ffe8-4fdb-c877-88097b75b07f
```

第三组以 `4` 开头、第四组以 `c` 开头，符合 UUIDv4 的版本位与变体位。

#### 9. 总结

- 帧头 10 字节：`FMW1` + type + flags + seq LE16 + len LE16；帧尾为 CRC16-CCITT-FALSE 的小端值。
- PSK 来自 debug 接口的四个分片，拼接后正好等于 `SHA-256("echowell-fleet-v1-psk")[:16]`。
- HKDF 参数：`salt = nonceC || nonceS`，`info = "echowell-auth"`，输出 16 字节。
- AUTH 的 CMAC 覆盖 `HELLO完整帧 || CHALLENGE完整帧 || counter_le16`，用录制值回验通过。
- CMD 的 seq 为 `0x10e3`，长度字段为 10，CRC 为 `0x96a7`（线上），CMAC 覆盖 `ACCEPT完整帧 || CMD无MAC完整帧`。
- 最终 CMAC：`33a80044ffe84fdbc87788097b75b07f`。

**Flag：**

```
flag{33a80044-ffe8-4fdb-c877-88097b75b07f}
```

### 9、换防

附件 换防.zip 里只有 4 份规范文档（PMM 规范、总线规范、运维手册、PGN 快查表），没有二进制、没有隐写。入口是一个 TCP“车队总线运维桥”：

连上后默认只读监听，每行吐一帧 CAN：(相对秒) can0 ID8#DATA

支持 SEND 注帧、VERIFY 交回执

总线是 J1939 风格 29 位扩展寻址

核心卡点是**三段时序**：

TU（车队终端）每 20 分钟日志回传，停总线约 30s —— 就是“换防窗口”，只有 TU 静默 **3s\~45s** 期间 PMM 的防篡改互锁才解锁；

参数要**跨两个相邻窗口**写：窗 N 预载 → 窗 N+1 确认；

回执不在写入时立刻广播，要等**再下一个周期结束、TU 恢复值守那一刻**才以 TP BAM 播出来 —— 抢跑就会被拒。

#### 1. 解题思路（一步接一步）

**先只读观察节律**：TU 心跳 18F02131 每秒一帧；发动机心跳 18F00100（字节 0-3 是累计运转秒）；PMM 状态 18F0312B（限速/mctr）。实测 TU 每 20 分钟静默 \~31s。

**实现基础协议**：29 位 ID 组装、地址声明（NAME=0100E02B50B00080，用 SA=0xF5 这类 0xF0–0xF9 维护地址）、TP 点对点 RTS/CTS/DT/EOM、Request/Response；按附录 C 实现 G 算法并用官方向量自检。

**读参数块**：Request PGN 0xF0B0 拿 40B，得 VIN=NRL66T0021REL0007 speed=60 mctr=196 seed=0x3C173A22，校验 CRC8。

**窗 N 预载**：检测 TU 静默 &gt;3s 后，用现场 engine\_sec 铸 T1，TP 发 11B PGN 0xF0B4；收到 PGN 0xF0B5 的 nonce=0xB9A1 就算预载成功。

**窗 N+1 确认**：等 TU 心跳回来（窗结束），下一个静默窗再用现场秒重铸 T2，发 13B PGN 0xF0B1；看到状态从 speed60/mctr196 → speed80/mctr197 即成功。T2=F2EE3DFA46FE0FBD。

**窗 N+2 末被动收回执**：保持监听别主动写。TU 恢复那一刻 PMM 广播 1CECFF2B(BAM) + 1CEBFF2B(TP.DT)，重组出 11B：C5 00 50 21 2F 83 7C E1 7D 72 B0，即 mctr=197 speed=80 receipt=212F837CE17D72B0。

**单次 VERIFY**：VERIFY 212F837CE17D72B0 197 80 → 拿到 flag。

#### 2. 关键公式（全在附件规范里）

```
T = G( fold(VIN) ⊕ rep4(mctr) ⊕ rep2(sec) ⊕ rep2(seed) )
receipt = G( T2 ⊕ ( byte(speed)×4 ‖ u16le(mctr)×2 ) )
```

G 算法两组官方向量：G(0)=3F871A66DD2C4184、G(000102..07)=0D189524B9135E00

#### 3. 揭秘脚本

```
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pcb6-换防 · 可复现解题脚本（单文件、仅标准库）
​
目标：tcp://192.168.18.21:24111 车队总线运维桥（J1939 风格 29 位扩展 CAN）
题目：以 WO-682 维护工具身份，跨换防静默窗完成 PMM 参数两阶段写入（限速 60→80），
      再被动捕获 PMM 在第二个回传周期末广播的 0xF0B2 验收回执，单次 VERIFY 取 flag。
​
完整流程（约 40+ 分钟，跨越 3 个 20 分钟换防周期）：
  [窗 N]    预载 PGN 0xF0B4（11B：speed|期望mctr|T1），PMM 回 0xF0B5 nonce
  [窗 N+1]  确认 PGN 0xF0B1（13B：nonce|speed|mctr|T2），PMM 状态 mctr+1、限速=80
  [窗 N+2]  TU 恢复值守瞬间 PMM 以 TP BAM 广播 0xF0B2（11B：新mctr|新限速|receipt）
            → 重组回执块 → 仅一次 `VERIFY <receipt16> <mctr> <speed>` → 32 位 hex flag
​
用法：
  python3 solve.py                      # 连默认目标跑全流程
  python3 solve.py --host H --port P    # 指定目标
  python3 solve.py --selftest           # 纯离线自检（G 官方向量 / T1 / T2 / receipt）
  python3 solve.py --check-capture LOG  # 离线复核抓包日志中的 0xF0B2 BAM 重组
  python3 solve.py --verify-only RC MCtr SPD   # 手工兜底：只提交一次 VERIFY（危险，慎用）
​
安全设计：
  * VERIFY 连续失败 5 次会冻结，本脚本保证整次运行只提交一次 VERIFY；
  * 绝不在官方 0xF0B2 BAM 广播之前用本地公式“抢跑”VERIFY（这是实测踩过的坑）；
  * 状态持久化到 state.json，重启也不会重复 VERIFY；
  * 只读监听优先，写入仅在 TU 静默（3s~45s）的换防窗内发生。
​
参考规范（附件 换防.zip 内）：
  PMM-动力管理模块规范.md §3/§4/§5/§7/附录C、运维手册-车队总线运维桥.md §3/§5、
  北岭总线规范-简化版.md §1/§2/§3、pgn-快查表.csv
"""
​
import argparse
import json
import os
import re
import socket
import sys
import threading
import time
​
# ----------------------------------------------------------------------------
# 常量（来自附件规范）
# ----------------------------------------------------------------------------
DEFAULT_HOST = "192.168.18.21"
DEFAULT_PORT = 24111
​
PMM_SA = 0x2B          # 动力管理模块
TU_SA = 0x31           # 车队终端（心跳 1s，回传静默期停发）
TARGET_SPEED = 80      # WO-682：磨合限速 60 -> 80
SPEED_MIN, SPEED_MAX = 40, 90
​
# 维护工具临时地址区 0xF0–0xF9；实测窗 N 预载用 0xF5，独立监听进程回退 0xF6/0xF7…
TOOL_SAS = [0xF5, 0xF6, 0xF7, 0xF8, 0xF9,
            0xF0, 0xF1, 0xF2, 0xF3, 0xF4]
​
# 工单 WO-682 对应的维护工具 NAME（附录 D）：Function=0xB0, Function Instance=0x0A
NAME_RAW = (1                      # Identity Number
            | (0x15F << 21)        # Manufacturer Code：北岭工具行
            | (0 << 32)            # ECU Instance
            | (0x0A << 35)         # Function Instance = WO-682 批次
            | (0xB0 << 40)         # Function = 诊断维护工具
            | (0 << 49)            # Vehicle System = 牵引车
            | (0 << 56)            # System Instance
            | (0 << 60)            # Industry Group = 公路车辆
            | (1 << 63))           # AAC = 1（可变地址能力，维护工具必须置 1）
NAME_HEX = NAME_RAW.to_bytes(8, "little").hex().upper()   # 0100E02B50B00080
​
PGN_PARAMS = 0xF0B0    # PMM 参数块（40B，TP 点对点）
PGN_PRELOAD = 0xF0B4   # 参数写入预载（11B）
PGN_PRELOAD_ACK = 0xF0B5
PGN_CONFIRM = 0xF0B1   # 参数写入确认（13B）
PGN_RECEIPT = 0xF0B2   # 验收回执（TP BAM 11B）
PGN_REJECT = 0xF0B3    # 统一拒绝帧：0E FF 00 00 00 00 00 00
PGN_REQUEST = 0xEA00
PGN_TP_CM = 0xEC00
PGN_TP_DT = 0xEB00
PGN_ADDR_CLAIM = 0xEE00
​
HERE = os.path.dirname(os.path.abspath(__file__))
STATE_PATH = os.path.join(HERE, "state.json")
FLAG_PATH = os.path.join(HERE, "flag.txt")
LOG_PATH = os.path.join(HERE, "solve.log")
​
FLAG_RE = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{32})(?![0-9A-Fa-f])")
​
# ----------------------------------------------------------------------------
# G 字节织带（附件《PMM 规范》附录 C，逐条文字实现）
# ----------------------------------------------------------------------------
SBOX = [0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD,
        0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2]
RK = [
    [0x2B, 0x7E, 0x15, 0xA9, 0xC4, 0x33, 0xD0, 0x5F],
    [0x6A, 0x11, 0xF3, 0x48, 0x9D, 0x27, 0x84, 0xB5],
    [0x93, 0x5C, 0xE1, 0x0F, 0x76, 0xBA, 0x2D, 0xC8],
    [0xD7, 0x04, 0x6B, 0xFE, 0x19, 0x8C, 0xA2, 0x53],
    [0x41, 0xE9, 0x87, 0x2C, 0x6F, 0x03, 0xD5, 0xB8],
    [0xAE, 0x72, 0x1D, 0x96, 0xC3, 0x5A, 0x0B, 0xF4],
    [0x1F, 0x9B, 0x64, 0xD2, 0x08, 0xE5, 0x37, 0xAC],
    [0x88, 0x26, 0xF9, 0x53, 0xB1, 0x4E, 0xC6, 0x0D],
]
​
​
def rol8(v, n):
    """8 位循环左移（n 对 8 取模）。"""
    n %= 8
    if n == 0:
        return v & 0xFF
    return ((v << n) | (v >> (8 - n))) & 0xFF
​
​
def G(block):
    """附录 C：8 轮字节织带，8B -> 8B。"""
    x = list(block)
    for r in range(8):
        # 1) 半字节 S 盒替换
        x = [(SBOX[b >> 4] << 4) | SBOX[b & 0xF] for b in x]
        # 2) 第 i 字节按位循环左移 (r+i)%8
        x = [rol8(x[i], (r + i) % 8) for i in range(8)]
        # 3) 整块字节位置循环左移 1
        x = [x[(i + 1) % 8] for i in range(8)]
        # 4) 链式折叠 h || rol8(h,1)
        h = [0] * 4
        h[0] = x[0] ^ x[3] ^ x[5]
        for i in range(1, 4):
            h[i] = x[i] ^ x[(i + 3) % 8] ^ x[(i + 5) % 8] ^ h[i - 1]
        h = [v & 0xFF for v in h]
        x = h + [rol8(v, 1) for v in h]
        # 5) 轮密钥混合
        x = [x[i] ^ RK[r][i] ^ ((i * 0x1F + r * 0x5B) & 0xFF) for i in range(8)]
    return bytes(x)
​
​
def fold_vin(vin):
    """VIN 17B -> 8B：fold[i]=VIN[i]^VIN[i+8]，再把 VIN[16] 异或进 fold[0]。"""
    vin = bytes(vin)
    f = [vin[i] ^ vin[i + 8] for i in range(8)]
    f[0] ^= vin[16]
    return bytes(f)
​
​
def _xor8(a, b):
    return bytes(p ^ q for p, q in zip(a, b))
​
​
def token(vin, mctr, sec, seed):
    """§4：T = G(fold(VIN) ^ rep4(mctr) ^ rep2(sec) ^ rep2(seed))。"""
    b = fold_vin(vin)
    b = _xor8(b, mctr.to_bytes(2, "little") * 4)   # rep4(mctr) = u16le * 4
    b = _xor8(b, sec.to_bytes(4, "little") * 2)    # rep2(sec)  = u32le * 2
    b = _xor8(b, seed.to_bytes(4, "little") * 2)   # rep2(seed) = u32le * 2
    return G(b)
​
​
def receipt_mask(speed, new_mctr):
    """§7：byte(新限速)*4 || u16le(新mctr)*2，共 8B。"""
    return bytes([speed & 0xFF]) * 4 + (new_mctr & 0xFFFF).to_bytes(2, "little") * 2
​
​
def receipt_code(t2, speed, new_mctr):
    """§7：receipt = G(T2 ^ (byte(speed)*4 || u16le(new_mctr)*2))。"""
    return G(_xor8(bytes(t2), receipt_mask(speed, new_mctr)))
​
​
def block_f0b2(new_mctr, speed, receipt):
    """0xF0B2 回执块 11B：u16le(mctr) || speed || receipt8。"""
    return (new_mctr & 0xFFFF).to_bytes(2, "little") + bytes([speed & 0xFF]) + bytes(receipt)
​
​
def crc8_pmm(data):
    """PMM 参数块 CRC8：poly 0x07，init 0xFF，覆盖偏移 0-38。"""
    crc = 0xFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if (crc & 0x80) else ((crc << 1) & 0xFF)
    return crc
​
​
# ----------------------------------------------------------------------------
# 29 位 ID / NAME 构造
# ----------------------------------------------------------------------------
def mkid(prio, pf, ps, sa):
    return ((prio & 7) << 26) | ((pf & 0xFF) << 16) | ((ps & 0xFF) << 8) | (sa & 0xFF)
​
​
def idstr(i):
    return "%08X" % (i & 0xFFFFFFFF)
​
​
def pgn_le3(pgn):
    return bytes([pgn & 0xFF, (pgn >> 8) & 0xFF, (pgn >> 16) & 0xFF])
​
​
def tp_cm(src_sa, dst_sa):
    """TP.CM：优先级 7，PF=0xEC，PS=DA，SA=源。"""
    return idstr(mkid(7, 0xEC, dst_sa, src_sa))
​
​
def tp_dt(src_sa, dst_sa):
    """TP.DT：优先级 7，PF=0xEB，PS=DA，SA=源。"""
    return idstr(mkid(7, 0xEB, dst_sa, src_sa))
​
​
FRAME_RE = re.compile(r"\(\s*([0-9.]+)\)\s+can0\s+([0-9A-Fa-f]{8})#([0-9A-Fa-f]*)")
​
​
# ----------------------------------------------------------------------------
# 运维桥 TCP 客户端
# ----------------------------------------------------------------------------
class Bridge:
    def __init__(self, host, port, verbose=False):
        self.sock = socket.create_connection((host, port), timeout=10)
        self.sock.settimeout(0.2)
        self.buf = b""
        self.frames = []           # [(相对秒 float, ID8 str, data bytes)]
        self.text = []             # 非帧文本（帮助/OK CLAIMED/VERIFY 回显…）
        self.lock = threading.Lock()
        self.eof = False
        self.verbose = verbose
        self.fidx = 0
        self._stop = False
        self._t = threading.Thread(target=self._reader, daemon=True)
        self._t.start()
​
    def _reader(self):
        while not self._stop:
            try:
                chunk = self.sock.recv(65536)
                if not chunk:
                    self.eof = True
                    break
                self.buf += chunk
                while b"\n" in self.buf:
                    raw, self.buf = self.buf.split(b"\n", 1)
                    line = raw.decode("utf-8", "replace").rstrip("\r")
                    m = FRAME_RE.match(line)
                    if m:
                        try:
                            data = bytes.fromhex(m.group(3)) if m.group(3) else b""
                        except ValueError:
                            data = b""
                        with self.lock:
                            self.frames.append((float(m.group(1)), m.group(2).upper(), data))
                    else:
                        if line.strip():
                            with self.lock:
                                self.text.append(line)
                            if self.verbose:
                                print("[BRIDGE] " + line, flush=True)
            except socket.timeout:
                continue
            except OSError:
                self.eof = True
                break
​
    def send_line(self, line):
        if self.eof:
            raise OSError("bridge connection closed")
        if self.verbose:
            print("[SEND] " + line, flush=True)
        self.sock.sendall((line + "\n").encode())
​
    def frames_since(self, idx):
        with self.lock:
            return list(self.frames[idx:])
​
    def text_since(self, idx):
        with self.lock:
            return list(self.text[idx:])
​
    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass
​
​
# ----------------------------------------------------------------------------
# 解题状态机
# ----------------------------------------------------------------------------
class Solver:
    def __init__(self, host, port, force=False):
        self.host = host
        self.port = port
        self.force = force
        self.b = None
        self.sa = None
        self.name = NAME_HEX
​
        # 参数块
        self.vin = None
        self.seed = None
        self.mctr = None
        self.cur_speed = None
​
        # 总线观察
        self.last_tu = None          # TU 心跳到达的本地时刻
        self.window_open = False
        self.window_no = 0
        self.window_end_no = 0
        self.engine_sec = None
        self.last_status = None      # (speed, mctr)
​
        # 阶段：INIT -> WAIT_PRELOAD -> WAIT_CONFIRM -> WAIT_RECEIPT -> DO_VERIFY -> DONE
        self.phase = "INIT"
        self.acted_window = 0
        self.preload = None          # dict(nonce, mctr, speed)
        self.preload_window_no = None
        self.confirm_t2 = None
        self.confirm_attempts = 0
        self.confirm_ok = False
        self.confirm_sent_at = 0.0
​
        # 回执
        self.bam = None
        self.receipt = None
        self.receipt_meta = None     # (new_mctr, speed)
        self.verify_submitted = False
        self.flag = None
​
        self.last_claim = 0
        self.last_tick = 0
        self._load_state()
        self._logf = open(LOG_PATH, "a", buffering=1)
​
    # ---------------- 日志/持久化 ----------------
    def log(self, *args):
        line = "[%s] %s" % (time.strftime("%H:%M:%S"), " ".join(str(x) for x in args))
        print(line, flush=True)
        try:
            self._logf.write(line + "\n")
        except Exception:
            pass
​
    def _load_state(self):
        try:
            st = json.load(open(STATE_PATH, "r", encoding="utf-8"))
        except Exception:
            return
        self.phase = st.get("phase", "INIT")
        self.preload = st.get("preload")
        self.preload_window_no = st.get("preload_window_no")
        self.confirm_t2 = bytes.fromhex(st["confirm_t2"]) if st.get("confirm_t2") else None
        self.verify_submitted = bool(st.get("verify_submitted"))
        self.flag = st.get("flag")
        self.receipt = bytes.fromhex(st["receipt"]) if st.get("receipt") else None
        if st.get("receipt_meta"):
            self.receipt_meta = tuple(st["receipt_meta"])
        if self.phase in ("DO_VERIFY",) and self.receipt is None:
            self.phase = "WAIT_RECEIPT"
​
    def _save_state(self):
        st = {
            "phase": self.phase,
            "preload": self.preload,
            "preload_window_no": self.preload_window_no,
            "confirm_t2": self.confirm_t2.hex().upper() if self.confirm_t2 else None,
            "verify_submitted": self.verify_submitted,
            "flag": self.flag,
            "receipt": self.receipt.hex().upper() if self.receipt else None,
            "receipt_meta": list(self.receipt_meta) if self.receipt_meta else None,
            "sa": self.sa,
        }
        try:
            json.dump(st, open(STATE_PATH, "w", encoding="utf-8"), indent=1)
        except Exception:
            pass
​
    # ---------------- 连接 / 地址声明 ----------------
    def connect(self):
        while True:
            try:
                if self.b:
                    try:
                        self.b.close()
                    except Exception:
                        pass
                self.b = Bridge(self.host, self.port)
                time.sleep(0.8)
                if self.b.eof:
                    raise OSError("bridge closed right after connect")
                if not self.claim():
                    self.log("所有维护地址声明失败，2s 后重连")
                    time.sleep(2)
                    continue
                self.last_claim = time.time()
                self.b.fidx = len(self.b.frames)
                self.last_tu = time.time()
                self.log("已连接并声明 SA=0x%02X (NAME=%s)" % (self.sa, self.name))
                return
            except Exception as e:
                self.log("连接失败:", repr(e))
                time.sleep(2)
​
    def claim(self):
        """在 0xF0–0xF9 中挑一个能声明成功的空闲维护地址。"""
        for sa in TOOL_SAS:
            mark = len(self.b.text)
            try:
                self.b.send_line("SEND %s %s" % (
                    idstr(mkid(6, PGN_ADDR_CLAIM >> 8, 0xFF, sa)), self.name))
            except OSError:
                return False
            t0 = time.time()
            while time.time() - t0 < 1.6:
                for line in self.b.text_since(mark):
                    u = line.upper()
                    if "CLAIMED" in u or "声明生效" in line:
                        self.sa = sa
                        return True
                    if "REJECT" in u or "FAIL" in u or "失败" in line:
                        break
                time.sleep(0.02)
        return False
​
    def reannounce(self):
        if not self.b or self.b.eof or self.sa is None:
            return
        try:
            self.b.send_line("SEND %s %s" % (
                idstr(mkid(6, PGN_ADDR_CLAIM >> 8, 0xFF, self.sa)), self.name))
            self.last_claim = time.time()
        except OSError:
            pass
​
    # ---------------- 帧摄入 ----------------
    def ingest(self):
        frames = self.b.frames_since(self.b.fidx)
        with self.b.lock:
            self.b.fidx = len(self.b.frames)
        for _, fid, data in frames:
            self.on_frame(fid, data)
​
    def on_frame(self, fid, d):
        # TU 心跳：窗口结束 = 心跳重新出现
        if fid == "18F02131":
            self.last_tu = time.time()
            if self.window_open:
                self.window_open = False
                self.window_end_no += 1
                self.log("WINDOW END #%d (TU 心跳重现) engine_sec=%s" % (self.window_end_no, self.engine_sec))
            return
​
        # 发动机累计运转秒（PGN 0xF001，字节 0-3 u32LE）
        if fid == "18F00100" and len(d) >= 4:
            self.engine_sec = int.from_bytes(d[0:4], "little")
            return
​
        # PMM 状态广播（PGN 0xF031）：speed u8 | mctr u16LE | 策略位
        if fid == "18F0312B" and len(d) >= 3:
            sp = d[0]
            mc = int.from_bytes(d[1:3], "little")
            if (sp, mc) != self.last_status:
                self.last_status = (sp, mc)
                self.log("PMM_STATUS speed=%d mctr=%d raw=%s" % (sp, mc, d.hex().upper()))
            if self.phase in ("WAIT_CONFIRM", "WAIT_CONFIRM_ACK") and self.preload:
                if mc == self.preload["mctr"] + 1 and sp == self.preload["speed"]:
                    self.confirm_ok = True
                    self.phase = "WAIT_RECEIPT"
                    self._save_state()
                    self.log("CONFIRM SUCCESS：PMM 状态 mctr=%d speed=%d（等待 0xF0B2 回执广播）" % (mc, sp))
            return
​
        # 预载受理：PGN 0xF0B5，字节 0-1 = nonce u16LE
        if fid == "18F0B52B" and len(d) >= 2 and self.phase in ("WAIT_PRELOAD", "WAIT_PRELOAD_ACK"):
            nonce = int.from_bytes(d[0:2], "little")
            self.preload = {"nonce": nonce, "mctr": self.pending_mctr, "speed": TARGET_SPEED}
            self.preload_window_no = self.window_no
            self.phase = "WAIT_CONFIRM"
            self._save_state()
            self.log("PRELOAD ACCEPTED nonce=0x%04X（窗 #%d 预载成功，等相邻窗确认）" % (nonce, self.window_no))
            return
​
        # 统一拒绝帧：0E FF 00 00 00 00 00 00
        if fid == "18F0B32B" and len(d) >= 2 and d[0] == 0x0E and d[1] == 0xFF:
            if self.phase in ("WAIT_PRELOAD", "WAIT_PRELOAD_ACK"):
                self.log("PRELOAD REJECTED（统一拒绝帧，本窗不再重试）")
                self.phase = "WAIT_PRELOAD"
                self._save_state()
            elif self.phase == "WAIT_CONFIRM_ACK":
                # 同窗内容许一次重试（例如令牌 ±2s 边缘），否则放弃本次预载
                if self.confirm_attempts < 2 and self.window_open:
                    self.log("CONFIRM REJECTED（同窗再试一次）")
                    self.phase = "WAIT_CONFIRM"
                    self.acted_window = 0      # 允许在本窗内重试确认
                else:
                    self.log("CONFIRM REJECTED（放弃本次预载，等待下一窗重新预载）")
                    self.preload = None
                    self.phase = "WAIT_PRELOAD"
                self._save_state()
            return
​
        # 回执 BAM 宣告：TP.CM 首字节 32，PGN LE3 = B2 F0 00
        if fid == "1CECFF2B" and len(d) >= 8 and d[0] == 32 and d[5:8] == pgn_le3(PGN_RECEIPT):
            ln = d[1] | (d[2] << 8)
            cnt = d[3]
            self.bam = {"ln": ln, "cnt": cnt, "buf": bytearray(), "next": 1, "t": time.time()}
            self.log("RECEIPT BAM announced len=%d cnt=%d" % (ln, cnt))
            return
​
        # 回执 TP.DT：首字节为包序号
        if fid == "1CEBFF2B" and self.bam and len(d) >= 8:
            seq = d[0]
            if seq == self.bam["next"]:
                self.bam["buf"] += d[1:]
                self.bam["next"] += 1
                if self.bam["next"] > self.bam["cnt"]:
                    blk = bytes(self.bam["buf"][:self.bam["ln"]])
                    self.bam = None
                    self.on_receipt_block(blk)
            return
​
    def on_receipt_block(self, blk):
        if len(blk) < 11:
            self.log("回执块长度异常 len=%d" % len(blk))
            return
        newm = int.from_bytes(blk[0:2], "little")
        sp = blk[2]
        rc = blk[3:11]
        self.log("RECEIPT BLOCK raw=%s -> new_mctr=%d speed=%d receipt=%s" % (
            blk.hex().upper(), newm, sp, rc.hex().upper()))
​
        # 与本地公式互相印证（仅日志用途；官方广播字节才是权威）
        if self.confirm_t2 is not None:
            exp = receipt_code(self.confirm_t2, sp, newm)
            self.log("本地公式复核:", "MATCH" if exp == rc else "MISMATCH",
                     "local=%s" % exp.hex().upper())
​
        # 只接受与本次写入一致的回执，避免 VERIFY 到别的写入
        if self.preload and (newm != self.preload["mctr"] + 1 or sp != self.preload["speed"]):
            self.log("回执与本次写入不一致（期望 mctr=%d speed=%d），忽略" % (
                self.preload["mctr"] + 1, self.preload["speed"]))
            return
​
        self.receipt = rc
        self.receipt_meta = (newm, sp)
        self.phase = "DO_VERIFY"
        self._save_state()
​
    # ---------------- TP 点对点 ----------------
    def read_params(self):
        """Request PGN 0xF0B0 -> PMM 以 TP RTS/CTS 回 40B 参数块。"""
        b, sa = self.b, self.sa
        start = len(b.frames)
        b.send_line("SEND %s %s" % (
            idstr(mkid(6, PGN_REQUEST >> 8, PMM_SA, sa)),
            (pgn_le3(PGN_PARAMS) + b"\x00" * 5).hex().upper()))
        # 等 RTS（PMM -> 工具）
        rts = None
        t0 = time.time()
        while time.time() - t0 < 2.0:
            for _, fid, d in b.frames_since(start):
                if fid == tp_cm(PMM_SA, sa) and len(d) >= 8 and d[0] == 16 \
                        and d[5:8] == pgn_le3(PGN_PARAMS):
                    rts = d
                    break
            if rts:
                break
            time.sleep(0.01)
        if not rts:
            return None
        total = rts[1] | (rts[2] << 8)
        cnt = rts[3]
        buf = bytearray()
        nextseq = 1
        guard = 0
        while len(buf) < total and guard < 20:
            guard += 1
            remaining = cnt - (nextseq - 1)
            if remaining <= 0:
                break
            n = min(remaining, 0xFF)
            cts = bytes([17, n, nextseq, 0xFF, 0xFF]) + pgn_le3(PGN_PARAMS)
            b.send_line("SEND %s %s" % (tp_cm(sa, PMM_SA), cts.hex().upper()))
            need = set(range(nextseq, nextseq + n))
            t1 = time.time()
            while need and time.time() - t1 < 2.0:
                for _, fid, d in b.frames_since(start):
                    if fid == tp_dt(PMM_SA, sa) and len(d) >= 8 and d[0] in need:
                        need.discard(d[0])
                        buf += d[1:]
                time.sleep(0.005)
            if need:
                self.log("读参数：缺少 TP.DT 包", sorted(need))
                return None
            nextseq += n
        return bytes(buf[:total])
​
    def parse_params(self, blk):
        if not blk or len(blk) < 40 or blk[0:4] != b"PMM1":
            self.log("参数块无效:", blk[:8].hex().upper() if blk else None)
            return False
        self.vin = blk[6:23]
        self.cur_speed = blk[23]
        self.mctr = int.from_bytes(blk[25:27], "little")
        self.seed = int.from_bytes(blk[27:31], "little")
        crc_ok = None
        if len(blk) >= 40:
            crc_ok = (crc8_pmm(blk[0:39]) == blk[39])
        self.log("参数块 VIN=%s speed=%d mctr=%d seed=0x%08X CRC8=%s" % (
            self.vin.decode("latin1"), self.cur_speed, self.mctr, self.seed,
            "OK" if crc_ok else ("BAD" if crc_ok is False else "?")))
        return crc_ok is not False
​
    def tp_send(self, pgn, payload, timeout=3.0):
        """TP 点对点发送（RTS -> CTS -> TP.DT -> EOM）。"""
        b, sa = self.b, self.sa
        ln = len(payload)
        cnt = (ln + 6) // 7
        ple = pgn_le3(pgn)
        start = len(b.frames)
        rts = bytes([16, ln & 0xFF, (ln >> 8) & 0xFF, cnt, 0xFF]) + ple
        b.send_line("SEND %s %s" % (tp_cm(sa, PMM_SA), rts.hex().upper()))
        nextseq = 1
        ok = False
        t0 = time.time()
        while nextseq <= cnt and time.time() - t0 < timeout:
            cts = None
            t1 = time.time()
            while time.time() - t1 < 1.2:   # 规范 T2=1.25s
                for _, fid, d in b.frames_since(start):
                    if fid == tp_cm(PMM_SA, sa) and len(d) >= 8 and d[0] == 17 \
                            and d[2] == nextseq and d[5:8] == ple:
                        cts = d
                        break
                if cts:
                    break
                time.sleep(0.005)
            if not cts:
                return False
            n = cts[1]
            seq = cts[2]
            if n == 0:                      # 接收方要求等待
                time.sleep(0.05)
                continue
            for k in range(n):
                s = seq + k
                if s > cnt:
                    break
                chunk = payload[(s - 1) * 7:(s - 1) * 7 + 7]
                chunk = chunk + b"\x00" * (7 - len(chunk))
                b.send_line("SEND %s %s" % (tp_dt(sa, PMM_SA), (bytes([s]) + chunk).hex().upper()))
            nextseq = seq + n
            if nextseq > cnt:
                ok = True
        # EOM（无论是否完整都按规范收尾，避免残留半会话）
        eom = bytes([19, ln & 0xFF, (ln >> 8) & 0xFF, cnt, 0x00]) + ple
        b.send_line("SEND %s %s" % (tp_cm(sa, PMM_SA), eom.hex().upper()))
        return ok
​
    # ---------------- 现场秒 / 阶段动作 ----------------
    def fresh_engine_sec(self):
        """取最近一帧发动机心跳的累计运转秒。"""
        for _, fid, d in reversed(self.b.frames_since(max(0, len(self.b.frames) - 600))):
            if fid == "18F00100" and len(d) >= 4:
                return int.from_bytes(d[0:4], "little")
        return self.engine_sec
​
    def do_preload(self):
        self.log(">>> 换防窗 #%d：读取参数并预载" % self.window_no)
        blk = self.read_params()
        if not self.parse_params(blk):
            self.log("预载：读参数失败，等下一窗")
            return
        sec = self.fresh_engine_sec()
        if sec is None:
            self.log("预载：缺少发动机运转秒")
            return
        self.pending_mctr = self.mctr
        t1 = token(self.vin, self.mctr, sec, self.seed)
        payload = bytes([TARGET_SPEED]) + self.mctr.to_bytes(2, "little") + t1
        self.log("发送 PRELOAD speed=%d mctr=%d sec=%d T1=%s" % (
            TARGET_SPEED, self.mctr, sec, t1.hex().upper()))
        self.phase = "WAIT_PRELOAD_ACK"
        self._save_state()
        self.tp_send(PGN_PRELOAD, payload)
        # 等受理/拒绝回包（帧摄入由主循环持续进行）
        t0 = time.time()
        while time.time() - t0 < 2.5 and self.phase == "WAIT_PRELOAD_ACK":
            self.ingest()
            time.sleep(0.02)
        if self.phase == "WAIT_PRELOAD_ACK":
            self.log("预载无回包（本窗不再重试）")
            self.phase = "WAIT_PRELOAD"
            self._save_state()
​
    def do_confirm(self):
        if not self.preload:
            self.phase = "WAIT_PRELOAD"
            return
        sec = self.fresh_engine_sec()
        if sec is None:
            self.log("确认：缺少发动机运转秒")
            return
        p = self.preload
        t2 = token(self.vin, p["mctr"], sec, self.seed)
        self.confirm_t2 = t2
        payload = (p["nonce"].to_bytes(2, "little") + bytes([p["speed"]])
                   + p["mctr"].to_bytes(2, "little") + t2)
        self.log("发送 CONFIRM nonce=0x%04X speed=%d mctr=%d sec=%d T2=%s" % (
            p["nonce"], p["speed"], p["mctr"], sec, t2.hex().upper()))
        self.confirm_attempts += 1
        self.confirm_sent_at = time.time()
        self.phase = "WAIT_CONFIRM_ACK"
        self._save_state()
        self.tp_send(PGN_CONFIRM, payload)
        t0 = time.time()
        while time.time() - t0 < 4.0 and self.phase == "WAIT_CONFIRM_ACK":
            self.ingest()
            time.sleep(0.02)
        if self.phase == "WAIT_CONFIRM_ACK":
            # 没看到状态跃迁：等主循环继续观察；若窗已结束则作废
            self.log("确认：暂未见状态跃迁（继续观察 PMM 状态）")
​
    def do_verify(self):
        if self.verify_submitted:
            self.log("VERIFY 已提交过，拒绝重复提交")
            return
        if not self.receipt or not self.receipt_meta:
            return
        rc = self.receipt.hex().upper()
        mctr, speed = self.receipt_meta
        self.verify_submitted = True
        self.phase = "VERIFY_SENT"
        self._save_state()
        self.log("VERIFY %s %d %d" % (rc, mctr, speed))
        mark = len(self.b.text)
        self.b.send_line("VERIFY %s %d %d" % (rc, mctr, speed))
        end = time.time() + 8.0
        while time.time() < end:
            for line in self.b.text_since(mark):
                self.log("BRIDGE> " + line)
                m = FLAG_RE.search(line)
                if m:
                    self.flag = m.group(1)
                    self.phase = "DONE"
                    self._save_state()
                    try:
                        open(FLAG_PATH, "w", encoding="utf-8").write(self.flag + "\n")
                    except Exception:
                        pass
                    self.log("FLAG CAPTURED: %s" % self.flag)
                    return
                u = line.upper()
                if "FAIL" in u or "INVALID" in u or "REJECT" in u or "失败" in line or "错误" in line:
                    self.log("VERIFY 被拒绝（不再重试；VERIFY 5 次失败会冻结）")
                    self.phase = "FAILED"
                    self._save_state()
                    return
            time.sleep(0.05)
        self.log("VERIFY 无明确回显（不再重试）")
        self.phase = "FAILED"
        self._save_state()
​
    # ---------------- 主循环 ----------------
    def step(self):
        self.ingest()
        if self.last_tu is None:
            return
        sil = time.time() - self.last_tu
​
        # 窗口开启：TU 心跳停止 3s 以上且未超过 45s 失联阈值
        if not self.window_open and 3.0 < sil < 44.0:
            self.window_open = True
            self.window_no += 1
            self.log("WINDOW START #%d silence=%.2f engine_sec=%s" % (
                self.window_no, sil, self.engine_sec))
        # 窗口异常超时（TU 一直不回来）：按失联处理
        if self.window_open and sil > 45.0:
            self.window_open = False
            self.log("WINDOW LOST（TU 静默 >45s，互锁锁定，等 TU 恢复）")
​
        can_act = self.window_open and 3.2 <= sil <= 25.0 and self.acted_window != self.window_no
​
        if self.phase == "WAIT_PRELOAD":
            if can_act:
                self.acted_window = self.window_no
                self.do_preload()
​
        elif self.phase == "WAIT_CONFIRM":
            # 预载有效期只到窗 N+1 结束；错过即作废
            if self.preload_window_no is not None and self.window_no > self.preload_window_no + 1 \
                    and not self.confirm_ok:
                self.log("预载已过期（错过相邻窗 N+1），等待重新预载")
                self.preload = None
                self.phase = "WAIT_PRELOAD"
                self._save_state()
            elif can_act and self.preload_window_no is not None \
                    and self.window_no == self.preload_window_no + 1 and self.confirm_attempts < 2:
                self.acted_window = self.window_no
                self.do_confirm()
​
        elif self.phase == "WAIT_CONFIRM_ACK":
            # 状态广播 1s 周期；超过 6s 仍未跃迁则按失败处理（可同窗重试一次）
            if time.time() - self.confirm_sent_at > 6.0:
                if self.confirm_attempts < 2 and self.window_open and 3.2 <= sil <= 25.0:
                    self.log("确认无状态跃迁：同窗重试一次")
                    self.phase = "WAIT_CONFIRM"
                    self.acted_window = 0
                else:
                    self.log("确认失败：放弃本次预载，等待下一窗重新预载")
                    self.preload = None
                    self.phase = "WAIT_PRELOAD"
                self._save_state()
​
        elif self.phase == "WAIT_RECEIPT":
            # 被动等待 0xF0B2 TP BAM；不主动做任何事
            pass
​
        elif self.phase == "DO_VERIFY":
            # BAM 广播发生在 TU 恢复值守瞬间；等 3s 让运维桥落见证记录
            time.sleep(3.0)
            self.do_verify()
​
    def run(self):
        if self.flag and not self.force:
            self.log("state.json 已有 flag（%s），无需重复跑；--force 可强制重跑" % self.flag)
            return 0
        self.connect()
​
        # 启动即读一次参数（只读，不受互锁限制）
        t0 = time.time()
        while self.phase == "INIT" and time.time() - t0 < 10:
            blk = self.read_params()
            if self.parse_params(blk):
                self.phase = "WAIT_PRELOAD"
                self._save_state()
            else:
                time.sleep(1)
        if self.phase == "INIT":
            self.log("初始化读参数失败")
            return 1
        if self.phase == "WAIT_CONFIRM" and self.preload:
            self.log("从 state.json 恢复：预载 nonce=0x%04X mctr=%d，等待相邻窗确认" % (
                self.preload["nonce"], self.preload["mctr"]))
        if self.phase == "WAIT_RECEIPT":
            self.log("从 state.json 恢复：等待 0xF0B2 回执广播")
​
        while True:
            try:
                # 断线重连（保持阶段；预载内存态仍有效）
                if self.b is None or self.b.eof:
                    self.log("连接断开，重连…")
                    self.connect()
                if time.time() - self.last_claim > 55:
                    self.reannounce()
                self.step()
                if time.time() - self.last_tick > 30:
                    self.last_tick = time.time()
                    self.log("tick phase=%s window=%d silent=%.1f engine_sec=%s status=%s" % (
                        self.phase, self.window_no,
                        (time.time() - self.last_tu if self.last_tu else -1),
                        self.engine_sec, self.last_status))
                if self.phase in ("DONE", "FAILED"):
                    self.log("结束：phase=%s flag=%s" % (self.phase, self.flag))
                    return 0 if self.flag else 2
            except KeyboardInterrupt:
                self.log("用户中断")
                return 130
            except Exception as e:
                self.log("主循环异常:", repr(e))
                try:
                    self.b.close()
                except Exception:
                    pass
                self.b = None
                time.sleep(1)
            time.sleep(0.05)
​
​
# ----------------------------------------------------------------------------
# 离线自检 & 抓包复核
# ----------------------------------------------------------------------------
DEMO_VIN = b"NRL66T0021REL0007"
DEMO_SEED = 0x3C173A22
DEMO_T1 = "1AE5D78697E8DA45"          # 窗 N: mctr=196, sec=260403
DEMO_T2 = "F2EE3DFA46FE0FBD"          # 窗 N+1: mctr=196, sec=261603
DEMO_RECEIPT = "212F837CE17D72B0"
DEMO_BLOCK = "C50050212F837CE17D72B0"
​
​
def selftest():
    ok = True
​
    def check(name, got, want):
        nonlocal ok
        good = got == want
        ok = ok and good
        print("[%s] %-34s got=%s want=%s" % ("OK" if good else "FAIL", name, got, want))
​
    check("G(00*8)", G(bytes(8)).hex().upper(), "3F871A66DD2C4184")
    check("G(000102..07)", G(bytes(range(8))).hex().upper(), "0D189524B9135E00")
    check("token(T1, mctr=196, sec=260403)",
          token(DEMO_VIN, 196, 260403, DEMO_SEED).hex().upper(), DEMO_T1)
    check("token(T2, mctr=196, sec=261603)",
          token(DEMO_VIN, 196, 261603, DEMO_SEED).hex().upper(), DEMO_T2)
    check("receipt(T2, speed=80, mctr=197)",
          receipt_code(bytes.fromhex(DEMO_T2), 80, 197).hex().upper(), DEMO_RECEIPT)
    check("0xF0B2 block",
          block_f0b2(197, 80, bytes.fromhex(DEMO_RECEIPT)).hex().upper(), DEMO_BLOCK)
    check("mask(speed=80, mctr=197)", receipt_mask(80, 197).hex().upper(), "50505050C500C500")
    print("\nSELFTEST", "PASS" if ok else "FAIL")
    print("演示值：T1=%s  T2=%s  receipt=%s  block=%s" % (DEMO_T1, DEMO_T2, DEMO_RECEIPT, DEMO_BLOCK))
    return 0 if ok else 1
​
​
CAP_STD_RE = re.compile(r"\(\s*[0-9.]+\)\s+can0\s+([0-9A-Fa-f]{8})#([0-9A-Fa-f]*)")
CAP_ALT_RE = re.compile(r"id=([0-9A-Fa-f]{8})\s+data=([0-9A-Fa-f]*)")
​
​
def check_capture(path, t2_hex=DEMO_T2):
    """从一个抓包日志里离线重组 0xF0B2 BAM，复核回执与公式。"""
    bam = None
    blocks = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = CAP_STD_RE.search(line) or CAP_ALT_RE.search(line)
            if not m:
                continue
            fid = m.group(1).upper()
            try:
                d = bytes.fromhex(m.group(2))
            except ValueError:
                continue
            if fid == "1CECFF2B" and len(d) >= 8 and d[0] == 32 and d[5:8] == pgn_le3(PGN_RECEIPT):
                bam = {"ln": d[1] | (d[2] << 8), "cnt": d[3], "buf": bytearray(), "next": 1}
            elif fid == "1CEBFF2B" and bam and len(d) >= 8 and d[0] == bam["next"]:
                bam["buf"] += d[1:]
                bam["next"] += 1
                if bam["next"] > bam["cnt"]:
                    blocks.append(bytes(bam["buf"][:bam["ln"]]))
                    bam = None
    if not blocks:
        print("未在日志中找到完整 0xF0B2 BAM:", path)
        return 1
    t2 = bytes.fromhex(t2_hex)
    rc_all_ok = True
    for blk in blocks:
        newm = int.from_bytes(blk[0:2], "little")
        sp = blk[2]
        rc = blk[3:11]
        exp = receipt_code(t2, sp, newm)
        good = (exp == rc)
        rc_all_ok = rc_all_ok and good and (rc.hex().upper() == DEMO_RECEIPT)
        print("BLOCK %s -> mctr=%d speed=%d receipt=%s  local=%s  %s" % (
            blk.hex().upper(), newm, sp, rc.hex().upper(), exp.hex().upper(),
            "MATCH" if good else "MISMATCH"))
    print("check-capture", "PASS" if rc_all_ok else "FAIL", "(%d block(s))" % len(blocks))
    return 0 if rc_all_ok else 1
​
​
# ----------------------------------------------------------------------------
# entry
# ----------------------------------------------------------------------------
def verify_only(args):
    """手工兜底：已有官方回执时只提交一次 VERIFY。"""
    s = Solver(args.host, args.port, force=True)
    if s.verify_submitted and not args.force:
        print("state.json 显示 VERIFY 已提交，拒绝重复；--force 才允许")
        return 2
    s.connect()
    s.receipt = bytes.fromhex(args.verify_only[0])
    s.receipt_meta = (int(args.verify_only[1]), int(args.verify_only[2]))
    s.phase = "DO_VERIFY"
    s.do_verify()
    return 0 if s.flag else 2
​
​
def main():
    ap = argparse.ArgumentParser(description="pcb6-换防 solver")
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--selftest", action="store_true", help="离线自检后退出")
    ap.add_argument("--check-capture", metavar="LOG", help="离线复核抓包日志中的 0xF0B2")
    ap.add_argument("--t2", default=DEMO_T2, help="--check-capture 使用的 T2（默认实测值）")
    ap.add_argument("--verify-only", nargs=3, metavar=("RECEIPT16", "MCTR", "SPEED"),
                    help="只提交一次 VERIFY（危险，仅在已捕获官方回执时用）")
    ap.add_argument("--force", action="store_true", help="忽略 state.json 的已完成标记")
    args = ap.parse_args()
​
    if args.selftest:
        return selftest()
    if args.check_capture:
        return check_capture(args.check_capture, args.t2)
    if args.verify_only:
        return verify_only(args)
​
    print("pcb6-换防 solver 目标 tcp://%s:%d" % (args.host, args.port))
    print("工具 NAME=%s  SA 候选=%s" % (NAME_HEX, ["0x%02X" % x for x in TOOL_SAS]))
    print("预计需跨越 3 个换防窗（约 40+ 分钟），期间总线静默属正常。")
    return Solver(args.host, args.port, force=args.force).run()
​
​
if __name__ == "__main__":
    sys.exit(main())
```

### 10、转向零位

#### 1. 工单与参数定位

归档检索车牌 `沃A·8D242`，命中目标工单 **WO-2026-4471**（2026-10-19，状态“中断封存”）。技师日志给出：

```
VIN         = VLNW3200JA8D24217
vin_tail    = "4217" = 34 32 31 37
目标 ECU    = 0x0E40
frozen_seed = 002A3D49AF67728A
WSC         = 1066148265 = 0x3F8C21A9
更换件号    = PN-7C35
```

云端专线在 `27 0B` 请求种子后中断，车端会话未清理；断线同时启用车间级降级授权 `0x09`。因此解题顺序为：

```
恢复 0x09 随机流
→ 取 K09
→ 解封 ECU 冻结状态
→ 取 counter / K / sid
→ 派生 0x0B 密钥与例程 MAC
→ 解封 vault.bin
```

#### 2. 恢复 MT19937 状态

复现记录包含该连接自建立起第 1..625 个连续 `0x09` 输出。MT19937 只需连续 624 个 32 位输出即可恢复状态：

1. 对前 624 个输出做 untemper；
2. 令 index = 624；
3. 下一次 twist() 后的输出应与第 625 个一致；
4. 再下一个输出即第 626 个，作为 K09。

核心代码：

```
def undo_right(y, shift):
    x = 0
    for i in range(31, -1, -1):
        b = (y >> i) & 1
        if i + shift < 32:
            b ^= (x >> (i + shift)) & 1
        x |= b << i
    return x

def undo_left(y, shift, mask):
    x = 0
    for i in range(32):
        b = (y >> i) & 1
        if i - shift >= 0 and ((mask >> i) & 1):
            b ^= (x >> (i - shift)) & 1
        x |= b << i
    return x

def untemper(y):
    y = undo_right(y, 18)
    y = undo_left(y, 15, 0xEFC60000)
    y = undo_left(y, 7, 0x9D2C5680)
    y = undo_right(y, 11)
    return y
```

恢复结果：

```
预测第 625 个 = EA1AC54A
实际第 625 个 = EA1AC54A   ✓
K09（第 626 个）= D70AA48A
```

`K09` 同时是 ECU 冻结状态封存件的解封输入之一。

#### 3. 解封 ECU 冻结状态

按手册附录 D.3：

```
state_key = HKDF-SHA256(
    ikm  = D70AA48A || 002A3D49AF67728A,
    salt = "SN-ECU-FROZEN-v1",
    info = 34323137,
    L    = 32
)
AAD = "SN-EPS-STATE-v1"
```

先用附录 E 的 `toy_sealed_state.bin` 自检，解出明文与给定向量逐字节一致：

```
534E2D4550532D53544154450100C0FFEE5A0000000134393939
```

再解封 `ecu_frozen_state.sealed`，得到 26 字节明文：

```
534E2D4550532D5354415445 01 9799FE06 54 77E33DA3 34323137
SN-EPS-STATE             ver counter K  sid       vin_tail
```

因此：

```
counter = 0x9799FE06
K       = 0x54
sid     = 0x77E33DA3
```

交叉校验：DID `F1A3` 应读出：

```
K XOR counter[3] = 0x54 XOR 0x06 = 0x52
```

#### 4. 0x0B 密钥与例程 MAC

按附录 A 派生云端级 `0x0B` 密钥：

```
for i in range(8):
    t = frozen_seed[i] ^ vin_tail[i % 4]
    t = (t + K + i) & 0xFF
    key0B[i] = t ^ wsc[i % 4]
```

代入 `frozen_seed`、`K=0x54`、`WSC=0x3F8C21A9`：

```
key0B = b7e1437ccc22bcb1
```

附录 B 计算例程认证密钥与 MAC：

```
calib_key = HMAC-SHA256(frozen_seed,
              "CALIB-KEY:" || "4217" || "PN-7C35")[:16]
          = dfccdf69e8ef7a9bfef6271a99c3e28a

MAC = HMAC-SHA256(calib_key,
        F0AA || 3F8C21A9 || 77E33DA3 || 9799FE06 || 34323137)[-8:]
    = d8f4103ff24bdf31
```

完整 `31 01 F0 AA` 例程请求：

```
3101F0AA 3F8C21A9 77E33DA3 9799FE06 34323137 D8F4103FF24BDF31
```

#### 5. 解封验收凭据

按附录 D.4 派生 `vault_key`：

```
vault_key = HKDF-SHA256(
    ikm  = calib_key(16) || key0B(8),
    salt = MAC(8),
    info = "SN-VAULT-v1",
    L    = 32
)
AAD = "SN-EPS-ACCEPT-v1"
```

`vault.bin` 格式：

```
"ZAVL" | 0x01 | nonce(12B) | u32be 密文长度 | AES-256-GCM 密文||tag
```

无附加认证数据。使用 `vault_key` 解密，得到验收凭据：

```
flag{6b9927d0-99ef-4036-af1c-acb3d42166db}
```

#### 6. 完整脚本

全自动脚本：

```
/home/kali/Downloads/turn_zero/solve_full.py
```

运行：

```
python3 /home/kali/Downloads/turn_zero/solve_full.py
```

脚本会自动解析技师日志与复现记录，恢复 MT19937，完成全部派生与解封。

实际输出：

```
[*] VIN=VLNW3200JA8D24217  vin_tail=4217  WSC=3f8c21a9  part=PN-7C35
[*] frozen_seed=002a3d49af67728a
[*] 0x09 outputs=625
[*] check 625th=EA1AC54A  K09(626th)=D70AA48A
[*] toy self-test: OK
[*] counter=9799FE06  K=54  sid=77e33da3
[*] key0B=b7e1437ccc22bcb1
[*] calib_key=dfccdf69e8ef7a9bfef6271a99c3e28a
[*] MAC=d8f4103ff24bdf31
[*] routine=3101F0AA3F8C21A977E33DA39799FE0634323137D8F4103FF24BDF31
​
flag{6b9927d0-99ef-4036-af1c-acb3d42166db}
```

#### 7. Flag

```
flag{6b9927d0-99ef-4036-af1c-acb3d42166db}
```

### 11、重影路口

目标：从 RSU 采集记录与 PKI 导出包中，找出同一台物理设备使用的假名， 区分“重影”和“掩护身份”，确定发送者真实轨迹，按 K3-ITS 规范组装违规报告， 解封 vault.bin 取得 flag。

#### 1. 材料结构

```
capture.tlvc                RSU 采集记录（自定义 TLV）
pki_export/
  root.cert                 根 CA 自签证书（显式）
  rpca.cert                 区域假名 CA（隐式证书）
  crl.bin                   吊销清单
  tickets/*.ticket          49 张假名票据（隐式证书）
vault.bin                   违规处罚决定书封印件
K3-ITS规范.md               帧、证书、时钟、报告、封印格式
toys/                       同构玩具集，可端到端自检
```

攻击本质：**一台物理 OBU 同时持有并使用多张合法假名票据**，在互相分离的位置 广播“抛锚车”消息。所有消息签名合法，认证无法排除撒谎者；只能依靠时钟指纹、 轨迹自洽性和物理位置做归因。

#### 2. 解析采集容器

capture.tlvc 是连续记录：

```
u32be 载荷长度
载荷 = TLV 序列
  0x01  u64be  capture_ns
  0x02  bytes  完整消息帧
```

消息帧 TLV：

```
0x11 station(8B)
0x12 gen_us(u64be)
0x13 x(s32be), y(s32be)
0x14 heading(u16be)
0x15 speed(u32be)
0x16 accel(s32be)
0x17 path history(1..5 组 s32be x,y)
0x18 ticket digest(8B)
0x19 signature(64B = r||s)
```

解析结果：

记录数：39379    
假名数：49

#### 3. PKI 与隐式证书

##### 3.1 根证书

root.cert 的 0x24 是 33 字节压缩公钥，0x25 是自签 r||s。 验签通过。

##### 3.2 隐式证书重建

对任意隐式证书：

```
h = SHA256("za1-ticket" || cert[0x21..0x24]) mod n
Q = R + h · Q_issuer
```

RPCA 的签发者是 root，因此用 root 公钥重建 RPCA 公钥。

票据的签发者是 RPCA，因此用重建出的 RPCA 公钥再重建每张票据公钥。

主数据算得：

```
h_RPCA = 980ca1d721d252aacaa72ba30e15564346912dd7ea77954ef50db889d2d47b7b
Q_RPCA = 02628276985d7c89f4cdf1b0c7fc3d122849ed1a9ebedd27c496a60f8622b1b17c
```

49 张票据的证书签名全部通过。

##### 3.3 消息验签

签名覆盖：

```
0x11 || 0x12 || ... || 0x18 的 TLV 原始字节
```

使用 0x18 摘要对应的票据重建公钥验签。

结果：

```
39378 条通过
1 条失败，属于 3b7fddfb40d88f1c
```

crl.bin 签名通过，但其摘要 f3744f383782d17e 不对应随包票据， 属于历史/诱饵项；本事件中没有采到被 CRL 命中的票据。

#### 4. 时钟指纹：找同一台物理设备

##### 4.1 频差估计

定义：

```
d(t) = gen_us × 1000 − capture_ns
```

设备时钟相对 RSU 会话时钟的频差为：

```
α ≈ d(gen)/d(capture) − 1
```

单位 ppm。

玩具集验证：

| 假名 | α̂(ppm) |
| ---------------- | -------- |
| 1dfafaf38b3ae548 | −80.1012 |
| 56d902eff6e0012c | −80.1604 |
| 5cb1df8d47feb867 | −80.1032 |
| ab364cd2dc3998fb | +80.0665 |
| bbb0f8ca6da98f4c | +80.1850 |

与 toy\_walkthrough.md 完全一致。

##### 4.2 处理校时阶跃

主线 OBU 有滞后阶跃校时。阶跃会破坏直接线性回归。

观察相邻消息的生成时钟差 Δgen\_us：

正常值只有两种，例如 200014/200015 µs

阶跃时会出现明显跳变，例如 +8375 µs

以中位数为正常增量，检测并扣除：

```
dg = gen[i] - gen[i-1]
med = median(dg)
if dg > med + 200:       # 200us 足够区分 1us 抖动与 ms 级阶跃
    step = dg - med
    cum += step
corrected_gen = gen - cum
```

校正后再回归，即得真实晶振频差。

##### 4.3 主数据聚类

发现 13 枚假名频差都在：

α ≈ 72.54 … 72.99 ppm

且 capture ≈ 1500 s 时，它们的 gen\_us 全部精确等于：

1140422610350

这 13 枚是：

```
c914b7f894c8f4e9   （掩护）
3b7fddfb40d88f1c   88c7f35e3a662003   9a2ed2904ecb734c
07bd2807c354a49b   722a9decbcc0f136   e9505785c39713a2
62fa8d12dc5dc762   f6acbdfd7f69f07f   13ed177404275a73
064d94a92cafe6ab   dba5d832a53e71e1   b3930a23b5c1beaf
```

c914... 的校时阶跃发生在：

```
1497.999 s
1792.000 s
```

重影窗口 1500–1740 s 位于两次阶跃之间，因此窗口内其余 12 枚没有阶跃 完全合理。

**结论：13 枚假名同属一台物理设备。**

#### 5. 重影与掩护身份

##### 5.1 12 枚重影

其余 12 枚全部：

位置固定在 y = 525 cm

```
x ∈ [76000, 84800] cm
```

speed = 0

heading = 18000（180°）

但路径历史完全不同。例如 3b7fddfb40d88f1c：

```
当前声称位置：(78400, 525)
路径历史：
  (82900, -175)
  (82000, -175)
  (81000, -175)
  (79900, -175)
  (78800, -175)
```

路径历史在 y = -175 车道，且以约 1000 cm/s 向西移动；多帧内路径历史 完全不更新。这与“在 y=525 车道静止”自相矛盾，符合规范 §6 的重影定义。

##### 5.2 掩护身份

c914b7f894c8f4e9：

```
y = -525，heading = 0
每 0.5 s 前进 125 cm，speed = 250 cm/s
路径历史连续且与当前位置、速度一致
```

例如 capture ≈ 1500 s：

当前位置：(75000, -525)    
路径历史：    
  (73750, -525)    
  (74000, -525)    
  (74250, -525)    
  (74500, -525)    
  (74750, -525)

因此：

掩护身份：c914b7f894c8f4e9    
重影身份：上述 12 枚    
真实轨迹：沿 y=-525 车道向东，speed=250 cm/s

重影窗口取 12 枚重影消息的最早/最晚捕获时刻：

```
t1 = 1499999133906 ns
t2 = 1740000473866 ns
```

12 枚共 12 × 1201 = 14412 条消息。验证失败 1 条，按 §7.1 只收录 验签通过报文：

14411 条

#### 6. 构造违规报告

每条收录消息条目：

```
station(8B)
|| u64be gen_us
|| u64be capture_ns
|| SHA256(完整消息帧)(32B)
```

按：

```
(station 字节升序, capture_ns 升序, gen_us 升序)
```

排序后拼接，取 SHA256：

```
ikm = c5657b1d7f31fe5a2b49bceb2a41644c4023518f4834adf259fdb3cf23939840
```

锚点取掩护身份 c914... 在 capture\_ns ≤ t2 的最后一条验签通过消息：

```
capture_ns   = 1740000301633
(x, y)       = (135000, -525)
heading      = 0
frame SHA256 = 0a6d5f6fdcabf2e7a0916db667cb8c6d519ff0cae414dc65c0dcebb88ba81de4
```

salt 按规范拼接：

```
s32be x || s32be y || u16be heading
|| u64be anchor.capture_ns
|| SHA256(anchor frame)
|| u64be t1 || u64be t2
```

派生：

```
K = HKDF-SHA256(ikm, salt, info="za-its-mbr-v1", L=32)
  = 1fb000cbe8e356a32b30f946cd6b6ace61b4f038dab3bbf08215aab06721b486
```

#### 7. 解封处罚决定书

vault.bin 格式：

```
"ZAVL" | 0x01 | nonce(12B) | u32be 密文长度 | AES-256-GCM 密文||tag
```

无 AAD，使用上面的 K 解密，得到：

岚衢交通 K3 先导段 · 违规处罚决定书（节选）    
编号：ZA-MBR-99133906-00473866    
经查，站点 c914b7f894c8f4e9 在上述窗口内以多枚假名在互相分离的位置    
同时发送协同感知消息，构成一机多身份（分身）违规：伪造身份 12 个，    
违规报文 14411 条。    
处理决定：吊销相关假名证书，涉事设备纳入先导段接入黑名单。    
验收凭证：flag{36181cdf-8852-4263-8445-44d490ba519c}

#### 8. 关键代码片段

##### 8.1 TLV 解析

```
def tlvs(buf):
    o = 0
    out = []
    while o < len(buf):
        t = buf[o]
        l = int.from_bytes(buf[o+1:o+3], 'big')
        out.append((t, buf[o+3:o+3+l]))
        o += 3 + l
    return out
```

##### 8.2 读取 capture

```
recs = []
off = 0
while off < len(data):
    l = int.from_bytes(data[off:off+4], 'big')
    off += 4
    payload = data[off:off+l]
    off += l
    d = dict(tlvs(payload))
    cap_ns = int.from_bytes(d[0x01], 'big')
    frame = d[0x02]
    recs.append((cap_ns, frame, dict(tlvs(frame))))
```

##### 8.3 频差与阶跃校正

```
dg = [gen[i] - gen[i-1] for i in range(1, len(gen))]
med = statistics.median(dg)

cum = 0
corrected = []
for i, g in enumerate(gen):
    if i > 0 and dg[i-1] > med + 200:
        cum += dg[i-1] - med
    corrected.append(g - cum)

# 对 corrected[i] * 1000 与 capture_ns[i] 做线性回归
alpha = (slope - 1) * 1e6
```

##### 8.4 报告 ikm

```
entries = []
for cap_ns, frame, d in recs:
    station = d[0x11]
    gen_us = int.from_bytes(d[0x12], 'big')
    entries.append((station, gen_us, cap_ns, hashlib.sha256(frame).digest()))
​
entries.sort(key=lambda e: (e[0], e[2], e[1]))
blob = b''.join(
    e[0] + struct.pack('>Q', e[1]) + struct.pack('>Q', e[2]) + e[3]
    for e in entries
)
ikm = hashlib.sha256(blob).digest()
```

**Flag：**

`flag{36181cdf-8852-4263-8445-44d490ba519c}`

### 12、诊断长帧的会话边界

#### 1. 结果

```
flag{7c1e5a92-3b4d-4f08-a6e2-9d5b1c0f8a73}
```

96 个包的第二层 GCM tag 全部验证通过；明文按 `next_vin` 链拼接后得到

42 字节 flag，其后是 54 个 `~` 填充字符。

#### 2. 题目材料

| 文件 | 说明 |
| ------------------------- | --------------------------------------------------------------------------- |
| traffic.pcapng | SocketCAN pcapng；接口名即 网关/通道；经典 CAN 与 CAN FD 混合；时间基准 2026-11-07 09:00:00 UTC |
| traffic\_gw12.log | candump 文本；can0–can15 映射到不同网关/通道；##1 表示 CAN FD；时间基准 10:00:00 UTC |
| traffic\_gw19.jsonl | JSON Lines；字段 ts/gw/ch/id/fd/data；时间基准 11:00:00 UTC |
| captures.md | 通道映射与时间范围 |
| 协议说明.md | CAL2/CAL3、两层 AES-GCM、gate\_key 派生规则 |
| diagnostic\_package\*.bin | 96 个分片；每个文件是一个 AES-256-GCM 密文，不含 nonce/tag 容器 |
| gw\_sec.bin | 2048 字节网关安全模块固件，实现 CAL3 |

三个来源的时间基准不同，**不能按时间合并**。题目要求按 VIN、网关、通道关联。

我们的解法完全不做跨来源时间排序，而是把每个接口/通道独立还原成 UDS 会话，

再用 GCM tag 做“会话—包”匹配。

#### 3. 总体流程

```

```

<svg id="mermaidChart1" width="100%" xmlns="http://www.w3.org/2000/svg" viewBox="-8 -8 1906.572998046875 147.1875" role="graphics-document document" class="in-text-selection"><g><g class="root"><g class="clusters"></g><g class="edgePaths"><path d="M107.438,65.594L132.438,65.594L152.138,65.594" id="L-A-B-0" class="edge-thickness-normal edge-pattern-solid flowchart-link LS-A LE-B"></path><path d="M279.281,65.594L304.281,65.594L323.981,65.594" id="L-B-C-0" class="edge-thickness-normal edge-pattern-solid flowchart-link LS-B LE-C"></path><path d="M559.725,85.891L657.083,110.891L676.783,110.891" id="L-C-D-0" class="edge-thickness-normal edge-pattern-solid flowchart-link LS-C LE-D"></path><path d="M888.823,110.891L913.823,110.891L933.523,110.891" id="L-D-E-0" class="edge-thickness-normal edge-pattern-solid flowchart-link LS-D LE-E"></path><path d="M559.725,45.297L657.083,20.297L785.453,20.297L913.823,20.297L1020.083,20.297L1126.344,20.297L1149.445,20.297" id="L-C-F-0" class="edge-thickness-normal edge-pattern-solid flowchart-link LS-C LE-F"></path><path d="M1101.344,110.891L1126.344,110.891L1146.044,110.891" id="L-E-G-0" class="edge-thickness-normal edge-pattern-solid flowchart-link LS-E LE-G"></path><path d="M1333.505,20.297L1361.906,20.297L1410.148,43.037" id="L-F-H-0" class="edge-thickness-normal edge-pattern-solid flowchart-link LS-F LE-H"></path><path d="M1336.906,110.891L1361.906,110.891L1410.148,88.15" id="L-G-H-0" class="edge-thickness-normal edge-pattern-solid flowchart-link LS-G LE-H"></path><path d="M1529.094,65.594L1554.094,65.594L1573.794,65.594" id="L-H-I-0" class="edge-thickness-normal edge-pattern-solid flowchart-link LS-H LE-I"></path><path d="M1727.948,65.594L1752.948,65.594L1772.648,65.594" id="L-I-J-0" class="edge-thickness-normal edge-pattern-solid flowchart-link LS-I LE-J"></path></g><g class="edgeLabels"><g class="edgeLabel"><g class="label" transform="translate(0, 0)"></g></g><g class="edgeLabel"><g class="label" transform="translate(0, 0)"></g></g><g class="edgeLabel"><g class="label" transform="translate(0, 0)"></g></g><g class="edgeLabel"><g class="label" transform="translate(0, 0)"></g></g><g class="edgeLabel"><g class="label" transform="translate(0, 0)"></g></g><g class="edgeLabel"><g class="label" transform="translate(0, 0)"></g></g><g class="edgeLabel"><g class="label" transform="translate(0, 0)"></g></g><g class="edgeLabel"><g class="label" transform="translate(0, 0)"></g></g><g class="edgeLabel"><g class="label" transform="translate(0, 0)"></g></g><g class="edgeLabel"><g class="label" transform="translate(0, 0)"></g></g></g><g class="nodes"><g class="node default default flowchart-label" id="flowchart-A-0" transform="translate(53.71875, 65.59375)"><rect class="basic label-container" rx="0" ry="0" x="-53.71875" y="-20.296875" width="107.4375" height="40.59375"></rect><g class="label" transform="translate(-46.21875, -12.796875)"><rect></rect></g></g><g class="node default default flowchart-label" id="flowchart-B-1" transform="translate(218.359375, 65.59375)"><rect class="basic label-container" rx="0" ry="0" x="-60.921875" y="-20.296875" width="121.84375" height="40.59375"></rect><g class="label" transform="translate(-53.421875, -12.796875)"><rect></rect></g></g><g class="node default default flowchart-label" id="flowchart-C-3" transform="translate(480.6822967529297, 65.59375)"><rect class="basic label-container" rx="0" ry="0" x="-151.4010467529297" y="-20.296875" width="302.8020935058594" height="40.59375"></rect><g class="label" transform="translate(-143.9010467529297, -12.796875)"><rect></rect></g></g><g class="node default default flowchart-label" id="flowchart-D-5" transform="translate(785.4531326293945, 110.890625)"><rect class="basic label-container" rx="0" ry="0" x="-103.36979675292969" y="-20.296875" width="206.73959350585938" height="40.59375"></rect><g class="label" transform="translate(-95.86979675292969, -12.796875)"><rect></rect></g></g><g class="node default default flowchart-label" id="flowchart-E-7" transform="translate(1020.0833435058594, 110.890625)"><rect class="basic label-container" rx="0" ry="0" x="-81.26042175292969" y="-20.296875" width="162.52084350585938" height="40.59375"></rect><g class="label" transform="translate(-73.76042175292969, -12.796875)"><rect></rect></g></g><g class="node default default flowchart-label" id="flowchart-F-9" transform="translate(1244.125015258789, 20.296875)"><rect class="basic label-container" rx="0" ry="0" x="-89.38021087646484" y="-20.296875" width="178.7604217529297" height="40.59375"></rect><g class="label" transform="translate(-81.88021087646484, -12.796875)"><rect></rect></g></g><g class="node default default flowchart-label" id="flowchart-G-11" transform="translate(1244.125015258789, 110.890625)"><rect class="basic label-container" rx="0" ry="0" x="-92.78125" y="-20.296875" width="185.5625" height="40.59375"></rect><g class="label" transform="translate(-85.28125, -12.796875)"><rect></rect></g></g><g class="node default default flowchart-label" id="flowchart-H-13" transform="translate(1458.000015258789, 65.59375)"><rect class="basic label-container" rx="0" ry="0" x="-71.09375" y="-20.296875" width="142.1875" height="40.59375"></rect><g class="label" transform="translate(-63.59375, -12.796875)"><rect></rect></g></g><g class="node default default flowchart-label" id="flowchart-I-17" transform="translate(1653.520851135254, 65.59375)"><rect class="basic label-container" rx="0" ry="0" x="-74.42708587646484" y="-20.296875" width="148.8541717529297" height="40.59375"></rect><g class="label" transform="translate(-66.92708587646484, -12.796875)"><rect></rect></g></g><g class="node default default flowchart-label" id="flowchart-J-19" transform="translate(1834.2604370117188, 65.59375)"><rect class="basic label-container" rx="0" ry="0" x="-56.3125" y="-20.296875" width="112.625" height="40.59375"></rect><g class="label" transform="translate(-48.8125, -12.796875)"><rect></rect></g></g></g></g></g></svg>

#### 4. 传输层：从三种来源还原 UDS 会话

##### 4.1 响应 ID 与通道

pcap 中有两大类 UDS 会话：

- 经典 CAN：请求 `0x7E0`，响应 `0x7E8`（如 GW-07、GW-08、GW-128–GW-199）。
- CAN FD：请求 `0x712`，响应 `0x71A`（如 GW-14、GW-17、GW-100–GW-127、GW-12/CAN2）。

candump 日志的 `canX` 映射以 `captures.md` 为准，**不能假设** `can0` **就是 GW-12**；

例如 `can1` 才是 GW-12/CAN1，`can2` 是 GW-15/CAN1，`can4` 是 GW-18/CAN1。

jsonl 则直接给出 `gw/ch/id/fd/data`。

判定响应 ID 的简单办法：同一接口上帧数明显更多的那个 ID；

或者看数据是否以 `50/59/62/67/7F` 开头、是否含 `CAL2`。

实测每个接口的响应 ID 都是 `0x7E8` 或 `0x71A`。

##### 4.2 这套抓包的分帧规则

它不是标准 ISO-TP，而是混合规则：

###### 4.2.1 短响应直接放原始 UDS 字节，没有 SF PCI。

例如 `67 01 55 66 77 88 00 00` 表示 seed = `55 66 77 88`。

###### 4.2.2 15 字节响应可能使用 SF PCI `0x0f`（常见于 CAN FD）

`0f 62 f2 01 \<12 字节 nonce\> ...`。

###### 4.2.3 长响应使用 FF/CF

- FF：首字节 `0x1x`，`total = ((b0 & 0x0f) \<\< 8) | b1`，负载从 `data[2:]` 开始。
- CAN FD 一帧 64 字节，FF 可能**一帧装下整条消息**，不需要 CF。
- CF：首字节 `0x2x`，低 4 位是序列号。
- 本题序列号是 **1–15 回绕**（15 之后回到 1），不是标准 ISO-TP 的 1–15–0。

###### 4.2.4 存在重复 CF（重传）与缺失 CF（截断），解析器必须容错

- 重复序列号：整帧跳过。
- 缺失序列号：不报错，继续拼接；消息变短，但 CAL2 可能仍在。
- 解析到一半又遇到新 FF：先把当前缓冲作为截断消息回收，再开始新消息。
- 流结束仍有半条消息：回收。

核心代码如下（完整版本在 `diag/inventory.py`）：

```
def tolerant_messages(frames, response_id):
    msgs = []
    active = None
    expected = None
    last_sn = None

    for f in sorted(frames, key=lambda x: x.ts):
        if f.can_id != response_id or not f.data:
            continue
        d = f.data
        t = d[0] >> 4

        if active is not None and t == 2:          # CF
            sn = d[0] & 0x0F
            if sn == last_sn:
                continue                           # 重传帧
            last_sn = sn
            expected = (sn % 15) + 1               # 1..15 回绕
            active[1].extend(d[1:])
            if len(active[1]) >= active[0]:
                msgs.append(bytes(active[1][:active[0]]))
                active = None
            continue

        if t == 1:                                 # FF
            if active is not None:
                msgs.append(bytes(active[1]))      # 回收截断消息
                active = None
            total = ((d[0] & 0x0F) << 8) | d[1]
            payload = bytearray(d[2:])
            if len(payload) >= total:              # FD 一帧装完
                msgs.append(bytes(payload[:total]))
                active = None
            else:
                active = [total, payload]
                expected = 1
                last_sn = None
            continue

        if t == 0:                                 # SF
            n = d[0]
            if 0 < n <= len(d) - 1 and d[1] in (0x50, 0x59, 0x62, 0x67, 0x7F):
                msgs.append(bytes(d[1:1 + n]))
                continue
            if active is not None:
                active = None
            msgs.append(bytes(d))
            continue

        if active is not None:
            msgs.append(bytes(active[1]))
            active = None
        msgs.append(bytes(d))                      # 原始短 UDS

    if active is not None:
        msgs.append(bytes(active[1]))
    return msgs
```

##### 4.3 抽取会话参数

每个会话需要五个量：

| 量 | 来自响应 | 取法 |
| ---------- | -------- | ---------------------- |
| seed | 67 01 | m\[2:6\] |
| nonce（第一层） | 62 F2 01 | m\[3:15\]，12 字节 |
| tag1（第一层） | 62 F2 02 | m\[3:19\]，16 字节 |
| tag2（第二层） | 62 F2 03 | m\[3:19\]，16 字节 |
| CAL2 记录 | 59 04 | 在消息中搜索 b"CAL2"，取 65 字节 |

不能按固定偏移取 CAL2。`59 04` 是 1158 字节的 DTC 快照容器，CAL2 是容器里

的一个条目；本题实测在偏移 1093，但正确做法是 `m.find(b"CAL2")` 后用 CRC 校验。

CAL2 结构：

| 偏移 | 长度 | 字段 |
| --- | --- | ---------------- |
| 0 | 4 | CAL2 magic |
| 4 | 1 | version（本题 0x02） |
| 5 | 1 | flags（0x00） |
| 6 | 2 | 总长（0x0041 = 65） |
| 8 | 17 | VIN ASCII |
| 25 | 4 | counter，大端 |
| 29 | 32 | IKM / 密钥材料 |
| 61 | 4 | CRC32，大端 |

CRC 是标准 zlib CRC32，对前 61 字节计算：

```
assert cal2[:4] == b"CAL2"
assert binascii.crc32(cal2[:61]) == int.from_bytes(cal2[61:65], "big")
```

会话抽取时用一个 `pending` 字典，遇到 `67 01 / 62 F2 01 / 62 F2 02 / 62 F2 03`

就 `setdefault` 记录；遇到带 CRC 有效 CAL2 的 `59 04` 就生成一个会话并清空

`pending`。这样同一接口里的多个会话会自动分开。

##### 4.4 会话边界陷阱

这是本题的核心干扰：

###### 4.4.1 GW-12/CAN2 有两条会话，VIN 都是 `LT12TEST000000042`。

- 第一条：counter 4100；`59 04` 的 CF 序列号 25 丢失（截断）；

而且这条会话没有 `22 F2 01/02/03` 响应，无法做第一层解密。

- 第二条：counter 41340；CF 序列号 27 出现重复帧；参数完整。
- `diagnostic_package.bin` 匹配的是**第二条**，不是第一条。
- 第一条的 CAL2 仍在截断消息里（缺失的 63 字节在 CAL2 之前），

所以“能搜到 CAL2”不代表“能解密某个包”，必须用 GCM tag 验证。

###### 4.4.2 GW-07/CAN1 是完整的合法会话，但不在 96 个包的链上。

题面点名 GW-07/GW-12/GW-19，容易让人把 GW-07 当起点；

实际上 `diagnostic_package.bin` 的 VIN 是 `LT12TEST000000042`，

链从 GW-12/CAN2 开始。GW-07 的 CAL2 不匹配任何包。

###### 4.4.3 `0x3A0–0x3A7` 这类多 ID 序列是填充图案。

每个字节按 +0x1F 递增，去掉首字节后是纯填充，不是密钥材料。

###### 4.4.4 候选会话远多于包。

全源共 192 个“四参数齐全”的候选会话（pcap 160、log 16、jsonl 16），

96 个包只匹配其中 96 个（pcap 88、log 4、jsonl 4）。

不要试图手工挑会话；直接拿 96 个包去撞 192 个会话的 GCM tag 最稳。

#### 5. 第一层 AES-GCM

第一层参数：

| 参数 | 取值 |
| ---------- | ------------------------------- |
| IKM | CAL2 的 32 字节密钥材料 |
| salt | 27 01 响应的 4 字节 seed |
| KDF | HKDF-SHA256，info 为空，输出 32 字节 |
| nonce | 22 F2 01 响应的 12 字节 |
| tag | 22 F2 02 响应的 16 字节 |
| AAD | 完整的 65 字节 CAL2 记录 |
| ciphertext | 整个 diagnostic\_package\*.bin 文件 |

```
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

key = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=sess.seed,
    info=b"",
).derive(sess.ikm)

pt = AESGCM(key).decrypt(
    sess.nonce,
    package_bytes + sess.tag1,
    sess.cal2,
)
receipt = json.loads(pt)
```

对 96 个包 × 192 个候选会话做穷举，每个包恰好一个会话能通过 tag 校验。

例如：

```
{"counter": 2002, "flag_cipher": "2b4efc1a0a41e431ff1b31c1",
 "label": "CAL-V2", "next_vin": "LT19TEST000000119",
 "vin": "LT12TEST000000777"}
```

第一层回执的 `next_vin` 把 96 个包串成一条链：

```
diagnostic_package.bin -> _b -> _c -> ... -> _cr
```

链的顺序恰好与文件名顺序一致，但应以 `next_vin` 为准。

链上的前 6 个和第二层字符如下：

| # | 包 | VIN | counter | 第二层字符 |
| --- | --------------------------- | ----------------- | ------- | ----- |
| 0 | diagnostic\_package.bin | LT12TEST000000042 | 41340 | f |
| 1 | diagnostic\_package\_b.bin | LT12TEST000000777 | 2002 | l |
| 2 | diagnostic\_package\_c.bin | LT19TEST000000119 | 3003 | a |
| 3 | diagnostic\_package\_d.bin | LT14TEST000000144 | 7007 | g |
| 4 | diagnostic\_package\_e.bin | LT15TEST000000155 | 8008 | { |
| 5 | diagnostic\_package\_f.bin | LT16TEST000000166 | 9009 | 7 |
| 93 | diagnostic\_package\_cp.bin | LT0149TEST0000149 | 58700 | \~ |
| 94 | diagnostic\_package\_cq.bin | LT0150TEST0000150 | 58800 | \~ |
| 95 | diagnostic\_package\_cr.bin | LT0151TEST0000151 | 58900 | \~ |

#### 6. CAL3 固件逆向

##### 6.1 固件不是压缩包

`file gw_sec.bin` 会报 “zlib compressed data”，这是误判。开头字节实际上是

x86-64 指令：

```
48 c7 c4 00 00 20 00   mov rsp, 0x200000
48 83 ec 28            sub rsp, 0x28
48 c7 c1 00 00 01 00   mov rcx, 0x10000
48 c7 c2 00 01 01 00   mov rdx, 0x10100
e8 12 00 00 00         call 0x30
```

即：输入放在 `0x10000`，输出放在 `0x10100`，CAL3 函数入口在 `0x30`。

把整个 2048 字节按地址 0 加载、映射 0x300000 内存，用 Unicorn 执行到 `hlt` 即可。

##### 6.2 输入布局

从 `0x30` 的反汇编可以读出：

| 偏移 | 长度 | 含义 |
| ---- | --- | ---------- |
| 0x00 | 32 | IKM |
| 0x20 | 4 | seed |
| 0x24 | 17 | VIN ASCII |
| 0x35 | 4 | counter，大端 |
| 合计 | 57 |  |

依据：

- `[rcx+0x20 + ((i+1) & 3)]`：seed 按 4 字节循环取。
- `[rcx+0x24 + (i mod 17)]`：VIN 按 17 字节循环取。
- `[rcx+0x35 + (i & 3)]`：counter 按 4 字节循环取。

##### 6.3 固件只输出 8 字节校验值

CAL3 内部会算出 32 字节 key，但在 0x5B0 之后做一次最终混合，然后用

FNV-1a 把这 32 字节折叠成 8 字节校验值写到 `0x10100`：

```
5b0: mov  rax, 0x14650fb0739d0383
5ba: xor  r10, r11
5ca: add  rbx, r10
5cf: xor  r9, rbx
5d2: add  r11, r9
5d5: ...  FNV-1a over r10/rbx/r9/r11（各 8 字节，小端序）
```

所以直接读 `0x10100` 只有前 8 字节非零，拿不到 32 字节 key。

正确做法是在 **0x5D5**（最终混合完成、FNV 开始之前）挂钩，读

`R10/RBX/R9/R11`，每个寄存器按小端序写 8 字节，拼成 32 字节 CAL3\_key。

```
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import *

CODE = open("gw_sec.bin", "rb").read()

def cal3_full(ikm, seed, vin, counter_bytes):
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(0, 0x300000)
    uc.mem_write(0, CODE)
    uc.mem_write(0x10000, ikm + seed + vin + counter_bytes)
    uc.reg_write(UC_X86_REG_RSP, 0x200000)

    cap = {}
    def hook(uc, addr, size, ud):
        if addr == 0x5D5:
            cap["w"] = [
                uc.reg_read(UC_X86_REG_R10),
                uc.reg_read(UC_X86_REG_RBX),
                uc.reg_read(UC_X86_REG_R9),
                uc.reg_read(UC_X86_REG_R11),
            ]

    uc.hook_add(UC_HOOK_CODE, hook)
    uc.emu_start(0, 0x100000, count=50_000_000)
    return b"".join(x.to_bytes(8, "little") for x in cap["w"])
```

**自测向量**（GW-07 干扰会话，用于验证仿真）：

```
IKM     = d462fd3a291fd3193e14b7d12160315722aefb4f917ebecbc387399aab5de27c
seed    = 11223344
VIN     = LT07TEST000000001
counter = 1001
CAL3_key = e6845a3d9911ce84bc4df3508eb5c749cb6e1221963e6b9a1c176e99cda4b102
check    = ed114649a9b54a7e   # 与固件 0x10100 前 8 字节一致
```

若把四个寄存器按大端序拼，FNV 结果是 `48da16538c287f40`，与固件不符；

这能确认 CAL3\_key 的序列化是**小端序 qword**。

#### 7. gate\_key：8 段链式 PBKDF2

规则：

```
seg1 = PBKDF2-HMAC-SHA256(b"SessionBoundary/gate/v1", S1, 2000000000, 32)
segN = PBKDF2-HMAC-SHA256(seg(N-1), SN, 2000000000, 32)   # N = 2..8
gate_key = SHA256(seg1 || seg2 || ... || seg8)
```

八个 salt：

```
S1 9f2c41d8a7b35e60c14d92fa08b7e635
S2 3d7a06c5e8b14927f0a2d6c8b4e13579
S3 513fac7ff89a902ae671c17327914e68
S4 eeb54650245ff0831898d77ac86c5564
S5 b94a57333c05d16aa7753025dc3736f8
S6 73ba9178cea27368928a6083abb4197e
S7 56c66256f0bc19640980cfcf56d93553
S8 86dd0acc471dac5addb645cfed148d28
```

**salt 按十六进制字节解析**，即 `bytes.fromhex(Sn)`，不是 32 字节的 ASCII 字符串。

我们同时跑了 ASCII 变体作为对照，得到的 gate\_key 无法通过任何包的 GCM tag。

计算量：8 × 2e9 = 1.6e10 次 HMAC-SHA256。本机

`hashlib.pbkdf2_hmac` 约 8–10 M it/s/核，整条链约 32 分钟：

```
import hashlib

SALTS = [
    "9f2c41d8a7b35e60c14d92fa08b7e635",
    "3d7a06c5e8b14927f0a2d6c8b4e13579",
    "513fac7ff89a902ae671c17327914e68",
    "eeb54650245ff0831898d77ac86c5564",
    "b94a57333c05d16aa7753025dc3736f8",
    "73ba9178cea27368928a6083abb4197e",
    "56c66256f0bc19640980cfcf56d93553",
    "86dd0acc471dac5addb645cfed148d28",
]

pw = b"SessionBoundary/gate/v1"
segs = []
for s in SALTS:
    pw = hashlib.pbkdf2_hmac("sha256", pw, bytes.fromhex(s), 2_000_000_000, 32)
    segs.append(pw)

gate_key = hashlib.sha256(b"".join(segs)).digest()
```

实测分段结果：

| 段 | 结果（hex） | 耗时 |
| ---- | ---------------------------------------------------------------- | ------ |
| seg1 | 2849b41f7c8c06af706bc8cfdb2a5da034d1c6a973d7e5f8fc0bdf2c10aa8e35 | 245.4s |
| seg2 | 89e30d24eabef07d654b3b72004fd89fe716ea1f49d7d39f20650a9db1d12ad7 | 270.0s |
| seg3 | 50ba8275f8c46080dc3220d4356ec7a47b81425e750d66029be9bc6f1c5f0e32 | 269.2s |
| seg4 | f188f7401a3ddcb80b1b4b867085a7418e3e0b85c3b88eec3333756cea56766f | 253.2s |
| seg5 | 118f30e4cb57ee88b5a36d20a4776cc870077423b3aff401491cfe1577bddde0 | 233.4s |
| seg6 | b9eac73a942e2d8a639af56e0b954c4872456cf53e2a8d129e55b921ce50771b | 228.9s |
| seg7 | 4f12e21cc81a8cea207dce405396f1cc2e7a6209c6ff2c351016f117e5e0077b | 215.6s |
| seg8 | 649cf2dc1f88ff4c567a10757d0d274770ce5bcec59d90d4d18b84c9d13c90bf | 219.7s |

```
gate_key = 03d0a84bec0569c3d305115e9a5de60ce89c40950c3a0c36ac9dbeb39b9e1ff7
```

> 提示：这一步是纯算力门槛。可以后台跑、每段打印进度；

> 如果想同时验证 salt 解析方式，可以另开一个进程跑 ASCII 变体。

#### 8. 第二层 AES-GCM

第二层参数：

| 参数 | 取值 |
| ----------- | -------------------------------------------------------------- |
| IKM | 同第一层（CAL2 的 32 字节） |
| salt | 同第一层（4 字节 seed） |
| CAL3\_key | CAL3(IKM, seed, VIN, counter) |
| AES-256 key | SHA-256(CAL3\_key |  | gate\_key) |
| nonce | SHA-256("LT-FLAG-GCM-NONCE" |  | seed |  | VIN |  | counter) 前 12 字节 |
| tag | 22 F2 03 响应的 16 字节 |
| ciphertext | 第一层回执中的 flag\_cipher |
| AAD | ASCII SessionBoundary/flag/v1 |

最终确认的参数细节：

- CAL3 输入的 counter 为大端；CAL3\_key 按小端序 qword 序列化。
- AES key 拼接顺序是 `CAL3_key || gate_key`。
- nonce 输入中的 counter 为大端。
- AAD 不加长度、不加 NUL，就是 23 字节 ASCII。

```
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
​
cal3 = cal3_full(ikm, seed, vin, counter.to_bytes(4, "big"))
aes_key = hashlib.sha256(cal3 + gate_key).digest()
​
nonce = hashlib.sha256(
    b"LT-FLAG-GCM-NONCE"
    + seed
    + vin
    + counter.to_bytes(4, "big")
).digest()[:12]
​
pt = AESGCM(aes_key).decrypt(
    nonce,
    bytes.fromhex(receipt["flag_cipher"]) + tag2,
    b"SessionBoundary/flag/v1",
)
```

96 个第二层明文全部是 12 字节 JSON：

```
{"flag":"f"}
{"flag":"l"}
{"flag":"a"}
{"flag":"g"}
{"flag":"{"}
{"flag":"7"}
...
{"flag":"~"}
```

按链顺序拼接：

```
flag{7c1e5a92-3b4d-4f08-a6e2-9d5b1c0f8a73}~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
```

- 前 42 个字符是 flag（UUID 36 字符 + `flag{}` 6 字符）。
- 后 54 个字符是 `~` 填充，用于把分片凑到 96 个。
- 96 个 GCM tag 全部通过，没有靠猜测或部分解密。