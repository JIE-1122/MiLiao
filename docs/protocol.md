# 通信流程

[返回项目首页](../README.md)

以下描述桌面端实际调用的 [connect_peer](../pairing.py)。A 发起连接，B 接受连接。同一个程序可以扮演任一角色。本文使用字段名说明报文，不包含真实身份、口令或抓包。

## 建立连接

TCP 三次握手建立有序字节流。A 发出 HTTP Upgrade 请求，B 返回 101 后开始交换 WebSocket 文本消息。桌面端协商子协议 `miliao.file.v1`，未协商成功时只能发送文字。文件块经过加密并编码为十六进制后也装入 JSON。

外层 JSON 只有 `type` 和 `data`。签名及 HMAC 输入按键名排序、去掉多余空格，再按 UTF-8 编码。客户端帧上的 WebSocket 掩码不承担消息保密功能。

## 首次配对

设备 UID 为 SM2 公钥标准坐标 X、Y 顺序拼接后的 SM3 摘要。hello 中的 id 表示设备 UID，pair 和 auth 中的 id 表示昵称。首次配对共六条应用握手报文。

```mermaid
sequenceDiagram
    participant A as 发起端 A
    participant B as 接收端 B
    A->>B: hello · UID、目标 UID 或空值、监听端口、Ra
    B->>A: hello_ack · UID、目标 UID、监听端口、Rb、register
    A->>B: pair · 昵称、公钥、协商记录、随机数、盐、口令认证码、签名
    B->>B: 核对 UID、公钥、认证码和签名
    alt 验证失败、拒绝或审批超时
        B-->>A: 关闭连接
    else 验证通过且用户同意
        B->>A: auth · 昵称、公钥、随机数、口令认证码、签名
        A->>A: 验证 B 的公钥、口令认证码和签名
        A->>B: key_exchange · 密钥密文、SEQ_A、签名、MAC_A
        B->>B: 验签、解密 K、核对 MAC_A
        B->>A: finished · SEQ_B、签名、MAC_B
        A->>A: 验签并核对 MAC_B
    end
```

- 双方先查本地好友记录。选择指定好友时还会核对目标 UID。好友关系不一致时关闭连接，不自动改用口令配对。
- A 把 hello 和 hello_ack 放入 pair 的 negotiation 字段。pair 和 auth 另有各自的随机挑战。协商结果随握手记录参加认证，接收端还会与本地记录比对。
- A 生成 16 字节随机盐。两端使用 PBKDF2-HMAC-SM3 迭代 600 000 次，派生 16 字节 PSK。用协议标签和角色分开派生两个方向的认证密钥。先计算 psk_mac，再把它纳入签名。口令和 PSK 均不随报文发送。
- B 的审批时限为 30 秒。双方分别在本端完成握手后写入好友记录。若此时断线导致记录不一致，需要人工处理。

## 好友重连

```mermaid
sequenceDiagram
    participant A as 发起端 A
    participant B as 接收端 B
    A->>B: hello · UID、目标、端口、新 Ra
    B->>B: 校验好友记录并查找 A 的公钥
    B->>A: hello_ack · reconnect、新 Rb、身份信息、签名 B
    A->>A: 用已保存的公钥验证 B 对本次 Ra 的应答
    A->>B: key_exchange · 新密钥密文、SEQ_A、签名 A、MAC_A
    B->>B: 验证覆盖本次 Rb 的签名，解密并确认 K
    B->>A: finished · SEQ_B、签名 B、MAC_B
    A->>A: 验证签名和确认码
```

重连不再传输公钥和盐，也不需要输入配对口令。对方提供的 UID 只能用于查找公钥，必须再验证签名。两种模式都由 A 随机生成 32 字节 K，用 B 的 SM2 公钥加密。初始发送序号由双方独立随机选取，各为 128 位。

首次配对以 pair、auth 为前两份认证记录，重连以 hello、hello_ack 为前两份。MAC_A 覆盖前两份记录以及去掉 mac 的 key_exchange。MAC_B 覆盖前三份完整记录及 finished 的序号和签名。双方结合四份记录的 SM3 摘要、K、方向和用途，派生各方向的 SM4 密钥与 HMAC-SM3 密钥。

## 文字收发

```mermaid
sequenceDiagram
    participant A as A
    participant B as B
    Note over A,B: 示例初始序号 A 为 500，B 为 900
    A->>B: messages · seq 500 / ack 900
    A->>B: messages · seq 501 / ack 900
    B->>B: 逐条核对 MAC、序号并解密
    B->>A: messages · seq 900 / ack 502
```

每条记录使用新的 16 字节 IV。发送方以 SM4-CBC 加密，再对类型及 seq、ack、iv、ciphertext 计算 HMAC-SM3。接收方先验证 mac，检查 seq 是否等于期望值、ack 是否倒退或超过发送进度，最后解密。ack 表示下一条期望收到的记录序号，不代表用户已读。

## 拖放与文件传输

```mermaid
sequenceDiagram
    participant A as 发送方
    participant B as 接收方
    A->>B: offer · 文件编号、建议文件名、字节数
    alt 不接收
        B-->>A: reject
    else 选择保存路径
        B->>A: accept
        loop 每块最多 64 KiB
            A->>B: chunk · 偏移量、原始字节
            B->>B: 检查偏移和长度，写入临时文件
            B->>A: ack · 下一块偏移量
        end
        A->>B: finish · SM3 摘要
        B->>B: 核对长度及摘要，通过后将临时文件改名
        B->>A: saved
    end
```

文件消息的外层类型为 `file`，沿用文字的加密、认证和序号机制。加密前的内容为 JSON 控制头、一个换行字节和可选的二进制块。文件名和分块数据都在密文内。文件层 ack 表示写入的字节进度，与外层按记录计数的 ack 不同。

每个会话同时处理一个文件，等上一块确认后再读下一块。等待接收最长 120 秒，传输中连续 60 秒没有进展会超时。取消、断开或校验失败时清理临时文件。接收方点击「选择文件夹」保留原名，或点「另存为」指定新文件名。取消选择不会开始写入，已有同名文件不会被覆盖。

## 安全边界

- 本机用 Windows 当前用户的 DPAPI 保护 SM2 私钥与数据库认证密钥。SQLite 内的好友记录和 UID 清单均使用 HMAC-SM3 校验。不能保证检测整套旧数据回滚，也不能防住已控制当前 Windows 账户的程序。
- 首次配对应通过可信渠道约定长随机口令。短口令存在离线猜测风险，昵称由对方自行声明。
- 会话密钥材料由长期 SM2 公钥加密传输，协议不提供前向保密。不要把它当作经过审计的生产级安全通信方案。
- 本机双开用于验证收发流程。两份身份共享同一 Windows 用户环境，不形成独立安全边界。
