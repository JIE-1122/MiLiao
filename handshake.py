"""A 使用 active_handshake，B 使用 passive_handshake。握手成功后才能收发加密消息。"""
import hashlib
import json
import secrets
import threading
from ctypes import byref, c_uint8
from gmssl import gmssl, Sm2Key, Sm2Point
from gmssl import Sm2Signature, Sm3, Sm3Hmac, Sm4Cbc
from gmssl import DO_SIGN, DO_VERIFY, DO_ENCRYPT, DO_DECRYPT


# WebSocket 发送 JSON 字符串。type 表示当前协议阶段，data 放这一阶段的具体字段。
# 例如 hello 的 data 包含 ID、公钥和 Ra，聊天报文的 data 则包含密文和认证码。
def pack_message(msg_type, data):
    return json.dumps({"type": msg_type, "data": data}, ensure_ascii=False)


# 报文解析
def unpack_message(message):
    return json.loads(message)


# 签名和 MAC 计算的是字节。相同字典如果字段顺序或空格不同，转换出的字节也会不同。
# 双方统一按字段名排序、去掉多余空格，再转成 UTF-8，保证验签时能还原签名原文。
def encode_data(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


# 握手必须按顺序进行。例如 A 发出 hello 后只接受 auth，收到其他类型就终止握手。
# 默认每次接收最多等待 10 秒。进入聊天后传入 None，允许对方长时间不发消息。
def receive_packet(connection, msg_type, timeout=10):
    packet = unpack_message(connection.recv(timeout=timeout))
    if (not isinstance(packet, dict) or set(packet) != {"type", "data"}
            or packet["type"] != msg_type or not isinstance(packet["data"], dict)):
        raise ValueError("报文格式或顺序错误，当前应收到 " + msg_type)
    return packet["data"]


# JSON 不能直接传输二进制数据，所以公钥坐标、签名和密文都用十六进制字符串表示。
# size 按还原后的字节数计算，例如 32 字节随机数对应 64 个十六进制字符。
def read_hex(value, size=None):
    if not isinstance(value, str) or not value:
        raise ValueError("缺少十六进制数据")
    data = bytes.fromhex(value)
    if data.hex() != value or (size is not None and len(data) != size):
        raise ValueError("十六进制数据格式或长度错误")
    return data


# 签名时使用自己的私钥和 ID。SM2 会把签名者 ID 纳入计算，验签时必须使用相同的 ID。
# 签名结果是字节，转为十六进制后才能放进 JSON 报文。
def sm2_sign(key, my_id, sign_data):
    signer = Sm2Signature(key, my_id, DO_SIGN)
    signer.update(encode_data(sign_data))
    return signer.sign().hex()


# 验签时传入签名者的公钥和 ID，以及接收方重新组织的签名原文。
# 验签成功说明签名与这把公钥匹配。仅凭报文中的公钥无法确认对方的真实身份。
def sm2_verify(peer_key, peer_id, sign_data, signature):
    verifier = Sm2Signature(peer_key, peer_id, DO_VERIFY)
    verifier.update(encode_data(sign_data))
    if not verifier.verify(read_hex(signature)):
        raise ValueError("SM2签名验证失败")


# 身份信息只包含 ID 和公钥，不发送私钥
def identity(key, user_id):
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("ID不能为空")
    # 3.2.0 使用内部坐标，调用库函数转为标准的公钥 X 和 Y
    point = (c_uint8 * 64)()
    if gmssl.sm2_z256_point_to_bytes(byref(key.public_key), point) != 1:
        raise ValueError("公钥转换失败")
    return {
        "id": user_id,
        "pub_key_x": bytes(point[:32]).hex(),
        "pub_key_y": bytes(point[32:]).hex()
    }


# 从 hello 或 auth 报文中读取公钥，供验签使用
def read_peer(data):
    peer_id = data.get("id")
    if (not isinstance(peer_id, str) or not peer_id.strip()
            or not peer_id.isprintable() or len(peer_id.encode()) > 128):
        raise ValueError("对方ID格式错误")
    if not {"pub_key_x", "pub_key_y"} <= data.keys():
        raise ValueError("报文缺少公钥")
    # 先检查两个坐标各占 32 字节，再按 X、Y 的顺序拼成 64 字节。
    # 调用 GmSSL 恢复公钥点并检查它是否在曲线上，不能把收到的字节直接当作内部坐标。
    point = Sm2Point()
    xy = read_hex(data["pub_key_x"], 32) + read_hex(data["pub_key_y"], 32)
    if (gmssl.sm2_z256_point_from_bytes(byref(point), xy) != 1
            or gmssl.sm2_z256_point_is_on_curve(byref(point)) != 1):
        raise ValueError("对方公钥无效")

    public_key = Sm2Key()
    if gmssl.sm2_key_set_public_key(byref(public_key), byref(point)) != 1:
        raise ValueError("导入公钥失败")
    public_key._has_public_key = True
    return public_key, peer_id


# hello 需要 Ra，auth 去掉签名后需要 Rb，nonce 指定当前要检查的随机数字段名。
# 如果调用方已提供可信公钥，就用它核对报文。自动读取公钥时这里只能检查数据是否一致。
def check_peer(data, peer_key, peer_id, nonce):
    expected = identity(peer_key, peer_id)
    if set(data) != set(expected) | {nonce}:
        raise ValueError("身份报文字段错误")
    for name, value in expected.items():
        if data[name] != value:
            raise ValueError("对方ID或公钥不匹配")
    read_hex(data[nonce], 32)


# 口令按原文转为 UTF-8，双方必须使用相同的盐和迭代次数。
# 16 字节等于 128 位。短口令依然容易被猜中，应使用独立的长随机口令。
def derive_psk(password, salt):
    if not isinstance(password, str) or not password.strip():
        raise ValueError("通信口令不能为空")
    return hashlib.pbkdf2_hmac("sm3", password.encode("utf-8"), read_hex(salt, 16), 600000, 16)


# 两个方向使用不同的认证密钥。口令和 PSK 都不放入报文。
def password_mac(psk, role, records):
    auth_key = sm3_mac(psk, ["P2P-PSK-v1", role])
    return sm3_mac(auth_key, records)


# 第一阶段：每次连接重新生成盐和 Ra，先计算口令认证码，再将认证码一起签名。
def hello(connection, key, my_id, password, negotiation=None):
    packet = identity(key, my_id)
    if negotiation is not None:
        # 将双方的协商结果一起认证，不能让中间人替换模式、目标或挑战。
        packet["negotiation"] = negotiation
    packet["Ra"] = secrets.token_hex(32)
    packet["salt"] = secrets.token_hex(16)
    psk = derive_psk(password, packet["salt"])
    records = {"type": "hello", "A": packet}
    packet["psk_mac"] = password_mac(psk, "A", records).hex()
    packet["signature"] = sm2_sign(key, my_id, records)
    connection.send(pack_message("pair" if negotiation is not None else "hello", packet))
    return packet, psk


# 第二阶段：B 的认证码和签名都包含 A 发来的完整 hello，并加入新的 Rb。
def auth(connection, key, my_id, hello_data, psk):
    packet = identity(key, my_id)
    packet["Rb"] = secrets.token_hex(32)
    records = {"type": "auth", "A": hello_data, "B": packet}
    packet["psk_mac"] = password_mac(psk, "B", records).hex()
    packet["signature"] = sm2_sign(key, my_id, records)
    connection.send(pack_message("auth", packet))
    return packet


# 只在副本上去掉签名和认证码，保留原始报文供后续握手使用。
def verify_identity(data, peer_key, peer_id, *, password=None, psk=None, hello_data=None, negotiation=None):
    packet = data.copy()
    signature = packet.pop("signature", None)
    mac = read_hex(packet.pop("psk_mac", None), 32)
    if hello_data is None:
        salt = packet.pop("salt", None)
        if negotiation is not None and packet.pop("negotiation", None) != negotiation:
            raise ValueError("握手协商记录不一致")
        check_peer(packet, peer_key, peer_id, "Ra")
        if negotiation is not None:
            packet["negotiation"] = negotiation
        packet["salt"] = salt
        psk = derive_psk(password, salt)
        role = "A"
        records = {"type": "hello", "A": packet}
    else:
        check_peer(packet, peer_key, peer_id, "Rb")
        role = "B"
        records = {"type": "auth", "A": hello_data, "B": packet}
    if not secrets.compare_digest(mac, password_mac(psk, role, records)):
        raise ValueError("通信口令不一致或握手报文被修改")
    # 签名时包含 psk_mac，验签前要把这个字段放回去。
    packet["psk_mac"] = mac.hex()
    sm2_verify(peer_key, peer_id, records, signature)
    return psk


# 第三阶段：确认 B 的口令认证码和签名后才生成 K。
def key_exchange(connection, key, my_id, peer_key, peer_id, hello_data, auth_data, psk):
    verify_identity(auth_data, peer_key, peer_id, psk=psk, hello_data=hello_data)

    return send_exchange(connection, key, my_id, peer_key, hello_data, auth_data)


# 首次配对和好友重连都要经过身份验证，随后各自生成新的会话密钥。
def send_exchange(connection, key, my_id, peer_key, hello_data, auth_data):
    # K 是 32 字节的随机密钥材料，双方后面用它分别生成加密密钥和认证密钥。
    # 用 B 的公钥加密 K，再用 A 的私钥对密钥密文及前两步握手记录签名。
    K = secrets.token_bytes(32)
    ciphertext = peer_key.encrypt(K).hex()
    # A 每次握手重新随机选择 128 位起始序号，和密钥密文一起签名。
    exchange = {"ciphertext": ciphertext, "seq": secrets.randbits(128)}
    sign_data = {"type": "key_exchange", "A": hello_data, "B": auth_data, **exchange}
    exchange["signature"] = sm2_sign(key, my_id, sign_data)
    # A 将确认码放入第三条报文，B 解密出 K 后就能验证，不需要 A 再发 finished。
    exchange["mac"] = confirm_mac(K, "A", hello_data, auth_data, exchange).hex()
    connection.send(pack_message("key_exchange", exchange))
    return K, exchange


# B 使用收到的密钥密文和自己保存的握手记录，还原 A 当时签名的数据。
# 只有签名验证通过才使用自己的私钥解密，并检查解密结果是否为 32 字节。
def receive_key(key, peer_key, peer_id, hello_data, auth_data, exchange):
    if set(exchange) != {"ciphertext", "seq", "signature", "mac"}:
        raise ValueError("密钥交换报文字段错误")
    check_initial_seq(exchange["seq"])
    sign_data = {"type": "key_exchange", "A": hello_data,
                 "B": auth_data, "ciphertext": exchange["ciphertext"], "seq": exchange["seq"]}
    sm2_verify(peer_key, peer_id, sign_data, exchange["signature"])
    K = key.decrypt(read_hex(exchange["ciphertext"]))
    if len(K) != 32:
        raise ValueError("密钥材料长度错误")
    # 验证 A 的确认码时去掉 MAC 本身，保留密钥密文、初始序号和签名。
    packet = exchange.copy()
    mac = read_hex(packet.pop("mac"), 32)
    expected = confirm_mac(K, "A", hello_data, auth_data, packet)
    if not secrets.compare_digest(mac, expected):
        raise ValueError("A 的密钥确认失败")
    return K


# 使用 HMAC-SM3 计算消息认证码
def sm3_mac(key, data):
    mac = Sm3Hmac(key)
    mac.update(encode_data(data))
    return mac.generate_mac()


# 初始序号必须是 128 位范围内的非负整数。后续每条消息加一，不截断或回绕。
def check_initial_seq(seq):
    if type(seq) is not int or not 0 <= seq < (1 << 128):
        raise ValueError("初始序号无效")


# A、B 分别从 K 派生各自的确认密钥。计算当前报文的 MAC 时不包含它自身。
# MAC_A 覆盖前三步内容，MAC_B 还包括已收到的 MAC_A、B 的初始序号和签名。
def confirm_mac(K, sender, hello_data, auth_data, exchange, finished=None):
    confirm_key = sm3_mac(K, ["P2P-v1", "confirm", sender])
    records = {"hello": hello_data, "auth": auth_data, "key_exchange": exchange}
    if finished is not None:
        records["finished"] = finished
    return sm3_mac(confirm_key, records)


# 第四阶段：只有 B 发送 finished，A 接收并验证
def finish(connection, K, role, hello_data, auth_data, exchange, key, peer_key):
    # B 的签名同时绑定前三条报文和自己的初始序号，A 根据本次握手记录还原签名原文。
    def sign_data(seq):
        return {"type": "finished", "role": "B", "seq": seq,
                "hello": hello_data, "auth": auth_data, "key_exchange": exchange}

    if role == "B":
        # 到这里 B 已验证 A 的签名和 MAC_A，再生成自己的初始序号并返回 MAC_B。
        seq = secrets.randbits(128)
        packet = {"seq": seq, "signature": sm2_sign(key, auth_data["id"], sign_data(seq))}
        packet["mac"] = confirm_mac(K, "B", hello_data, auth_data, exchange, packet).hex()
        connection.send(pack_message("finished", packet))
    else:
        packet = receive_packet(connection, "finished")
        if set(packet) != {"seq", "signature", "mac"}:
            raise ValueError("密钥确认报文字段错误")
        check_initial_seq(packet["seq"])
        sm2_verify(peer_key, auth_data["id"], sign_data(packet["seq"]), packet["signature"])
        signed = {"seq": packet["seq"], "signature": packet["signature"]}
        expected = confirm_mac(K, "B", hello_data, auth_data, exchange, signed)
        if not secrets.compare_digest(expected, read_hex(packet["mac"], 32)):
            raise ValueError("B 的密钥确认失败")

    # 四条报文都已确定，双方使用同一份完整记录计算摘要，用于派生密钥。
    digest = Sm3()
    digest.update(encode_data({"hello": hello_data, "auth": auth_data,
                               "key_exchange": exchange, "finished": packet}))
    transcript_hash = digest.digest().hex()
    peer_role = "B" if role == "A" else "A"
    peer_id = auth_data["id"] if role == "A" else hello_data["id"]
    # A 从第三条报文的序号开始发送，B 从第四条报文的序号开始发送。
    seq_a, seq_b = exchange["seq"], packet["seq"]
    send_seq, recv_seq = (seq_a, seq_b) if role == "A" else (seq_b, seq_a)

    # 用 K 作为 HMAC 密钥，将本次会话标识、发送方和用途作为输入。
    # 例如 A 发送和 B 接收都使用发送方 A，得到相同的密钥。B 发送时则使用另一组密钥。
    def derive(sender, purpose):
        return sm3_mac(K, ["P2P-v1", transcript_hash, sender, purpose])

    # SM4 使用 16 字节密钥，因此取派生结果的前 16 字节。HMAC-SM3 使用完整的 32 字节。
    # 本方的发送起点就是对方的接收起点，握手报文本身不占用聊天序号。
    return {
        "peer_id": peer_id,
        "send_key": derive(role, "SM4")[:16],
        "recv_key": derive(peer_role, "SM4")[:16],
        "send_mac": derive(role, "MAC"),
        "recv_mac": derive(peer_role, "MAC"),
        "send_seq": send_seq,
        "recv_seq": recv_seq,  # 发消息时捎带给对方的 ACK
        "peer_ack": send_seq,  # 对方下一条期望收到的序号，起初还没确认任何聊天消息
        "seq_lock": threading.Lock()  # 每次握手独立创建，协调收发双方的计数
    }


# 双方使用已经建立的 WebSocket 连接，握手期间由这里负责收发报文
# key 是自己的临时密钥对，对方公钥默认从握手报文中获取，不需要密钥文件

# 主动连接方 A 的握手
def active_handshake(connection, key, my_id, peer_key=None, peer_id=None, *, password):
    try:
        # 1. 发送自己的 ID、公钥和随机数 Ra
        hello_data, psk = hello(connection, key, my_id, password)

        # 2. 等待 B 返回身份信息、随机数 Rb 和签名
        # 对方最多有 30 秒决定是否同意，另外留 10 秒用于网络传输和签名。
        auth_data = receive_packet(connection, "auth", timeout=40)
        if peer_key is None and peer_id is None:
            peer_key, peer_id = read_peer(auth_data)

        # 3. 验证 B 的签名，发送密钥密文、SEQ_A、签名和 MAC_A
        K, exchange = key_exchange(connection, key, my_id, peer_key, peer_id,
                                   hello_data, auth_data, psk)

        # 4. 接收唯一一条 finished，验证 B 对 SEQ_B 和握手记录的签名，再验证 MAC_B
        return finish(connection, K, "A", hello_data, auth_data, exchange, key, peer_key)
    except ValueError:
        connection.close(4005, "authentication failed")
        raise
    except Exception:
        # 握手失败，断开连接并将错误交给调用方处理
        connection.close()
        raise


# 被动连接方 B 的握手
def passive_handshake(connection, key, my_id, peer_key=None, peer_id=None, approve=None, *, password):
    try:
        # 1. 等待 A 发来 hello，核对 A 的 ID、公钥和 Ra 的长度
        hello_data = receive_packet(connection, "hello")
        if peer_key is None and peer_id is None:
            peer_key, peer_id = read_peer(hello_data)
        psk = verify_identity(hello_data, peer_key, peer_id, password=password)

        # 桌面版先询问用户。拒绝时直接关闭连接，不发送公钥和签名。
        if approve is not None and not approve(peer_id):
            raise PermissionError("连接请求未通过")

        # 2. 生成 Rb，签名后发送 auth 报文
        auth_data = auth(connection, key, my_id, hello_data, psk)

        # 3. 接收 key_exchange，先验证包含 SEQ_A 的签名，再解密 K 并验证 MAC_A
        exchange = receive_packet(connection, "key_exchange")
        K = receive_key(key, peer_key, peer_id, hello_data, auth_data, exchange)

        # 4. 发送 B 的初始序号、签名和确认码，完成握手
        return finish(connection, K, "B", hello_data, auth_data, exchange, key, peer_key)
    except ValueError:
        connection.close(4005, "authentication failed")
        raise
    except Exception:
        connection.close()
        raise


# 保留原来的握手入口，根据连接角色选择握手流程
def handshake(connection, key, my_id, peer_key, peer_id, role, *, password):
    if role == "A":
        return active_handshake(connection, key, my_id, peer_key, peer_id, password=password)
    if role == "B":
        return passive_handshake(connection, key, my_id, peer_key, peer_id, password=password)
    connection.close()
    raise ValueError("握手角色只能是 A 或 B")


# 第五阶段：每条消息生成新的 16 字节 IV，避免同一密钥下相同的明文前缀总是产生相同的密文前缀。
# IV 随密文一起发送，接收方解密时要使用完全相同的 IV。
def send_message(connection, session, message):
    # 文字沿用原有格式。文件块保留原始字节，报文类型也要参加 MAC 计算。
    kind = "file" if isinstance(message,bytes) else "messages"
    content = message if kind=="file" else message.encode("utf-8")
    iv = secrets.token_bytes(16)
    cipher = Sm4Cbc(session["send_key"], iv, DO_ENCRYPT)
    # update 处理明文字节，finish 处理末尾的填充，两部分相加才是完整密文。
    ciphertext = cipher.update(content) + cipher.finish()
    # 对方可能立刻回复。发送和更新序号放在同一把锁内，避免收到回复时序号还没加一。
    with session["seq_lock"]:
        packet = {
            "seq": session["send_seq"],
            # 例如对方从 500 开始发送，连续收到两条消息后就捎带 ACK=502
            "ack": session["recv_seq"],
            "iv": iv.hex(),
            "ciphertext": ciphertext.hex()
        }
        # SEQ 和 ACK 一起参与认证，会话摘要仍用于密钥派生，不再随消息发送。
        packet["mac"] = sm3_mac(session["send_mac"], [kind, packet]).hex()
        connection.send(pack_message(kind, packet))
        session["send_seq"] += 1


# 接收一条加密消息，验证通过后返回明文
def receive_message(connection, session, *, files=False):
    envelope = unpack_message(connection.recv(timeout=None))
    if not isinstance(envelope,dict) or set(envelope)!={"type","data"}:
        raise ValueError("消息报文格式错误")
    kind, packet = envelope["type"], envelope["data"]
    if not isinstance(packet,dict) or not (kind=="messages" or (files and kind=="file")):
        raise ValueError("不支持的消息类型")
    if set(packet) != {"seq", "ack", "iv", "ciphertext", "mac"}:
        raise ValueError("加密报文字段错误")

    # 取出收到的 MAC，用剩下的字段重新计算期望值，计算范围必须和发送端相同。
    # 先比较认证码再解密，避免把未经验证的密文交给 SM4 解密。
    mac = read_hex(packet.pop("mac"), 32)
    expected = sm3_mac(session["recv_mac"], [kind, packet])
    if not secrets.compare_digest(mac, expected):
        raise ValueError("消息认证失败")
    # 每条连接只有一个接收线程。先验证序号，等解密成功再更新计数。
    ack = packet["ack"]
    with session["seq_lock"]:
        if type(packet["seq"]) is not int or packet["seq"] != session["recv_seq"]:
            raise ValueError("消息重复或顺序错误")
        # 对方连续发消息时 ACK 可以相同，也可以一次确认多条，但不能倒退或确认未发送的消息。
        if type(ack) is not int or not session["peer_ack"] <= ack <= session["send_seq"]:
            raise ValueError("消息确认号错误")

    iv = read_hex(packet["iv"], 16)
    ciphertext = read_hex(packet["ciphertext"])
    # SM4 每个分组为 16 字节，CBC 密文必须包含完整分组。
    # 解密成功后才增加接收序号，只有文字需要 UTF-8 解码，出错时不推进计数。
    if len(ciphertext) % 16 != 0:
        raise ValueError("密文长度错误")
    cipher = Sm4Cbc(session["recv_key"], iv, DO_DECRYPT)
    message = cipher.update(ciphertext) + cipher.finish()
    text = message if kind=="file" else message.decode("utf-8")
    with session["seq_lock"]:
        session["recv_seq"] += 1
        session["peer_ack"] = ack
    return text
