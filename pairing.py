"""双方先核对好友关系，再选择首次口令配对或公钥挑战应答。"""
import secrets
import handshake as protocol
from friends import TrustError, uid_of


def check_info(info, nonce, extra):
    if set(info) != {"id", "target", "port", nonce} | extra:
        raise ValueError("协商字段错误")
    protocol.read_hex(info["id"], 32)
    protocol.read_hex(info[nonce], 32)
    if type(info["port"]) is not int or not 1 <= info["port"] <= 65535:
        raise ValueError("监听端口无效")


def connect_peer(c, store, name, password, port, *, active, target="", approve=None):
    try:
        contacts = store.all()
        if active:
            # 选择好友后固定对方 UID。地址变化时也不能自动接受另一把公钥。
            if target and target not in contacts:
                raise TrustError("好友记录已变更")
            request = {"id":store.uid, "target":target, "port":port, "Ra":secrets.token_hex(32)}
            c.send(protocol.pack_message("hello", request))
            reply = protocol.receive_packet(c, "hello_ack")
            uid = reply.get("id")
            protocol.read_hex(uid, 32)
            if reply.get("target") != store.uid or (target and target != uid):
                raise TrustError("目标身份不符，请检查地址")
            peer_port = reply.get("port")
        else:
            request = protocol.receive_packet(c, "hello")
            check_info(request, "Ra", set())
            uid = request["id"]
            if request["target"] not in ("", store.uid):
                raise TrustError("本机身份与对方记录不符")
            peer_port = request["port"]
        if uid == store.uid:
            raise TrustError("两端使用了同一设备身份")
        friend = contacts.get(uid)
        if not active and request["target"] and not friend:
            raise TrustError("对方仍保存本机公钥，请双方核对好友记录")
        mode = "reconnect" if friend else "register"
        if active:
            if reply.get("mode") != mode:
                raise TrustError("双方好友记录不一致，请核对后重新配对")
            check_info(reply, "Rb", {"mode", "signature"} if friend else {"mode"})
        else:
            reply = {"id":store.uid, "target":uid, "port":port,
                     "Rb":secrets.token_hex(32), "mode":mode}

        if friend:
            # UID 只用于查找公钥。B 必须签入 A 刚发来的 Ra，A 则在密钥交换中签入 Rb。
            peer_key, _ = protocol.read_peer(friend)
            if active:
                signed = reply.copy()
                signature = signed.pop("signature")
                protocol.sm2_verify(peer_key, uid, {"type":"hello_ack", "A":request, "B":signed}, signature)
                K, exchange = protocol.send_exchange(c, store.key, store.uid, peer_key, request, reply)
            else:
                reply["signature"] = protocol.sm2_sign(store.key, store.uid,
                    {"type":"hello_ack", "A":request, "B":reply})
                c.send(protocol.pack_message("hello_ack", reply))
            first, second = request, reply
            signer_id = uid
            peer = friend
        else:
            # 未知设备不允许无口令连接，也不从重连失败自动切换到口令模式。
            if not password.strip():
                c.close(4007, "pairing disabled")
                raise PermissionError("首次配对需要口令")
            negotiation = {"hello":request, "hello_ack":reply}
            if active:
                first, psk = protocol.hello(c, store.key, name, password, negotiation)
                second = protocol.receive_packet(c, "auth", timeout=40)
                peer_key, signer_id = protocol.read_peer(second)
                if uid_of(second) != uid:
                    raise TrustError("应答公钥不匹配")
                K, exchange = protocol.key_exchange(c, store.key, name, peer_key, signer_id, first, second, psk)
                peer = second
            else:
                c.send(protocol.pack_message("hello_ack", reply))
                first = protocol.receive_packet(c, "pair")
                peer_key, signer_id = protocol.read_peer(first)
                if uid_of(first) != uid:
                    raise TrustError("请求公钥不匹配")
                psk = protocol.verify_identity(first, peer_key, signer_id, password=password,
                                               negotiation=negotiation)
                if approve is None or not approve(signer_id):
                    raise PermissionError("未同意添加好友")
                second = protocol.auth(c, store.key, name, first, psk)
                peer = first

        if not active:
            exchange = protocol.receive_packet(c, "key_exchange")
            K = protocol.receive_key(store.key, peer_key, signer_id, first, second, exchange)
        session = protocol.finish(c, K, "A" if active else "B", first, second, exchange, store.key, peer_key)
        # 认证全部完成后才记住地址。对方主动连接时使用其声明且已签名的监听端口。
        address = f"{c.remote_address[0]}:{peer_port}"
        store.remember(peer, address, new=not friend)
        session.update(peer_id=peer["id"], uid=uid, mode=mode)
        return session
    except TrustError:
        c.close(4006, "trust mismatch")
        raise
    except ValueError:
        c.close(4005, "authentication failed")
        raise
    except Exception:
        c.close()
        raise
