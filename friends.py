"""设备身份只保存在本机。好友记录需要通过认证后才能用于验签。"""
import hashlib
import json
import os
import secrets
import sqlite3
from contextlib import closing, contextmanager
from ctypes import byref, c_uint64
from pathlib import Path

import win32crypt
from gmssl import Sm2Key, gmssl
from handshake import identity, read_hex, read_peer, sm3_mac, encode_data


class TrustError(ValueError):
    pass


def uid_of(info):
    # 用公钥的标准坐标计算 UID，不使用容易变化的昵称和 IP。
    xy = read_hex(info["pub_key_x"], 32) + read_hex(info["pub_key_y"], 32)
    return hashlib.new("sm3", xy).hexdigest()


class Friends:
    def __init__(self, directory=None):
        self.home = Path(directory).resolve() if directory else Path(os.environ["LOCALAPPDATA"]) / "MiLiaoP2P"
        self.home.mkdir(parents=True, exist_ok=True)
        secret = self.home / "identity.dpapi"
        self.db = self.home / "friends.sqlite3"
        # 两个文件必须成对存在。文件损坏时不能悄悄换一把新密钥。
        marker = self.home / "initialized"
        if not secret.exists() and not self.db.exists() and not marker.exists():
            self.key = Sm2Key()
            self.key.generate_key()
            self.db_key = secrets.token_bytes(32)
            # 只保存私钥标量和独立的数据库认证密钥。标志 1 禁用交互，按 Windows 用户保护。
            payload = b"ML01" + bytes(self.key.private_key) + self.db_key
            protected = win32crypt.CryptProtectData(payload, "MiLiao", None, None, None, 1)
            with secret.open("xb") as f:
                f.write(protected)
            self.uid = uid_of(identity(self.key, "local"))
            with closing(sqlite3.connect(self.db)) as db, db:
                db.execute("CREATE TABLE friends(uid TEXT PRIMARY KEY, info TEXT NOT NULL, mac BLOB NOT NULL)")
                db.execute("CREATE TABLE roster(id INTEGER PRIMARY KEY, mac BLOB NOT NULL)")
                db.execute("INSERT INTO roster VALUES(1, ?)", (self._seal([]),))
        else:
            if not secret.is_file() or not self.db.is_file():
                raise TrustError("身份文件或好友库缺失，请恢复同一份备份。")
            try:
                _, raw = win32crypt.CryptUnprotectData(secret.read_bytes(), None, None, None, 1)
            except Exception as e:
                raise TrustError("无法解开本机身份，请检查 Windows 用户或恢复备份。") from e
            if len(raw) != 68 or raw[:4] != b"ML01":
                raise TrustError("设备身份文件格式错误")
            self.key = Sm2Key()
            scalar = (c_uint64 * 4).from_buffer_copy(raw[4:36])
            if gmssl.sm2_key_set_private_key(byref(self.key), scalar) != 1:
                raise TrustError("无法加载设备私钥")
            self.key._has_private_key = self.key._has_public_key = True
            self.db_key = raw[36:]
            self.uid = uid_of(identity(self.key, "local"))
        self.all()
        if not marker.exists():
            marker.write_text("1", encoding="ascii")

    def _seal(self, entries):
        # 清单也要认证，否则直接删除整行就不会留下错误的 MAC。
        return sm3_mac(self.db_key, ["roster-v1", self.uid, sorted(entries)])

    @contextmanager
    def _open(self, write=False):
        try:
            # 每个线程单独连接，读检查和写入放在同一个事务内。
            with closing(sqlite3.connect(self.db.as_uri()+"?mode=rw", uri=True)) as db, db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                contacts = {}
                for uid, data, mac in db.execute("SELECT uid, info, mac FROM friends"):
                    expected = sm3_mac(self.db_key, ["friend-v1", self.uid, uid, data])
                    if not secrets.compare_digest(mac, expected):
                        raise TrustError("好友记录被修改，已停止连接。")
                    info = json.loads(data)
                    if uid_of(info) != uid or info["uid"] != uid or info["trust"] != "trusted":
                        raise TrustError("好友身份不一致")
                    contacts[uid] = info
                rows = db.execute("SELECT id, mac FROM roster").fetchall()
                if len(rows) != 1 or rows[0][0] != 1 or not secrets.compare_digest(rows[0][1], self._seal(contacts)):
                    raise TrustError("好友清单校验失败，请恢复备份。")
                yield db, contacts
                if write:
                    db.execute("UPDATE roster SET mac=? WHERE id=1", (self._seal(contacts),))
        except (sqlite3.Error, TypeError, KeyError) as e:
            raise TrustError("好友库不可用，已停止连接。请检查数据库和备份。") from e

    def all(self):
        with self._open() as (_, contacts):
            return contacts

    def remember(self, peer, address, *, new):
        info = {k:peer[k] for k in ("id", "pub_key_x", "pub_key_y")}
        read_peer(info)
        uid = uid_of(info)
        if uid == self.uid:
            raise TrustError("不能添加本机身份")
        with self._open(True) as (db, contacts):
            if new != (uid not in contacts):
                raise TrustError("好友关系已变化，请重新连接。")
            info.update(uid=uid, address=address, trust="trusted")
            data = encode_data(info).decode("utf-8")
            mac = sm3_mac(self.db_key, ["friend-v1", self.uid, uid, data])
            db.execute("INSERT OR REPLACE INTO friends VALUES(?,?,?)", (uid, data, mac))
            contacts[uid] = info

    def forget(self, uid):
        with self._open(True) as (db, contacts):
            db.execute("DELETE FROM friends WHERE uid=?", (uid,))
            contacts.pop(uid, None)
