"""一条连接同时处理一个文件。读写文件放在发送线程里，界面只投递操作。"""
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import secrets
import tempfile
import time

CHUNK = 64 * 1024
VERSION = "miliao.file.v1"


def select_version(connection, offers):
    # 老版本仍可聊天，但不能发送文件。
    return VERSION if VERSION in offers else None


def size_text(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024


def valid_name(name):
    # 对方只能提供建议文件名，实际保存路径由接收方选择。
    return (isinstance(name, str) and 0 < len(name) <= 255 and name.isprintable()
            and not name.endswith((" ", ".")) and not PureWindowsPath(name).is_reserved()
            and not any(c in name for c in '<>:"/\\|?*') and not any(0xd800 <= ord(c) <= 0xdfff for c in name))


class Transfer:
    def __init__(self, send, notify):
        self.send = send
        self.notify = notify
        self.token = self.stream = self.temp = None
        self.state = "idle"

    def close(self):
        if self.stream is not None:
            try:
                self.stream.close()
            except OSError:
                pass
        if self.temp:
            try:
                self.temp.unlink(missing_ok=True)
            except OSError:
                pass
        self.token = self.stream = self.temp = None
        self.state = "idle"

    def post(self, op, body=b"", **fields):
        # 分隔符之前是短的控制信息，之后是原始二进制。两部分一起加密和认证。
        head = json.dumps(dict(op=op, token=self.token, **fields)).encode()
        self.send(head + b"\n" + body)

    def begin(self, name, length, mine, token):
        self.name, self.length, self.mine, self.token = name, length, mine, token
        self.state = "waiting" if mine else "offer"
        self.offset = 0
        self.digest = hashlib.new("sm3")
        self.last_update = 0
        self.update()

    def update(self):
        self.deadline = time.monotonic() + (120 if self.state in ("waiting","offer") else 60)
        now = time.monotonic()
        if self.state in ("sending","receiving") and now - self.last_update < .1 and self.offset:
            return
        self.last_update = now
        self.notify("transfer", (self.token,self.state,self.name,self.offset,self.length))

    def end(self, status):
        self.notify("file_end", (self.mine, self.name, self.length, status))
        self.close()

    def abort(self, status):
        if self.token:
            self.post("cancel")
            self.end(status)

    def check_time(self):
        if self.token and time.monotonic() >= self.deadline:
            self.abort("传输超时")

    def handle(self, action, token, value):
        try:
            if action == "remote":
                self.receive(value)
            elif action == "send":
                if self.token:
                    self.notify("file_error","已有文件正在传输")
                    return
                self.path = Path(value)
                if not valid_name(self.path.name) or not self.path.is_file():
                    self.notify("file_error","请选择有效文件")
                    return
                self.begin(self.path.name,self.path.stat().st_size,True,secrets.token_hex(16))
                self.post("offer",name=self.name,size=self.length)
            elif token and token == self.token:
                if action == "cancel":
                    if self.state == "offer":
                        self.post("reject")
                        self.end("已拒绝")
                    else:
                        self.abort("已取消")
                elif action == "accept" and self.state == "offer":
                    self.path = Path(value)
                    if self.path.exists() or not valid_name(self.path.name):
                        self.abort("目标文件已存在或文件名无效")
                        return
                    # 只在用户选定的目录中创建临时文件，校验通过后再改名。
                    self.stream = tempfile.NamedTemporaryFile(dir=self.path.parent, prefix=".miliao-",
                                                              suffix=".part", delete=False)
                    self.temp = Path(self.stream.name)
                    self.state = "receiving"
                    self.update()
                    self.post("accept")
        except OSError as e:
            if self.token:
                self.abort("文件读写失败")
            self.notify("file_error",str(e))

    def next_chunk(self):
        # 每次只读一块，收到对方的写入确认再继续，给文字消息留出发送机会。
        data = self.stream.read(CHUNK)
        if len(data) != min(self.length-self.offset, CHUNK):
            self.abort("发送中的文件大小已改变")
            return
        if not data:
            self.stream.close()
            self.stream = None
            self.state = "checking"
            self.update()
            self.post("finish",digest=self.digest.hexdigest())
            return
        self.digest.update(data)
        self.post("chunk",data,offset=self.offset)
        self.offset += len(data)
        self.update()

    def receive(self, raw):
        head, sep, body = raw.partition(b"\n")
        if not sep or len(head)>4096 or len(body)>CHUNK:
            raise ValueError("文件报文长度错误")
        info = json.loads(head)
        if not isinstance(info,dict):
            raise ValueError("文件报文格式错误")
        op, token = info.get("op"),info.get("token")
        if not isinstance(token,str) or len(token)!=32 or any(c not in "0123456789abcdef" for c in token):
            raise ValueError("文件编号错误")
        if op == "offer":
            name, size = info.get("name"),info.get("size")
            if self.token or not valid_name(name) or type(size)!=int or not 0<=size<2**63:
                self.send(json.dumps(dict(op="reject",token=token)).encode()+b"\n")
                return
            self.begin(name,size,False,token)
            return
        if token != self.token:
            return  # 忽略上次取消后在途的分块和确认
        if op=="cancel" or op=="reject":
            self.end("对方已拒绝" if op=="reject" else "对方已取消")
        elif op=="accept" and self.state=="waiting":
            self.stream = self.path.open("rb")
            self.state = "sending"
            self.update()
            self.next_chunk()
        elif op=="ack" and self.state=="sending" and info.get("offset")==self.offset:
            self.next_chunk()
        elif op=="chunk" and self.state=="receiving":
            if not body or info.get("offset")!=self.offset or self.offset+len(body)>self.length:
                self.abort("文件分块顺序或长度错误")
                return
            self.stream.write(body)
            self.digest.update(body)
            self.offset += len(body)
            self.update()
            self.post("ack",offset=self.offset)
        elif op=="finish" and self.state=="receiving":
            if self.offset!=self.length or info.get("digest")!=self.digest.hexdigest():
                self.abort("文件校验失败")
                return
            self.stream.close()
            self.stream = None
            # Windows 下 rename 遇到同名文件会失败，避免覆盖用户已有文件。
            self.temp.rename(self.path)
            self.temp = None
            self.post("saved")
            self.end("已保存至 "+str(self.path))
        elif op=="saved" and self.state=="checking":
            self.end("对方已保存")
        else:
            self.abort("文件传输状态错误")
