# 密聊 · MiLiao

Windows 上的点对点聊天原型。两台电脑运行同一个程序，直接通过 IPv4 地址建立 WebSocket 连接。没有第二台电脑时，可以用「本机双开」在两个独立身份之间收发消息和文件。

**[通信流程与报文说明](docs/protocol.md)** · [桌面入口](chat_gui.py) · [文件传输](file_transfer.py)

## 运行

使用 Windows x64 和 64 位 Python 3.12，在 PowerShell 中执行以下命令。

```powershell
git clone https://github.com/JIE-1122/MiLiao.git
Set-Location MiLiao
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe chat_gui.py
```

仓库附带 GmSSL 3.2.0 的 Windows x64 动态库。请保留 `GmSSL-3.2.0-win64/bin/gmssl.dll` 的相对路径。第三方组件来源、许可与校验值见 [第三方说明](THIRD_PARTY.md)。

## 第一次聊天

**同机体验**　点击左下角「本机双开」。第二个窗口使用独立的身份和好友库，程序只监听回环地址，自动分配端口和临时配对口令。在第二个窗口同意请求即可聊天。关闭主窗口会同时关闭它创建的副窗口。

**局域网连接**　两端点击「＋」设置昵称、本机端口以及相同的长随机配对口令。接收方开启监听，发起方填写接收方的 IPv4 地址和端口，例如 `192.168.1.8:8765`，再点击「发起连接」。两端需要网络可达。已在本机双开模式下监听时，先停止监听再切换到局域网。

**再次连接**　接收方开启监听，发起方双击好友。双方使用上次保存的公钥验证新挑战。桌面端完成首次配对后会清空口令，留空时仅允许已配对好友。若两端好友记录不一致，请先通过可信渠道核对身份，再删除两端对应的旧记录，重新配对。

**发送文件**　将一个文件从资源管理器拖到右侧聊天区，或点「发送文件」。接收方每次可点「选择文件夹」在本机选定目录，保留原文件名，也可以点「另存为」同时选择路径和文件名。取消选择后请求仍会保留到超时。传输期间可以聊天或取消。文件夹请先压缩。

## 当前范围

- 可保存多个好友，每个窗口同时使用一个会话。暂不支持群聊、离线投递和断点续传。
- 桌面端支持文件传输。命令行入口 `server.py` 仅用于文字调试，运行前需按环境设置目标地址和端口。
- 聊天记录仅保留在内存。设备身份和好友资料存放在 `%LOCALAPPDATA%\MiLiaoP2P`，双开的其他身份位于其 `profiles` 子目录。不要把这些文件发给对方或提交到 Git。
- 这是自定义协议原型，未经独立安全审计。共享口令无法证明真实姓名，请为每一对设备单独约定长随机口令。详见[安全边界](docs/protocol.md#安全边界)。

## 打包为单个 EXE

在仓库根目录运行，生成的程序位于 `dist\密聊.exe`。

```powershell
.\.venv\Scripts\python.exe -m pip install pyinstaller==6.22.3
.\.venv\Scripts\python.exe -m PyInstaller --clean --noconfirm --onefile --windowed --name 密聊 --collect-data tkinterdnd2 --add-binary "GmSSL-3.2.0-win64/bin/gmssl.dll;GmSSL-3.2.0-win64/bin" chat_gui.py
```

## 源码导航

| 文件 | 职责 |
| --- | --- |
| [chat_gui.py](chat_gui.py) | 连接审批、会话窗口、拖放、线程与队列 |
| [friends.py](friends.py) | 本机身份、好友公钥、SQLite 记录校验 |
| [pairing.py](pairing.py) | 协商首次配对或好友重连，双方认证成功后保存好友 |
| [handshake.py](handshake.py) | 口令派生、签名、密钥确认及加密收发 |
| [file_transfer.py](file_transfer.py) | 文件请求、分块、进度、取消和校验 |
| [gmssl.py](gmssl.py) | GmSSL 动态库的 Python 绑定 |
