from getpass import getpass
import threading
from ctypes import windll
from pairing import connect_peer
from friends import Friends
from handshake import send_message, receive_message
from websockets.sync.server import serve
from websockets.exceptions import ConnectionClosed
from websockets.sync.client import connect
# ws 保存当前取得通信权的连接，server 负责监听新连接。
# 结束聊天时只清理 ws 和 session，监听服务仍然可以接收下一次连接。
ws = None             # 当前通信连接
server = None         # WebSocket服务器
listen_thread = None  # 监听线程
active_thread = None  # 主动连接线程
ip = "127.0.0.1" # 主动连接时使用的对方 IP 地址
port = 8765 #默认端口为8765
id ="Alice" #默认ID为Alice
store = None #设备身份和好友库
session = None  # 握手成功后保存本次会话的密钥和序号

session_done = threading.Event()#用于通知主线程本次通信已经结束
choice = 1 # 保留的菜单变量，当前 main 直接判断用户输入
state = "idle"        # 当前连接状态
"""
idle 表示空闲，可以主动连接，也可以接受对方的连接。
authorizing 表示已取得通信权，正在握手，暂时不能发送聊天消息。
connected 表示握手成功，可以双向收发加密消息。
stopping 表示正在退出程序，不再接受新连接。

主动方和被动方都在 lock 内检查并修改 state，同一时间只允许一条连接进入握手。
每次取得通信权时清除 session_done，释放通信权时再通知主线程本次会话已结束。
"""
# WebSocket 客户端发送的帧带有 4 字节掩码，服务端发出的帧不带掩码。
# 掩码随帧一起传输，不能保密，聊天内容由 handshake.py 使用 SM4 加密。
# 下面按通信顺序说明 JSON 报文。A 和 B 表示本次连接的角色，与用户 ID 无关。
'''
A 主动连接，B 被动监听。先用 hello 和 hello_ack 确认设备 UID 和双方挑战。
首次添加好友时，再用 pair 和 auth 核对口令认证码及签名。
已是好友时，B 在 hello_ack 中签名，A 在 key_exchange 中回应 B 的挑战。

type:key_exchange  A 向 B 传输密钥材料并发送确认码
A 生成随机密钥材料 K 和 128 位随机初始序号 SEQ_A，用 B 的公钥加密 K。
A 对前两步握手内容、密钥密文和 SEQ_A 签名，再计算 MAC_A。
A 发送密钥密文、SEQ_A、签名和 MAC_A。B 先验签，再解密得到 K，最后验证 MAC_A。

type:finished  B 向 A 返回密钥确认结果
B 独立生成 128 位随机初始序号 SEQ_B，对前三条报文和 SEQ_B 签名。
B 发送 SEQ_B、签名和 MAC_B。A 验签并验证 MAC_B 后，握手结束。
双方根据握手记录的摘要和 K 派生收发密钥。

type:messages  双向加密通信
发送方：
1. 生成 16 字节随机 IV，使用 SM4-CBC 加密消息。
2. seq 填写本次发送序号，ack 填写下一条期望收到的序号。
3. 对报文类型、seq、ack、IV 和密文计算 HMAC-SM3。
4. 封装 JSON 并发送，发送成功后将本方的发送序号加一。

接收方：
1. 解析 JSON，检查报文字段并验证 MAC。
2. 检查 seq 是否为期望值，ack 不能倒退，也不能确认尚未发送的消息。
3. 解密并还原为文本后，将接收序号加一，记录对方的确认号。
4. 显示明文。下次发消息时捎带最新的 ack，不单独发送确认报文。
'''

lock = threading.Lock()

# 主动和被动连接都要先申请通信权。检查状态和保存连接必须在同一把锁内完成。
# 例如两条连接同时到达，先拿到锁的一方进入握手，另一方看到状态已改变就返回 False。
# 这里只修改共享状态，网络收发放在锁外，避免等待对方时一直占用锁。
def acquire_connection(connection):
    global state,ws
    with lock:
        if state != "idle":
            return False
        ws = connection
        session_done.clear()
        # 取得通信权后先握手，认证完成前不能发送聊天消息
        state = "authorizing"
        return True
    
# 握手失败和正常断开都会走到这里。用 is 判断是不是原来那条连接，避免清掉新会话。
# session_done 只负责通知等待方清理已完成，真正决定谁能进入握手的是 state 和 lock。
def release_connection(connection):
    global state,ws,session
    with lock:
        if ws is not  connection:
            return 
        else:
            ws = None
            session = None
            state = "idle"
            session_done.set()






# 主线程收到连接命令后启动主动连接线程，等待网络响应时仍允许被动连接到达。
def start_active():
    global active_thread,state

    with lock:
            #如果已有连接则放弃连接
            if state!= "idle":
                return
            # 上一次主动尝试还没结束时，重复输入连接命令不会再创建一个线程。
            if active_thread is not None and active_thread.is_alive():
                return
            
    active_thread = threading.Thread(
        target=active_handler,
        daemon=True
    )

    active_thread.start()


# 主动方 A 先建立 WebSocket 连接，再调用 active_handshake 发送 hello。
# open_timeout 只限制 WebSocket 建连时间，后续每一步握手由 receive_packet 单独计时。
def active_handler():
    global ws, state,ip,port,choice
    try:
        #进行主动连接
        with connect(
            f"ws://{ip}:{port}",
            open_timeout=10, # 连接握手超时时间为 10 秒。
            compression=None
        ) as connection:
            if acquire_connection(connection):
                try:
                    print("主动连接成功，开始握手")
                    current = connect_peer(connection, store, id, password, 8765, active=True)
                    chat(connection, current)
                finally:
                    release_connection(connection) #释放通信权
            else:
                print("通信权获取失败")
    except Exception as e:
        print("连接失败或通信异常：", e)


# 程序启动时开启监听。serve 绑定本机端口，serve_forever 在独立线程中等待新连接。
# 监听地址 0.0.0.0 表示本机所有 IPv4 接口，与主动连接使用的目标 IP 无关。
def start_listen():
    global server, listen_thread

    if server is not None:
        return #假如已经创建服务器，就直接退出，防止重复建立服务器

    server = serve(listen_handler, "0.0.0.0", 8765, compression=None)
    #建立服务器对象 在建立连接后执行listen_handler操作
    listen_thread = threading.Thread(
        target=server.serve_forever,#持续等待并接受新的客户端连接
        daemon=True
    )
    #开启被动连接线程
    listen_thread.start()

    print("被动监听已开启")

#停止被动监听
def stop_listen():
    global server, listen_thread
    #判断服务器是否已经启动
    if server is None:
        return
    #停止服务器并关闭监听套接字
    server.shutdown()
    #阻塞当前线程，直到监听线程执行结束，确保旧监听已经停止。
    listen_thread.join()
    #清除全局变量
    server = None
    listen_thread = None

    print("被动监听已关闭")

# 被动方 B 取得通信权后先等 hello，避免双方都在等待对方先发消息。
# 如果已有连接正在握手或聊天，就不进入下面的处理流程。
def approve_friend(name):
    # 主线程正在读取命令，另用系统弹窗确认，避免两个线程同时读取键盘。
    text = f"是否添加好友 {name}？同意后保存公钥，允许该设备自动重连。"
    return windll.user32.MessageBoxW(None, text, "首次配对", 0x124) == 6


def listen_handler(connection):
    global ws, state,choice
    if acquire_connection(connection):
        try:    
            print("被动连接成功")
            print("对方地址：", connection.remote_address)
            # 被动方等待主动方发送hello报文
            current = connect_peer(connection, store, id, password, 8765, active=False,
                                   approve=approve_friend)
            chat(connection, current)
        except Exception as e:
            print("连接失败或通信异常：", e)
        finally:
            release_connection(connection)
        

# 握手返回的 current 保存本次会话的收发密钥和序号。
# 先保存会话再切换到 connected，保证主线程看到已连接时就能发送加密消息。
def chat(connection, current):
    global state, session
    with lock:
        if ws is not connection or state != "authorizing":
            return
        session = current
        state = "connected"
    print("握手成功，对方声明的ID：", current["peer_id"])
    print("已进入加密聊天，输入 exit 断开连接。")
    try:
        while True:
            # 当前连接处理线程负责接收，主线程负责输入和发送。
            # 如果 MAC、SEQ 或 ACK 错误，异常会向外传递，finally 关闭连接，避免继续使用异常会话。
            message = receive_message(connection, current)
            print("对方：", message)

    except ConnectionClosed:
        print("连接已断开")

    finally:
        connection.close()




def main():
    global state,id,password
    password = getpass("配对口令（留空仅好友，首次添加请在弹窗中确认）：")

    id = input("请输入你的ID：").strip() or "Alice"
    start_listen()  # 默认开启被动监听

    while True:

        # input 等待用户按回车期间，对方可能连接或断开。先记住输入属于哪条连接。
        # 这里不能一直拿着锁等输入，否则后台线程无法更新连接状态。
        with lock:
            old_state = state
            old_ws = ws
            old_session = session

        # 根据状态获取用户输入
        if old_state == "idle":
            message = input("请选择（-1退出，0查询，1连接）：")
        elif old_state == "authorizing":
            # 握手报文由连接处理线程收发，主线程暂时不把键盘输入当作聊天内容。
            # 握手成功不会触发 session_done，所以这里每隔 0.1 秒重新检查一次状态。
            session_done.wait(timeout=0.1)
            continue
        else:
            message = input("我：")

        # 即使前后都是 connected，也可能已换了通信对象。
        # 同时核对状态和连接对象，避免把写给上一个人的消息发到新会话。
        with lock:
            if state != old_state or ws is not old_ws:
                print("连接状态已变化，请重新输入")
                continue

            # 退出程序，禁止新连接
            if old_state == "idle" and message == "-1":
                state = "stopping"
                break

        # 空闲状态：处理菜单选项
        if old_state == "idle":

            if message == "0":
                print("当前状态：", state)

            elif message == "1":
                start_active()

            else:
                print("无效选项")

        # 已连接状态：发送消息
        elif old_state == "connected":

            try:
                if message == "exit":
                    old_ws.close()
                    # close 会让接收端退出等待，连接处理线程随后释放通信权并设置 session_done。
                    # 如果新连接已经接管并清除了事件，就通过 ws 判断旧会话是否已结束。
                    while not session_done.wait(timeout=0.1):
                        with lock:
                            if ws is not old_ws:
                                break
                else:
                    send_message(old_ws, old_session, message)

            except ConnectionClosed:
                print("连接已断开")

    # 退出程序前清理资源
    stop_listen()

    if active_thread is not None:
        active_thread.join()


if __name__ == "__main__":
    store = Friends()
    main()
