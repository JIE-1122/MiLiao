"""密聊：本机双开或局域网点对点通信。"""
import os
import ctypes
import secrets
from pathlib import Path
import msvcrt
import queue
import threading
import time
import math
import tkinter as tk
from tkinter import messagebox, filedialog
from datetime import datetime
from ipaddress import IPv4Address
try:
    from tkinterdnd2 import TkinterDnD, DND_FILES, COPY, REFUSE_DROP
    from websockets.protocol import State
    from websockets.sync.server import serve
    from websockets.sync.client import connect
    from websockets.exceptions import ConnectionClosed
    from friends import Friends, TrustError
    from pairing import connect_peer
    import handshake as protocol
    import file_transfer as files
except (ImportError, OSError) as error:
    if __name__ != "__main__":
        raise
    messagebox.showerror("缺少运行组件", "请使用完整的密聊.exe。源码运行需要 tkinterdnd2、websockets、pywin32 和项目自带的 GmSSL 动态库。\n"+str(error))
    raise SystemExit(1)

BG, BAR, FG, MUTED = "#222222", "#292929", "#f2f4f7", "#a5abb4"
BLUE, GREEN = "#086bc9", "#58d7aa"
FONT = "Microsoft YaHei UI"
REQUEST_SECONDS = 30
REASONS = {4001:"请求已拒绝", 4002:"请求已超时", 4003:"请求已取消", 4004:"对方忙线", 4005:"认证失败，请核对通信口令和版本",
           4006:"身份或好友记录不符，请检查地址与好友库",
           4007:"陌生设备需双方先设置配对口令"}


def dark_title(win, background):
    # Tk 显示窗口后才能取得外层标题栏句柄，保留系统的拖动、缩放和关闭按钮。
    def apply(event):
        if event.widget is not win or os.name != "nt":
            return
        user = ctypes.WinDLL("user32")
        user.GetParent.restype = ctypes.c_void_p
        hwnd = ctypes.c_void_p(user.GetParent(ctypes.c_void_p(win.winfo_id())))
        if not hwnd.value:
            return

        def set_attr(attr, value):
            data = ctypes.c_uint32(value)
            return ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(data), 4)

        # 旧版 Windows 只支持深色模式，Windows 11 还可指定边框、标题栏及文字颜色。
        if set_attr(20, 1) != 0:
            set_attr(19, 1)
        color = int.from_bytes(bytes.fromhex(background[1:]), "little")
        set_attr(34, color)
        set_attr(35, color)
        set_attr(36, 0xF4F4F4)

    win.bind("<Map>", apply, add="+")


def worker(fn, *args):
    threading.Thread(target=fn, args=args, daemon=True).start()


class Chat:
    def __init__(self, root, store=None, slot=1):
        self.store = store or Friends()
        self.friend_ids = []
        self.root = root
        root.title(f"密聊  ·  本机 {slot}")
        dark_title(root, BG)
        root.geometry("1080x730")
        root.minsize(875, 570)
        root.configure(bg=BG)
        root.option_add("*Font", "{Microsoft YaHei UI} 10")
        self.events = queue.Queue()
        self.lock = threading.Lock()
        self.conn = self.server = self.current = None
        self.dialog = self.waiting = None
        self.closing = self.busy = False
        self.history = []

        self.slot = slot
        self.local_only = False
        self.partner = None
        self.messages = {}
        self.selected = ""
        self.view = "消息"
        self.contacts = self.store.all()
        self.settings = tk.Toplevel(root)
        self.settings.withdraw()
        self.settings.title("连接设置")
        dark_title(self.settings, BAR)
        self.settings.protocol("WM_DELETE_WINDOW",self.settings.withdraw)
        self.settings.configure(bg=BAR,padx=22,pady=18)
        self.settings.resizable(False,False)
        self.settings.bind("<Escape>",lambda e:self.settings.withdraw())
        tk.Label(self.settings,text="连接设置",bg=BAR,fg=FG,font=(FONT,15,"bold")).pack(anchor="w")
        tk.Label(self.settings,text="本机身份   "+self.store.uid[:16],bg=BAR,fg=MUTED).pack(anchor="w",pady=(4,12))

        def field(name,default):
            row=tk.Frame(self.settings,bg=BAR)
            row.pack(fill="x",pady=6)
            tk.Label(row,text=name,bg=BAR,fg=MUTED,width=10,anchor="w").pack(side="left")
            e=tk.Entry(row,bg="#36373b",fg=FG,disabledbackground="#303134",disabledforeground=MUTED,
                       insertbackground=FG,relief="flat",width=30)
            e.insert(0,default)
            e.pack(side="left",ipady=6)
            return e

        self.name=field("我的昵称","用户"+str(slot))
        self.port=field("本机端口",str(8764+slot))
        self.secret=field("配对口令","")
        self.secret.config(show="●",exportselection=False)
        tk.Label(self.settings,text="首次连接需相同口令，留空仅接受好友。\n停止监听后可修改昵称、端口和口令。",
                 justify="left",bg=BAR,fg=MUTED).pack(anchor="w",pady=6)
        self.target=field("对方地址","")
        tk.Label(self.settings,text="填写 IP:端口，同机可用 127.0.0.1:8766",bg=BAR,fg=MUTED).pack(anchor="w")
        row=tk.Frame(self.settings,bg=BAR)
        row.pack(fill="x",pady=(18,0))
        self.listen=self.button(row,"开启监听",self.start)
        self.listen.pack(side="left")
        self.dial=self.button(row,"发起连接",self.connect,BLUE)
        self.dial.pack(side="right")

        # 左侧导航栏、会话列表和聊天区各自独立，缩放时只拉伸右侧聊天区。
        rail=tk.Frame(root,bg="#1b1c1f",width=62)
        rail.pack(side="left",fill="y")
        rail.pack_propagate(False)
        self.badge=tk.Canvas(rail,width=48,height=48,bg=rail["bg"],highlightthickness=0,cursor="hand2")
        self.badge.pack(pady=(15,14))
        self.badge.bind("<Button-1>",lambda e:self.configure_peer())
        self.nav_chat=self.icon(rail,0xe8bd,lambda:self.switch("消息"))
        self.nav_contacts=self.icon(rail,0xe716,lambda:self.switch("好友"))
        self.icon(rail,0xe713,self.configure_peer,"bottom")
        self.icon(rail,0xe7f4,self.local_chat,"bottom")
        side=tk.Frame(root,bg="#242528",width=265)
        side.pack(side="left",fill="y")
        side.pack_propagate(False)
        bar=tk.Frame(side,bg=side["bg"])
        bar.pack(fill="x",padx=13,pady=(16,14))
        self.button(bar,"＋",self.new_chat,"#35363a").pack(side="right",padx=(8,0))
        find=tk.Frame(bar,bg="#333438",padx=8)
        find.pack(fill="x")
        tk.Label(find,text=chr(0xe721),font=("Segoe MDL2 Assets",11),fg=MUTED,bg=find["bg"]).pack(side="left")
        self.query=tk.StringVar()
        self.search=tk.Entry(find,textvariable=self.query,relief="flat",bg=find["bg"],fg=FG,insertbackground=FG)
        self.search.pack(fill="x",ipady=6,padx=6)
        self.search.insert(0,"搜索")
        self.search.config(fg=MUTED)
        self.search.bind("<FocusIn>",lambda e:self.search_focus(True))
        self.search.bind("<FocusOut>",lambda e:self.search_focus(False))
        self.list_title=tk.Label(side,bg=side["bg"],fg=MUTED,anchor="w")
        self.list_title.pack(fill="x",padx=16,pady=(3,7))
        self.local=self.button(side,"本机双开",self.local_chat,"#333539")
        self.local.pack(side="bottom",fill="x",padx=15,pady=14)
        self.rows=tk.Canvas(side,bg=side["bg"],highlightthickness=0)
        self.rows.pack(fill="both",expand=True)
        self.rows.bind("<MouseWheel>",lambda e:self.rows.yview_scroll(-int(e.delta/120),"units"))
        self.query.trace_add("write",lambda *args:self.draw_list())
        tk.Frame(root,bg="#37383b",width=1).pack(side="left",fill="y")
        main=tk.Frame(root,bg=BG)
        main.pack(fill="both",expand=True)
        top=tk.Frame(main,bg=BG,padx=21,pady=12)
        top.pack(fill="x")
        self.title=tk.Label(top,text="密聊",font=(FONT,15,"bold"),bg=BG,fg=FG)
        self.title.pack(side="left")
        self.icon(top,0xe712,self.menu,"right")
        self.end=self.button(top,"断开",self.disconnect)
        self.end.pack(side="right",padx=8)
        self.status=tk.Label(top,bg=BG,fg=MUTED,text="●  未连接",anchor="w")
        self.status.pack(side="left",fill="x",expand=True,padx=10)
        tk.Frame(main,bg="#353639",height=1).pack(fill="x")
        bottom=tk.Frame(main,bg=BG,padx=18,pady=13)
        bottom.pack(side="bottom",fill="x")
        self.send=self.button(bottom,"   发送   ",self.submit,BLUE)
        self.send.pack(side="right")
        tk.Label(bottom,text="Enter 发送    Shift + Enter 换行",fg="#87888c",bg=BG,font=(FONT,9)).pack(side="left")
        self.box=tk.Text(main,height=4,bg=BG,fg=FG,font=(FONT,12),insertbackground=FG,relief="flat",wrap="char",undo=False)
        self.box.pack(side="bottom",fill="x",padx=19)
        self.box.bind("<Return>",lambda e:self.submit())
        self.box.bind("<Shift-Return>",lambda e:self.newline())
        tools=tk.Frame(main,bg=BG,padx=10)
        tools.pack(side="bottom",fill="x")
        self.transfer=None
        self.attach=self.button(tools,"＋  发送文件",self.pick_file)
        self.attach.pack(side="left",pady=5,padx=6)
        self.filebar=tk.Frame(main,bg="#303338",padx=12,pady=7)
        self.file_label=tk.Label(self.filebar,bg="#303338",fg=FG,anchor="w",justify="left")
        self.file_cancel=self.button(self.filebar,"取消",self.cancel_file)
        self.file_cancel.pack(side="right",padx=4)
        self.file_accept=self.button(self.filebar,"另存为",self.save_file)
        self.file_folder=self.button(self.filebar,"选择文件夹",lambda:self.save_file(folder=True),BLUE)
        self.file_label.pack(side="left",fill="x",expand=True)
        self.file_meter=tk.Canvas(main,height=3,bg="#48494b",highlightthickness=0)
        self.icon(tools,0xe81c,self.clear_history,"right")
        tk.Frame(main,bg="#37383b",height=1).pack(side="bottom",fill="x")
        self.canvas=tk.Canvas(main,bg=BG,highlightthickness=0)
        self.canvas.pack(fill="both",expand=True)
        self.canvas.bind("<Configure>",lambda e:self.draw())
        self.canvas.bind("<MouseWheel>",lambda e:self.canvas.yview_scroll(-int(e.delta/120),"units"))
        self.canvas.bind("<Button-1>",lambda e:self.box.focus_set())
        # 只让右侧聊天区接收资源管理器的文件，不在好友列表上触发发送。
        self.drop_peer=None
        self.drop_hint=tk.Label(tools,text="可拖入文件发送",bg=BG,fg=MUTED,font=(FONT,9))
        self.drop_hint.pack(side="left",padx=6)
        main.drop_target_register(DND_FILES)
        main.dnd_bind("<<DropEnter>>",self.drag_enter)
        main.dnd_bind("<<DropPosition>>",self.drag_over)
        main.dnd_bind("<<DropLeave>>",self.drag_leave)
        main.dnd_bind("<<Drop>>",self.drop_file)
        self.switch("消息")
        self.controls()
        root.protocol("WM_DELETE_WINDOW",self.close)
        self.timer=root.after(40,self.poll)

    def button(self,frame,text,fn,color="#38393c"):
        return tk.Button(frame,text=text,command=fn,bg=color,fg=FG,relief="flat",activebackground="#365578",
                         activeforeground=FG,bd=0,cursor="hand2",disabledforeground="#92959a",padx=11,pady=5)

    def icon(self,parent,code,fn,side="top"):
        b=self.button(parent,chr(code),fn,parent["bg"])
        b.config(font=("Segoe MDL2 Assets",15),fg="#b9bbc1",pady=11)
        b.pack(side=side,pady=2)
        return b

    def configure_peer(self):
        win=self.settings
        win.deiconify()
        win.transient(self.root)
        win.update_idletasks()
        x=self.root.winfo_rootx()+(self.root.winfo_width()-win.winfo_width())//2
        y=self.root.winfo_rooty()+(self.root.winfo_height()-win.winfo_height())//2
        win.geometry(f"+{max(x,0)}+{max(y,0)}")
        win.lift()

    def new_chat(self):
        if not self.busy:
            self.select("")
        self.configure_peer()

    def menu(self):
        m=tk.Menu(self.root,tearoff=False,bg=BAR,fg=FG,activebackground=BLUE)
        m.add_command(label="连接设置",command=self.configure_peer)
        m.add_command(label="清空当前聊天记录",command=self.clear_history)
        if self.selected and not self.busy:
            m.add_command(label="删除好友",command=self.forget)
        m.tk_popup(self.root.winfo_pointerx(),self.root.winfo_pointery())

    def clear_history(self):
        if self.history and messagebox.askyesno("清空记录","清空当前窗口里这个会话的消息？",parent=self.root):
            self.history.clear()
            self.draw()
            self.draw_list()

    def search_focus(self,active):
        if active and self.query.get()=="搜索":
            self.query.set("")
        elif not active and not self.query.get():
            self.query.set("搜索")
        self.search.config(fg=MUTED if self.query.get()=="搜索" else FG)

    def switch(self,view):
        self.view=view
        self.nav_chat.config(fg="#2095ff" if view=="消息" else MUTED)
        self.nav_contacts.config(fg="#2095ff" if view=="好友" else MUTED)
        self.draw_list()

    def avatar(self,c,x,y,r,name,uid):
        colors=["#247eea","#208e80","#775ec8","#bd6158","#af7c36","#437eb1"]
        color=colors[int(uid[:4],16)%len(colors)]
        c.create_oval(x-r,y-r,x+r,y+r,fill=color,outline="")
        c.create_text(x,y,text=name[2:] if name.startswith("用户") and name[2:].isdigit() else name[:1].upper(),fill="white",font=(FONT,12,"bold"))

    def draw_list(self):
        c=self.rows
        c.delete("all")
        q=self.query.get().lower().strip()
        if q=="搜索":
            q=""
        ids=[u for u,v in self.contacts.items() if q in (v["id"]+u+v["address"]).lower()]
        if self.view=="好友":
            ids.sort(key=lambda uid:self.contacts[uid]["id"])
        else:
            ids.sort(key=lambda uid:uid!=self.selected)
        self.list_title.config(text=self.view+"   "+str(len(ids)))
        for i,uid in enumerate(ids):
            y=i*72
            info=self.contacts[uid]
            history=self.messages.get(uid,[])
            preview=info["address"] if self.view=="好友" or not history else history[-1][1].replace("\n"," ")
            tag="uid"+uid
            c.create_rectangle(6,y,259,y+70,fill="#3a3c41" if uid==self.selected else c["bg"],outline="")
            self.avatar(c,39,y+35,22,info["id"],uid)
            c.create_text(73,y+22,anchor="w",text=info["id"][:10],font=(FONT,11,"bold"),fill=FG)
            c.create_text(73,y+48,anchor="w",text=preview[:15],fill=MUTED,font=(FONT,9))
            c.create_text(249,y+22,anchor="e",text=history[-1][2] if history and self.view=="消息" else uid[:6],fill=MUTED,font=(FONT,8))
            c.addtag_overlapping(tag,6,y,259,y+70)
            c.tag_bind(tag,"<Button-1>",lambda e,u=uid:self.select(u))
            c.tag_bind(tag,"<Double-Button-1>",lambda e,u=uid:self.quick_connect(u))
        if not ids:
            c.create_text(132,50,text="没有匹配的好友" if q else "点击上方 ＋ 添加好友",fill=MUTED)
        c.config(scrollregion=(0,0,264,max(90,72*len(ids))))

    def select(self,uid):
        if self.busy and uid!=self.selected:
            self.status.config(text="●  请先断开当前连接",fg=MUTED)
            return
        self.selected=uid
        self.history=self.messages.setdefault(uid,[])
        self.target.delete(0,"end")
        if uid:
            self.target.insert(0,self.contacts[uid]["address"])
        self.title.config(text=self.contacts[uid]["id"][:12] if uid else "密聊")
        self.draw_list()
        self.draw()

    def quick_connect(self,uid):
        if not self.busy:
            self.select(uid)
            self.connect()

    def forget(self):
        uid=self.selected
        if not uid or self.busy or not messagebox.askyesno("删除好友","删除该好友的公钥？再次配对需双方删除旧记录。",parent=self.root):
            return
        try:
            self.store.forget(uid)
            self.contacts=self.store.all()
            self.messages.pop(uid,None)
            self.select("")
        except ValueError as e:
            messagebox.showerror("好友库",str(e))

    def drag_enter(self,event):
        # 记住拖入时的连接，避免拖动过程中断线重连后发错人。
        self.drop_peer=self.current
        if not self.current:
            text="请先连接好友"
        elif self.transfer:
            text="请等当前文件传完"
        elif self.current.subprotocol!=files.VERSION:
            text="对方版本不支持文件传输"
        else:
            text="松开发送给 "+self.session["peer_id"][:10]
        self.drop_hint.config(text=text,fg=GREEN if self.can_drop() else "#ffbd68")
        if self.can_drop():
            self.canvas.config(bg="#202f3e")
            self.box.config(bg="#202f3e")
        return self.drag_over(event)

    def can_drop(self):
        return (self.current is not None and self.current is self.drop_peer
                and self.current.subprotocol==files.VERSION and not self.transfer and not self.closing)

    def drag_over(self,event):
        # 返回复制，不能让资源管理器移动或删除源文件。
        return COPY if self.can_drop() else REFUSE_DROP

    def drag_leave(self,event):
        self.drop_peer=None
        self.canvas.config(bg=BG)
        self.box.config(bg=BG)
        self.drop_hint.config(text="可拖入文件发送",fg=MUTED)
        return REFUSE_DROP

    def drop_file(self,event):
        allowed=self.can_drop()
        self.drag_leave(event)
        if not allowed:
            return REFUSE_DROP
        # 资源管理器传来的是 Tcl 列表，不能直接按空格拆分路径。
        try:
            paths=self.root.tk.splitlist(event.data)
        except tk.TclError:
            paths=()
        if len(paths)!=1 or not Path(paths[0]).is_file():
            self.root.after_idle(lambda:messagebox.showinfo("拖入文件","请一次拖入一个文件。文件夹请先压缩。",parent=self.root))
            return REFUSE_DROP
        self.out.put(("send",None,paths[0]))
        return COPY

    def pick_file(self):
        c=self.current
        if not c or self.transfer:
            return
        if c.subprotocol!=files.VERSION:
            messagebox.showinfo("发送文件","对方版本不支持文件传输，请两端都使用新版密聊。",parent=self.root)
            return
        path=filedialog.askopenfilename(parent=self.root,title="选择发送给 "+self.session["peer_id"]+" 的文件")
        if path and c is self.current and not self.transfer:
            self.out.put(("send",None,path))

    def save_file(self,folder=False):
        if not self.transfer or self.transfer[1]!="offer":
            return
        token,_,name,_,_=self.transfer
        # 接收方每次自己选择本机目录。取消选择时保留请求，不创建文件。
        connection=self.current
        if folder:
            directory=filedialog.askdirectory(parent=self.root,title="选择接收文件夹 · "+name,mustexist=True)
            if not directory:
                return
            path=Path(directory)/name
        else:
            selected=filedialog.asksaveasfilename(parent=self.root,title="另存为",initialfile=name,
                                                  confirmoverwrite=False)
            if not selected:
                return
            path=Path(selected)
        # 选择路径期间对方可能取消、断开或发来新的请求。
        if connection is not self.current or not self.transfer or self.transfer[:2]!=(token,"offer"):
            return
        if path.exists():
            messagebox.showwarning("同名文件","该位置已有同名文件，请换一个文件夹，或点击“另存为”修改文件名。",parent=self.root)
            return
        self.out.put(("accept",token,str(path)))

    def cancel_file(self):
        if self.transfer:
            self.out.put(("cancel",self.transfer[0],None))

    def show_file(self,data):
        self.transfer=data
        if data is None:
            self.filebar.pack_forget()
            self.file_meter.pack_forget()
            return
        token,state,name,offset,length=data
        labels={"waiting":"等待对方接收","offer":"对方发来文件","sending":"正在发送",
                "receiving":"正在接收","checking":"等待校验"}
        if state=="offer":
            self.file_accept.pack(side="right",before=self.file_label,padx=4)
            self.file_folder.pack(side="right",before=self.file_label,padx=4)
        else:
            self.file_accept.pack_forget()
            self.file_folder.pack_forget()
        self.file_cancel.config(text="拒绝" if state=="offer" else "取消")
        percent=int(100*offset/length) if length else 0
        desc=labels[state]+"   "+files.size_text(length)
        if state in ("sending","receiving"):
            desc+=f"   {percent}%"
        self.file_label.config(text=(name if len(name)<=32 else name[:17]+"…"+name[-12:])+"\n"+desc)
        self.filebar.pack(side="bottom",fill="x",before=self.canvas)
        self.file_meter.pack(side="bottom",fill="x",before=self.canvas)
        self.file_meter.delete("all")
        self.file_meter.create_rectangle(0,0,self.canvas.winfo_width()*percent/100,4,fill=GREEN,outline="")

    def controls(self):
        online=self.current is not None
        self.attach.config(state="normal" if online and self.transfer is None else "disabled")
        for widget,enabled in [(self.name,not self.server and not self.busy),(self.port,not self.server and not self.busy),
                               (self.secret,not self.server and not self.busy),(self.listen,not self.busy),
                               (self.dial,not self.busy),(self.local,not self.busy),
                               (self.end,online or self.waiting is not None),(self.box,online),(self.send,online)]:
            widget.config(state="normal" if enabled else "disabled")
        self.listen.config(text="停止监听" if self.server else "开启监听")
        self.end.config(text="取消请求" if self.waiting else "断开")
        self.badge.delete("all")
        self.avatar(self.badge,24,24,20,self.name.get(),self.store.uid)
        self.badge.create_oval(34,34,45,45,fill=GREEN if self.server else MUTED,outline="#1b1c1f",width=2)

    def draw(self):
        c = self.canvas
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        if w < 50:
            return
        if not self.history:
            if self.current:
                title, sub = ("会话已建立", "输入文字，开始聊天")
            elif self.selected:
                title,sub="尚未连接","双击左侧好友发起连接"
            else:
                title,sub="开始聊天","点击左侧 ＋ 连接好友，或选择「本机双开」"
            x,y=w//2,h//2-78
            for dx,dy,color in [(15,10,"#2861a1"),(-12,-5,"#1688eb")]:
                c.create_oval(x+dx-29,y+dy-23,x+dx+29,y+dy+23,fill=color,outline="")
                c.create_polygon(x+dx-18,y+dy+9,x+dx-24,y+dy+25,x+dx-4,y+dy+17,fill=color)
            for j in [-22,-12,-2]:
                c.create_oval(x+j-2,y-7,x+j+2,y-3,fill="white",outline="")
            c.create_text(w/2,h/2-20,text=title,fill=FG,font=(FONT,15,"bold"))
            c.create_text(w/2,h/2+18,text=sub,fill=MUTED)
        y = 20
        last = None
        for mine, text, stamp in self.history:
            if last != stamp:
                c.create_text(w/2,y+8,text=stamp,fill=MUTED,font=(FONT,9))
                y+=34
                last=stamp
            x = w-76 if mine else 76
            anchor = "ne" if mine else "nw"
            t = c.create_text(x,y+10,text=text,width=w*0.63,font=(FONT,11),fill=FG,anchor=anchor)
            l,u,r,b = c.bbox(t)
            color = "#004777" if mine else "#363636"
            # 加粗圆角边线，形成气泡，文字放在最上层。
            c.create_rectangle(l-5,u-2,r+5,b+2,fill=color,outline=color,width=1)
            c.create_line(l-5,u-2,r+5,u-2,r+5,b+2,l-5,b+2,l-5,u-2,l,u-2,
                          fill=color,width=14,joinstyle="round")
            c.tag_raise(t)
            cx = w-33 if mine else 33
            uid=self.store.uid if mine else self.selected
            self.avatar(c,cx,y+17,17,self.name.get() if mine else self.contacts[uid]["id"],uid)
            y=b+36
        c.config(scrollregion=(0,0,w,max(h,y)))
        c.yview_moveto(1)

    def local_chat(self):
        # 同机通信仍走真实的 WebSocket、签名和加密流程，不能放宽对相同 UID 的检查。
        if self.busy:
            return
        peer=self.partner
        if not peer or peer.closing:
            try:
                slot,store,handle=reserve_profile()
                win=tk.Toplevel(self.root)
                peer=Chat(win,store,slot)
                peer.handle=handle
                peer.partner=self
                self.partner=peer
                win.geometry(f"+{max(0,self.root.winfo_rootx()+75)}+{max(0,self.root.winfo_rooty()+20)}")
            except Exception as e:
                messagebox.showerror("本机双开",str(e),parent=self.root)
                return
        peer.root.deiconify()
        peer.root.lift()
        if peer.busy:
            return
        if self.server and not self.local_only or peer.server and not peer.local_only:
            messagebox.showinfo("本机双开","请先在连接设置中停止局域网监听，再进行本机双开。",parent=peer.root)
            return
        # 首次双开时，在内存中临时约定随机口令，避免用户抄写。两个窗口仅监听本机。
        password=secrets.token_urlsafe(24)
        for app in (self,peer):
            if not app.server:
                app.start(local=True)
                if not app.server:
                    return
            app.password=password
            app.settings.withdraw()
        self.target.delete(0,"end")
        self.target.insert(0,"127.0.0.1:"+str(peer.local_port))
        try:
            self.contacts=self.store.all()
        except ValueError as e:
            messagebox.showerror("好友库",str(e),parent=self.root)
            return
        self.connect(local_uid=peer.store.uid)

    def start(self,local=False):
        if self.server:
            old,self.server = self.server,None
            worker(old.shutdown)
            self.status.config(text="●  未连接",fg=MUTED)
            self.controls()
            return
        self.password = self.secret.get()
        self.me = self.name.get().strip()
        if not self.me.isprintable() or not self.me or len(self.me.encode())>128:
            messagebox.showwarning("昵称","请填写有效昵称")
            return
        try:
            port = int(self.port.get())
            if not 1 <= port <= 65535:
                raise ValueError
            self.local_only=local
            host="127.0.0.1" if local else "0.0.0.0"
            try:
                self.server=serve(self.accept,host,port,select_subprotocol=files.select_version,compression=None,close_timeout=2)
            except OSError:
                if not local:
                    raise
                self.server=serve(self.accept,host,0,select_subprotocol=files.select_version,compression=None,close_timeout=2)
                port=self.server.socket.getsockname()[1]
                self.port.delete(0,"end")
                self.port.insert(0,port)
            self.local_port=port
        except (ValueError,OSError) as e:
            messagebox.showerror("监听失败","请检查端口是否有效或已被占用。\n"+str(e))
            return
        worker(self.server.serve_forever)
        scope="仅本机" if local else "监听中"
        self.status.config(text=f"●  {scope}  {port}",fg=GREEN)
        self.settings.withdraw()
        self.controls()

    def connect(self,local_uid=None):
        try:
            host,_,port = self.target.get().strip().partition(":")
            host = "127.0.0.1" if host.lower()=="localhost" else str(IPv4Address(host))
            port = int(port or 8765)
            if not 1 <= port <= 65535 or (host=="127.0.0.1" and port==int(self.port.get())):
                raise ValueError
        except ValueError:
            messagebox.showwarning("对方地址","请填写对方 IPv4 地址，例如 192.168.1.8:8765。同机测试请用不同端口。")
            return
        if self.server and self.local_only and not IPv4Address(host).is_loopback:
            messagebox.showinfo("连接设置","当前仅监听本机。请先停止监听，再连接局域网好友。",parent=self.root)
            return
        if not self.server:
            self.start()
        if self.server:
            self.busy = True
            self.status.config(text="●  正在连接",fg=MUTED)
            self.controls()
            self.settings.withdraw()
            uid = self.selected if local_uid is None else (local_uid if local_uid in self.contacts else "")
            # 手动填写已知地址时仍固定原好友身份，防止地址被其他设备占用。
            if not uid and local_uid is None:
                matches = [k for k,v in self.contacts.items() if v["address"]==f"{host}:{port}"]
                if len(matches)==1:
                    uid = matches[0]
            worker(self.outgoing,host,port,uid)

    def outgoing(self,host,port,uid):
        try:
            with connect(f"ws://{host}:{port}",subprotocols=[files.VERSION],compression=None,proxy=None,open_timeout=8,close_timeout=2) as c:
                self.accept(c,True,uid)
        except Exception as e:
            self.events.put(("failed",None,str(e)))

    # 每条请求单独使用一个队列，上一条请求的选择不能影响下一条。
    def approve(self,c,name):
        answer = queue.Queue()
        deadline = time.monotonic() + REQUEST_SECONDS
        self.events.put(("request",c,(name,answer,deadline)))
        while not self.closing and c.state == State.OPEN:
            left = deadline-time.monotonic()
            if left <= 0:
                c.close(4002, "timeout")
                return False
            try:
                allowed = answer.get(timeout=min(left,0.1))
            except queue.Empty:
                continue
            if not allowed:
                c.close(4001, "declined")
                return False
            self.events.put(("auth",c,None))
            return True
        return False

    def show_request(self,c,name,answer,deadline):
        win = self.dialog = tk.Toplevel(self.root)
        win.title("新的连接请求")
        dark_title(win, BAR)
        win.configure(bg=BAR, padx=24, pady=20)
        win.transient(self.root)
        win.resizable(False,False)
        tk.Label(win,text="请求添加好友并建立连接",bg=BAR,fg=FG,font=(FONT,13,"bold")).pack()
        tk.Label(win,text=name,bg=BAR,fg=FG,wraplength=320,font=(FONT,12)).pack(pady=9)
        tk.Label(win,text=f"同意后保存公钥，好友可自动重连  ·  {c.remote_address[0]}",bg=BAR,fg=MUTED).pack()
        timer = tk.Label(win,bg=BAR,fg="#ffc76a")
        timer.pack(pady=14)
        def decide(ok):
            if self.dialog is win:
                self.dialog = None
                win.destroy()
                if time.monotonic()<deadline:
                    answer.put(ok)
        def tick():
            left = math.ceil(deadline-time.monotonic())
            if left<=0:
                decide(False)
            else:
                timer.config(text=f"{left} 秒后自动拒绝")
                win.after(200,tick)
        win.protocol("WM_DELETE_WINDOW",lambda:decide(False))
        win.bind("<Escape>",lambda e:decide(False))
        self.button(win,"    拒绝    ",lambda:decide(False)).pack(side="left",padx=8)
        self.button(win,"    同意    ",lambda:decide(True),BLUE).pack(side="right",padx=8)
        win.update_idletasks()
        x=self.root.winfo_rootx()+(self.root.winfo_width()-win.winfo_width())//2
        y=self.root.winfo_rooty()+(self.root.winfo_height()-win.winfo_height())//2
        win.geometry(f"+{max(0,x)}+{max(0,y)}")
        win.lift()
        tick()

    # 两个连接入口共用通信权。网络线程只投递事件，所有界面更新由主线程处理。
    def accept(self,c,active=False,uid=""):
        with self.lock:
            occupied = self.conn is not None or self.closing
            if not occupied:
                self.conn = c
        if occupied:
            c.close(4004,"busy")
            return
        self.events.put(("waiting" if active else "auth",c,None))
        error = ""
        try:
            session = connect_peer(c,self.store,self.me,self.password,self.local_port,
                                   active=active,target=uid,approve=lambda name:self.approve(c,name))
            out = queue.Queue()
            self.events.put(("ready",c,(session,out)))
            # 关闭主窗口时也要等发送线程清理未完成的临时文件。
            threading.Thread(target=self.sender,args=(c,session,out),daemon=False).start()
            try:
                while True:
                    msg = protocol.receive_message(c,session,files=c.subprotocol==files.VERSION)
                    if isinstance(msg,bytes):
                        # 收发共用一个文件状态，防止分块、取消和文字交叉时错序。
                        handled=threading.Event()
                        out.put(("remote",handled,msg))
                        while not handled.wait(.2):
                            if c.state!=State.OPEN or self.closing:
                                return
                        continue
                    if len(msg)>4000:
                        raise ValueError("消息超出长度限制")
                    self.events.put(("in",c,msg))
            finally:
                out.put(None)
        except TrustError as e:
            error = str(e)
        except (ConnectionClosed,PermissionError):
            pass
        except Exception as e:
            error = str(e)
        finally:
            with self.lock:
                self.events.put(("done",c,error))
                self.conn = None

    def sender(self,c,session,out):
        transfer=files.Transfer(lambda data:protocol.send_message(c,session,data),
                                lambda event,data:self.events.put((event,c,data)))
        try:
            while c.state==State.OPEN and not self.closing:
                transfer.check_time()
                try:
                    msg=out.get(timeout=.5)
                except queue.Empty:
                    continue
                if msg is None:
                    return
                if isinstance(msg,tuple):
                    try:
                        transfer.handle(*msg)
                    finally:
                        if msg[0]=="remote":
                            msg[1].set()
                else:
                    protocol.send_message(c,session,msg)
                    self.events.put(("out",c,msg))
        except ConnectionClosed:
            pass
        except Exception as e:
            self.events.put(("file_error",c,str(e)))
            c.close()
        finally:
            transfer.close()

    def poll(self):
        for _ in range(40):
            try:
                event,c,data = self.events.get_nowait()
            except queue.Empty:
                break
            if event=="waiting":
                self.waiting=c
                self.status.config(text="●  等待对方同意",fg="#ffc76a")
            elif event=="request":
                self.status.config(text="●  收到连接请求",fg="#ffc76a")
                self.show_request(c,*data)
            elif event=="auth":
                self.busy=True
                self.status.config(text="●  正在握手",fg=MUTED)
            elif event=="ready":
                self.busy=True
                self.waiting=None
                self.current=c
                self.session,self.out=data
                try:
                    self.contacts=self.store.all()
                    self.selected=self.session["uid"]
                    self.query.set("搜索")
                    self.select(self.selected)
                    self.settings.withdraw()
                    if self.session["mode"] == "register" or self.local_only:
                        # 首次配对后关闭陌生人入口，好友重连不需要再次输入口令。
                        self.password = ""
                        self.secret.config(state="normal")
                        self.secret.delete(0,"end")
                except ValueError as e:
                    worker(c.close)
                    messagebox.showerror("好友库",str(e))
                    continue
                self.title.config(text=self.session["peer_id"][:18])
                self.status.config(text="●  好友已验证 · 加密通信中",fg=GREEN)
                self.controls()
                self.box.focus_set()
                self.draw()
            elif event=="transfer" and c is self.current:
                self.show_file(data)
            elif event=="file_error" and c is self.current:
                messagebox.showwarning("发送或接收失败",data,parent=self.root)
            elif event=="file_end" and c is self.current:
                mine,name,length,status=data
                self.show_file(None)
                text=f"文件  {name}  ·  {files.size_text(length)}\n{status}"
                self.history.append((mine,text,datetime.now().strftime("%H:%M")))
                del self.history[:-150]
                self.draw_list()
                self.draw()
            elif event in ("in","out") and c is self.current:
                self.history.append((event=="out",data,datetime.now().strftime("%H:%M")))
                del self.history[:-150]
                self.draw_list()
                self.draw()
            elif event=="done" or (event=="failed" and self.conn is None):
                if self.dialog:
                    self.dialog.destroy()
                    self.dialog=None
                self.waiting=None
                self.busy=False
                if self.transfer:
                    _,state,name,_,_=self.transfer
                    self.history.append((state in ("waiting","sending","checking"),"文件传输中断  "+name,datetime.now().strftime("%H:%M")))
                    self.show_file(None)
                    self.draw_list()
                self.current=self.session=self.out=None
                self.box.config(state="normal")
                self.box.delete("1.0","end")
                self.draw()
                self.status.config(text="●  仅本机监听" if self.server and self.local_only else ("●  监听中" if self.server else "●  未连接"),fg=MUTED)
                if c and c.close_code==4006 and data:
                    self.status.config(text="●  "+data,fg=MUTED)
                elif c and c.close_code in REASONS:
                    self.status.config(text="●  "+REASONS[c.close_code]+" · 监听中",fg=MUTED)
                elif data:
                    messagebox.showwarning("连接未完成",data)
            self.controls()
        self.timer=self.root.after(40,self.poll)

    def newline(self):
        self.box.insert("insert","\n")
        return "break"

    def submit(self):
        text=self.box.get("1.0","end-1c")
        if len(text)>4000:
            messagebox.showwarning("消息过长","每条消息最多 4000 字")
        elif self.current is not None and text.strip():
            self.out.put(text)
            self.box.delete("1.0","end")
        return "break"

    def disconnect(self):
        if self.waiting:
            worker(self.waiting.close,4003,"cancelled")
        elif self.current:
            worker(self.current.close)

    def close(self):
        if self.closing:
            return
        self.closing=True
        if self.partner and self.partner.root.master is self.root:
            self.partner.close()
        if self.partner:
            self.partner.partner=None
        self.root.after_cancel(self.timer)
        if hasattr(self,"handle"):
            self.handle.close()
        if self.server:
            worker(self.server.shutdown)
        if self.current:
            self.out.put(None)
        if self.conn:
            worker(self.conn.close)
        self.root.destroy()


# 每个运行中的窗口独占一个本地资料目录。退出时由系统释放文件锁。
# 第一个窗口沿用原来的目录，第二个起使用独立目录，不复制已有私钥。
def reserve_profile():
    base=Path(os.environ["LOCALAPPDATA"])/"MiLiaoP2P"
    for slot in range(1,33):
        home=base if slot==1 else base/"profiles"/str(slot)
        home.mkdir(parents=True,exist_ok=True)
        handle=(home/"window.lock").open("a+b")
        try:
            msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
        except OSError:
            handle.close()
            continue
        try:
            return slot,Friends(home),handle
        except Exception:
            handle.close()
            raise
    raise RuntimeError("没有空闲的本机窗口")


def main():
    root=TkinterDnD.Tk()
    root.withdraw()
    try:
        slot,store,handle=reserve_profile()
        app=Chat(root,store,slot)
        app.handle=handle
    except Exception as e:
        messagebox.showerror("密聊启动失败",f"{e}\n请检查本机数据目录 %LOCALAPPDATA%\\MiLiaoP2P 的权限和备份。")
        root.destroy()
        return
    root.deiconify()
    root.mainloop()


if __name__=="__main__":
    main()
