"""Compact desktop companion; existing Windows USB/IP driver stays unmodified.

Control queries and one-device bridges run on a dedicated asyncio thread. The
window never accepts arbitrary shell commands or automatically attaches a device.
Use --demo for a harmless layout preview with no USB or network access.
"""
from __future__ import annotations
import asyncio
import argparse
import concurrent.futures
from dataclasses import dataclass
from pathlib import Path
import queue
import re
import shutil
import socket
import threading
import time
import sys
import json

from cap_usbip.tray_win import WinTray, work_area
from cap_usbip.driver_setup import resolve_driver

from cap_usbip.client import (ClientProfile, ClientError, ScopedLoopbackBridge,
    ctrl_request, enroll_bundle, build_usbip_win2_attach_cmd, parse_vhci_ports)

def device_text(d: dict) -> str:
    status = d.get("status")
    owner = d.get("occupied_by_computer") or d.get("occupied_by_name") or d.get("occupied_by") or "未知"
    if status == "busy":
        if d.get("session_state") == "connecting":
            return "正在连接：" + owner
        return "自己使用中" if d.get("ownership") == "self" else owner + " 使用中"
    return {"available": "可用", "busy_unknown": "已占用（旧客户端）",
            "identity_mismatch": "设备身份不匹配", "vid_pid_mismatch": "设备身份不匹配",
            "offline": "离线", "not_listed": "未确认状态",
            "upstream_unreachable": "服务器不可达"}.get(status, "未知状态")

def exact_vhci_port(text: str, local_port: int, busid: str) -> str | None:
    # Only exact loopback endpoint AND busid, not substring matching.
    pat = re.compile(r"(?<![\w.])127\.0\.0\.1:" + str(local_port) + "/" +
                     re.escape(busid) + r"(?![\w.\-])")
    matches = [n for n, spec in parse_vhci_ports(text) if pat.search(spec)]
    return matches[0] if len(matches) == 1 else None

@dataclass
class LocalSession:
    bridge: ScopedLoopbackBridge
    busid: str
    local_port: int

class Controller:
    def __init__(self, executable: str):
        self.executable = executable
        self.sessions: dict[tuple[str,str], LocalSession] = {}
        self.lock = asyncio.Lock()

    @staticmethod
    def profile_key(profile: ClientProfile) -> str:
        return str(profile.client_cert_path.parent.resolve())

    async def query(self, profile):
        return await ctrl_request(profile, {"op":"list","computer_name":socket.gethostname()[:64]})

    async def _run(self, *args):
        exe = resolve_driver(self.executable)
        if not exe:raise ClientError("未安装 USB/IP 核心驱动或找不到 usbip.exe，请使用完整安装包。")
        proc = await asyncio.create_subprocess_exec(exe, *args,
                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            out, err = await asyncio.wait_for(proc.communicate(), 20)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise ClientError("USB/IP command timed out")
        if proc.returncode:
            raise ClientError((err or out).decode("utf-8", errors="replace"))
        return out.decode("utf-8", errors="replace")

    async def attach(self, profile, device_id):
        # The certificate, not the mutable computer name, determines authority.
        # The actual hostname is sent by query() for occupancy display only.
        key = (self.profile_key(profile), device_id)
        async with self.lock:
            if key in self.sessions:
                raise ClientError("设备已在本程序启动，先释放")
            rows = (await self.query(profile)).get("devices", [])
            d = next((d for d in rows if d["device_id"] == device_id), None)
            if not d or d.get("status") != "available":
                raise ClientError("设备已不可用，请刷新")
            bridge = ScopedLoopbackBridge(profile, allowed_busid=d["busid"], bind_port=0)
            await bridge.start()
            try:
                port = bridge.bound_port
                cmd = build_usbip_win2_attach_cmd(self.executable, d["busid"], port)
                await self._run(*cmd[1:], "--once")
                self.sessions[key] = LocalSession(bridge, d["busid"], port)
            except BaseException:
                await bridge.stop()
                raise

    async def detach(self, profile, device_id):
        key = (self.profile_key(profile), device_id)
        async with self.lock:
            sess = self.sessions.get(key)
            if sess is None:
                raise ClientError("不是本程序连接的设备，请使用确认释放")
            try:
                text = await self._run("port")
                port = exact_vhci_port(text, sess.local_port, sess.busid)
                if port is not None:
                    await self._run("detach", "-p", port)
            finally:
                # Releases only this device tunnel even if local port was no longer present.
                await sess.bridge.stop()
                self.sessions.pop(key, None)

    async def prepare_release(self, profile, device_id):
        return await ctrl_request(profile, {"op":"prepare_release","device_id":device_id})

    async def confirm_release(self, profile, device_id, token):
        return await ctrl_request(profile, {"op":"confirm_release","device_id":device_id,"token":token})

def action_state(device: dict | None, local: bool = False, pending: bool = False) -> dict:
    """State-aware action policy shared by toolbar, keyboard and context menu."""
    d = device or {}
    status = d.get("status")
    return {
        "attach": bool(d and status == "available" and not local and not pending),
        "detach": bool(d and local and not pending),
        "release": bool(d and status == "busy" and d.get("ownership") in ("self", "other")
                        and d.get("can_release") and not local and not pending),
    }


def remove_local_profile(profiles_dir: Path, key: str) -> None:
    """Remove only a known direct profile directory; never alter server authorization."""
    path = Path(key)
    root = profiles_dir.resolve()
    if path.is_symlink() or path.resolve().parent != root or not path.is_dir():
        raise ClientError("授权目录不安全或不存在")
    if not (path / "profile.json").is_file():
        raise ClientError("不是已导入的授权目录")
    # rmtree does not follow directory symlinks. Reject symlink entries outright.
    if any(p.is_symlink() for p in path.iterdir()):
        raise ClientError("授权目录含符号链接，未删除")
    shutil.rmtree(path)


def profile_remove_blocked(key, rows, sessions, operations, refreshing):
    if any(k == key for k, _ in sessions) or key in refreshing:
        return True
    if any(iid.startswith(key + "::") for iid in operations):
        return True
    return any(k == key and d.get("status") == "busy" and
               d.get("ownership") == "self" for k, d in rows)


def status_role(d: dict) -> str:
    status = d.get("status")
    if d.get("pending"):
        return "pending"
    if status == "available":
        return "available"
    if status == "busy":
        return "self" if d.get("ownership") == "self" else "other"
    if status == "stale" or status in {"offline", "not_listed", "upstream_unreachable"}:
        return "muted"
    return "warning"


THEMES = {
 "ice": {"bg":"#F4F7FA","surface":"#FFFFFF","line":"#D7E1EB","heading":"#E8EFF7",
         "text":"#162B3D","muted":"#405468","primary":"#086AA4","primary_hover":"#075985",
         "on_primary":"#FFFFFF","selection":"#D7EBFA","selected_text":"#103958",
         "available":"#176B3A","self":"#075985","other":"#89520A","warning":"#A13D0D",
         "pending":"#075985","danger":"#A62F35","disabled_bg":"#E6ECF2","disabled_fg":"#687A8C",
         "hover":"#E3EEF7","pressed":"#D6E5F3"},
 "graphite": {"bg":"#101B2B","surface":"#192639","line":"#3D4E66","heading":"#22334B",
         "text":"#EAF2FA","muted":"#C9DBEB","primary":"#285EA8","primary_hover":"#164E90",
         "on_primary":"#FFFFFF","selection":"#304F72","selected_text":"#F1F8FF",
         "available":"#8BE5AF","self":"#A5D6FF","other":"#F7CC82","warning":"#FFB68C",
         "pending":"#A5D6FF","danger":"#FF8D97","disabled_bg":"#243246","disabled_fg":"#8C9AAE",
         "hover":"#2B4059","pressed":"#344C67"},
 "teal": {"bg":"#F0F7F4","surface":"#FFFFFF","line":"#D0E2DB","heading":"#E0EFE9",
         "text":"#1D372F","muted":"#31594F","primary":"#087B72","primary_hover":"#09645E",
         "on_primary":"#FFFFFF","selection":"#CCEDE4","selected_text":"#123B35",
         "available":"#176B3A","self":"#075E62","other":"#83530B","warning":"#9D4119",
         "pending":"#075E62","danger":"#A43743","disabled_bg":"#E3ECE7","disabled_fg":"#677B73",
         "hover":"#D9EDE5","pressed":"#C8E7DA"},
}
THEME_NAMES={"ice":"冰海蓝 · 清爽专业","graphite":"石墨蓝 · 深色技术","teal":"青瓷绿 · 低饱和"}
ASSETS=Path(__file__).resolve().parent/"assets"


def read_theme():
    path=Path.home()/".cap-usbip"/"ui-settings.json"
    try:
        name=json.loads(path.read_text(encoding="utf-8")).get("theme")
        if name in THEMES: return name
    except (OSError,ValueError,TypeError): pass
    return "ice"


def connection_summary(rows, health, local_sessions=(), demo=False):
    """Only confirmed local sessions count as connected; stale is explicitly unknown."""
    records=list(rows)
    alive=[]; uncertain=[]; released=[]
    local=set(local_sessions)
    seen=set()
    for key,d in records:
        entry=(key,d.get("device_id"))
        own=(d.get("ownership")=="self" if demo else entry in local or (d.get("status")=="busy" and d.get("ownership")=="self"))
        if not own: continue
        seen.add(entry)
        label=d.get("label") or d.get("device_id") or "设备"
        status=d.get("status")
        if status=="busy" and d.get("ownership")=="self":
            alive.append(label if demo or entry in local else label+"（其他本机窗口）")
        elif status in {"stale","offline","not_listed","upstream_unreachable"}: uncertain.append(label)
        else: released.append(label)
    if not demo and local-seen:
        uncertain.extend("设备状态待核实" for _ in local-seen)
    if alive:
        title=f"本机已连接 {len(alive)} 个 USB 设备"
        detail="、".join(alive)
        if uncertain: detail+=" · 部分状态待核实"
        if released: detail+=" · 有已释放连接待清理"
        return title,detail,"available"
    if uncertain: return "本机连接状态待确认","、".join(uncertain),"warning"
    if released: return "远程已释放，待清理本机连接","、".join(released),"warning"
    if not health: return "等待设备状态","正在查询服务器","muted"
    if not all(health.values()): return "连接状态待确认","服务器连接异常","warning"
    return "本机未连接 USB 设备","服务器在线，点击打开管理","muted"

# Small original monochrome pixel icons; every icon has a visible text label.
_ICON = {
 "import": ("......##....",".....#..#...","....#....#..","...#..#...#.","..#...#....#","......#.....","......#.....","..########..","..#......#..","..#......#..","..########..","............"),
 "refresh": ("....#####...","..##.....#..",".#.......#..",".#......###.",".#......##..",".#..........",".#..........",".#..........","..#........#","...##....##.",".....####...","............"),
 "attach": ("............","...###......","..#...#.....",".#.....#....",".#.....#....","..#...#.....","...###.###..","......#...#.",".....#.....#",".....#.....#","......#...#.",".......###.."),
 "detach": (".....#......","....#.......","...#........","..#.........",".#..........","###########.","..........#.",".........#..","........#...",".......#....","......#.....","............"),
 "release": (".....##.....","....#..#....","...#....#...","..#......#..",".#...##...#.",".#...##...#.",".#...##...#.",".#........#.",".#...##...#.",".#........#.","..########..","............"),
}


class App:
    def __init__(self, root, profiles: Path, executable: str, demo: bool, theme=None, tray_demo=False, preview_overlay=False):
        import tkinter as tk
        from tkinter import ttk, messagebox, filedialog, simpledialog, font as tkfont
        self.root, self.tk, self.ttk = root, tk, ttk
        self.messagebox, self.filedialog, self.simpledialog = messagebox, filedialog, simpledialog
        self.profiles_dir, self.demo = profiles, demo
        self.theme_name=theme if theme in THEMES else ("ice" if demo else read_theme())
        self.palette=THEMES[self.theme_name]
        self.tray_demo=tray_demo
        self.tray_events=queue.Queue()
        self.tray=None
        self.overlay=None
        self.hidden=False
        self.overlay_requested=False
        self.controller = Controller(executable)
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        self.events = queue.Queue()
        self.pending = 0
        self.rows, self.profiles = {}, {}
        self.refreshing, self.operations = set(), set()
        self.server_health = {}
        self.last_refresh = None
        self.icons = {}

        root.title("CAP USB/IP")
        root.geometry("515x365")
        root.minsize(440, 300)
        self.style = ttk.Style(root)
        style=self.style
        try: style.theme_use("clam")
        except tk.TclError: pass
        family = "Microsoft YaHei UI" if sys.platform == "win32" else "PingFang SC" if sys.platform == "darwin" else None
        default_font = tkfont.nametofont("TkDefaultFont")
        if family:
            default_font.configure(family=family, size=10)
        else:
            default_font.configure(size=10)
        heading_font = default_font.copy()
        heading_font.configure(size=12, weight="bold")
        small_font = default_font.copy()
        small_font.configure(size=9)
        self.default_font,self.heading_font,self.small_font=default_font,heading_font,small_font
        self._fonts = [heading_font, small_font]
        self._configure_styles()
        self._create_icons()

        if sys.platform=="win32":
            try: root.iconbitmap(default=str(ASSETS/"cap-usbip.ico"))
            except tk.TclError: pass
        header = ttk.Frame(root, padding=(12, 9, 12, 4))
        header.pack(fill="x")
        self.logo_label=ttk.Label(header,image=self.logo_image)
        self.logo_label.pack(side="left",padx=(0,7))
        title_block = ttk.Frame(header)
        title_block.pack(side="left", expand=True, fill="x")
        ttk.Label(title_block, text="USB 设备管理", style="Title.TLabel").pack(anchor="w")
        ttk.Label(title_block, text="本机："+("DEMO-PC · 演示" if demo else socket.gethostname()),
                  style="Small.TLabel").pack(anchor="w", pady=(1,0))
        self.import_button=ttk.Button(header, text="导入授权", image=self.icons["import"], compound="left",
                                      command=self.add_server)
        self.import_button.pack(side="right")
        self.refresh_button = ttk.Button(header, text="刷新", image=self.icons["refresh"], compound="left",
                                         command=lambda:self.refresh(manual=True))
        self.refresh_button.pack(side="right", padx=(0,5))

        self.sync_status = tk.StringVar(value="等待连接")
        ttk.Label(root, textvariable=self.sync_status, style="Small.TLabel", padding=(12,2,12,4)).pack(fill="x")
        table = ttk.Frame(root, padding=(10,0,10,0))
        self.tree = ttk.Treeview(table, columns=("status",), selectmode="browse", height=6)
        self.tree.heading("#0", text="服务器 / USB 设备", anchor="w")
        self.tree.heading("status", text="占用状态", anchor="w")
        self.tree.column("#0", width=247, minwidth=158)
        self.tree.column("status", width=218, minwidth=150)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll=ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        scroll.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=scroll.set)
        for role in ("available","self","other","warning","pending","muted"):
            self.tree.tag_configure(role, foreground=self.palette[role])
        self.tree.tag_configure("server", foreground=self.palette["text"], font=default_font)
        self.tree.bind("<<TreeviewSelect>>", lambda _e:self.update_buttons())
        self.tree.bind("<Double-1>", self.double_click)
        self.tree.bind("<Return>", self.double_click)
        self.tree.bind("<Button-3>", self.context_menu)
        self.tree.bind("<Button-2>", self.context_menu)
        root.bind("<F5>", lambda _e:self.refresh(manual=True))
        self.status = tk.StringVar(value="选择一个设备，双击可用设备即可连接。")
        self.feedback = ttk.Label(root, textvariable=self.status, style="Feedback.TLabel",
                                  padding=(12,5,12,3), wraplength=465)
        root.bind("<Configure>", self._resize_feedback, add="+")
        actions = ttk.Frame(root, padding=(10,3,10,9))
        actions.pack(side="bottom",fill="x")
        self.attach_button=ttk.Button(actions,text="连接",image=self.icons["attach"],compound="left",
                                      style="Primary.TButton",command=self.attach)
        self.attach_button.pack(side="left")
        self.detach_button=ttk.Button(actions,text="断开",image=self.icons["detach"],compound="left",
                                      command=self.detach)
        self.detach_button.pack(side="left",padx=5)
        self.release_button=ttk.Button(actions,text="释放占用…",image=self.icons["release"],compound="left",
                                       style="Danger.TButton",command=self.release)
        self.release_button.pack(side="right")
        self.appearance_button=ttk.Menubutton(actions,text="外观",image=self.icons["appearance"],compound="left")
        self.appearance_button.pack(side="right",padx=(0,4))
        self.appearance_menu=tk.Menu(self.appearance_button,tearoff=False)
        self.theme_var=tk.StringVar(value=self.theme_name)
        for name,label in THEME_NAMES.items():
            self.appearance_menu.add_radiobutton(label=label,variable=self.theme_var,value=name,
                                                command=lambda n=name:self.set_theme(n))
        self.appearance_button.configure(menu=self.appearance_menu)
        self.feedback.pack(side="bottom",fill="x")
        table.pack(fill="both",expand=True)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.load_profiles()
        self.update_buttons()
        self.refresh()
        root.after(100, self.poll_events)
        root.after(4000, self.periodic)
        if sys.platform=="win32" and (not demo or tray_demo):
            self.tray=WinTray(ASSETS/"cap-usbip.ico",self.tray_events)
            if not self.tray.start():
                self.note("系统托盘暂不可用，关闭窗口时将保留任务栏与状态小窗。")
        if preview_overlay:
            root.after(350,self.show_overlay)

    def _configure_styles(self):
        p=self.palette
        style=self.style
        default_font,heading_font,small_font=self.default_font,self.heading_font,self.small_font
        self.root.configure(background=p["bg"])
        style.configure("TFrame", background=p["bg"])
        style.configure("TLabel", background=p["bg"], foreground=p["text"])
        style.configure("Title.TLabel", font=heading_font)
        style.configure("Small.TLabel", font=small_font, foreground=p["muted"])
        style.configure("Feedback.TLabel", font=small_font, foreground=p["text"])
        style.configure("Error.TLabel", font=small_font, foreground=p["danger"])
        style.configure("TButton", font=default_font, padding=(9, 5),
                        foreground=p["text"], background=p["surface"],
                        bordercolor=p["line"], lightcolor=p["line"], darkcolor=p["line"])
        style.map("TButton", background=[("disabled", p["disabled_bg"]), ("pressed", p["pressed"]),
                                         ("active", p["hover"])],
                             foreground=[("disabled", p["disabled_fg"])])
        style.configure("Primary.TButton", background=p["primary"], foreground=p["on_primary"],
                        bordercolor=p["primary"], lightcolor=p["primary"], darkcolor=p["primary"])
        style.map("Primary.TButton", background=[("disabled", p["disabled_bg"]), ("pressed", p["primary_hover"]),
                                                  ("active", p["primary_hover"])],
                                      foreground=[("disabled", p["disabled_fg"]), ("!disabled", p["on_primary"])])
        style.configure("Danger.TButton", foreground=p["danger"])
        style.map("Danger.TButton", foreground=[("disabled", p["disabled_fg"]), ("!disabled", p["danger"])])
        style.configure("Treeview", background=p["surface"], fieldbackground=p["surface"],
                        foreground=p["text"], bordercolor=p["line"], font=default_font,
                        rowheight=max(24, default_font.metrics("linespace")+9))
        style.configure("Treeview.Heading", background=p["heading"], foreground=p["text"],
                        font=default_font, relief="flat", padding=(7, 4))
        style.map("Treeview", background=[("selected", p["selection"])],
                               foreground=[("selected", p["selected_text"])])

        style.configure("TMenubutton",font=default_font,padding=(6,5),background=p["surface"],
                        foreground=p["text"],bordercolor=p["line"],lightcolor=p["line"],darkcolor=p["line"])
        style.map("TMenubutton",background=[("active",p["hover"])])

    def _create_icons(self):
        scaling=float(self.root.tk.call("tk","scaling"))/1.33
        size=32 if scaling>=1.85 else 24 if scaling>=1.35 else 16
        logo_size=48 if scaling>=1.6 else 32
        try: self.logo_image=self.tk.PhotoImage(file=str(ASSETS/f"cap-logo-{logo_size}.png"))
        except self.tk.TclError: self.logo_image=self.tk.PhotoImage(width=24,height=24)
        icons={}
        for name in ("import","refresh","attach","detach","release","appearance","pin"):
            try:
                icons[name]=self.tk.PhotoImage(file=str(ASSETS/f"{self.theme_name}-{name}-{size}.png"))
            except self.tk.TclError:
                img=self.tk.PhotoImage(width=12,height=12)
                color="#FFFFFF" if name=="attach" else self.palette["danger"] if name=="release" else self.palette["muted"]
                for y,row in enumerate(_ICON.get(name,_ICON["refresh"])):
                    for x,b in enumerate(row):
                        if b=="#": img.put(color,to=(x,y,x+1,y+1))
                icons[name]=img
        self.icons=icons

    def set_theme(self,name):
        if name not in THEMES or name==self.theme_name: return
        self.theme_name=name;self.palette=THEMES[name]
        self.theme_var.set(name)
        self._configure_styles();self._create_icons()
        self.logo_label.configure(image=self.logo_image)
        for button,key in ((self.import_button,"import"),(self.refresh_button,"refresh"),(self.attach_button,"attach"),
                           (self.detach_button,"detach"),(self.release_button,"release"),(self.appearance_button,"appearance")):
            button.configure(image=self.icons[key])
        for role in ("available","self","other","warning","pending","muted"):
            self.tree.tag_configure(role,foreground=self.palette[role])
        self.tree.tag_configure("server",foreground=self.palette["text"])
        if self.overlay is not None and self.overlay.winfo_exists():
            visible=self.overlay.state()!="withdrawn"
            self.overlay.destroy();self.overlay=None
            if visible: self.show_overlay()
        if not self.demo:
            path=self.profiles_dir.parent/"ui-settings.json"
            try:
                path.parent.mkdir(parents=True,exist_ok=True)
                tmp=path.with_suffix(".tmp")
                tmp.write_text(json.dumps({"theme":name},ensure_ascii=False),encoding="utf-8")
                tmp.replace(path)
            except OSError: pass
        self.note("已切换外观："+THEME_NAMES[name])

    def _resize_feedback(self,event):
        if event.widget is self.root:
            self.feedback.configure(wraplength=max(300,event.width-24))

    def note(self,text,error=False):
        self.status.set(str(text)[:200])
        self.feedback.configure(style="Error.TLabel" if error else "Feedback.TLabel")

    def submit(self, coro, success, done=None):
        future=asyncio.run_coroutine_threadsafe(coro,self.loop)
        self.pending+=1
        future.add_done_callback(lambda f:self.events.put((f,success,done)))

    def poll_events(self):
        while not self.tray_events.empty():
            action=self.tray_events.get_nowait()
            if action=="open": self.restore()
            elif action=="toggle": self.toggle_overlay()
            elif action=="exit": self.exit_app()
        while not self.events.empty():
            future,success,done=self.events.get_nowait()
            self.pending-=1
            try: success(future.result())
            except Exception as e: self.note(str(e) or type(e).__name__,error=True)
            finally:
                if done: done()
        self.update_tray_status()
        self.root.after(100,self.poll_events)

    def load_profiles(self):
        if self.demo:
            self.tree.insert("","end",iid="demo",text="NAS（演示）",open=True,values=("已连接",),tags=("server",))
            return
        if not self.profiles_dir.is_dir(): return
        for p in sorted(self.profiles_dir.iterdir()):
            if not p.is_dir(): continue
            try: profile=ClientProfile.load(p)
            except (OSError,ValueError,ClientError): continue
            key=str(p.resolve())
            if key not in self.profiles:
                self.profiles[key]=profile
                self.tree.insert("","end",iid=key,open=True,
                                 text=f"{p.name}  ({profile.server_host})",values=("等待连接",),tags=("server",))

    def add_server(self):
        if self.demo: return
        item=self.filedialog.askopenfilename(title="导入服务器授权文件",filetypes=[("授权 JSON","*.json")],parent=self.root)
        if not item: return
        name=self.simpledialog.askstring("服务器备注名称","仅为备注（例如 公司NAS），地址和端口由授权文件读取",parent=self.root)
        if name is None:return
        if not re.fullmatch(r"[\w\- ]{1,40}",name):
            self.messagebox.showwarning("名称不合规","请填写1至40个字母、数字、汉字、空格或连字符。",parent=self.root);return
        folder=self.profiles_dir/name
        if folder.exists():
            self.messagebox.showwarning("名称已存在","请使用其他名称，不覆盖原有凭证。",parent=self.root)
            return
        try:
            enroll_bundle(Path(item),folder)
            self.load_profiles()
            self.note("授权已导入，正在连接服务器…")
            self.refresh()
        except (ClientError,ValueError,OSError) as e: self.note(str(e),error=True)

    def update_summary(self):
        total=len(self.server_health)
        connected=sum(1 for ok in self.server_health.values() if ok)
        available=sum(d.get("status")=="available" for _,d in self.rows.values())
        mine=sum(d.get("status")=="busy" and d.get("ownership")=="self" for _,d in self.rows.values())
        others=sum(d.get("status")=="busy" and d.get("ownership")=="other" for _,d in self.rows.values())
        blocked=sum(d.get("status") in {"busy_unknown","stale","offline","not_listed","upstream_unreachable",
                                       "identity_mismatch","vid_pid_mismatch"} for _,d in self.rows.values())
        when=" · "+self.last_refresh if self.last_refresh else ""
        extra=f" · 异常/旧占用 {blocked}" if blocked else ""
        if not total: self.sync_status.set("未导入服务器授权")
        else: self.sync_status.set(f"在线 {connected}/{total}  ·  可用 {available}  ·  本机 {mine}  ·  他人 {others}{extra}{when}")
        self.update_tray_status()

    def update_rows(self,key,response):
        ok=bool(response.get("ok"))
        self.server_health[key]=ok
        if not ok:
            self.note("连接异常："+str(response.get("error","刷新失败")),error=True)
            self.tree.set(key,"status","连接异常")
            self.tree.item(key,tags=("warning",))
            for iid in self.tree.get_children(key):
                self.tree.set(iid,"status","状态待确认")
                self.tree.item(iid,tags=("muted",))
                if iid in self.rows:
                    _,d=self.rows[iid]
                    self.rows[iid]=(key,dict(d,status="stale",can_release=False))
            self.update_summary(); self.update_buttons()
            return
        self.last_refresh=time.strftime("%H:%M:%S")
        self.tree.set(key,"status","已连接")
        self.tree.item(key,tags=("server",))
        items={key+"::"+d["device_id"]:d for d in response.get("devices",[])}
        for iid,d in items.items():
            label=device_text(d)
            if not self.demo and d.get("status")=="available" and (self.controller.profile_key(self.profiles[key]),d["device_id"]) in self.controller.sessions:
                label="远程已释放 · 请断开"
            if iid in self.operations: label="正在处理…"
            role="pending" if iid in self.operations else status_role(d)
            val=("● "+label,)
            if self.tree.exists(iid):
                self.tree.item(iid,text=d["label"],values=val,tags=(role,))
            else:
                self.tree.insert(key,"end",iid=iid,text=d["label"],values=val,tags=(role,))
            self.rows[iid]=(key,d)
        for iid in list(self.tree.get_children(key)):
            if iid not in items:
                self.tree.delete(iid); self.rows.pop(iid,None)
        if all(self.server_health.values()) and self.feedback.cget("style")=="Error.TLabel" and self.status.get().startswith("连接异常："):
            self.note("连接已恢复，可选择设备。")
        self.update_summary(); self.update_buttons()

    def refresh(self,manual=False):
        if self.demo:
            self.update_rows("demo",{"ok":True,"devices":[
                {"device_id":"z","label":"License Key A","status":"available"},
                {"device_id":"s","label":"License Key B","status":"busy","ownership":"self"},
                {"device_id":"a","label":"Security Token A","status":"busy","ownership":"other","occupied_by_computer":"DEMO-PC","can_release":True},
                {"device_id":"b","label":"Security Token B","status":"available"},
                {"device_id":"c","label":"USB Serial Adapter","status":"busy_unknown"}]})
            return
        if manual:
            self.note("正在刷新服务器状态…" if self.profiles else "请先导入授权文件。")
        async def query_or_error(p):
            try: return await self.controller.query(p)
            except Exception as exc:
                log=Path.home()/".cap-usbip"/"refresh-diagnostic.log"
                try: log.write_text(f"{type(exc).__name__}: {exc}\n",encoding="utf-8")
                except OSError: pass
                return {"ok":False,"error":f"{type(exc).__name__}: {exc}"}
        for key,p in self.profiles.items():
            if key in self.refreshing: continue
            self.refreshing.add(key)
            def completed(r,k=key):
                self.update_rows(k,r)
                if manual and r.get("ok") and all(self.server_health.values()):
                    self.note("刷新完成，设备状态已更新。")
            self.submit(query_or_error(p),completed,lambda k=key:self.refreshing.discard(k))

    def periodic(self):
        self.refresh()
        self.root.after(4000,self.periodic)

    def selected_row(self):
        ids=self.tree.selection()
        if not ids or ids[0] not in self.rows: return None
        key,d=self.rows[ids[0]]
        return ids[0],key,d

    def selected(self):
        row=self.selected_row()
        if not row or self.demo: return None
        iid,key,d=row
        return self.profiles[key],d

    def selected_actions(self):
        row=self.selected_row()
        if not row: return action_state(None)
        iid,key,d=row
        local=d.get("ownership")=="self" if self.demo else (self.controller.profile_key(self.profiles[key]),d["device_id"]) in self.controller.sessions
        return action_state(d,local,iid in self.operations)

    def update_buttons(self):
        flags=self.selected_actions()
        for name,button in (("attach",self.attach_button),("detach",self.detach_button),("release",self.release_button)):
            button.state(["!disabled"] if flags[name] else ["disabled"])

    def run_action(self,coro,iid,message,success):
        self.operations.add(iid)
        self.note(message)
        self.tree.set(iid,"status","● 正在处理…")
        self.tree.item(iid,tags=("pending",))
        self.update_buttons()
        def done():
            self.operations.discard(iid)
            self.update_buttons()
            self.refresh()
        self.submit(coro,success,done)

    def attach(self):
        sel=self.selected()
        row=self.selected_row()
        if sel and row and self.selected_actions()["attach"]:
            p,d=sel; iid=row[0]
            self.run_action(self.controller.attach(p,d["device_id"]),iid,"正在连接 "+d["label"]+"…",
                            lambda _:self.note(d["label"]+" 已连接到本机。"))

    def detach(self):
        sel=self.selected()
        row=self.selected_row()
        if sel and row and self.selected_actions()["detach"]:
            p,d=sel; iid=row[0]
            self.run_action(self.controller.detach(p,d["device_id"]),iid,"正在断开 "+d["label"]+"…",
                            lambda _:self.note(d["label"]+" 已断开。"))

    def release(self):
        sel=self.selected(); row=self.selected_row()
        if not sel or not row or not self.selected_actions()["release"]: return
        p,d=sel; iid=row[0]
        self.operations.add(iid); self.update_buttons()
        confirming=[False]
        def prepared(r):
            if not r.get("ok"):
                self.note(r.get("error","不可释放"),error=True); return
            owner=d.get("occupied_by_computer") or r.get("occupied_by_name") or "其他使用者"
            if self.messagebox.askyesno("确认释放设备",
                f"设备：{r['label']}\n当前使用者：{owner}\n\n"
                "释放会中断当前连接正在运行的软件。确定只释放这一个设备？",
                default="no",parent=self.root):
                confirming[0]=True
                def confirmed(result):
                    if result.get("ok"): self.note(d["label"]+" 已请求释放，正在核对状态。")
                    else: self.note(result.get("error","释放失败"),error=True)
                self.run_action(self.controller.confirm_release(p,d["device_id"],r["token"]),iid,
                                "正在释放 "+d["label"]+"…",confirmed)
        def finish_prepare():
            if not confirming[0]:
                self.operations.discard(iid)
                self.update_buttons()
        self.submit(self.controller.prepare_release(p,d["device_id"]),prepared,finish_prepare)

    def double_click(self,_):
        self.attach()

    def context_menu(self,e):
        iid=self.tree.identify_row(e.y)
        if iid: self.tree.selection_set(iid)
        else:
            for selected in self.tree.selection(): self.tree.selection_remove(selected)
        self.update_buttons()
        menu=self.tk.Menu(self.root,tearoff=False); flags=self.selected_actions()
        for label,name,command in (("连接","attach",self.attach),("断开","detach",self.detach),("释放占用…","release",self.release)):
            menu.add_command(label=label,command=command,state="normal" if flags[name] else "disabled")
        menu.add_separator(); menu.add_command(label="刷新（F5）",command=lambda:self.refresh(manual=True))
        menu.add_command(label="显示 / 隐藏状态小窗",command=self.toggle_overlay)
        menu.add_command(label="退出程序（先断开设备）",command=self.exit_app)
        menu.tk_popup(e.x_root,e.y_root)

    def _summary(self):
        return connection_summary(self.rows.values(),self.server_health,self.controller.sessions.keys(),self.demo)

    def update_tray_status(self):
        title,detail,role=self._summary()
        if self.tray: self.tray.update("CAP USB/IP · "+title+" · "+detail)
        if self.overlay is not None and self.overlay.winfo_exists():
            self.mini_title.configure(text=title,fg=self.palette[role])
            self.mini_detail.configure(text=detail)
            self.mini_meta.configure(text="状态已更新 "+(self.last_refresh or "—"))

    def show_overlay(self):
        if self.overlay is None or not self.overlay.winfo_exists():
            tk=self.tk; p=self.palette
            w=tk.Toplevel(self.root)
            self.overlay=w
            w.withdraw()
            w.title("CAP USB/IP 连接状态")
            w.overrideredirect(True)
            w.attributes("-topmost",True)
            try:
                if sys.platform=="win32": w.attributes("-toolwindow",True)
            except tk.TclError: pass
            w.configure(bg=p["line"])
            card=tk.Frame(w,bg=p["surface"],padx=9,pady=8)
            card.pack(fill="both",expand=True,padx=1,pady=1)
            head=tk.Frame(card,bg=p["surface"]); head.pack(fill="x")
            tk.Label(head,text="CAP USB/IP",font=self.default_font,fg=p["muted"],bg=p["surface"]).pack(side="left")
            button_opts={"background":p["surface"],"foreground":p["muted"],"activebackground":p["hover"],
                         "activeforeground":p["text"],"bd":0,"padx":4,"pady":1,"cursor":"hand2"}
            tk.Button(head,text="收起",command=self.hide_overlay,**button_opts).pack(side="right")
            tk.Button(head,text="打开",command=self.restore,**button_opts).pack(side="right")
            self.mini_title=tk.Label(card,text="",font=self.heading_font,bg=p["surface"],anchor="w")
            self.mini_title.pack(fill="x",pady=(5,1))
            self.mini_detail=tk.Label(card,text="",font=self.default_font,fg=p["text"],bg=p["surface"],
                                      justify="left",wraplength=238,anchor="w")
            self.mini_detail.pack(fill="x")
            self.mini_meta=tk.Label(card,text="",font=self.small_font,fg=p["muted"],bg=p["surface"],anchor="w")
            self.mini_meta.pack(fill="x",pady=(5,0))
            def start_drag(e): self._mini_drag=(e.x_root-w.winfo_x(),e.y_root-w.winfo_y())
            def move(e):
                x,y=self._mini_drag
                w.geometry(f"+{e.x_root-x}+{e.y_root-y}")
            head.bind("<ButtonPress-1>",start_drag);head.bind("<B1-Motion>",move)
            w.protocol("WM_DELETE_WINDOW",self.hide_overlay)
        self.update_tray_status()
        self.overlay.update_idletasks()
        x0,y0,x1,y1=work_area(self.root)
        width=max(265,self.overlay.winfo_reqwidth())
        height=self.overlay.winfo_reqheight()
        self.overlay.geometry(f"{width}x{height}+{max(x0,x1-width-14)}+{max(y0,y1-height-14)}")
        self.overlay.deiconify()
        self.overlay_requested=True

    def hide_overlay(self):
        if self.overlay is not None and self.overlay.winfo_exists(): self.overlay.withdraw()
        self.overlay_requested=False

    def toggle_overlay(self):
        if self.overlay_requested: self.hide_overlay()
        else: self.show_overlay()

    def restore(self):
        self.hidden=False
        self.hide_overlay()
        self.root.deiconify()
        self.root.lift()

    def close(self):
        # X hides the UI only. Explicit tray exit is separate and cannot stop
        # the bridge while a local USB connection or an operation is live.
        if self.demo and not self.tray_demo:
            self.exit_app()
            return
        self.hidden=True
        if self.tray and self.tray._hwnd:
            self.root.withdraw()
        else:
            self.root.iconify()
        self.show_overlay()

    def exit_app(self):
        if self.pending or self.controller.sessions:
            self.restore()
            self.note("仍有设备在使用或正在处理，请先明确断开设备，再退出程序。",error=True)
            return
        self.hide_overlay()
        if self.overlay is not None and self.overlay.winfo_exists(): self.overlay.destroy()
        if self.tray: self.tray.stop()
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.root.destroy()

def main():
    import tkinter as tk
    p=argparse.ArgumentParser()
    p.add_argument("--profiles",type=Path,default=Path.home()/".cap-usbip"/"servers")
    p.add_argument("--usbip",default="usbip.exe")
    p.add_argument("--demo",action="store_true",help="No network or USB operations")
    p.add_argument("--theme",choices=list(THEMES),help="Interface preview or starting theme")
    p.add_argument("--preview-overlay",action="store_true",help="Display compact connection status preview")
    p.add_argument("--tray-demo",action="store_true",help="Exercise Windows tray in isolated demo")
    p.add_argument("--computer-name",action="store_true",help="Print local host name for server enrollment; do not open a connection")
    args=p.parse_args()
    if args.computer_name:
        print(socket.gethostname())
        return
    root=tk.Tk()
    App(root,args.profiles,args.usbip,args.demo,args.theme,args.tray_demo,args.preview_overlay)
    root.mainloop()

if __name__ == "__main__":
    main()
