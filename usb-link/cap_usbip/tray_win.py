"""Native Windows system-tray icon with a private message-loop thread.

The tray only emits GUI intents. It never calls USB/IP, does not obtain credentials,
and cannot detach a device. All user actions stay in the original Tk GUI thread.
"""
from __future__ import annotations
import sys
import threading
from pathlib import Path
import queue


def work_area(root):
    """Return usable work area in Tk-compatible pixels; no system settings changed."""
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes
            rect=wintypes.RECT()
            if ctypes.windll.user32.SystemParametersInfoW(0x0030,0,ctypes.byref(rect),0):
                return rect.left,rect.top,rect.right,rect.bottom
        except Exception:
            pass
    return 0,0,root.winfo_screenwidth(),root.winfo_screenheight()-48


class WinTray:
    def __init__(self, icon:Path, events:queue.Queue):
        self.icon=Path(icon)
        self.events=events
        self._ready=threading.Event()
        self._hwnd=None
        self._tooltip="CAP USB/IP"
        self._thread=None
        self._error=None
        self._post=None

    def start(self):
        if sys.platform!="win32": return False
        if self._thread is not None: return bool(self._hwnd)
        self._thread=threading.Thread(target=self._run,name="cap-usbip-tray",daemon=True)
        self._thread.start()
        self._ready.wait(2.5)
        return bool(self._hwnd)

    def update(self,tooltip):
        text=str(tooltip)[:120]
        if text==self._tooltip: return
        self._tooltip=text
        if self._hwnd and self._post:
            self._post(self._hwnd,0x8000+2,0,0)

    def stop(self):
        hwnd=self._hwnd
        if hwnd and self._post:
            self._post(hwnd,0x0010,0,0)
        if self._thread:
            self._thread.join(timeout=1.0)

    def _run(self):
        import ctypes
        from ctypes import wintypes as w
        u=ctypes.WinDLL("user32",use_last_error=True)
        sh=ctypes.WinDLL("shell32",use_last_error=True)
        k=ctypes.WinDLL("kernel32",use_last_error=True)
        H=ctypes.c_void_p
        L=ctypes.c_ssize_t
        WP=ctypes.c_size_t
        WndProc=ctypes.WINFUNCTYPE(L,H,w.UINT,WP,L)

        class GUID(ctypes.Structure):
            _fields_=[("Data1",w.DWORD),("Data2",w.WORD),("Data3",w.WORD),("Data4",ctypes.c_ubyte*8)]
        class WNDCLASS(ctypes.Structure):
            _fields_=[("style",w.UINT),("lpfnWndProc",WndProc),("cbClsExtra",ctypes.c_int),
                      ("cbWndExtra",ctypes.c_int),("hInstance",H),("hIcon",H),("hCursor",H),
                      ("hbrBackground",H),("lpszMenuName",w.LPCWSTR),("lpszClassName",w.LPCWSTR)]
        class NID(ctypes.Structure):
            _fields_=[("cbSize",w.DWORD),("hWnd",H),("uID",w.UINT),("uFlags",w.UINT),
                      ("uCallbackMessage",w.UINT),("hIcon",H),("szTip",w.WCHAR*128),
                      ("dwState",w.DWORD),("dwStateMask",w.DWORD),("szInfo",w.WCHAR*256),
                      ("uVersion",w.UINT),("szInfoTitle",w.WCHAR*64),("dwInfoFlags",w.DWORD),
                      ("guidItem",GUID),("hBalloonIcon",H)]
        class MSG(ctypes.Structure):
            _fields_=[("hwnd",H),("message",w.UINT),("wParam",WP),("lParam",L),("time",w.DWORD),
                      ("pt",w.POINT),("lPrivate",w.DWORD)]
        def sig(fn,rest,args): fn.restype=rest; fn.argtypes=args
        sig(k.GetModuleHandleW,H,[w.LPCWSTR])
        sig(u.DefWindowProcW,L,[H,w.UINT,WP,L])
        sig(u.RegisterClassW,w.ATOM,[ctypes.POINTER(WNDCLASS)])
        sig(u.UnregisterClassW,w.BOOL,[w.LPCWSTR,H])
        sig(u.CreateWindowExW,H,[w.DWORD,w.LPCWSTR,w.LPCWSTR,w.DWORD,ctypes.c_int,ctypes.c_int,
              ctypes.c_int,ctypes.c_int,H,H,H,H])
        sig(u.RegisterWindowMessageW,w.UINT,[w.LPCWSTR])
        sig(u.LoadImageW,H,[H,w.LPCWSTR,w.UINT,ctypes.c_int,ctypes.c_int,w.UINT])
        sig(u.LoadIconW,H,[H,ctypes.c_void_p])
        sig(u.DestroyIcon,w.BOOL,[H])
        sig(u.DestroyWindow,w.BOOL,[H])
        sig(u.GetMessageW,w.BOOL,[ctypes.POINTER(MSG),H,w.UINT,w.UINT])
        sig(u.TranslateMessage,w.BOOL,[ctypes.POINTER(MSG)])
        sig(u.DispatchMessageW,L,[ctypes.POINTER(MSG)])
        sig(u.PostMessageW,w.BOOL,[H,w.UINT,WP,L])
        self._post=u.PostMessageW
        sig(u.PostQuitMessage,None,[ctypes.c_int])
        sig(u.CreatePopupMenu,H,[])
        sig(u.AppendMenuW,w.BOOL,[H,w.UINT,WP,w.LPCWSTR])
        sig(u.DestroyMenu,w.BOOL,[H])
        sig(u.GetCursorPos,w.BOOL,[ctypes.POINTER(w.POINT)])
        sig(u.SetForegroundWindow,w.BOOL,[H])
        sig(u.TrackPopupMenu,w.UINT,[H,w.UINT,ctypes.c_int,ctypes.c_int,ctypes.c_int,H,H])
        sig(sh.Shell_NotifyIconW,w.BOOL,[w.DWORD,ctypes.POINTER(NID)])
        callback=0x8000+1
        notify_update=0x8000+2
        taskbar_created=u.RegisterWindowMessageW("TaskbarCreated")
        icon=u.LoadImageW(None,str(self.icon),1,0,0,0x0010|0x0040) if self.icon.is_file() else None
        own_icon=bool(icon)
        if not icon: icon=u.LoadIconW(None,ctypes.c_void_p(32512))
        instance=k.GetModuleHandleW(None)
        name="CAPSecureUSBIPTray"+str(k.GetCurrentProcessId())
        registered=False
        def nid(hwnd,flags=0x07):
            d=NID()
            d.cbSize=ctypes.sizeof(NID); d.hWnd=hwnd; d.uID=1; d.uFlags=flags
            d.uCallbackMessage=callback; d.hIcon=icon; d.szTip=self._tooltip
            return d
        def tray_menu(hwnd):
            menu=u.CreatePopupMenu()
            if not menu: return
            try:
                u.AppendMenuW(menu,0,1,"打开 CAP USB/IP")
                u.AppendMenuW(menu,0,2,"显示 / 隐藏连接状态")
                u.AppendMenuW(menu,0x800,0,None)
                u.AppendMenuW(menu,0,3,"退出程序（需先断开设备）")
                pt=w.POINT();u.GetCursorPos(ctypes.byref(pt))
                u.SetForegroundWindow(hwnd)
                command=u.TrackPopupMenu(menu,0x0100|0x0002,pt.x,pt.y,0,hwnd,None)
                actions={1:"open",2:"toggle",3:"exit"}
                if command in actions: self.events.put(actions[command])
                u.PostMessageW(hwnd,0,0,0)
            finally:
                u.DestroyMenu(menu)

        @WndProc
        def wndproc(hwnd,msg,wp,lp):
            try:
                if msg==callback:
                    event=int(lp)&0xffff
                    if event==0x0202 or event==0x0203:
                        self.events.put("open")
                    elif event==0x0205 or event==0x007B:
                        tray_menu(hwnd)
                    return 0
                if msg==notify_update:
                    d=nid(hwnd);sh.Shell_NotifyIconW(1,ctypes.byref(d));return 0
                if taskbar_created and msg==taskbar_created:
                    d=nid(hwnd);sh.Shell_NotifyIconW(0,ctypes.byref(d));return 0
                if msg==0x0010:
                    u.DestroyWindow(hwnd);return 0
                if msg==0x0002:
                    d=nid(hwnd);sh.Shell_NotifyIconW(2,ctypes.byref(d))
                    self._hwnd=None;u.PostQuitMessage(0);return 0
            except Exception as exc:
                self._error=str(exc)
            return u.DefWindowProcW(hwnd,msg,wp,lp)

        try:
            wc=WNDCLASS();wc.lpfnWndProc=wndproc;wc.hInstance=instance;wc.lpszClassName=name
            if not u.RegisterClassW(ctypes.byref(wc)):
                raise OSError(ctypes.get_last_error(),"RegisterClassW")
            registered=True
            hwnd=u.CreateWindowExW(0,name,"CAP USB/IP tray",0,0,0,0,0,None,None,instance,None)
            if not hwnd: raise OSError(ctypes.get_last_error(),"CreateWindowExW")
            d=nid(hwnd)
            if not sh.Shell_NotifyIconW(0,ctypes.byref(d)):
                u.DestroyWindow(hwnd)
                raise OSError(ctypes.get_last_error(),"Shell_NotifyIconW")
            self._hwnd=hwnd
            self._ready.set()
            msg=MSG()
            while u.GetMessageW(ctypes.byref(msg),None,0,0)>0:
                u.TranslateMessage(ctypes.byref(msg));u.DispatchMessageW(ctypes.byref(msg))
        except Exception as exc:
            self._error=str(exc)
        finally:
            self._ready.set()
            self._hwnd=None
            if registered: u.UnregisterClassW(name,instance)
            if own_icon: u.DestroyIcon(icon)
