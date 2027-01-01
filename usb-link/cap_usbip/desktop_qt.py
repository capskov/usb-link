"""Navy native desktop frontend; existing authenticated controller is unchanged."""
from __future__ import annotations
import argparse, asyncio, os, queue, re, socket, sys, threading, time
from pathlib import Path
from PySide6.QtCore import Qt, QTimer, QSize, QPoint, QEvent
from PySide6.QtGui import QColor, QFont, QFontDatabase, QFontMetrics, QIcon, QPainter, QPen, QPixmap, QKeySequence, QShortcut
from PySide6.QtWidgets import (QApplication,QWidget,QVBoxLayout,QHBoxLayout,QLabel,QPushButton,QTableWidget,
 QTableWidgetItem,QHeaderView,QAbstractItemView,QComboBox,QFileDialog,QInputDialog,QMessageBox,QMenu,
 QSystemTrayIcon,QDialog,QListWidget,QListWidgetItem,QStyledItemDelegate,QStyle,QStyleOptionViewItem)
from cap_usbip.desktop import (Controller, action_state, status_role, device_text, connection_summary, ASSETS,
                               remove_local_profile, profile_remove_blocked)
from cap_usbip.client import ClientProfile, ClientError, enroll_bundle
from cap_usbip.native_caption import apply_native_caption
from cap_usbip.driver_setup import resolve_driver, bundled_installer, install_windows_driver

P=dict(bg="#1e293b",bar="#111b2b",surface="#1b2336",border="#475569",rule="#35445c",
       fg="#f8fafc",dim="#c3cfde",muted="#a5b6cc",sel="#93c5fd",green="#86efac",amber="#fbd389",
       danger="#ffa09a",button="#245b98",hover="#334155")
ROLES=dict(available=P["green"],self=P["sel"],other=P["amber"],warning=P["amber"],pending=P["sel"],muted=P["muted"])
DEMO=[dict(device_id="z",label="License Key A",status="available"),dict(device_id="s",label="License Key B",status="busy",ownership="self"),
 dict(device_id="c",label="USB Serial Adapter",status="available"),dict(device_id="a",label="Security Token A",status="busy",ownership="other",occupied_by_computer="DEMO-PC",can_release=True),dict(device_id="b",label="Security Token B",status="available")]

def ui_font():
    if sys.platform == 'win32':
        # Windows offscreen renderer can enumerate no fonts; load system-owned CJK/Latin faces, not bundled fonts.
        fonts=Path(os.environ.get('WINDIR', r'C:\\Windows'))/'Fonts'
        for filename in ('msyh.ttc','msyhbd.ttc','segoeui.ttf'):
            if (fonts/filename).is_file():QFontDatabase.addApplicationFont(str(fonts/filename))
        return QFont('Microsoft YaHei UI')
    return QFont('Helvetica Neue' if sys.platform=='darwin' else 'Sans Serif')

def kind(d):
    name=re.sub(r' \(port \d+\)$','',d.get("label",""))
    if d.get("device_type"):
        return str(d["device_type"])[:80]
    product = str(d.get("hardware_product") or "")
    if product:
        return product[:80]
    return {"License Key B":"USB 加密锁","License Key A":"USB 加密锁","USB Serial Adapter":"串口设备","Security Token A":"USB 加密锁","Security Token B":"USB 加密锁"}.get(name,"USB 设备")

def icon(name, color=P["dim"]):
    pix=QPixmap(64,64);pix.setDevicePixelRatio(4);pix.fill(Qt.transparent)
    p=QPainter(pix);p.setRenderHint(QPainter.Antialiasing);p.setPen(QPen(QColor(color),1.35,Qt.SolidLine,Qt.RoundCap,Qt.RoundJoin))
    if name=="usb":
        p.drawRoundedRect(3,5,10,8,2,2);p.drawRect(6,1,4,4);p.drawLine(8,13,8,15)
    elif name=="refresh":
        p.drawArc(2,2,12,12,45*16,292*16);p.drawLine(14,2,14,7);p.drawLine(10,7,14,7)
    elif name=="link":
        p.drawRoundedRect(1,5,8,6,3,3);p.drawRoundedRect(7,5,8,6,3,3)
    elif name=="close":
        p.drawLine(4,4,12,12);p.drawLine(12,4,4,12)
    elif name=="plus":
        p.drawLine(3,8,13,8);p.drawLine(8,3,8,13)
    elif name=="settings":
        p.drawEllipse(3,3,10,10);p.drawEllipse(6,6,4,4);p.drawLine(8,0,8,3);p.drawLine(8,13,8,16)
    else:
        p.drawLine(8,1,1,14);p.drawLine(1,14,15,14);p.drawLine(15,14,8,1);p.drawLine(8,5,8,10);p.drawPoint(8,12)
    p.end();return QIcon(pix)

class SelectionDelegate(QStyledItemDelegate):
    """Selection is typography, never full-row background; status color remains semantic."""
    def paint(self,painter,option,index):
        selected=bool(option.state & QStyle.State_Selected)
        painter.save()
        painter.setClipRect(option.rect)
        f=QFont(option.font); f.setPixelSize(12)
        color=index.data(Qt.ForegroundRole)
        color=color.color() if color is not None else QColor(P["fg"])
        if selected and index.column()<2:
            color=QColor(P["sel"]);f.setWeight(QFont.DemiBold)
        painter.setFont(f);painter.setPen(color)
        rect=option.rect.adjusted(8,0,-5,0)
        if index.column()==0:
            x=rect.left();y=rect.top()+(rect.height()-16)//2
            icon("usb",P["sel"] if selected else P["dim"]).paint(painter,x,y,16,16)
            rect.adjust(24,0,0,0)
            if selected:
                painter.setPen(QPen(QColor(P["sel"]),2));painter.drawLine(option.rect.left()+3,option.rect.top()+6,option.rect.left()+3,option.rect.bottom()-6)
                painter.setPen(color)
        text=painter.fontMetrics().elidedText(str(index.data(Qt.DisplayRole) or ""),Qt.ElideRight,rect.width())
        painter.drawText(rect,Qt.AlignVCenter|Qt.AlignLeft,text)
        painter.restore()

STYLE=f"""
QWidget {{background:{P["bg"]};color:{P["fg"]};font-size:12px;}}
QLabel[muted="true"] {{color:{P["dim"]};}}
QLabel[role="title"] {{font-size:13px;font-weight:600;}}
QWidget#bar {{background:{P["bar"]};}}
QPushButton {{border:1px solid transparent; border-radius:3px;padding:4px 7px;background:transparent; min-height:18px;}}
QPushButton:hover {{background:{P["hover"]};border-color:{P["border"]};}}
QPushButton:focus {{border-color:{P["sel"]};}}
QPushButton:disabled {{color:{P["muted"]};}}
QPushButton[primary="true"] {{background:{P["button"]};color:#ffffff;border:1px solid {P["border"]};}}
QTableWidget {{background:{P["surface"]};border:1px solid {P["border"]};border-radius:4px;gridline-color:transparent;selection-background-color:{P["surface"]};}}
QTableWidget::item {{padding-left:5px;}}
QHeaderView::section {{background:{P["surface"]};color:{P["dim"]};border:0;border-bottom:1px solid {P["rule"]};padding:5px 6px;}}
QComboBox {{background:{P["surface"]};border:1px solid {P["border"]};padding:3px 6px;}}
QMenu {{background:{P["surface"]};border:1px solid {P["border"]};}}
QMenu::item:selected {{background:{P["hover"]};}}
QMessageBox,QDialog {{background:{P["bg"]};}}
"""

class Navy(QWidget):
    def __init__(self, profiles, executable, demo=False, start_timer=True):
        super().__init__();self.demo=demo;self.profiles_dir=Path(profiles);self.controller=Controller(executable)
        self.profiles={};self.rows={};self.health={};self.operations=set();self.refreshing=set();self.pending=0;self.last_refresh="—"
        self.installing_driver=False
        self.events=queue.Queue();self.loop=asyncio.new_event_loop();self.loopthread=threading.Thread(target=self.loop.run_forever,daemon=True);self.loopthread.start()
        self.setWindowTitle("USB Link · 设备共享管理"+(" · 离线演示" if demo else ""));self.setWindowIcon(QIcon(str(ASSETS/"cap-usbip.ico")));self.setMinimumSize(490,318);self.resize(528,344);self.setStyleSheet(STYLE);self.setFont(ui_font())
        root=QVBoxLayout(self);root.setContentsMargins(12,8,12,8);root.setSpacing(6)
        bar=QHBoxLayout();self.server=QComboBox();self.server.addItem("全部服务器",None);self.server.currentIndexChanged.connect(self.rebuild);bar.addWidget(self.server,1)
        self.refresh_btn=self.button("刷新","refresh",lambda:self.refresh(True));self.settings_btn=self.button("设置","settings",self.settings);self.import_btn=self.button("授权","plus",self.add_profile)
        for b in (self.refresh_btn,self.settings_btn,self.import_btn):bar.addWidget(b)
        root.addLayout(bar);self.summary=QLabel("等待服务器状态");self.summary.setProperty("muted",True);root.addWidget(self.summary)
        self.table=QTableWidget(0,3);self.table.setHorizontalHeaderLabels(["设备","类型","连接状态"]);self.table.verticalHeader().hide();self.table.setShowGrid(False);self.table.setAlternatingRowColors(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows);self.table.setSelectionMode(QAbstractItemView.SingleSelection);self.table.setMouseTracking(True);self.table.setEditTriggers(QAbstractItemView.NoEditTriggers);self.table.setItemDelegate(SelectionDelegate(self.table))
        h=self.table.horizontalHeader();h.setDefaultAlignment(Qt.AlignVCenter|Qt.AlignLeft);h.setSectionResizeMode(0,QHeaderView.Stretch);h.setSectionResizeMode(1,QHeaderView.Fixed);h.resizeSection(1,110);h.setSectionResizeMode(2,QHeaderView.Fixed);h.resizeSection(2,155)
        self.table.verticalHeader().setDefaultSectionSize(29);self.table.itemSelectionChanged.connect(self.update_buttons);self.table.itemDoubleClicked.connect(lambda _:self.attach());self.table.setContextMenuPolicy(Qt.CustomContextMenu);self.table.customContextMenuRequested.connect(self.context)
        root.addWidget(self.table,1)
        act=QHBoxLayout();self.sel=QLabel("请选择设备");self.sel.setProperty("muted",True);act.addWidget(self.sel,1)
        self.attach_btn=self.button("连接","link",self.attach);self.detach_btn=self.button("断开","close",self.detach);self.release_btn=self.button("强制释放","warn",self.release)
        for b in (self.attach_btn,self.detach_btn,self.release_btn):act.addWidget(b)
        root.addLayout(act);self.status=QLabel("就绪");self.status.setProperty("muted",True);root.addWidget(self.status)
        QShortcut(QKeySequence("F5"),self,lambda:self.refresh(True));QShortcut(QKeySequence("Return"),self,self.attach)
        self.tray=None;self.overlay=None;self.exiting=False
        if not demo and QSystemTrayIcon.isSystemTrayAvailable():
            self.tray=QSystemTrayIcon(self.windowIcon(),self);menu=QMenu();menu.addAction("打开设备管理",self.restore);menu.addAction("显示连接状态",self.show_overlay);menu.addSeparator();menu.addAction("退出（先断开设备）",self.exit_app);self.tray.setContextMenu(menu);self.tray.activated.connect(lambda reason:self.restore() if reason==QSystemTrayIcon.Trigger else None);self.tray.show()
        self.load_profiles();self.refresh()
        self.poll=QTimer(self);self.poll.timeout.connect(self.poll_events);self.poll.start(80)
        self.timer=QTimer(self);self.timer.timeout.connect(self.refresh)
        if start_timer:
            self.timer.start(4000)
            if not self.demo and sys.platform=="win32" and not resolve_driver(self.controller.executable):
                QTimer.singleShot(0,self.ensure_driver)
    def _sync_caption(self):
        # Native Windows owns window movement, resizing, system menus, and buttons.
        if sys.platform=="win32" and QApplication.platformName()=="windows":
            apply_native_caption(int(self.winId()),P["bg"],P["fg"])
    def showEvent(self,event):
        super().showEvent(event)
        self._sync_caption()
    def changeEvent(self,event):
        super().changeEvent(event)
        if self.isVisible() and event.type() in (QEvent.Type.PaletteChange,QEvent.Type.ApplicationPaletteChange):
            self._sync_caption()
    def button(self,label,name,callback):
        b=QPushButton(icon(name),label);b.setIconSize(QSize(16,16));b.clicked.connect(callback);return b
    def note(self,s,error=False):
        self.status.setText(str(s)[:240]);self.status.setStyleSheet("color:"+(P["danger"] if error else P["dim"]))
    def load_profiles(self):
        if self.demo:
            self.profiles["demo"]=None;self.server.addItem("NAS（演示）","demo");self.server.setCurrentIndex(1);return
        if not self.profiles_dir.is_dir():return
        for p in sorted(self.profiles_dir.iterdir()):
            if not p.is_dir():continue
            try: profile=ClientProfile.load(p)
            except (OSError,ValueError,ClientError):continue
            key=str(p.resolve())
            if key not in self.profiles:self.profiles[key]=profile;self.server.addItem(p.name,key)
        if self.server.count()==2:self.server.setCurrentIndex(1)
    def add_profile(self):
        if self.demo:self.note("离线演示不导入实际授权");return
        file,_=QFileDialog.getOpenFileName(self,"导入服务器授权文件","","授权 JSON (*.json)")
        if not file:return
        name,ok=QInputDialog.getText(self,"保存服务器","服务器备注名称（地址和端口由授权文件读取）")
        if not ok:return
        if not re.fullmatch(r"[\w\- ]{1,40}",name):
            QMessageBox.warning(self,"名称不合规","请填写1至40个字母、数字、汉字、空格或连字符。");return
        folder=self.profiles_dir/name
        if folder.exists():QMessageBox.warning(self,"名称已存在","请使用其他名称，不覆盖原有凭证。");return
        try:enroll_bundle(Path(file),folder);self.load_profiles();self.refresh(True)
        except (ClientError,ValueError,OSError) as exc:self.note(str(exc),True)
    def remove_profile(self,key):
        if self.demo or key not in self.profiles:return False
        if profile_remove_blocked(key,self.rows.values(),self.controller.sessions,self.operations,self.refreshing):
            QMessageBox.warning(self,"暂不能删除","请先断开该授权使用的设备，或等待正在进行的操作结束。")
            return False
        if QMessageBox.question(self,"删除本机授权",
                f"删除本机保存的授权「{Path(key).name}」？\n服务器的授权不会被撤销，原始授权文件可以重新导入。",
                QMessageBox.Yes|QMessageBox.No,QMessageBox.No)!=QMessageBox.Yes:return False
        # A nested QMessageBox event loop may have allowed a timer to refresh.
        if profile_remove_blocked(key,self.rows.values(),self.controller.sessions,self.operations,self.refreshing):
            QMessageBox.warning(self,"暂不能删除","状态已变化，请先断开设备或等待刷新。");return False
        try:remove_local_profile(self.profiles_dir,key)
        except (ClientError,OSError) as exc:self.note(str(exc),True);return False
        self.profiles.pop(key,None);self.health.pop(key,None)
        for iid,(k,d) in list(self.rows.items()):
            if k==key:self.rows.pop(iid)
        idx=self.server.findData(key)
        if idx>=0:self.server.removeItem(idx)
        self.rebuild();self.note("本机授权已删除");return True
    def settings(self):
        d=QDialog(self);d.setWindowTitle("服务器设置");d.resize(460,280);l=QVBoxLayout(d);l.addWidget(QLabel("已保存服务器"));ls=QListWidget()
        def reload_list():
            ls.clear()
            for key,p in self.profiles.items():
                item=QListWidgetItem(("NAS · 演示配置" if self.demo else Path(key).name+" · "+p.server_host+"："+str(p.server_port))+"  ·  "+("在线" if self.health.get(key) else "待确认"))
                item.setData(Qt.UserRole,key);ls.addItem(item)
            if ls.count():ls.setCurrentRow(0)
        def add():
            self.add_profile();reload_list()
        def remove():
            item=ls.currentItem()
            if item and self.remove_profile(item.data(Qt.UserRole)):reload_list()
        l.addWidget(ls);l.addWidget(QLabel("外观：深海蓝   ·   紧凑密度   ·   随系统 DPI"))
        bar=QHBoxLayout();bar.addWidget(self.button("导入授权","plus",add));delete=self.button("删除授权","close",remove)
        delete.setEnabled(False);ls.currentItemChanged.connect(lambda item,_:delete.setEnabled(bool(item) and not self.demo));bar.addWidget(delete);l.addLayout(bar);reload_list();d.exec()
    def submit(self,coro,success,done=lambda:None):
        self.pending+=1
        fut=asyncio.run_coroutine_threadsafe(coro,self.loop)
        fut.add_done_callback(lambda f:self.events.put((f,success,done)))
    def poll_events(self):
        while True:
            try:f,success,done=self.events.get_nowait()
            except queue.Empty:break
            self.pending-=1
            try:success(f.result())
            except Exception as e:self.note(str(e),True)
            finally:done()
    def refresh(self,manual=False):
        if self.demo:
            if not self.rows:self.update_rows("demo",dict(ok=True,devices=DEMO))
            else:self.rebuild()
            return
        if manual:self.note("正在刷新服务器状态…" if self.profiles else "请先导入授权文件")
        async def query(p):
            try:return await self.controller.query(p)
            except Exception as e:return dict(ok=False,error=str(e))
        for key,p in self.profiles.items():
            if key in self.refreshing:continue
            self.refreshing.add(key);self.submit(query(p),lambda r,k=key:self.update_rows(k,r),lambda k=key:self.refreshing.discard(k))
    def update_rows(self,key,response):
        ok=bool(response.get("ok"));self.health[key]=ok
        if not ok:
            self.note("连接异常："+str(response.get("error","刷新失败")),True)
            for iid,(k,d) in list(self.rows.items()):
                if k==key:self.rows[iid]=(k,dict(d,status="stale",can_release=False))
        else:
            self.last_refresh=time.strftime("%H:%M:%S")
            new={key+"::"+d["device_id"]:(key,dict(d)) for d in response.get("devices",[])}
            for iid,(k,d) in list(self.rows.items()):
                if k==key and iid not in new:self.rows.pop(iid,None)
            self.rows.update(new)
        self.rebuild()
    def selected(self):
        i=self.table.currentRow();item=self.table.item(i,0) if i>=0 and self.table.selectedItems() else None
        iid=item.data(Qt.UserRole) if item else None
        return (iid,*self.rows[iid]) if iid in self.rows else None
    def local(self,key,d):
        return d.get("ownership")=="self" if self.demo else (self.controller.profile_key(self.profiles[key]),d["device_id"]) in self.controller.sessions
    def flags(self):
        row=self.selected()
        return action_state(row[2],self.local(row[1],row[2]),row[0] in self.operations) if row else action_state(None)
    def rebuild(self,*_):
        old=self.selected();old_id=old[0] if old else None;key=self.server.currentData()
        ids=[iid for iid,(k,d) in self.rows.items() if key is None or key==k];self.table.blockSignals(True);self.table.setRowCount(len(ids))
        for i,iid in enumerate(ids):
            k,d=self.rows[iid]; label=d.get("label",d["device_id"]);status=device_text(d)
            if d.get("status")=="available" and self.local(k,d):status="远程已释放 · 请断开"
            if d.get("status")=="busy" and d.get("ownership")=="self" and not self.local(k,d):
                status="本人授权占用（可释放）" if d.get("can_release") else "本人授权占用"
            if iid in self.operations:status="正在处理…"
            items=[QTableWidgetItem(label),QTableWidgetItem(kind(d)),QTableWidgetItem("● "+status)];items[0].setIcon(icon("usb"));items[0].setData(Qt.UserRole,iid)
            items[0].setToolTip(Path(k).name+" · "+label)
            if d.get("occupied_by_name"):items[2].setToolTip("授权："+str(d["occupied_by_name"])+"\n电脑："+str(d.get("occupied_by_computer") or "未报告"))
            items[1].setForeground(QColor(P["dim"]));items[2].setForeground(QColor(ROLES["pending" if iid in self.operations else status_role(d)]))
            for col,it in enumerate(items):self.table.setItem(i,col,it)
            if iid==old_id:self.table.selectRow(i)
        self.table.blockSignals(False)
        if ids and (old_id not in ids):self.table.selectRow(1 if self.demo and len(ids)>1 else 0)
        available=sum(d.get("status")=="available" for k,d in self.rows.values());mine=sum(d.get("status")=="busy" and d.get("ownership")=="self" for k,d in self.rows.values());others=sum(d.get("status")=="busy" and d.get("ownership")=="other" for k,d in self.rows.values())
        self.summary.setText(f"在线 {sum(self.health.values())}/{len(self.profiles)}   ·   可用 {available}   ·   本人 {mine}   ·   他人 {others}   ·   {self.last_refresh}")
        self.update_buttons();self.update_tray()
    def update_buttons(self):
        row=self.selected();self.sel.setText("已选  "+row[2]["label"] if row else "请选择设备")
        flags=self.flags()
        if self.installing_driver:flags["attach"]=False
        self.release_btn.setText("释放残留" if row and row[2].get("ownership")=="self" and flags["release"] else "强制释放")
        for name,b in (("attach",self.attach_btn),("detach",self.detach_btn),("release",self.release_btn)):
            b.setEnabled(flags[name]);b.setProperty("primary",flags[name] and name!="release");b.style().unpolish(b);b.style().polish(b)
    def op(self,iid,coro,message,success):
        self.operations.add(iid);self.note(message);self.rebuild()
        def done():self.operations.discard(iid);self.rebuild();self.refresh()
        self.submit(coro,success,done)
    def ensure_driver(self):
        if self.demo or sys.platform!="win32":return True
        exe=resolve_driver(self.controller.executable)
        if exe:
            self.controller.executable=exe
            return True
        if self.installing_driver:return False
        installer=bundled_installer()
        if installer is None:
            QMessageBox.warning(self,"缺少核心驱动","未检测到 USB/IP 核心驱动。请解压完整 USB Link 安装包，保留 Drivers 目录。")
            return False
        if QMessageBox.question(self,"首次运行 · 安装核心驱动",
                "只需要安装一次原厂签名 USB/IP 核心驱动（不安装原版 GUI）。\nWindows 将请求管理员确认。是否继续？",
                QMessageBox.Yes|QMessageBox.No,QMessageBox.Yes)!=QMessageBox.Yes:return False
        self.installing_driver=True;self.note("正在安装核心驱动…")
        def success(rc):
            exe=resolve_driver("usbip.exe")
            if exe:self.controller.executable=exe
            if not exe:self.note("未找到安装后的核心程序，请检查安装或重启。",True)
            elif rc==3010:self.note("核心驱动需要重启 Windows 才能使用。",True)
            else:self.note("核心驱动已安装，请选择设备并连接。")
        def done():
            self.installing_driver=False;self.update_buttons()
        self.submit(install_windows_driver(installer),success,done);return False

    def attach(self):
        row=self.selected()
        if not row or not self.flags()["attach"]:return
        iid,k,d=row
        if self.demo:d.update(status="busy",ownership="self");self.rebuild();return
        if not self.ensure_driver():return
        self.op(iid,self.controller.attach(self.profiles[k],d["device_id"]),"正在连接 "+d["label"],lambda _:self.note(d["label"]+" 已连接到本机"))
    def detach(self):
        row=self.selected()
        if not row or not self.flags()["detach"]:return
        iid,k,d=row
        if self.demo:d.update(status="available",ownership=None);self.rebuild();return
        self.op(iid,self.controller.detach(self.profiles[k],d["device_id"]),"正在断开 "+d["label"],lambda _:self.note(d["label"]+" 已断开"))
    def ask_release(self,label,owner):
        return QMessageBox.question(self,"确认强制释放",f"设备：{label}\n当前使用者：{owner}\n\n释放可能中断当前连接正在运行的软件。确定只释放这一个设备？",QMessageBox.Yes|QMessageBox.No,QMessageBox.No)==QMessageBox.Yes
    def release(self):
        row=self.selected()
        if not row or not self.flags()["release"]:return
        iid,k,d=row;owner=d.get("occupied_by_computer") or "其他使用者"
        if self.demo:
            if self.ask_release(d["label"],owner):d.update(status="available",ownership=None);self.rebuild()
            return
        p=self.profiles[k];self.operations.add(iid);self.update_buttons()
        continuation=[False]
        def prepared(r):
            if not r.get("ok"):self.note(r.get("error","不可释放"),True);return
            if self.ask_release(r["label"],r.get("occupied_by_name") or owner):
                continuation[0]=True
                def confirmed(result):self.note(d["label"]+" 已请求释放" if result.get("ok") else result.get("error","释放失败"),not result.get("ok"))
                self.op(iid,self.controller.confirm_release(p,d["device_id"],r["token"]),"正在释放 "+d["label"],confirmed)
        def done():
            if not continuation[0]:self.operations.discard(iid);self.update_buttons()
        self.submit(self.controller.prepare_release(p,d["device_id"]),prepared,done)
    def context(self,pos):
        index=self.table.indexAt(pos)
        if index.isValid():self.table.selectRow(index.row())
        else:self.table.clearSelection();self.table.setCurrentCell(-1,-1)
        menu=QMenu(self);flags=self.flags()
        for n,t,f in (("attach","连接",self.attach),("detach","断开",self.detach),("release","强制释放",self.release)):
            a=menu.addAction(t,f);a.setEnabled(flags[n])
        menu.addSeparator();menu.addAction("刷新",lambda:self.refresh(True));menu.addAction("退出（先断开设备）",self.exit_app);menu.exec(self.table.viewport().mapToGlobal(pos))
    def update_tray(self):
        title,detail,role=connection_summary(self.rows.values(),self.health,self.controller.sessions.keys(),self.demo)
        if self.tray:self.tray.setToolTip((title+" · "+detail)[:120])
        if self.overlay:self.mini_title.setText(title);self.mini_detail.setText(detail)
    def show_overlay(self):
        if not self.overlay:
            w=QWidget(None,Qt.Tool|Qt.WindowStaysOnTopHint);w.setWindowTitle("USB Link · 后台运行");w.setStyleSheet(STYLE);w.resize(284,98)
            l=QVBoxLayout(w);l.setContentsMargins(10,8,10,8);top=QHBoxLayout();top.addWidget(QLabel("USB Link · 后台运行"),1);top.addWidget(self.button("打开","link",self.restore));top.addWidget(self.button("收起","close",w.hide));l.addLayout(top)
            self.mini_title=QLabel();self.mini_detail=QLabel();self.mini_detail.setWordWrap(True);l.addWidget(self.mini_title);l.addWidget(self.mini_detail);self.overlay=w
        self.update_tray();area=QApplication.primaryScreen().availableGeometry();self.overlay.move(area.right()-self.overlay.width()-12,area.bottom()-self.overlay.height()-12);self.overlay.show()
    def restore(self):
        if self.overlay:self.overlay.hide()
        self.showNormal();self.raise_();self.activateWindow()
    def closeEvent(self,event):
        if self.exiting:event.accept();return
        event.ignore()
        if self.tray:self.hide()
        else:self.showMinimized()
        self.show_overlay()
    def exit_app(self):
        if self.pending or self.controller.sessions:self.restore();self.note("设备正在使用或操作尚未完成，请先断开。",True);return
        self.exiting=True;self.poll.stop();self.timer.stop()
        if self.overlay:self.overlay.close()
        if self.tray:self.tray.hide()
        self.loop.call_soon_threadsafe(self.loop.stop);self.close();QApplication.quit()

def main():
    p=argparse.ArgumentParser();p.add_argument("--profiles",type=Path,default=Path.home()/".cap-usbip"/"servers");p.add_argument("--usbip",default="usbip.exe");p.add_argument("--demo",action="store_true");p.add_argument("--computer-name",action="store_true");p.add_argument("--self-test", type=Path, help="offline demo screenshot only, new path");a=p.parse_args()
    if a.computer_name:print(socket.gethostname());return
    app=QApplication(sys.argv[:1]);app.setQuitOnLastWindowClosed(False);w=Navy(a.profiles,a.usbip,a.demo or bool(a.self_test),not bool(a.self_test));w.show()
    if a.self_test:
        if a.self_test.exists():sys.exit(2)
        app.processEvents();assert w.table.rowCount()==5;assert sys.platform!='win32' or QFontMetrics(w.font()).inFontUcs4(ord('广'));w.table.selectRow(1);app.processEvents()
        pix=QPixmap(w.width()*3,w.height()*3);pix.setDevicePixelRatio(3);pix.fill(Qt.transparent);w.render(pix)
        ok=pix.save(str(a.self_test));w.exit_app();sys.exit(0 if ok else 3)
    sys.exit(app.exec())
if __name__=="__main__":main()
