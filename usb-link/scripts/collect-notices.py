"""Collect installed distribution licence files for review, not a substitute for licence compliance."""
import importlib.metadata as md
from pathlib import Path
import shutil,sys
target=Path(sys.argv[1]); target.mkdir(parents=True,exist_ok=True)
for name in ("PySide6","PySide6-Essentials","PySide6-Addons","shiboken6","PyInstaller","altgraph","packaging","pefile","pywin32-ctypes"):
    try: dist=md.distribution(name)
    except md.PackageNotFoundError: continue
    out=target/name; out.mkdir(exist_ok=True)
    for f in dist.files or []:
        if any(part.lower()=="licenses" for part in f.parts) or f.name.lower().startswith(("license","copying","notice")):
            src=Path(dist.locate_file(f))
            if src.is_file():
                leaf=out/Path(f.name)
                if leaf.exists() and leaf.read_bytes()!=src.read_bytes(): leaf=out/("extra-"+f.name)
                shutil.copy2(src,leaf)
    (out/"VERSION.txt").write_text(dist.version+"\n",encoding="utf-8")
p=Path(sys.base_prefix)/"LICENSE.txt"
if p.is_file(): shutil.copy2(p,target/"Python-LICENSE.txt")
(target/"README.txt").write_text("Review the third-party licence notices, complete corresponding source and LGPL replacement arrangements before public binary distribution. Qt for Python: https://doc.qt.io/qtforpython-6/ ; corresponding code: https://code.qt.io/cgit/pyside/pyside-setup.git/ and https://download.qt.io/official_releases/qt/ . The Qt libraries are separate files; do not obstruct user replacement. Driver is not bundled.\n",encoding="utf-8")
