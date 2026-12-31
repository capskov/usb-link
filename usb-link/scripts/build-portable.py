"""Build two platform-neutral server/admin Python zipapps without package downloads."""
from pathlib import Path
import argparse
import shutil
import tempfile
import zipapp

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--out",type=Path,required=True)
    args=p.parse_args()
    root=Path(__file__).resolve().parents[1]
    args.out.mkdir(parents=True,exist_ok=True)
    for name,module in [("Gateway","gateway"),("Admin","admin")]:
        with tempfile.TemporaryDirectory(prefix="cap-usbip-build-") as td:
            stage=Path(td)
            shutil.copytree(root/"cap_usbip",stage/"cap_usbip",
                ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
            (stage/"__main__.py").write_text(f"import sys\nfrom cap_usbip.{module} import main\nsys.exit(main())\n", encoding="utf-8")
            zipapp.create_archive(stage, target=args.out/f"CAP-USBIP-{name}.pyz",
                compressed=True)
if __name__=="__main__": main()
