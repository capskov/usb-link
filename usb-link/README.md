# USB Link / USB 设备共享管理

A compact desktop companion and self-hosted authenticated USB/IP gateway for small teams. This is an independent companion, not a replacement kernel driver. Its device list and tray workflow are inspired by the compact, familiar VirtualHere (VH) interaction pattern; the interface, icons and code are independently implemented.

**Preview / 预览版**: the Windows x64 navy interface has been built and read-only tested with a real authenticated Linux gateway. The earlier gateway/desktop implementation was tested with physical attach/detach and confirmed release; the new Qt frontend is still a preview, not a blanket compatibility or security guarantee.

![USB Link dark desktop (simulated devices)](docs/screenshots/R10-NATIVE-NAVY-DEMO.png)

![Tray status overlay (simulated devices)](docs/screenshots/tray-demo.png)

## Features
- Small native Qt desktop window, saved multiple server profiles, device labels and ownership state.
- Explicit attach/detach; close to tray and show a small connection status window.
- Per-computer enrollment, device-scoped permissions, and revocation. Force release is separately enabled and requires confirmation.
- TLS 1.3 mutual authentication via standard certificates, plus loopback-only USB/IP backend. **Never expose raw USB/IP to the Internet.**

## Install (source preview)
- Linux: kernel USB/IP support, unmodified usbipd, Python 3.10+ and OpenSSL.
- Windows x64: the full USB Link bundle includes the unmodified signed upstream [usbip-win2](https://github.com/vadimgrn/usbip-win2) installer. Run USB Link; when the core is missing, it verifies the pinned installer hash, asks before installing only the core components, and lets Windows show its normal UAC prompt. Already installed drivers are discovered automatically. Source-only distributions require the official upstream driver separately.
- Windows source install: follow `scripts/install-windows.ps1` (user-level, requires Python), or install dependencies from their official packages and build from this source: `python -m pip install .[desktop]`. Use `cap-usbip-desktop --demo` for a detached, synthetic UI preview, or `cap-usbip-desktop` for an authorized profile.
- For the server and enrollment CLI, `python -m pip install .` (no Qt dependency). See [setup and enrollment](docs/QUICKSTART.md) and [portable downloads / direct launch](docs/PORTABLE.md).

## Enrollment generator / 授权生成工具
`cap-usbip-admin init-pki` creates a private CA and server certificate in the administrator's state directory. `enroll-client` creates a separate private key/certificate, device allowlist and a JSON bundle for each computer. The same command supports user-chosen hostname and TLS port. The guided `scripts/enroll-client.sh` prompts for recipient label and device permissions, without requiring a known computer name. Import through 授权; the address and port are read from the bundle. A current client reports its computer name for display only after authenticating. Never share one recipient credential with multiple people. Never publish real credentials or export a shared CA/private key.

## Verification
The public-source preview passed 29 synthetic tests on a separate Mac test environment. The server/admin Python zipapps have been launched on Debian 13 and the administration CLI successfully generated an isolated test per-computer enrollment bundle. The connection test used synthetic devices. A clean local target install on Windows x64 successfully built the wheel, included the original icons, and ran the Qt demo and all 11 desktop tests using PySide6 6.8.3. The Windows frozen binary is to be built from standard public dependencies by the included GitHub Actions workflow; it is not yet a released binary.

## Security & scope
Use your own trusted network and firewall; see [security notes](SECURITY.md). The project assumes authorized sharing of devices and compliance with device/vendor terms. Device bandwidth, WAN recovery, sleep/wake, and Windows key-storage ACLs require independent review in the intended environment.

The original companion code is released under the [MIT License](LICENSE); the upstream driver retains its own BSD license. binary redistribution is separately subject to the licenses of Python, PySide6/Qt and packaging tools. Qt for Python is available under LGPLv3/GPLv3 or a commercial license ([official documentation](https://doc.qt.io/qtforpython-6/)). The source checkout contains no Qt or driver binary; the full binary bundle preserves the separate upstream driver installer and BSD attribution, with replaceable Qt libraries and third-party notices.

## 中文简介
USB Link 是在 usbip-win2 官方开源项目的基础上增加的独立设备管理端，保留原有驱动、原作者、历史和 BSD 许可，不替换内核驱动。新增客户端、Linux 认证网关和授权生成器使用 MIT 许可证。

优势：紧凑的深海蓝界面、类似 VH 的操作习惯、设备被占用时仍显示、独立设备授权、连接状态浮窗、经确认的强制释放、TLS 双向认证。

限制：Windows 需要单独安装官方签名驱动；Linux 服务端需要配置 USB/IP、证书和防火墙；公网使用更安全的前提是只开放认证网关，原始 USB/IP 不可暴露；尚未全面验证所有硬件、断线恢复和操作系统版本。Windows 冻结包仍在预览验证阶段。
