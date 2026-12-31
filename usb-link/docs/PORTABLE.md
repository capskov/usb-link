# Portable release / 便携包
Linux admin and gateway zipapps are self-contained Python source archives; no pip dependency. Requirements: Python 3.10+ with TLS 1.3, OpenSSL CLI and kernel USB/IP with stock usbipd. Download the two zipapps from a reviewed release and run:

    python3 CAP-USBIP-Admin.pyz --state-dir ./state init-pki --server-san usbip.team.example
    python3 CAP-USBIP-Admin.pyz --state-dir ./state add-device --device-id license-a --label "License Key A" --busid 1-2 --vid-pid 1234:5678
    python3 CAP-USBIP-Admin.pyz --state-dir ./state enroll-client --client-id demo-pc --computer-name DEMO-PC --allow license-a --server-host usbip.team.example --server-port 32443 --bundle-out bundle-demo.json

Launch TLS gateway using its *private-network* listen address, your local raw usbipd upstream and the generated state. The example deliberately starts on loopback; the administrator must configure a private-interface bind, firewall and trusted network before remote use.

    python3 CAP-USBIP-Gateway.pyz --listen-host 127.0.0.1 --listen-port 32443 --upstream-host 127.0.0.1 --upstream-port 3240 --ca-cert ./state/pki/ca.crt --server-cert ./state/pki/server.crt --server-key ./state/pki/server.key --policy ./state/policy.json

For Windows x64, install the signed upstream USB/IP client/driver separately. From a reviewed Windows portable archive, extract the entire folder (keep the Qt DLLs together) and start USB-Link.exe. Import the per-computer authorization JSON; click Refresh, then Connect/Disconnect. If no official portable binary has been released yet, use the source install script or package installation in the README. The preview build workflow stages a Windows artifact after testing from a standard Python environment; only publish binary packages after licence compliance review. No private config is bundled.

Never post an actual enrollment bundle or private server state. Delete the transfer copy after import. Use a different certificate per computer. Do not share the raw usbipd port.
