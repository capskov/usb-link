# Quickstart – server, desktop and enrollment

Use a staging Linux host first. Set the unmodified USB/IP host daemon to a local-only upstream TCP port (for example 3240); block external access with a firewall and verify from another machine. Expose only the TLS gateway (example port 32443) to clients you authorize, preferably via a trusted private network. Use a server name you control, represented by `usbip.team.example` in every example.

1. Initialize a private CA and issue a server cert:

    cap-usbip-admin --state-dir ./state init-pki --server-san usbip.team.example

2. List attached devices using the installed Linux USB/IP tool. Register only the desired authorized device. Select its actual busid and VID:PID (and exact serial/product where stable); sample identifiers below are placeholders.

    cap-usbip-admin --state-dir ./state add-device --device-id demo-a --label "License Key A" --busid 1-2 --vid-pid 1234:5678

3. Enroll a computer (repeat individually; do not reuse another client's private key):

    cap-usbip-admin --state-dir ./state enroll-client --client-id demo-user --display-name "Demo user" --computer-name DEMO-PC --allow demo-a --server-host usbip.team.example --server-port 32443 --bundle-out ./handoff/bundle-demo.json

The bundle contains sensitive client authentication material. Transfer privately, import using the desktop authorization button, then delete the transfer copy. Do not commit it, CA files or policy to Git. The desktop keeps profiles per server and does not auto-attach.

You can instead run the guided authorization generator: `./scripts/enroll-client.sh`.

4. Start the gateway with the original local daemon behind it:

    STATE_DIR=./state LISTEN_HOST=127.0.0.1 LISTEN_PORT=32443 UPSTREAM_HOST=127.0.0.1 UPSTREAM_PORT=3240 ./scripts/cap-usbip-gateway.sh

Adjust the listen interface only to the authorized private network after configuring the firewall. For outside access use a trusted secure transport; do not publish raw USB/IP.

5. Extract the complete Windows bundle and run USB-Link.exe. If the upstream signed core is absent, accept the one-time driver prompt and normal Windows UAC. Import one authorization bundle and choose a remark; no address or exact computer name is required. Refresh, select a device and Connect. Disconnect before shutting down. Enable shared release on a registered device explicitly; only use it when permitted and the other user's work is safe.

6. Revoke an individual authorization:

    cap-usbip-admin --state-dir ./state revoke-client --client-id demo-user

The gateway policy is reloaded and active revoked sessions are closed. Review the credentials, ACLs and firewall with your own administrator.

For a harmless offline preview use `cap-usbip-desktop --demo`; no real enrollment or device is required.
