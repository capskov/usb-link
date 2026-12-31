# Security notes and disclosure

- Never expose raw usbipd or its loopback bridge to the public network.
- Keep the server's CA key, server key, per-device policy, client keys, client enrollment JSON and all real endpoint addresses outside source control. Every computer gets an independent revocable identity.
- On Windows, enforce a restrictive per-user ACL on private profile directories. POSIX chmod alone is not equivalent to NTFS ACLs.
- A gateway restart or disconnected network can change lease state. Reject unknown identity and stale state; do not force-release unless authorized and the remote user has safely stopped.
- Preliminary physical checks do not establish certification for every hardware/OS or WAN failure case. Report a vulnerability privately to the repository maintainer via the GitHub Security reporting interface if enabled, without including credentials or operational host details. No public security audit has been claimed.
