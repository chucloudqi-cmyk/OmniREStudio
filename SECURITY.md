# Security Policy

OmniRE Studio runs untrusted samples only inside an isolated QEMU guest. Do not report issues that require executing a target on the host.
Please report suspected isolation escapes, host-file writes, or credential exposure privately to the maintainer before public disclosure.
The Windows 10 guest image is a local-use-only build and must never be redistributed.
