# GitHub Launch Playbook

> **v2.0.0 ready-to-paste Reddit / Hacker News drafts and reply playbook:** [launch/v2.0.0-reddit-hn.md](launch/v2.0.0-reddit-hn.md)

## Red lines before publishing
- Never commit the Windows guest image, any third-party sample, model weights, runtime binaries, build caches or VM images.
- Use only our own Guest screenshots or generated walkthroughs in demos.
- Do not claim 100% coverage, authoritative certification or fully automated Frida; state the partial scope clearly.

## Messaging
- Lead with the use case, not the framework: no manual VM setup, no host contamination, no cloud upload.
- Use a first-person title and a short demo animation before the architecture section.
- Keep claims tied to test records.

## One community per day
- **GitHub / Hacker News**: use the `Show HN: OmniRE Studio – Offline Rust + QEMU + Frida reverse-engineering workstation` title format (80-char fallback in the v2.0.0 launch kit), post in the 21:00–23:00 HKT window (= 08:00–10:00 US Eastern in winter), lead with the compact matrix and real data, and answer limitation questions candidly.
- **Reddit r/ReverseEngineering / r/netsec**: lead with the v2.0.0 compact capability matrix and real measured data (Frida 10/10 baseline + hardening live confirmation, D3D11 5 frames / 64 events, WS4 10/10) and ask for concrete security/isolation feedback; follow each community's self-promotion rules.
- **V2EX / 52pojie / Juejin / X**: tell the first-person engineering story in English or Chinese as appropriate for the community; focus on saved setup time and reusable evidence.
- After each post, record upvotes, comments, issues and install failures; improve docs or code every day before posting to the next community.

