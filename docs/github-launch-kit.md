# GitHub Launch Playbook

## Red lines before publishing
- Never commit the Windows guest image, any third-party sample, model weights, runtime binaries, build caches or VM images.
- Use only our own Guest screenshots or generated walkthroughs in demos.
- Do not claim 100% coverage, authoritative certification or fully automated Frida; state the partial scope clearly.

## Messaging
- Lead with the use case, not the framework: no manual VM setup, no host contamination, no cloud upload.
- Use a first-person title and a short demo animation before the architecture section.
- Keep claims tied to test records.

## One community per day
- **GitHub / Hacker News**: focus on Rust + QEMU + offline isolation + evidence-first design; ask reviewers to challenge isolation boundaries.
- **Reddit r/ReverseEngineering / r/netsec**: show the real guest-capture workflow and manual Frida API-hook results; ask for concrete security feedback and follow each community's self-promotion rules.
- **V2EX / 52pojie / Juejin / X**: tell the first-person engineering story in English or Chinese as appropriate for the community; focus on saved setup time and reusable evidence.
- After each post, record upvotes, comments, issues and install failures; improve docs or code every day before posting to the next community.

