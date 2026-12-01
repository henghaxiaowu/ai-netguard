# AI NetGuard (`net_manager`) — Project Context & Engineering Rules

## 1. Repository Boundaries (Two-Repo Architecture)

- **`net_manager` (AI NetGuard, `main`, `v0.1.12`)**: Tauri v2 + Rust + `sing-box` Sidecar + Windows WFP kernel guard (`guard-helper`).
  - Owns zero-leak proxy gateway, physical NIC bypass (`OutboundMode::PhysicalBypass`), WFP kernel locks, Claude Desktop PAC launcher, multi-exit `fingerprint-chromium` browser profiles & cookie editor (`browser_cookies.rs`), DPAPI-encrypted account/environment vault (`accounts.rs`), PEB environment audit (`app_env.rs`), and Windows default-browser URL router (`url_router.rs`, `UrlPickerWindow.tsx`).
- **Companion fork `cockpit-tools-netguard` (`feat/netguard-env`, `v1.4.2`)**:
  - Owns Antigravity account switching, per-account proxy launching, and Fail-Closed per-account OAuth/quota queries.
  - Legacy Antigravity launching was intentionally removed from AI NetGuard in `v0.1.10`; keep Antigravity account switching and quota management in `cockpit-tools-netguard` rather than duplicating it here.

## 2. Core Security & Engineering Invariants

1. **Zero Global Hijack**: Never overwrite Windows system proxy or install a global TUN adapter that breaks Clash Verge or Tailscale. Use physical NIC bypass (`bind_interface`) + `/32` host route.
2. **Strict Fail-Closed**: `sing-box` starts with `ai_selector` defaulting to `ai_block` (`interrupt_exist_connections: true`) and probes exit IP via isolated `in_probe` before allowing traffic. Never silently fall back to direct or system proxy.
3. **No Ephemeral Port Pollution**: Never write transient loopback proxy ports (e.g. `17890`) into persistent Windows user or system environment variables (`HKCU\Environment` / `HKLM`). Inject proxy env vars only at child-process launch time or via clean shortcuts (`--launch-app`).
4. **Strict WebView2 CSP**: Keep `src-tauri/tauri.conf.json` CSP locked down — zero external requests (remote fonts, map tiles, or IP APIs) from frontend JS.
5. **Privacy Hygiene (Critical)**: This repository is public-facing. NEVER commit real VPS/proxy IPs, credentials, cookies, tokens, subscription URLs, or personal local paths into git-tracked files. Keep machine-specific operational notes strictly inside gitignored `data/`.

## 3. Context & Skill Pointers

- Load `.agents/skills/ai-netguard-playbook/SKILL.md` before modifying proxy routing, WFP rules, Claude Desktop launchers, fingerprint alignment, URL routing, or security audits.
- When a task involves local Clash Verge port mappings, VPS operations, or local installed binary paths, read `data/LOCAL_ENV_CONTEXT.md` and `data/VPS_OPERATIONS_NOTES.md` if present on disk.

## 4. Verification & Build Commands

- **Rust unit & integration tests**:
  ```powershell
  $env:PATH = "$env:USERPROFILE\.cargo\bin;" + $env:PATH; cargo test --workspace
  ```
- **Frontend build check**:
  ```powershell
  npm run build
  ```
- **Release packaging**: Stop any running `ai-netguard.exe` / `sing-box.exe` instances, then run `& ".\scripts\build-all.ps1"`.
