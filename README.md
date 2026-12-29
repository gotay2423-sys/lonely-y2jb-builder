# Lonely YouTube (Y2JB) Builder

**Live Builder Page:** https://gotay2423-sys.github.io/lonely-y2jb-builder/

Lightweight, zero-bloat, 100% client-side PS5 YouTube (Y2JB) Startup Builder centered around **nexHEN-PS5** and Lonely homebrew (`discord-vibe`, `DualSensePlus+`, etc.) — **no VPS/backend server**.

## Features
- **All 3 YouTube Regions:** `PPSA01650` (US), `PPSA01651` (EU), `PPSA01652` (Asia) — plus `Auto-Detect`. Install different startups per YouTube icon (e.g. US = Clean Jailbreak with no HEN, EU = `nexHEN-PS5` + `discord-vibe` + `DualSensePlus+`).
- **1-File Payload Management:** Edit `catalog.json` to add or remove future projects anytime.
- **2 Zero-VPS Outputs:**
  1. **Standalone Installer `.elf`** (browser JS packs `LNYB0001` bundle + patches `PT_LOAD` on `assets/lonely_y2jb_stub.elf` in <1s; streams-inflates 1.7 MB `download0.dat.gz` -> 322 MB `download0.dat` atomically on PS5 with `.bak` backup).
  2. **Bundle `.zip`** (zero-CPU raw-DEFLATE pass-through for Owlfiles FTP / iPhone USB-C).

## Rebuilding the Installer Stub
```bash
PS5_PAYLOAD_SDK=/home/gotay/Tools/ps5-payload-sdk make -C stub
```

## Credits & Licenses
- **Gezine & contributors** — [Y2JB](https://github.com/Gezine/Y2JB) (YouTube userland host & loader)
- **itsPLK & contributors** — [ps5-y2jb-autoloader](https://github.com/itsPLK/ps5-y2jb-autoloader) (`v1.2.0-b8ac3b3` `download0.dat`)
- **edisnord, ntfargo, Sonic_Iso & contributors** — [Relapse-Y2JB](https://github.com/edisnord/relapse-y2jb) & [Relapse-Exploit](https://github.com/ntfargo/Relapse-Exploit) (MIT)
- **ufm42** — `kexp` kernel shellcode
- **John Törnblom** — [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) & `elfldr` (GPLv3)
- **ItsJokerZz** — [nexHEN](https://github.com/ItsJokerZz/nexHEN) (`nexHEN-PS5`)
- **drakmor** — [nanoDNS](https://github.com/drakmor/nanoDNS)
- **seregonwar** — [zftpd](https://github.com/seregonwar/zftpd)
- **gotay2423-sys (Lonely)** — `Lonely-host`, `discord-vibe`, `DualSensePlus+` & `lonely-y2jb-builder`
