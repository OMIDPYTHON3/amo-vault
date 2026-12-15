# amo-vault — Task Tracker

Status legend: `[x]` completed and verified, `[~]` in progress, `[ ]` pending.
Only tasks with executed verification are marked `[x]`.

## Phase 0 — Environment & Project Setup
- [x] Inspect hardware, OS, RAM, disk, and available tools (Ubuntu 24.04 aarch64, 7 vCPU, ~2.8 GiB available RAM, 26 GB free)
- [x] Create project-local toolchain area (`.tools/`, gitignored) without modifying system directories
- [x] Write initial architecture, security, encryption-format documentation
- [x] Create `TASKS.md`

## Phase 1 — Encryption Engine & Key Management
- [x] Design versioned chunked encryption format (`ENCRYPTION_FORMAT.md`)
- [ ] Implement libsodium wrapper: Argon2id, XChaCha20-Poly1305, secure random, subkey derivation
- [ ] Implement master key / recovery key wrapping, password change, rotation
- [ ] Implement encrypted names and recovery-key generation
- [ ] Cryptography automated tests (all executed)
- [ ] Key rotation, recovery, backup/restore metadata tests

## Phase 2 — Encrypted Storage Engine
- [ ] Versioned header parser/writer and chunk addressing
- [ ] Streaming encrypted writer and random-access reader
- [ ] Bounded chunk cache and concurrency semaphore
- [ ] Atomic file operations, staging, fsync, cleanup, reconciliation
- [ ] Storage tests: interrupted upload, resumable parts, crash recovery, concurrency, consistency

## Phase 3 — Database, Auth & API
- [ ] SQLx migrations (all required tables, indexes, constraints)
- [ ] Setup, login, sessions, logout, revocation, CSRF, rate limiting
- [ ] Password change, recovery reset, master key rotation, metadata backup
- [ ] Media/folder management, search, favorites, playback history/positions
- [ ] Resumable chunked upload API
- [ ] Storage consistency check + settings API
- [ ] Authenticated streaming with HTTP Range, bounded cache, cancellation
- [ ] Range/seek/concurrent streaming/interrupted connection tests

## Phase 4 — Media Processing
- [ ] FFprobe metadata extraction through bounded plaintext stream (no plaintext files)
- [ ] Encrypted thumbnail storage and on-demand generation
- [ ] Subtitle listing + SRT→WebVTT conversion + embedded track extraction
- [ ] Optional on-demand FFmpeg transcoding (configurable, disabled by default)

## Phase 5 — Frontend
- [ ] React + TypeScript + Vite + Tailwind + shadcn-style components + Lucide
- [ ] Login / first-run setup / recovery-key backup screen
- [ ] Home, Movies, TV Shows, Videos, Music, Photos, Files, Favorites, Recently Played, Uploads, Settings
- [ ] Drag-and-drop resumable upload manager with progress
- [ ] Video.js player with resume, subtitles, audio track selection, previews, PiP, keyboard shortcuts, fallback transcode
- [ ] Audio player, photo lightbox, file details, bulk operations, search/filter
- [ ] Responsive desktop/mobile navigation and touch controls
- [ ] Settings: security, recovery, storage, streaming buffer, chunk size, transcoding, network, sessions, theme, about
- [ ] Frontend automated tests (auth, files, uploads, player, playback persistence, mobile)

## Phase 6 — Deployment, Benchmarks & Documentation
- [ ] systemd unit, install/update/uninstall/backup/restore scripts (idempotent, dedicated service user)
- [ ] Native ARM64 compatibility verification
- [ ] Benchmarks: RAM, CPU, streaming throughput
- [ ] Resource optimizations applied and measured
- [ ] Final docs: README, ARCHITECTURE, SECURITY, ENCRYPTION_FORMAT, INSTALLATION, BACKUP_RESTORE, DEVELOPMENT, API

## Known Limitations (tracked honestly; updated as work proceeds)
- None recorded yet.
