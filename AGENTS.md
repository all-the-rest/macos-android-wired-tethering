# AGENTS.md — macos-android-wired-tethering

Rust-Prototyp für Android-USB-Tethering über RNDIS auf Apple-Silicon-macOS.
Kein Kernel-Extension, keine SIP-Änderung, keine DriverKit-Erweiterung.

## Sprache

Code und technische Kommentare auf Englisch; README und Prüfdokumente auf
Deutsch. Neue öffentliche Dokumentation folgt dem vorhandenen Ton.

## Architektur-Grenzen

- **Unprivilegiert:** USB/RNDIS, Ethernet-Frames, CLI, `auto`-Supervisor,
  LaunchAgent. Der Agent läuft als angemeldeter Benutzer.
- **Root-Helper:** nur die festen Operationen `CREATE`, `LINK`, `PREFER`,
  `FALLBACK`, `DESTROY`, `PING`, `STATUS`; keine beliebigen Interface- oder
  Dienstnamen.
- USB-Deskriptoren und RNDIS-Nachrichten sind nicht vertrauenswürdige
  Eingaben. Keine unkontrollierten `unsafe`-Blöcke; FFI-Grenzen dokumentieren.
- macOS-Integration: `feth`-Paar, BPF am Peer, `scutil --prefs` mit fester
  Dienst-UUID. Standard ist Priorität 2 (`FALLBACK`), `--prefer` ist die
  ausdrückliche Primärwahl.
- Keine echten Hardware- oder Root-Pfade in Unit-Tests; Hardware-Nachweise
  gehören nach `docs/G2-VERIFICATION.md`.

## Gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo build --release --target aarch64-apple-darwin --workspace
PATH="$HOME/.cargo/bin:$PATH" ./scripts/verify-g1.sh
ratchet check
```

`scripts/verify-g1.sh` schreibt `target/g1-report.json` und ruft erst nach
erfolgreichem Abschluss aller Gates `scripts/test_target_gc.py` sowie den
evidence-geschützten `scripts/target-gc.py` auf; der Exit-Status der Gates bleibt
erhalten. CI führt `scripts/test_target_gc.py` und Dry-Runs für `target/` und
`fuzz/target/` erst nach den jeweiligen `verify`-/`fuzz`-Gates aus (kein täglicher
Sweep). `target/g1-report.json`, `target/g1/**`, `release/`-Artefakte des
Haupt-Targets und Nicht-Cargo-Dateien sind vor dem GC geschützt; Ausnahme ist
`fuzz/target/release/`, wo die Eviction von Cargo-Artefakten erlaubt ist.

Der macOS-Smoke-Test
braucht den laufenden Root-Helper und keine aktive Tether-Session.
`net-smoke` muss 11/11 Checks liefern. Helper und Benutzer-Agent wie
unten beschrieben installieren (`sudo` nur für den Helper).

## Definition of Done

- Verhaltensänderungen brauchen Tests; Hardware-/Root-Pfade zusätzlich einen
  dokumentierten Lauf oder eine klar benannte Lücke.
- Doku und Traceability aktualisieren: `README.md`, `docs/G2-VERIFICATION.md`,
  `docs/TRACEABILITY.md`, `docs/requirements.json`.
- Keine erfundenen Nachweise: nicht gemessene Performance und nicht geprüfte
  Gerätezustände bleiben ausdrücklich offen und stehen als Issue im Tracker.

## Ratchet

`ratchet.config.jsonc` enthält die Fast-Tier-Gates; `ratchet.baseline.json` ist
maschinengeschrieben und wird nur mit
`ratchet baseline update` in erlaubter Richtung bewegt. CI: `ratchet check --no-ratchet`; lokal:
`ratchet check`.

## Git, CI und Tracker

Ein Commit pro Aufgabe, Conventional Commits. GitHub-Remote unter
`all-the-rest`; CI in `.github/workflows/ci.yml` (Jobs `verify`, `coverage`,
`fuzz`, `macos-smoke`), Release in `.github/workflows/release.yml`: ein Tag
`v*` baut und signiert dort ad-hoc und veröffentlicht das arm64-Archiv mit
`SHA256SUMS`. Vor dem Push müssen fmt, Clippy, Tests und der arm64-Build
grün sein; Hardware-Nachweise werden nicht durch CI ersetzt.
Den Helper aus der angemeldeten Benutzersitzung mit `sudo` installieren
(die UID vor `sudo` bestimmen): `sudo ./android-tether-helper install
--allow-uid "$(id -u)"`. Den Benutzer-Agent als angemeldeter Benutzer mit
`./android-tether install-agent` installieren.
Jeder Commit verlinkt sein Issue: `Closes #N`, wenn er die Arbeit
abschließt, sonst `Refs #N` – gibt es kein Issue, wird das nicht vorgetäuscht.
Der Tracker ist **GitHub Issues** im Repository; es gibt keine
`AGENTS.todo.md` und keine lokale Aufgabenliste als zweiten Backlog. Offene
Arbeit wird als Issue mit Akzeptanzkriterien und erwartetem Nachweis
angelegt; erledigte Arbeit schließt das Issue über den Commit. Die Historie
steht in Git und in den geschlossenen Issues.
