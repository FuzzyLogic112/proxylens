"""Self-contained zero-CDN Apple Ice-Mist 6-Theme Workbench UI for ProxyLens."""

from __future__ import annotations

import html

from proxylens import __version__

_WEB_CSS = """
:root {
  color-scheme: light;
  --bg-canvas: #ebf1f8;
  --bg-mist-1: rgba(210, 227, 248, 0.85);
  --bg-mist-2: rgba(0, 113, 227, 0.09);
  --glass-surface: rgba(255, 255, 255, 0.72);
  --glass-surface-strong: rgba(255, 255, 255, 0.88);
  --glass-sidebar: rgba(255, 255, 255, 0.78);
  --glass-subtle: rgba(255, 255, 255, 0.48);
  --glass-input: rgba(255, 255, 255, 0.78);
  --glass-border: rgba(255, 255, 255, 0.76);
  --glass-border-outer: rgba(15, 32, 56, 0.08);
  --glass-specular: rgba(255, 255, 255, 0.92);
  --glass-shadow: 0 10px 30px rgba(15, 32, 56, 0.06), 0 1px 2px rgba(15, 32, 56, 0.04);
  --glass-blur: 24px;
  --ink-primary: #111c2a;
  --ink-secondary: #44546a;
  --ink-muted: #6b7c93;
  --accent: #0071e3;
  --accent-hover: #005ec0;
  --accent-ink: #ffffff;
  --accent-soft: rgba(0, 113, 227, 0.11);
  --accent-ring: rgba(0, 113, 227, 0.30);
  --ok-ink: #157347;
  --ok-bg: rgba(21, 115, 71, 0.11);
  --ok-bd: rgba(21, 115, 71, 0.28);
  --warn-ink: #a16207;
  --warn-bg: rgba(217, 119, 6, 0.12);
  --warn-bd: rgba(217, 119, 6, 0.30);
  --err-ink: #b42318;
  --err-bg: rgba(180, 35, 24, 0.11);
  --err-bd: rgba(180, 35, 24, 0.28);
  --info-ink: #0071e3;
  --info-bg: rgba(0, 113, 227, 0.11);
  --info-bd: rgba(0, 113, 227, 0.26);
  --mut-ink: #64748b;
  --mut-bg: rgba(100, 116, 139, 0.10);
  --mut-bd: rgba(100, 116, 139, 0.24);
  --radius-panel: 16px;
  --radius-card: 12px;
  --radius-ctrl: 10px;
  --ease-silk: cubic-bezier(0.22, 1, 0.36, 1);
  --dur-fast: 160ms;
  --dur-mid: 280ms;
  --font-sans: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "PingFang SC", "Microsoft YaHei UI", "Segoe UI", system-ui, sans-serif;
  --font-mono: "SF Mono", "Cascadia Mono", Consolas, ui-monospace, monospace;
}
html[data-motion="reduced"] {
  --dur-fast: 0ms;
  --dur-mid: 0ms;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  min-height: 100%;
  background: var(--bg-canvas);
  color: var(--ink-primary);
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
  transition: background-color var(--dur-mid) var(--ease-silk), color var(--dur-mid) var(--ease-silk);
}
.mono {
  font-family: var(--font-mono);
  font-size: 12.5px;
  font-variant-numeric: tabular-nums;
}
.frost-backdrop {
  position: fixed;
  inset: 0;
  z-index: -1;
  pointer-events: none;
  background:
    radial-gradient(920px 560px at 14% 8%, var(--bg-mist-1), transparent 68%),
    radial-gradient(760px 520px at 88% 16%, var(--bg-mist-2), transparent 64%),
    radial-gradient(840px 600px at 56% 96%, var(--bg-mist-1), transparent 72%),
    var(--bg-canvas);
  transition: background var(--dur-mid) var(--ease-silk);
}
.app-shell {
  display: grid;
  grid-template-columns: 252px minmax(0, 1fr);
  min-height: 100vh;
}
.sidebar {
  background: var(--glass-sidebar);
  backdrop-filter: blur(var(--glass-blur)) saturate(175%);
  -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(175%);
  border-right: 1px solid var(--glass-border-outer);
  box-shadow: inset -1px 0 0 var(--glass-border);
  display: flex;
  flex-direction: column;
  padding: 20px 14px 16px;
  position: sticky;
  top: 0;
  height: 100vh;
  z-index: 10;
}
.brand {
  display: flex;
  align-items: center;
  gap: 11px;
  padding: 4px 10px 18px;
  border-bottom: 1px solid var(--glass-border-outer);
  margin-bottom: 14px;
}
.brand-mark {
  width: 36px;
  height: 36px;
  border-radius: var(--radius-ctrl);
  background: var(--accent);
  color: var(--accent-ink);
  display: grid;
  place-items: center;
  flex-shrink: 0;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.38), 0 6px 14px var(--accent-ring);
  transition: background-color var(--dur-mid) var(--ease-silk);
}
.brand-name {
  font-size: 16px;
  font-weight: 700;
  letter-spacing: -0.015em;
  color: var(--ink-primary);
}
.brand-sub {
  font-size: 11px;
  color: var(--ink-muted);
  font-family: var(--font-mono);
}
.nav-section-label {
  font-size: 11px;
  font-weight: 600;
  color: var(--ink-muted);
  padding: 6px 12px 6px;
  letter-spacing: 0.02em;
}
.nav-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  flex: 1;
}
.nav-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  width: 100%;
  height: 40px;
  padding: 0 12px;
  border: 1px solid transparent;
  border-radius: var(--radius-ctrl);
  background: transparent;
  color: var(--ink-secondary);
  font-family: inherit;
  font-size: 13.5px;
  font-weight: 500;
  text-align: left;
  cursor: pointer;
  transition: background-color var(--dur-fast) var(--ease-silk),
              color var(--dur-fast) var(--ease-silk),
              border-color var(--dur-fast) var(--ease-silk),
              transform var(--dur-fast) var(--ease-silk);
}
.nav-item-left {
  display: inline-flex;
  align-items: center;
  gap: 9px;
}
.nav-item:hover {
  background: var(--glass-subtle);
  color: var(--ink-primary);
}
.nav-item:active { transform: scale(0.985); }
.nav-item.active {
  background: var(--accent-soft);
  border-color: var(--glass-border);
  color: var(--accent);
  font-weight: 600;
  box-shadow: inset 0 1px 0 var(--glass-specular);
}
.nav-count {
  min-width: 20px;
  height: 20px;
  padding: 0 6px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-family: var(--font-mono);
  background: var(--mut-bg);
  color: var(--ink-secondary);
}
.nav-count.has-crit { background: var(--err-bg); color: var(--err-ink); }
.nav-count.has-warn { background: var(--warn-bg); color: var(--warn-ink); }
.nav-count.has-ok { background: var(--ok-bg); color: var(--ok-ink); }
.sidebar-foot {
  border-top: 1px solid var(--glass-border-outer);
  padding-top: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.theme-trigger {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
  padding: 9px 12px;
  border-radius: var(--radius-ctrl);
  border: 1px solid var(--glass-border-outer);
  background: var(--glass-surface);
  color: var(--ink-primary);
  font-family: inherit;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  box-shadow: inset 0 1px 0 var(--glass-specular);
  transition: transform var(--dur-fast) var(--ease-silk), background-color var(--dur-fast) var(--ease-silk);
}
.theme-trigger:hover { background: var(--glass-surface-strong); }
.theme-trigger:active { transform: scale(0.985); }
.theme-trigger-left { display: inline-flex; align-items: center; gap: 8px; }
.swatch-dot {
  width: 14px;
  height: 14px;
  border-radius: 999px;
  background: var(--accent);
  box-shadow: 0 0 0 2px var(--glass-border), 0 2px 6px var(--accent-ring);
  flex-shrink: 0;
}
.theme-trigger-meta {
  font-size: 11px;
  color: var(--ink-muted);
  font-weight: 500;
  max-width: 96px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.privacy-seal {
  font-size: 11.5px;
  color: var(--ink-muted);
  padding: 6px 10px;
  border-radius: var(--radius-ctrl);
  background: var(--glass-subtle);
  border: 1px solid var(--glass-border-outer);
  line-height: 1.45;
}
.main-area {
  min-width: 0;
  padding: 20px 26px 46px;
  max-width: 1240px;
  width: 100%;
  margin: 0 auto;
}
.topbar {
  background: var(--glass-surface);
  backdrop-filter: blur(var(--glass-blur)) saturate(175%);
  -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(175%);
  border: 1px solid var(--glass-border-outer);
  box-shadow: inset 0 1px 0 var(--glass-specular), var(--glass-shadow);
  border-radius: var(--radius-panel);
  padding: 16px 20px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  margin-bottom: 16px;
}
.topbar-title h1 {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--ink-primary);
}
.topbar-title .sub {
  margin: 3px 0 0;
  font-size: 12.5px;
  color: var(--ink-muted);
}
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 9px;
}
.btn {
  appearance: none;
  border: 1px solid var(--glass-border-outer);
  background: var(--glass-surface-strong);
  color: var(--ink-primary);
  border-radius: var(--radius-ctrl);
  padding: 8px 14px;
  font-family: inherit;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  box-shadow: inset 0 1px 0 var(--glass-specular);
  transition: background-color var(--dur-fast) var(--ease-silk),
              border-color var(--dur-fast) var(--ease-silk),
              transform var(--dur-fast) var(--ease-silk),
              box-shadow var(--dur-fast) var(--ease-silk);
}
.btn:hover:not(:disabled) {
  background: var(--glass-surface);
  border-color: var(--accent-ring);
}
.btn:active:not(:disabled) { transform: scale(0.98); }
.btn:disabled { opacity: 0.52; cursor: not-allowed; }
.btn-primary {
  background: var(--accent);
  color: var(--accent-ink);
  border-color: transparent;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.34), 0 6px 16px var(--accent-ring);
}
.btn-primary:hover:not(:disabled) {
  background: var(--accent-hover);
  border-color: transparent;
}
.btn-sm { padding: 5px 11px; font-size: 12px; }
.btn-danger-outline {
  color: var(--err-ink);
  border-color: var(--err-bd);
  background: var(--err-bg);
  box-shadow: none;
}
.btn-danger-outline:hover:not(:disabled) {
  background: var(--err-bd);
}
.chk {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12.5px;
  font-weight: 500;
  color: var(--ink-secondary);
  background: var(--glass-input);
  border: 1px solid var(--glass-border-outer);
  border-radius: var(--radius-ctrl);
  padding: 7px 11px;
  cursor: pointer;
  user-select: none;
}
.chk input { accent-color: var(--accent); cursor: pointer; }
.banner {
  display: none;
  border-radius: var(--radius-card);
  padding: 11px 15px;
  margin-bottom: 14px;
  font-size: 13px;
  font-weight: 600;
  border: 1px solid transparent;
  backdrop-filter: blur(var(--glass-blur));
}
.banner.show { display: block; }
.banner.ok { background: var(--ok-bg); color: var(--ok-ink); border-color: var(--ok-bd); }
.banner.err { background: var(--err-bg); color: var(--err-ink); border-color: var(--err-bd); }
.banner.info { background: var(--info-bg); color: var(--info-ink); border-color: var(--info-bd); }
.view-pane { display: none; }
.view-pane.active {
  display: block;
  animation: fadeSlide var(--dur-mid) var(--ease-silk);
}
@keyframes fadeSlide {
  from { opacity: 0; transform: translateY(5px); }
  to { opacity: 1; transform: translateY(0); }
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}
.kpi {
  background: var(--glass-surface);
  backdrop-filter: blur(var(--glass-blur)) saturate(165%);
  -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(165%);
  border: 1px solid var(--glass-border-outer);
  box-shadow: inset 0 1px 0 var(--glass-specular), var(--glass-shadow);
  border-radius: var(--radius-card);
  padding: 14px 16px;
}
.kpi .k { font-size: 12px; color: var(--ink-muted); font-weight: 500; }
.kpi .v {
  font-size: 17px;
  font-weight: 700;
  margin-top: 4px;
  color: var(--ink-primary);
  word-break: break-word;
}
.layout-2 {
  display: grid;
  grid-template-columns: 1.35fr 1fr;
  gap: 16px;
  margin-bottom: 16px;
}
.card {
  background: var(--glass-surface);
  backdrop-filter: blur(var(--glass-blur)) saturate(170%);
  -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(170%);
  border: 1px solid var(--glass-border-outer);
  box-shadow: inset 0 1px 0 var(--glass-specular), var(--glass-shadow);
  border-radius: var(--radius-panel);
  padding: 18px 20px;
  margin-bottom: 16px;
}
.layout-2 .card { margin-bottom: 0; }
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 13px;
}
.card h2 {
  margin: 0;
  font-size: 15.5px;
  font-weight: 700;
  letter-spacing: -0.01em;
  color: var(--ink-primary);
}
.badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 600;
  border: 1px solid transparent;
  white-space: nowrap;
}
.badge-ok { background: var(--ok-bg); color: var(--ok-ink); border-color: var(--ok-bd); }
.badge-warn { background: var(--warn-bg); color: var(--warn-ink); border-color: var(--warn-bd); }
.badge-error { background: var(--err-bg); color: var(--err-ink); border-color: var(--err-bd); }
.badge-info { background: var(--info-bg); color: var(--info-ink); border-color: var(--info-bd); }
.badge-muted { background: var(--mut-bg); color: var(--mut-ink); border-color: var(--mut-bd); }
.pill {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--glass-subtle);
  color: var(--ink-secondary);
  font-size: 12px;
  border: 1px solid var(--glass-border-outer);
}
.pill-list { display: flex; flex-wrap: wrap; gap: 6px; }
.finding {
  border: 1px solid var(--glass-border-outer);
  border-left-width: 4px;
  border-radius: var(--radius-card);
  padding: 13px 15px;
  margin-bottom: 10px;
  background: var(--glass-surface-strong);
  box-shadow: inset 0 1px 0 var(--glass-specular);
}
.finding:last-child { margin-bottom: 0; }
.finding.critical { border-left-color: var(--err-ink); }
.finding.warning { border-left-color: var(--warn-ink); }
.finding.info { border-left-color: var(--info-ink); }
.finding-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 8px;
  flex-wrap: wrap;
}
.finding-title { font-weight: 700; font-size: 14px; color: var(--ink-primary); }
.finding-desc { margin: 7px 0; font-size: 13px; color: var(--ink-secondary); }
.finding-list { margin: 5px 0 0; padding-left: 18px; font-size: 12.5px; color: var(--ink-secondary); }
.finding-sub-label {
  font-size: 11.5px;
  font-weight: 600;
  color: var(--ink-muted);
  margin-top: 8px;
}
.fix-item {
  border: 1px solid var(--glass-border-outer);
  border-radius: var(--radius-card);
  padding: 12px 14px;
  margin-bottom: 10px;
  background: var(--glass-surface-strong);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.fix-item:last-child { margin-bottom: 0; }
.fix-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.fix-title { font-weight: 700; font-size: 13.5px; color: var(--ink-primary); }
.fix-desc { font-size: 12.5px; color: var(--ink-secondary); }
.fix-note {
  font-size: 12px;
  padding: 4px 9px;
  border-radius: 7px;
  display: inline-block;
  align-self: flex-start;
}
.fix-note.warn { background: var(--warn-bg); color: var(--warn-ink); border: 1px solid var(--warn-bd); }
.fix-note.blocked { background: var(--err-bg); color: var(--err-ink); border: 1px solid var(--err-bd); }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td {
  text-align: left;
  padding: 10px 10px;
  border-bottom: 1px solid var(--glass-border-outer);
  vertical-align: top;
}
th {
  color: var(--ink-muted);
  font-size: 11.5px;
  font-weight: 700;
  white-space: nowrap;
}
tr:last-child td { border-bottom: none; }
.seg-tabs {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 4px;
  padding: 4px;
  background: var(--glass-subtle);
  border: 1px solid var(--glass-border-outer);
  border-radius: var(--radius-ctrl);
  margin-bottom: 14px;
}
.tab-btn {
  appearance: none;
  border: 1px solid transparent;
  background: transparent;
  color: var(--ink-secondary);
  padding: 6px 13px;
  border-radius: calc(var(--radius-ctrl) - 2px);
  font-family: inherit;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
  transition: background-color var(--dur-fast) var(--ease-silk), color var(--dur-fast) var(--ease-silk);
}
.tab-btn:hover { color: var(--ink-primary); }
.tab-btn.active {
  background: var(--glass-surface-strong);
  color: var(--accent);
  border-color: var(--glass-border-outer);
  box-shadow: 0 2px 6px rgba(15, 32, 56, 0.06);
}
.tab-panel { display: none; }
.tab-panel.active { display: block; }
.kv {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  padding: 10px 12px;
  background: var(--glass-subtle);
  border: 1px solid var(--glass-border-outer);
  border-radius: var(--radius-ctrl);
  margin-bottom: 12px;
  font-size: 12.5px;
}
.sub-h {
  margin: 14px 0 7px;
  font-size: 12.5px;
  font-weight: 700;
  color: var(--ink-muted);
}
.snap-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  border: 1px solid var(--glass-border-outer);
  border-radius: var(--radius-card);
  padding: 11px 14px;
  margin-bottom: 8px;
  background: var(--glass-surface-strong);
}
.snap-row:last-child { margin-bottom: 0; }
.muted { color: var(--ink-muted); font-size: 12.5px; }
.empty-ok {
  background: var(--ok-bg);
  color: var(--ok-ink);
  border: 1px solid var(--ok-bd);
  border-radius: var(--radius-card);
  padding: 13px 15px;
  font-weight: 600;
  font-size: 13.5px;
}
.drawer-mask {
  position: fixed;
  inset: 0;
  background: rgba(11, 17, 26, 0.28);
  backdrop-filter: blur(4px);
  z-index: 40;
  opacity: 0;
  pointer-events: none;
  transition: opacity var(--dur-mid) var(--ease-silk);
}
.drawer-mask.open { opacity: 1; pointer-events: auto; }
.theme-drawer {
  position: fixed;
  top: 14px;
  right: 14px;
  bottom: 14px;
  width: 360px;
  max-width: calc(100vw - 28px);
  background: var(--glass-surface-strong);
  backdrop-filter: blur(calc(var(--glass-blur) + 6px)) saturate(185%);
  -webkit-backdrop-filter: blur(calc(var(--glass-blur) + 6px)) saturate(185%);
  border: 1px solid var(--glass-border-outer);
  box-shadow: inset 0 1px 0 var(--glass-specular), 0 24px 60px rgba(10, 20, 40, 0.22);
  border-radius: var(--radius-panel);
  z-index: 50;
  display: flex;
  flex-direction: column;
  transform: translateX(calc(100% + 28px));
  transition: transform var(--dur-mid) var(--ease-silk);
}
.theme-drawer.open { transform: translateX(0); }
.drawer-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px 18px;
  border-bottom: 1px solid var(--glass-border-outer);
}
.drawer-head h3 { margin: 0; font-size: 15.5px; font-weight: 700; }
.drawer-body {
  padding: 16px 18px;
  overflow-y: auto;
  flex: 1;
}
.theme-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 9px;
  margin-bottom: 18px;
}
.theme-tile {
  appearance: none;
  border: 1px solid var(--glass-border-outer);
  border-radius: var(--radius-card);
  padding: 10px 11px;
  background: var(--glass-subtle);
  color: var(--ink-primary);
  text-align: left;
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 5px;
  transition: border-color var(--dur-fast) var(--ease-silk), transform var(--dur-fast) var(--ease-silk);
}
.theme-tile:hover { border-color: var(--accent-ring); }
.theme-tile:active { transform: scale(0.98); }
.theme-tile.active {
  border-color: var(--accent);
  box-shadow: 0 0 0 2px var(--accent-ring);
}
.theme-preview {
  height: 28px;
  border-radius: 7px;
  border: 1px solid rgba(128, 128, 128, 0.18);
  display: flex;
  align-items: center;
  justify-content: flex-end;
  padding: 0 8px;
}
.theme-preview-dot {
  width: 12px;
  height: 12px;
  border-radius: 999px;
}
.theme-tile-name { font-size: 12px; font-weight: 700; line-height: 1.3; }
.theme-tile-desc { font-size: 11px; color: var(--ink-muted); line-height: 1.35; }
.slider-group {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--glass-border-outer);
}
.slider-row { display: flex; flex-direction: column; gap: 5px; }
.slider-label {
  display: flex;
  justify-content: space-between;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--ink-secondary);
}
.slider-row input[type="range"] {
  width: 100%;
  accent-color: var(--accent);
  cursor: pointer;
}
.drawer-foot {
  padding: 12px 18px;
  border-top: 1px solid var(--glass-border-outer);
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}
footer {
  text-align: center;
  color: var(--ink-muted);
  font-size: 12px;
  margin-top: 18px;
}
@media (max-width: 920px) {
  .app-shell { grid-template-columns: 1fr; }
  .sidebar {
    position: static;
    height: auto;
    border-right: none;
    border-bottom: 1px solid var(--glass-border-outer);
    padding: 14px;
  }
  .nav-list { flex-direction: row; flex-wrap: wrap; }
  .nav-item { width: auto; flex: 1 1 130px; }
  .main-area { padding: 14px 14px 36px; }
  .layout-2 { grid-template-columns: 1fr; }
}
""".strip()

_WEB_JS = r"""
(() => {
  "use strict";

  const STORAGE_THEME_KEY = "proxylens_ice_theme_v1";

  const BUILTIN_THEMES = [
    {
      id: "ice-mist",
      name: "丝滑冰雾 · 冰川蓝",
      desc: "苹果旗舰浅色磨砂冰雾，澄澈通透",
      mode: "light",
      accent: "#0071E3",
      canvas: "#EBF1F8",
      mist: "#D2E3F8",
      surface: "#FFFFFF",
      glassOpacity: 0.72,
      blur: 24,
      radius: 16,
      motion: "silky",
    },
    {
      id: "titanium-silver",
      name: "原色钛金属 · 极简银",
      desc: "冷冽矿物银灰，低饱和精密工业感",
      mode: "light",
      accent: "#3A424D",
      canvas: "#EFEFED",
      mist: "#DFE2E6",
      surface: "#FFFFFF",
      glassOpacity: 0.78,
      blur: 20,
      radius: 14,
      motion: "silky",
    },
    {
      id: "alpine-mist",
      name: "松针青雾 · 雅致绿",
      desc: "清透冰青雾气配深松绿，久看不累",
      mode: "light",
      accent: "#166A52",
      canvas: "#ECF3F0",
      mist: "#D3EAE1",
      surface: "#FFFFFF",
      glassOpacity: 0.74,
      blur: 22,
      radius: 16,
      motion: "silky",
    },
    {
      id: "porcelain-amber",
      name: "暖瓷薄雾 · 琥珀棕",
      desc: "柔润瓷白纸面配暖琥珀强调色",
      mode: "light",
      accent: "#A85513",
      canvas: "#F4F0EA",
      mist: "#EBDCC9",
      surface: "#FFFFFF",
      glassOpacity: 0.78,
      blur: 20,
      radius: 16,
      motion: "silky",
    },
    {
      id: "midnight-frost",
      name: "星夜深空 · 暗色冰雾",
      desc: "旗舰暗色磨砂玻璃配冰川澄蓝",
      mode: "dark",
      accent: "#5AC8FA",
      canvas: "#0B111A",
      mist: "#162A42",
      surface: "#151F2E",
      glassOpacity: 0.72,
      blur: 24,
      radius: 16,
      motion: "silky",
    },
    {
      id: "obsidian-indigo",
      name: "深空钛黑 · 极光蓝",
      desc: "深邃石墨钛黑配澄澈极光靛蓝",
      mode: "dark",
      accent: "#7AA2FF",
      canvas: "#101218",
      mist: "#1F263B",
      surface: "#181C26",
      glassOpacity: 0.78,
      blur: 22,
      radius: 14,
      motion: "silky",
    },
  ];

  function hexToRgb(hex) {
    const clean = String(hex || "#0071E3").replace("#", "").trim();
    const full = clean.length === 3
      ? clean.split("").map((c) => c + c).join("")
      : clean.padEnd(6, "0").slice(0, 6);
    const num = parseInt(full, 16);
    if (Number.isNaN(num)) return { r: 0, g: 113, b: 227 };
    return { r: (num >> 16) & 255, g: (num >> 8) & 255, b: num & 255 };
  }

  function rgba(hex, alpha) {
    const { r, g, b } = hexToRgb(hex);
    return "rgba(" + r + ", " + g + ", " + b + ", " + alpha + ")";
  }

  function shiftHex(hex, amount) {
    const { r, g, b } = hexToRgb(hex);
    const clamp = (v) => Math.max(0, Math.min(255, Math.round(v)));
    const toHex = (v) => clamp(v).toString(16).padStart(2, "0");
    return "#" + toHex(r + amount) + toHex(g + amount) + toHex(b + amount);
  }

  function relLum(hex) {
    const { r, g, b } = hexToRgb(hex);
    const srgb = [r, g, b].map((v) => {
      const c = v / 255;
      return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * srgb[0] + 0.7152 * srgb[1] + 0.0722 * srgb[2];
  }

  function pickReadableInk(bgHex) {
    const lBg = relLum(bgHex);
    const cW = (1.0 + 0.05) / (lBg + 0.05);
    const cD = (lBg + 0.05) / (relLum("#0B121B") + 0.05);
    return cW >= cD ? "#FFFFFF" : "#0B121B";
  }

  function loadTheme() {
    try {
      const raw = window.localStorage.getItem(STORAGE_THEME_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object") {
          const base = BUILTIN_THEMES.find((x) => x.id === parsed.id) || BUILTIN_THEMES[0];
          return Object.assign({}, base, parsed);
        }
      }
    } catch (_e) {}
    return Object.assign({}, BUILTIN_THEMES[0]);
  }

  let currentTheme = loadTheme();

  function applyTheme(theme, persist) {
    const t = Object.assign({}, BUILTIN_THEMES[0], theme);
    currentTheme = t;
    const isDark = t.mode === "dark";
    const root = document.documentElement;
    const opacity = Math.max(0.55, Math.min(0.96, Number(t.glassOpacity != null ? t.glassOpacity : 0.72)));
    const blur = Math.max(0, Math.min(36, Number(t.blur != null ? t.blur : 24)));
    const radius = Math.max(8, Math.min(22, Number(t.radius != null ? t.radius : 16)));
    const accentInk = pickReadableInk(t.accent);
    const accentHover = isDark ? shiftHex(t.accent, 18) : shiftHex(t.accent, -18);

    root.style.colorScheme = isDark ? "dark" : "light";
    root.dataset.themeMode = t.mode;
    root.dataset.motion = t.motion === "reduced" ? "reduced" : "silky";

    const vars = {
      "--bg-canvas": t.canvas,
      "--bg-mist-1": rgba(t.mist, isDark ? 0.68 : 0.85),
      "--bg-mist-2": rgba(t.accent, isDark ? 0.16 : 0.09),
      "--glass-surface": rgba(t.surface, opacity),
      "--glass-surface-strong": rgba(t.surface, Math.min(0.98, opacity + 0.16)),
      "--glass-sidebar": rgba(t.surface, Math.min(0.92, opacity + 0.06)),
      "--glass-subtle": isDark ? "rgba(255, 255, 255, 0.05)" : "rgba(255, 255, 255, 0.48)",
      "--glass-input": isDark ? "rgba(10, 16, 26, 0.62)" : "rgba(255, 255, 255, 0.78)",
      "--glass-border": isDark ? "rgba(255, 255, 255, 0.11)" : "rgba(255, 255, 255, 0.76)",
      "--glass-border-outer": isDark ? "rgba(255, 255, 255, 0.09)" : "rgba(15, 32, 56, 0.08)",
      "--glass-specular": isDark ? "rgba(255, 255, 255, 0.14)" : "rgba(255, 255, 255, 0.92)",
      "--glass-shadow": isDark
        ? "0 14px 36px rgba(0, 0, 0, 0.36), 0 1px 2px rgba(0, 0, 0, 0.25)"
        : "0 10px 30px rgba(15, 32, 56, 0.06), 0 1px 2px rgba(15, 32, 56, 0.04)",
      "--glass-blur": blur + "px",
      "--ink-primary": isDark ? "#EEF4FC" : "#111C2A",
      "--ink-secondary": isDark ? "#B4C2D6" : "#44546A",
      "--ink-muted": isDark ? "#7F91AB" : "#6B7C93",
      "--accent": t.accent,
      "--accent-hover": accentHover,
      "--accent-ink": accentInk,
      "--accent-soft": rgba(t.accent, isDark ? 0.18 : 0.11),
      "--accent-ring": rgba(t.accent, isDark ? 0.38 : 0.28),
      "--ok-ink": isDark ? "#4ADE80" : "#157347",
      "--ok-bg": isDark ? "rgba(34, 197, 94, 0.16)" : "rgba(21, 115, 71, 0.11)",
      "--ok-bd": isDark ? "rgba(74, 222, 128, 0.32)" : "rgba(21, 115, 71, 0.28)",
      "--warn-ink": isDark ? "#FBBF24" : "#A16207",
      "--warn-bg": isDark ? "rgba(245, 158, 11, 0.16)" : "rgba(217, 119, 6, 0.12)",
      "--warn-bd": isDark ? "rgba(251, 191, 36, 0.32)" : "rgba(217, 119, 6, 0.30)",
      "--err-ink": isDark ? "#F87171" : "#B42318",
      "--err-bg": isDark ? "rgba(239, 68, 68, 0.16)" : "rgba(180, 35, 24, 0.11)",
      "--err-bd": isDark ? "rgba(248, 113, 113, 0.34)" : "rgba(180, 35, 24, 0.28)",
      "--info-ink": t.accent,
      "--info-bg": rgba(t.accent, isDark ? 0.18 : 0.11),
      "--info-bd": rgba(t.accent, isDark ? 0.36 : 0.26),
      "--radius-panel": radius + "px",
      "--radius-card": Math.max(8, radius - 4) + "px",
      "--radius-ctrl": Math.max(6, radius - 6) + "px",
    };
    Object.keys(vars).forEach((k) => root.style.setProperty(k, vars[k]));

    if (persist !== false) {
      try {
        window.localStorage.setItem(STORAGE_THEME_KEY, JSON.stringify(t));
      } catch (_e) {}
    }
    syncThemeControls();
  }

  function syncThemeControls() {
    const label = document.getElementById("theme-current-name");
    if (label) label.textContent = currentTheme.name || "丝滑冰雾";
    const op = document.getElementById("sl-opacity");
    const bl = document.getElementById("sl-blur");
    const rd = document.getElementById("sl-radius");
    const mt = document.getElementById("chk-motion-reduced");
    if (op) {
      op.value = String(Math.round((currentTheme.glassOpacity || 0.72) * 100));
      const v = document.getElementById("val-opacity");
      if (v) v.textContent = op.value + "%";
    }
    if (bl) {
      bl.value = String(Math.round(currentTheme.blur != null ? currentTheme.blur : 24));
      const v = document.getElementById("val-blur");
      if (v) v.textContent = bl.value + "px";
    }
    if (rd) {
      rd.value = String(Math.round(currentTheme.radius != null ? currentTheme.radius : 16));
      const v = document.getElementById("val-radius");
      if (v) v.textContent = rd.value + "px";
    }
    if (mt) mt.checked = currentTheme.motion === "reduced";
    document.querySelectorAll(".theme-tile").forEach((tile) => {
      tile.classList.toggle("active", tile.dataset.themeId === currentTheme.id);
    });
  }

  const tokenMeta = document.querySelector('meta[name="proxylens-token"]');
  const CSRF_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";

  const LAYER_ORDER = ["wininet", "winhttp", "env", "git", "npm", "pip", "wsl2"];
  const LAYER_LABELS = {
    wininet: "WinINet 系统代理",
    winhttp: "WinHTTP 服务代理",
    env: "环境变量",
    git: "Git",
    npm: "npm",
    pip: "pip",
    wsl2: "WSL2",
  };
  const STATUS_META = {
    ok: ["正常", "badge-ok"],
    warn: ["警告", "badge-warn"],
    error: ["异常", "badge-error"],
    info: ["提示", "badge-info"],
    skipped: ["跳过", "badge-muted"],
  };
  const SEV_META = {
    critical: ["严重", "badge-error"],
    warning: ["警告", "badge-warn"],
    info: ["提示", "badge-info"],
  };
  const PATH_LABELS = {
    direct: "直连",
    via_proxy: "经代理",
    os_default_route_via_tun: "TUN 默认路由",
  };
  const GROUP_LABELS = {
    domestic: "国内",
    international: "国际",
    custom: "自定义",
  };

  let busy = false;
  let activeView = "overview";
  let activeTab = "l1";
  let currentReport = null;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function makeBadge(status) {
    const meta = STATUS_META[status] || [status || "未知", "badge-muted"];
    return el("span", "badge " + meta[1], meta[0]);
  }

  function formatHostPort(address, port) {
    const addr = String(address || "");
    if (addr.indexOf(":") !== -1 && addr.indexOf("[") === -1) {
      return "[" + addr + "]:" + port;
    }
    return addr + ":" + port;
  }

  function showBanner(kind, message) {
    const b = document.getElementById("banner");
    b.className = "banner show " + kind;
    b.textContent = message;
  }

  function hideBanner() {
    const b = document.getElementById("banner");
    b.className = "banner";
    b.textContent = "";
  }

  function setBusy(state, label) {
    busy = state;
    const btn = document.getElementById("btn-diagnose");
    btn.disabled = state;
    btn.textContent = state ? (label || "体检中…") : "开始 / 重新体检";
    document.querySelectorAll(".js-action-btn").forEach((b) => {
      b.disabled = state || b.dataset.locked === "1";
    });
  }

  async function apiGet(path) {
    const resp = await fetch(path, { method: "GET", credentials: "same-origin" });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ("HTTP " + resp.status));
    return data;
  }

  async function apiPost(path, payload) {
    const resp = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-ProxyLens-Token": CSRF_TOKEN,
      },
      body: JSON.stringify(payload || {}),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ("HTTP " + resp.status));
    return data;
  }

  function switchView(viewId) {
    activeView = viewId;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      const on = btn.dataset.view === activeView;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-current", on ? "page" : "false");
    });
    document.querySelectorAll(".view-pane").forEach((pane) => {
      pane.classList.toggle("active", pane.id === "view-" + activeView);
    });
  }

  function switchTab(tabId) {
    activeTab = tabId;
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const isActive = b.dataset.tab === activeTab;
      b.classList.toggle("active", isActive);
      b.setAttribute("aria-selected", isActive ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === "tab-" + activeTab);
    });
  }

  function computeHealth(report) {
    const findings = Array.isArray(report.findings) ? report.findings : [];
    if (findings.some((f) => f && f.severity === "critical")) return ["严重异常", "badge-error"];
    for (const k of ["l1", "l2", "l3", "l4", "l5"]) {
      if (report[k] && report[k].status === "error") return ["存在异常", "badge-error"];
    }
    if (findings.some((f) => f && f.severity === "warning")) return ["存在警告", "badge-warn"];
    for (const k of ["l1", "l2", "l3", "l4", "l5"]) {
      if (report[k] && report[k].status === "warn") return ["存在警告", "badge-warn"];
    }
    return ["链路健康", "badge-ok"];
  }

  function renderNavBadges(report) {
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const actions = Array.isArray(report.fix_actions) ? report.fix_actions : [];
    const critCount = findings.filter((f) => f && f.severity === "critical").length;
    const fBadge = document.getElementById("nav-badge-findings");
    if (fBadge) {
      fBadge.textContent = String(findings.length);
      fBadge.className = "nav-count " + (critCount > 0 ? "has-crit" : (findings.length > 0 ? "has-warn" : "has-ok"));
    }
    const safeCount = actions.filter((a) => a && Boolean(a.safe_auto)).length;
    const xBadge = document.getElementById("nav-badge-fixes");
    if (xBadge) {
      xBadge.textContent = String(safeCount);
      xBadge.className = "nav-count " + (safeCount > 0 ? "has-warn" : "has-ok");
    }
  }

  function renderKpis(report) {
    const grid = document.getElementById("kpi-grid");
    clear(grid);
    const meta = report.meta || {};
    const l5 = report.l5 || {};
    const topo = l5.topology_mode === "tun_default_route" ? "TUN 接管默认路由" : "标准双路对照";
    const health = computeHealth(report);
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const cards = [
      { k: "综合体检状态", node: el("span", "badge " + health[1], health[0]) },
      { k: "识别根因 / 耗时", v: findings.length + " 项 · " + (report.duration_ms || 0) + " ms", mono: true },
      { k: "当前活跃代理", v: meta.active_proxy || "未检测到活跃代理", mono: true },
      { k: "网络拓扑模式", v: topo, mono: false },
    ];
    for (const c of cards) {
      const box = el("div", "kpi");
      box.appendChild(el("div", "k", c.k));
      const v = el("div", c.mono ? "v mono" : "v");
      if (c.node) v.appendChild(c.node);
      else v.textContent = c.v;
      box.appendChild(v);
      grid.appendChild(box);
    }
  }

  function renderFindings(report) {
    const box = document.getElementById("findings-box");
    clear(box);
    const findings = Array.isArray(report.findings) ? report.findings : [];
    if (!findings.length) {
      box.appendChild(el("div", "empty-ok", "当前本地代理链路未发现异常，直连与代理均处于健康状态。"));
      return;
    }
    for (const f of findings) {
      const sev = f.severity || "info";
      const sevMeta = SEV_META[sev] || ["提示", "badge-info"];
      const card = el("div", "finding " + sev);
      const head = el("div", "finding-head");
      head.appendChild(el("div", "finding-title", f.title || f.id || "诊断项"));
      const tags = el("div", "pill-list");
      tags.appendChild(el("span", "badge " + sevMeta[1], sevMeta[0]));
      if (f.layer) tags.appendChild(el("span", "pill mono", f.layer));
      if (f.recommended_fix_id) tags.appendChild(el("span", "badge badge-info mono", "可修复: " + f.recommended_fix_id));
      head.appendChild(tags);
      card.appendChild(head);
      if (f.explanation) card.appendChild(el("p", "finding-desc", f.explanation));
      if (Array.isArray(f.evidence) && f.evidence.length) {
        card.appendChild(el("div", "finding-sub-label", "实测证据"));
        const ul = el("ul", "finding-list mono");
        for (const item of f.evidence) ul.appendChild(el("li", "", item));
        card.appendChild(ul);
      }
      if (Array.isArray(f.manual_steps) && f.manual_steps.length) {
        card.appendChild(el("div", "finding-sub-label", "手工排查 / 建议步骤"));
        const ol = el("ol", "finding-list");
        for (const step of f.manual_steps) ol.appendChild(el("li", "", step));
        card.appendChild(ol);
      }
      box.appendChild(card);
    }
  }

  function renderFixesInto(box, report) {
    clear(box);
    const actions = Array.isArray(report.fix_actions) ? report.fix_actions : [];
    if (!actions.length) {
      box.appendChild(el("div", "empty-ok", "暂无需要执行的安全自动修复项。"));
      return;
    }
    for (const action of actions) {
      const item = el("div", "fix-item");
      const top = el("div", "fix-top");
      const left = el("div");
      left.appendChild(el("div", "fix-title", action.title || action.id));
      left.appendChild(el("span", "pill mono", action.id));
      top.appendChild(left);

      const canAuto = Boolean(action.safe_auto);
      const btn = el(
        "button",
        "btn btn-sm js-action-btn " + (canAuto ? "btn-primary" : ""),
        canAuto ? "执行安全修复" : "仅手工处理"
      );
      btn.type = "button";
      btn.dataset.locked = canAuto ? "0" : "1";
      btn.disabled = busy || !canAuto;
      if (canAuto) {
        btn.addEventListener("click", () => runFix(action));
      }
      top.appendChild(btn);
      item.appendChild(top);

      if (action.description) item.appendChild(el("div", "fix-desc", action.description));
      if (Array.isArray(action.targets) && action.targets.length) {
        item.appendChild(el("div", "muted mono", "目标：" + action.targets.join(", ")));
      }
      if (action.blocked_reason) {
        const cls = canAuto ? "fix-note warn" : "fix-note blocked";
        const prefix = canAuto ? "部分跳过提示：" : "受保护 / 不可自动执行：";
        item.appendChild(el("div", cls, prefix + action.blocked_reason));
      }
      box.appendChild(item);
    }
  }

  function renderLayerMatrix(report) {
    const tbody = document.getElementById("layer-matrix-body");
    clear(tbody);
    const l2 = report.l2 || {};
    const layers = Array.isArray(l2.layers) ? l2.layers : [];
    const byName = {};
    for (const entry of layers) {
      if (entry && entry.layer) byName[entry.layer] = entry;
    }
    for (const name of LAYER_ORDER) {
      const entry = byName[name];
      const tr = el("tr");
      tr.appendChild(el("td", "", LAYER_LABELS[name] || name));
      if (!entry) {
        const tdS = el("td"); tdS.appendChild(makeBadge("skipped")); tr.appendChild(tdS);
        tr.appendChild(el("td", "muted", "—"));
        tr.appendChild(el("td", "muted", "未采集"));
        tr.appendChild(el("td", "muted", "—"));
        tbody.appendChild(tr);
        continue;
      }
      const tdStatus = el("td");
      tdStatus.appendChild(makeBadge(entry.status));
      tr.appendChild(tdStatus);
      tr.appendChild(el("td", "", entry.enabled ? "已启用" : "未启用"));

      const tdEp = el("td", "mono");
      const eps = Array.isArray(entry.endpoints) ? entry.endpoints : [];
      if (!eps.length) {
        tdEp.appendChild(el("span", "muted", "无"));
      } else {
        for (const ep of eps) {
          const line = el("div");
          line.appendChild(document.createTextNode(ep.raw_redacted || "—"));
          if (ep.scope) {
            line.appendChild(document.createTextNode(" "));
            line.appendChild(el("span", "pill", ep.scope === "loopback" ? "回环" : "外部/局域网"));
          }
          if (ep.has_credentials) {
            line.appendChild(document.createTextNode(" "));
            line.appendChild(el("span", "badge badge-warn", "含凭证"));
          }
          tdEp.appendChild(line);
        }
      }
      tr.appendChild(tdEp);

      const extras = [];
      if (entry.pac_url) extras.push("PAC: " + entry.pac_url + (entry.pac_has_credentials ? "（含凭证）" : ""));
      if (entry.wpad_enabled === true) extras.push("WPAD: 开启");
      else if (entry.wpad_enabled === false) extras.push("WPAD: 关闭");
      if (Array.isArray(entry.bypass) && entry.bypass.length) extras.push("绕过: " + entry.bypass.join(", "));
      const details = entry.details || {};
      if (details.config_path) extras.push("配置: " + details.config_path);
      if (details.networkingMode) extras.push("networkingMode=" + details.networkingMode);
      if (details.autoProxy !== undefined) extras.push("autoProxy=" + details.autoProxy);
      if (entry.note) extras.push(entry.note);
      tr.appendChild(el("td", "mono muted", extras.length ? extras.join(" | ") : "—"));
      tbody.appendChild(tr);
    }
  }

  function renderSimpleTable(headers, rows) {
    const wrap = el("div", "table-wrap");
    const table = el("table");
    const thead = el("thead");
    const htr = el("tr");
    for (const h of headers) htr.appendChild(el("th", "", h));
    thead.appendChild(htr);
    table.appendChild(thead);
    const tbody = el("tbody");
    if (!rows.length) {
      const tr = el("tr");
      const td = el("td", "muted", "无记录");
      td.colSpan = headers.length;
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      for (const cells of rows) {
        const tr = el("tr");
        for (const c of cells) {
          const td = el("td", c && c.mono ? "mono" : "");
          if (c && c.node) td.appendChild(c.node);
          else td.textContent = c && c.text !== undefined ? String(c.text) : String(c ?? "—");
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  function renderDetailTabs(report) {
    const t1 = document.getElementById("tab-l1");
    clear(t1);
    const l1 = report.l1;
    if (!l1) {
      t1.appendChild(el("p", "muted", "未采集 L1 数据。"));
    } else {
      const kv = el("div", "kv");
      kv.appendChild(makeBadge(l1.status));
      kv.appendChild(el("span", "", "代理进程：" + ((l1.processes || []).length) + " 个"));
      kv.appendChild(el("span", "", "活跃代理端口：" + ((l1.active_proxy_ports || []).length) + " 个"));
      if (l1.note) kv.appendChild(el("span", "muted", l1.note));
      t1.appendChild(kv);
      if (Array.isArray(l1.processes) && l1.processes.length) {
        t1.appendChild(el("div", "sub-h", "检测到的代理相关进程"));
        const pills = el("div", "pill-list");
        for (const proc of l1.processes) {
          pills.appendChild(el("span", "pill mono", (proc.name || "?") + " (PID " + proc.pid + ")"));
        }
        t1.appendChild(pills);
      }
      t1.appendChild(el("div", "sub-h", "本地监听端口与协议握手"));
      const rows = (l1.listening_ports || []).map((p) => [
        { text: formatHostPort(p.address, p.port), mono: true },
        { text: (p.process_name || "未知") + " (PID " + p.pid + ")", mono: true },
        { text: p.is_proxy_process ? "代理进程" : "其他进程" },
        { text: (p.protocols || []).join(", ") || "—", mono: true },
        { text: p.handshake_error || "—", mono: true },
      ]);
      t1.appendChild(renderSimpleTable(["监听地址", "进程", "分类", "识别协议", "握手结果"], rows));
    }

    const t3 = document.getElementById("tab-l3");
    clear(t3);
    const l3 = report.l3;
    if (!l3) {
      t3.appendChild(el("p", "muted", "未采集 L3（快速模式跳过）。"));
    } else {
      const kv = el("div", "kv");
      kv.appendChild(makeBadge(l3.status));
      kv.appendChild(el("span", "", "TUN 激活：" + (l3.tun_active ? "是" : "否")));
      kv.appendChild(el("span", "", "TUN 接管默认路由：" + (l3.tun_owns_default_route ? "是" : "否")));
      kv.appendChild(el("span", "", "Fake-IP 路由：" + (l3.has_fake_ip_route ? "存在" : "无")));
      if (l3.note) kv.appendChild(el("span", "muted", l3.note));
      t3.appendChild(kv);
      if (Array.isArray(l3.metric_conflicts) && l3.metric_conflicts.length) {
        t3.appendChild(el("div", "sub-h", "路由 / 跃点冲突告警"));
        const ul = el("ul", "finding-list");
        for (const c of l3.metric_conflicts) ul.appendChild(el("li", "", c));
        t3.appendChild(ul);
      }
      t3.appendChild(el("div", "sub-h", "TUN / VPN 虚拟网卡"));
      const adapters = (l3.tun_adapters || []).concat(l3.vpn_adapters || []).map((a) => [
        { text: a.name || "—" },
        { text: a.description || "—" },
        { text: a.category || "—" },
        { text: a.status || "—" },
        { text: a.metric != null ? String(a.metric) : "—", mono: true },
      ]);
      t3.appendChild(renderSimpleTable(["网卡名", "描述", "类型", "状态", "跃点"], adapters));
      t3.appendChild(el("div", "sub-h", "默认路由（0.0.0.0/0）"));
      const rRows = (l3.default_routes || []).map((r) => [
        { text: r.destination, mono: true },
        { text: r.next_hop, mono: true },
        { text: r.interface_alias || "—" },
        { text: String(r.effective_metric), mono: true },
      ]);
      t3.appendChild(renderSimpleTable(["目标网段", "下一跳", "出口网卡", "综合跃点"], rRows));
    }

    const t4 = document.getElementById("tab-l4");
    clear(t4);
    const l4 = report.l4;
    if (!l4) {
      t4.appendChild(el("p", "muted", "未采集 L4（快速模式跳过）。"));
    } else {
      const kv = el("div", "kv");
      kv.appendChild(makeBadge(l4.status));
      kv.appendChild(el("span", "", "localhost IPv6 优先：" + (l4.localhost_ipv6_first ? "是" : "否")));
      kv.appendChild(el("span", "", "Fake-IP 检测：" + (l4.fake_ip_detected ? "是" : "否")));
      kv.appendChild(el("span", "", "Fake-IP 滞留：" + (l4.fake_ip_stale ? "是" : "否")));
      if (l4.note) kv.appendChild(el("span", "muted", l4.note));
      t4.appendChild(kv);
      const dRows = (l4.resolutions || []).map((r) => [
        { text: r.domain, mono: true },
        { text: (r.ips || []).join(", ") || "—", mono: true },
        { text: r.is_fake_ip ? "是" : "否" },
        { text: (r.duration_ms || 0) + " ms", mono: true },
        { text: r.error || "—", mono: true },
      ]);
      t4.appendChild(renderSimpleTable(["域名", "解析 IP", "Fake-IP", "耗时", "错误"], dRows));
      if (Array.isArray(l4.hosts_entries) && l4.hosts_entries.length) {
        t4.appendChild(el("div", "sub-h", "Hosts 条目（前 20 条）"));
        const hRows = l4.hosts_entries.slice(0, 20).map((h) => [
          { text: h.ip || "—", mono: true },
          { text: h.host || "—", mono: true },
        ]);
        t4.appendChild(renderSimpleTable(["IP 地址", "域名"], hRows));
      }
    }

    const t5 = document.getElementById("tab-l5");
    clear(t5);
    const l5 = report.l5;
    if (!l5) {
      t5.appendChild(el("p", "muted", "未采集 L5（快速模式跳过）。"));
    } else {
      const clock = l5.clock || {};
      const drift = clock.drift_seconds != null ? Number(clock.drift_seconds).toFixed(1) + " s" : "未知";
      const kv = el("div", "kv");
      kv.appendChild(makeBadge(l5.status));
      kv.appendChild(el("span", "mono", "时钟偏移：" + drift + "（" + (clock.source || "—") + "）"));
      kv.appendChild(el("span", "mono", "测速代理：" + (l5.proxy_used || "无")));
      if (l5.note) kv.appendChild(el("span", "muted", l5.note));
      t5.appendChild(kv);
      const allProbes = (l5.direct_probes || []).concat(l5.proxy_probes || []);
      const pRows = allProbes.map((p) => [
        { text: p.url, mono: true },
        { text: PATH_LABELS[p.path] || p.path },
        { text: GROUP_LABELS[p.group] || p.group },
        { node: el("span", "badge " + (p.ok ? "badge-ok" : "badge-error"), p.ok ? "连通" : "失败") },
        { text: (p.latency_ms || 0) + " ms", mono: true },
        { text: p.error || (p.status_code != null ? "HTTP " + p.status_code : "—"), mono: true },
      ]);
      t5.appendChild(renderSimpleTable(["目标 URL", "路径", "分组", "结果", "耗时", "状态 / 错误"], pRows));
    }
  }

  function renderSnapshots(snapshots) {
    const box = document.getElementById("snapshots-box");
    clear(box);
    const list = Array.isArray(snapshots) ? snapshots : [];
    if (!list.length) {
      box.appendChild(el("p", "muted", "暂无历史修复快照。"));
      return;
    }
    for (const s of list) {
      const row = el("div", "snap-row");
      const info = el("div");
      info.appendChild(el("div", "fix-title", (s.action_id || "未知动作") + " · " + (s.created_at || "")));
      const summary = Array.isArray(s.changes_summary) ? s.changes_summary.join("；") : "";
      if (summary) info.appendChild(el("div", "muted", summary));
      info.appendChild(el("div", "muted mono", s.path || ""));
      row.appendChild(info);

      const btn = el("button", "btn btn-sm btn-danger-outline js-action-btn", "一键回滚");
      btn.type = "button";
      btn.disabled = busy;
      btn.addEventListener("click", () => runRollback(s));
      row.appendChild(btn);
      box.appendChild(row);
    }
  }

  function renderReport(report) {
    currentReport = report;
    renderNavBadges(report);
    renderKpis(report);
    renderFindings(report);
    renderFixesInto(document.getElementById("fixes-overview-box"), report);
    renderFixesInto(document.getElementById("fixes-full-box"), report);
    renderLayerMatrix(report);
    renderDetailTabs(report);
  }

  function buildThemeDrawer() {
    const grid = document.getElementById("theme-grid");
    clear(grid);
    for (const preset of BUILTIN_THEMES) {
      const tile = el("button", "theme-tile");
      tile.type = "button";
      tile.dataset.themeId = preset.id;
      const preview = el("div", "theme-preview");
      preview.style.background = "linear-gradient(135deg, " + preset.canvas + " 0%, " + preset.mist + " 100%)";
      const dot = el("span", "theme-preview-dot");
      dot.style.background = preset.accent;
      preview.appendChild(dot);
      tile.appendChild(preview);
      tile.appendChild(el("div", "theme-tile-name", preset.name));
      tile.appendChild(el("div", "theme-tile-desc", preset.desc));
      tile.addEventListener("click", () => applyTheme(preset, true));
      grid.appendChild(tile);
    }

    const op = document.getElementById("sl-opacity");
    const bl = document.getElementById("sl-blur");
    const rd = document.getElementById("sl-radius");
    const mt = document.getElementById("chk-motion-reduced");
    op.addEventListener("input", () => applyTheme(Object.assign({}, currentTheme, { glassOpacity: Number(op.value) / 100 }), true));
    bl.addEventListener("input", () => applyTheme(Object.assign({}, currentTheme, { blur: Number(bl.value) }), true));
    rd.addEventListener("input", () => applyTheme(Object.assign({}, currentTheme, { radius: Number(rd.value) }), true));
    mt.addEventListener("change", () => applyTheme(Object.assign({}, currentTheme, { motion: mt.checked ? "reduced" : "silky" }), true));

    document.getElementById("btn-theme-reset").addEventListener("click", () => applyTheme(BUILTIN_THEMES[0], true));
  }

  function toggleThemeDrawer(open) {
    document.getElementById("drawer-mask").classList.toggle("open", open);
    document.getElementById("theme-drawer").classList.toggle("open", open);
  }

  async function runDiagnose() {
    if (busy) return;
    hideBanner();
    setBusy(true, "体检中…");
    try {
      const report = await apiPost("/api/diagnose", {});
      renderReport(report);
      showBanner("ok", "全链路体检完成，总耗时 " + (report.duration_ms || 0) + " ms。");
    } catch (err) {
      showBanner("err", "体检失败：" + err.message);
    } finally {
      setBusy(false);
    }
  }

  async function runFix(action) {
    if (busy || !action.safe_auto) return;
    if (!window.confirm("确认执行安全修复「" + (action.title || action.id) + "」？执行前将先写入本地原子快照。")) {
      return;
    }
    setBusy(true, "修复中…");
    try {
      const resp = await apiPost("/api/fix", { action_id: action.id });
      if (resp.report) renderReport(resp.report);
      if (resp.snapshots) renderSnapshots(resp.snapshots);
      const res = resp.result || {};
      showBanner(res.ok ? "ok" : "err", res.message || (res.ok ? "修复成功" : "修复未执行"));
    } catch (err) {
      showBanner("err", "修复请求失败：" + err.message);
    } finally {
      setBusy(false);
    }
  }

  async function runRollback(snap) {
    if (busy) return;
    if (!window.confirm("确认回滚快照「" + (snap.action_id || snap.id) + "」？")) {
      return;
    }
    setBusy(true, "回滚中…");
    try {
      const resp = await apiPost("/api/rollback", { snapshot_path: snap.path });
      if (resp.report) renderReport(resp.report);
      if (resp.snapshots) renderSnapshots(resp.snapshots);
      const res = resp.result || {};
      showBanner(res.ok ? "ok" : "err", res.message || (res.ok ? "回滚成功" : "回滚失败"));
    } catch (err) {
      showBanner("err", "回滚请求失败：" + err.message);
    } finally {
      setBusy(false);
    }
  }

  function exportHtml() {
    const shareSafe = document.getElementById("chk-share-safe").checked ? "1" : "0";
    window.location.href = "/api/export/html?share_safe=" + shareSafe;
  }

  async function init() {
    buildThemeDrawer();
    applyTheme(currentTheme, false);

    document.getElementById("btn-diagnose").addEventListener("click", runDiagnose);
    document.getElementById("btn-export").addEventListener("click", exportHtml);
    document.getElementById("btn-open-theme").addEventListener("click", () => toggleThemeDrawer(true));
    document.getElementById("btn-close-theme").addEventListener("click", () => toggleThemeDrawer(false));
    document.getElementById("drawer-mask").addEventListener("click", () => toggleThemeDrawer(false));

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") toggleThemeDrawer(false);
    });

    setBusy(true, "加载中…");
    try {
      const [report, snapResp] = await Promise.all([apiGet("/api/report"), apiGet("/api/snapshots")]);
      renderReport(report);
      renderSnapshots(snapResp.snapshots || []);
    } catch (err) {
      showBanner("err", "初始化加载失败：" + err.message);
    } finally {
      setBusy(false);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
""".strip()

_BRAND_SVG = (
    '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<circle cx="11" cy="11" r="7"></circle>'
    '<path d="M20 20l-3.8-3.8"></path>'
    '<path d="M8.2 11.2l1.9 1.9 3.8-4.2"></path>'
    "</svg>"
)


def render_web_ui(csrf_token: str) -> str:
    """Render the zero-CDN Apple Ice-Mist localhost workbench HTML with escaped CSRF token."""
    escaped_token = html.escape(csrf_token, quote=True)
    escaped_ver = html.escape(__version__, quote=True)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN" data-theme-mode="light" data-motion="silky">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'<meta name="proxylens-token" content="{escaped_token}">\n'
        "<title>通不通 · ProxyLens 本地代理体检台</title>\n"
        f"<style>{_WEB_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '<div class="frost-backdrop" aria-hidden="true"></div>\n'
        '<div class="app-shell">\n'
        '<aside class="sidebar" aria-label="主导航">\n'
        '<div class="brand">'
        f'<div class="brand-mark">{_BRAND_SVG}</div>'
        "<div>"
        '<div class="brand-name">通不通 ProxyLens</div>'
        f'<div class="brand-sub">v{escaped_ver} · 冰雾体检台</div>'
        "</div></div>\n"
        '<div class="nav-section-label">诊断工作区</div>\n'
        '<nav class="nav-list">'
        '<button type="button" class="nav-item active" data-view="overview" aria-current="page">'
        '<span class="nav-item-left">总览体检</span>'
        '<span id="nav-badge-findings" class="nav-count">0</span>'
        "</button>"
        '<button type="button" class="nav-item" data-view="matrix">'
        '<span class="nav-item-left">7 层代理矩阵</span>'
        '<span class="nav-count">7</span>'
        "</button>"
        '<button type="button" class="nav-item" data-view="details">'
        '<span class="nav-item-left">分层探针明细</span>'
        '<span class="nav-count">L1-5</span>'
        "</button>"
        '<button type="button" class="nav-item" data-view="fixes">'
        '<span class="nav-item-left">安全修复与回滚</span>'
        '<span id="nav-badge-fixes" class="nav-count">0</span>'
        "</button>"
        "</nav>\n"
        '<div class="sidebar-foot">'
        '<button id="btn-open-theme" type="button" class="theme-trigger">'
        '<span class="theme-trigger-left"><span class="swatch-dot" aria-hidden="true"></span><span>主题工坊</span></span>'
        '<span id="theme-current-name" class="theme-trigger-meta">丝滑冰雾</span>'
        "</button>"
        '<div class="privacy-seal">127.0.0.1 仅本机 · 会话 CSRF 令牌保护 · 绝不读取节点配置或订阅链接</div>'
        "</div></aside>\n"
        '<main class="main-area">\n'
        '<header class="topbar">\n'
        '<div class="topbar-title">'
        "<h1>ProxyLens 本地代理诊断工作台</h1>"
        '<p class="sub">v2ray / v2rayN / Xray / Clash / sing-box 六层全链路体检与快照可逆修复</p>'
        "</div>\n"
        '<div class="toolbar">'
        '<button id="btn-diagnose" type="button" class="btn btn-primary">开始 / 重新体检</button>'
        '<label class="chk"><input id="chk-share-safe" type="checkbox" checked> 分享脱敏模式</label>'
        '<button id="btn-export" type="button" class="btn">导出离线 HTML 报告</button>'
        "</div></header>\n"
        '<div id="banner" class="banner" role="status" aria-live="polite"></div>\n'
        '<section id="view-overview" class="view-pane active">\n'
        '<div id="kpi-grid" class="kpi-grid"></div>\n'
        '<div class="layout-2">\n'
        '<div class="card"><div class="card-head"><h2>根因诊断结论</h2></div><div id="findings-box" class="muted">等待加载…</div></div>\n'
        '<div class="card"><div class="card-head"><h2>安全自动修复（回环限定 + 原子快照）</h2></div><div id="fixes-overview-box" class="muted">等待加载…</div></div>\n'
        "</div></section>\n"
        '<section id="view-matrix" class="view-pane">\n'
        '<div class="card"><div class="card-head"><h2>7 层代理配置对比矩阵</h2></div>'
        '<div class="table-wrap"><table>'
        "<thead><tr><th>层级</th><th>状态</th><th>启用</th><th>代理端点</th><th>附加信息 / 备注</th></tr></thead>"
        '<tbody id="layer-matrix-body"></tbody>'
        "</table></div></div></section>\n"
        '<section id="view-details" class="view-pane">\n'
        '<div class="card"><div class="card-head"><h2>分层诊断明细</h2></div>'
        '<div class="seg-tabs" role="tablist">'
        '<button type="button" class="tab-btn active" role="tab" aria-selected="true" data-tab="l1">L1 进程与端口</button>'
        '<button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="l3">L3 TUN 与路由</button>'
        '<button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="l4">L4 Hosts 与 DNS</button>'
        '<button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="l5">L5 时钟与连通性</button>'
        "</div>"
        '<div id="tab-l1" class="tab-panel active"></div>'
        '<div id="tab-l3" class="tab-panel"></div>'
        '<div id="tab-l4" class="tab-panel"></div>'
        '<div id="tab-l5" class="tab-panel"></div>'
        "</div></section>\n"
        '<section id="view-fixes" class="view-pane">\n'
        '<div class="card"><div class="card-head"><h2>白名单安全修复（6 项限定）</h2></div><div id="fixes-full-box" class="muted">等待加载…</div></div>\n'
        '<div class="card"><div class="card-head"><h2>快照历史与一键回滚</h2></div><div id="snapshots-box" class="muted">等待加载…</div></div>\n'
        "</section>\n"
        f"<footer>通不通 ProxyLens v{escaped_ver} · 苹果丝滑冰雾主题工坊 · 100% 本地离线无外部请求</footer>\n"
        "</main>\n"
        "</div>\n"
        '<div id="drawer-mask" class="drawer-mask"></div>\n'
        '<aside id="theme-drawer" class="theme-drawer" role="dialog" aria-label="苹果丝滑冰雾主题工坊">\n'
        '<div class="drawer-head"><h3>苹果丝滑冰雾 · 主题工坊</h3>'
        '<button id="btn-close-theme" type="button" class="btn btn-sm">关闭</button></div>\n'
        '<div class="drawer-body">\n'
        '<div class="muted" style="margin-bottom:10px">6 套浅/深磨砂预设实时切换，所有设置仅存本机浏览器。</div>\n'
        '<div id="theme-grid" class="theme-grid"></div>\n'
        '<div class="slider-group">'
        '<div class="slider-row"><div class="slider-label"><span>玻璃表面透明度</span><span id="val-opacity" class="mono">72%</span></div>'
        '<input id="sl-opacity" type="range" min="55" max="96" value="72"></div>'
        '<div class="slider-row"><div class="slider-label"><span>磨砂模糊半径</span><span id="val-blur" class="mono">24px</span></div>'
        '<input id="sl-blur" type="range" min="0" max="36" value="24"></div>'
        '<div class="slider-row"><div class="slider-label"><span>面板圆角</span><span id="val-radius" class="mono">16px</span></div>'
        '<input id="sl-radius" type="range" min="8" max="22" value="16"></div>'
        '<label class="chk"><input id="chk-motion-reduced" type="checkbox"> 精简动效（关闭过渡动画）</label>'
        "</div></div>\n"
        '<div class="drawer-foot">'
        '<span class="muted">对比度自动适配</span>'
        '<button id="btn-theme-reset" type="button" class="btn btn-sm">恢复默认冰雾</button>'
        "</div></aside>\n"
        f"<script>{_WEB_JS}</script>\n"
        "</body>\n</html>\n"
    )
