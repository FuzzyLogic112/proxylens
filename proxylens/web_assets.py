"""Self-contained zero-CDN HTML/CSS/JS assets for the localhost ProxyLens workbench."""

from __future__ import annotations

import html

_WEB_CSS = """
:root {
  color-scheme: light;
  --bg: #f3f5f8;
  --surface: #ffffff;
  --border: #e2e8f0;
  --ink: #0f172a;
  --muted: #475569;
  --primary: #1d4ed8;
  --primary-hover: #1e40af;
  --ok-bg: #f0fdf4; --ok-ink: #15803d; --ok-bd: #bbf7d0;
  --warn-bg: #fffbeb; --warn-ink: #b45309; --warn-bd: #fde68a;
  --err-bg: #fef2f2; --err-ink: #b91c1c; --err-bd: #fecaca;
  --info-bg: #eff6ff; --info-ink: #1d4ed8; --info-bd: #bfdbfe;
  --mut-bg: #f1f5f9; --mut-ink: #475569; --mut-bd: #cbd5e1;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", sans-serif;
  font-size: 14px;
  line-height: 1.5;
}
.mono {
  font-family: "Cascadia Code", "Consolas", "SFMono-Regular", Menlo, monospace;
  font-size: 12.5px;
  font-variant-numeric: tabular-nums;
}
.shell { max-width: 1180px; margin: 0 auto; padding: 20px 18px 44px; }
.topbar {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 18px 20px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  margin-bottom: 14px;
  box-shadow: 0 2px 6px rgba(15, 23, 42, 0.04);
}
.brand h1 { margin: 0; font-size: 20px; letter-spacing: -0.01em; }
.brand .sub { margin: 3px 0 0; font-size: 12.5px; color: var(--muted); }
.toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.btn {
  appearance: none;
  border: 1px solid var(--border);
  background: #fff;
  color: var(--ink);
  border-radius: 8px;
  padding: 8px 14px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease;
}
.btn:hover:not(:disabled) { background: #f8fafc; border-color: #cbd5e1; }
.btn:disabled { opacity: 0.55; cursor: not-allowed; }
.btn-primary { background: var(--primary); color: #fff; border-color: var(--primary); }
.btn-primary:hover:not(:disabled) { background: var(--primary-hover); border-color: var(--primary-hover); }
.btn-sm { padding: 5px 10px; font-size: 12px; }
.btn-danger-outline { color: #b91c1c; border-color: #fecaca; background: #fff; }
.btn-danger-outline:hover:not(:disabled) { background: #fef2f2; }
.chk {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  color: var(--ink);
  background: #f8fafc;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 7px 11px;
  cursor: pointer;
  user-select: none;
}
.banner {
  display: none;
  border-radius: 10px;
  padding: 11px 14px;
  margin-bottom: 14px;
  font-size: 13px;
  border: 1px solid transparent;
}
.banner.show { display: block; }
.banner.ok { background: var(--ok-bg); color: var(--ok-ink); border-color: var(--ok-bd); }
.banner.err { background: var(--err-bg); color: var(--err-ink); border-color: var(--err-bd); }
.banner.info { background: var(--info-bg); color: var(--info-ink); border-color: var(--info-bd); }
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}
.kpi {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 12px 14px;
}
.kpi .k { font-size: 12px; color: var(--muted); }
.kpi .v { margin-top: 4px; font-size: 16px; font-weight: 700; word-break: break-word; }
.layout-2 {
  display: grid;
  grid-template-columns: 1.55fr 1fr;
  gap: 14px;
  margin-bottom: 14px;
}
@media (max-width: 920px) { .layout-2 { grid-template-columns: 1fr; } }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 16px 18px;
  margin-bottom: 14px;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
}
.layout-2 .card { margin-bottom: 0; }
.card h2 { margin: 0 0 12px; font-size: 15.5px; display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 12px;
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
  padding: 2px 7px;
  border-radius: 6px;
  background: #f1f5f9;
  color: #334155;
  font-size: 12px;
  border: 1px solid #e2e8f0;
}
.finding {
  border: 1px solid var(--border);
  border-left-width: 4px;
  border-radius: 10px;
  padding: 12px 14px;
  margin-bottom: 10px;
}
.finding:last-child { margin-bottom: 0; }
.finding.critical { border-left-color: #dc2626; background: #fffafa; }
.finding.warning { border-left-color: #d97706; background: #fffdf7; }
.finding.info { border-left-color: #2563eb; background: #f8fbff; }
.finding-top { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px; }
.finding-top h3 { margin: 0; font-size: 14.5px; }
.finding-tags { display: flex; flex-wrap: wrap; gap: 6px; }
.finding p { margin: 6px 0; color: #334155; font-size: 13px; }
.finding ul, .finding ol { margin: 4px 0 0; padding-left: 18px; font-size: 12.5px; }
.fix-item {
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px;
  margin-bottom: 10px;
  background: #fcfdff;
}
.fix-item:last-child { margin-bottom: 0; }
.fix-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; }
.fix-title { font-weight: 600; font-size: 13.5px; }
.fix-desc { margin: 5px 0 8px; color: var(--muted); font-size: 12.5px; }
.fix-note {
  margin-bottom: 8px;
  padding: 4px 8px;
  border-radius: 6px;
  font-size: 12px;
  border: 1px solid var(--warn-bd);
  background: var(--warn-bg);
  color: var(--warn-ink);
}
.fix-note.blocked {
  border-color: var(--err-bd);
  background: var(--err-bg);
  color: var(--err-ink);
}
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th { background: #f8fafc; color: var(--muted); font-size: 12px; font-weight: 600; white-space: nowrap; }
tr:last-child td { border-bottom: none; }
.tabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
.tab-btn {
  border: 1px solid transparent;
  background: transparent;
  color: var(--muted);
  border-radius: 8px;
  padding: 6px 12px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}
.tab-btn.active { background: var(--info-bg); color: var(--primary); border-color: var(--info-bd); }
.tab-panel { display: none; }
.tab-panel.active { display: block; }
.kv { display: flex; flex-wrap: wrap; gap: 14px; font-size: 13px; margin-bottom: 10px; }
.muted { color: var(--muted); font-size: 12.5px; }
.snap-item {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  border: 1px solid var(--border);
  border-radius: 9px;
  padding: 10px 12px;
  margin-bottom: 8px;
}
.snap-item:last-child { margin-bottom: 0; }
.snap-meta { font-size: 12.5px; }
.snap-meta strong { font-size: 13px; }
footer { text-align: center; color: var(--muted); font-size: 12px; margin-top: 20px; }
""".strip()

_WEB_JS = r"""
(function () {
  "use strict";

  const metaToken = document.querySelector('meta[name="proxylens-token"]');
  const CSRF_TOKEN = metaToken ? (metaToken.getAttribute("content") || "") : "";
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
  const PATH_LABELS = {
    direct: "直连",
    via_proxy: "经代理",
    os_default_route_via_tun: "TUN 默认路由",
  };

  let busy = false;
  let activeTab = "l1";
  let currentReport = null;

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "className") {
          node.className = v;
        } else if (k === "text") {
          node.textContent = String(v);
        } else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (children) {
      for (const child of children) {
        if (child === null || child === undefined || child === false) continue;
        node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
      }
    }
    return node;
  }

  function makeBadge(status) {
    const pair = STATUS_META[status] || [String(status || "未知"), "badge-muted"];
    return el("span", { className: "badge " + pair[1], text: pair[0] });
  }

  function showBanner(kind, text) {
    const box = document.getElementById("banner");
    box.className = "banner show " + kind;
    box.textContent = text;
  }

  function setBusy(state, label) {
    busy = state;
    const btn = document.getElementById("btn-diagnose");
    btn.disabled = state;
    btn.textContent = state && label ? label : "开始 / 重新体检";
    const exportBtn = document.getElementById("btn-export");
    exportBtn.disabled = state;
    document.querySelectorAll(".js-mut-btn").forEach((b) => {
      if (state) {
        b.dataset.prevDisabled = b.disabled ? "1" : "0";
        b.disabled = true;
      } else {
        b.disabled = b.dataset.prevDisabled === "1";
      }
    });
  }

  async function apiGet(path) {
    const resp = await fetch(path, { cache: "no-store" });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ("请求失败: HTTP " + resp.status));
    return data;
  }

  async function apiPost(path, payload) {
    const resp = await fetch(path, {
      method: "POST",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        "X-ProxyLens-Token": CSRF_TOKEN,
      },
      body: JSON.stringify(payload || {}),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ("请求失败: HTTP " + resp.status));
    return data;
  }

  function computeHealth(report) {
    const findings = Array.isArray(report.findings) ? report.findings : [];
    if (findings.some((f) => f.severity === "critical")) return ["严重异常", "badge-error"];
    for (const k of ["l1", "l2", "l3", "l4", "l5"]) {
      if (report[k] && report[k].status === "error") return ["存在异常", "badge-error"];
    }
    if (findings.some((f) => f.severity === "warning")) return ["存在警告", "badge-warn"];
    for (const k of ["l1", "l2", "l3", "l4", "l5"]) {
      if (report[k] && report[k].status === "warn") return ["存在警告", "badge-warn"];
    }
    return ["运行正常", "badge-ok"];
  }

  function renderKpis(report) {
    const grid = document.getElementById("kpi-grid");
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const criticalCount = findings.filter((f) => f.severity === "critical").length;
    const warnCount = findings.filter((f) => f.severity === "warning").length;
    const [healthText, healthCls] = computeHealth(report);
    const meta = report.meta || {};
    const l5 = report.l5 || {};
    const topo = l5.topology_mode === "tun_default_route"
      ? "TUN 接管路由"
      : (report.mode === "layers_fast" ? "快速检查 (L1+L2)" : "标准双路");

    const cards = [
      ["整体健康度", el("span", { className: "badge " + healthCls, text: healthText })],
      ["严重问题", String(criticalCount) + " 项"],
      ["警告项", String(warnCount) + " 项"],
      ["拓扑模式", topo],
      ["活跃代理", el("span", { className: "mono", text: meta.active_proxy || "未检测到" })],
      ["本次耗时", el("span", { className: "mono", text: String(report.duration_ms || 0) + " ms" })],
    ];
    grid.replaceChildren(
      ...cards.map(([k, v]) => el("div", { className: "kpi" }, [
        el("div", { className: "k", text: k }),
        el("div", { className: "v" }, [v]),
      ]))
    );
  }

  function renderFindings(report) {
    const box = document.getElementById("findings-box");
    const findings = Array.isArray(report.findings) ? report.findings : [];
    if (!findings.length) {
      box.replaceChildren(el("div", { className: "badge badge-ok", text: "未发现代理或路由异常" }));
      return;
    }
    const items = findings.map((f) => {
      const sev = f.severity || "info";
      const sevLabel = sev === "critical" ? "严重" : (sev === "warning" ? "警告" : "提示");
      const sevCls = sev === "critical" ? "badge-error" : (sev === "warning" ? "badge-warn" : "badge-info");
      const children = [
        el("div", { className: "finding-top" }, [
          el("h3", { text: f.title || "未命名问题" }),
          el("div", { className: "finding-tags" }, [
            el("span", { className: "badge " + sevCls, text: sevLabel }),
            el("span", { className: "pill mono", text: f.layer || "—" }),
          ]),
        ]),
        el("p", { text: f.explanation || "" }),
      ];
      if (Array.isArray(f.evidence) && f.evidence.length) {
        children.push(el("div", { className: "muted", text: "证据：" }));
        children.push(el("ul", null, f.evidence.map((line) => el("li", { className: "mono", text: line }))));
      }
      if (Array.isArray(f.manual_steps) && f.manual_steps.length) {
        children.push(el("div", { className: "muted", text: "建议步骤：" }));
        children.push(el("ol", null, f.manual_steps.map((s) => el("li", { text: s }))));
      }
      return el("div", { className: "finding " + sev }, children);
    });
    box.replaceChildren(...items);
  }

  function renderFixes(report) {
    const box = document.getElementById("fixes-box");
    const actions = Array.isArray(report.fix_actions) ? report.fix_actions : [];
    if (!actions.length) {
      box.replaceChildren(el("div", { className: "muted", text: "当前无需修复操作。" }));
      return;
    }
    const nodes = actions.map((action) => {
      // Strictly gate interactive fix buttons on action.safe_auto (NOT on blocked_reason being empty).
      const canAutoFix = Boolean(action.safe_auto);
      const children = [
        el("div", { className: "fix-head" }, [
          el("div", { className: "fix-title", text: action.title || action.id }),
          el("span", {
            className: "badge " + (canAutoFix ? "badge-ok" : "badge-muted"),
            text: canAutoFix ? "安全可回滚" : "受保护/手动",
          }),
        ]),
        el("div", { className: "fix-desc", text: action.description || "" }),
      ];
      if (action.blocked_reason) {
        children.push(el("div", {
          className: canAutoFix ? "fix-note" : "fix-note blocked",
          text: (canAutoFix ? "提示：" : "已禁用：") + action.blocked_reason,
        }));
      }
      const btn = el("button", {
        type: "button",
        className: "btn btn-sm js-mut-btn " + (canAutoFix ? "btn-primary" : ""),
        disabled: !canAutoFix,
        text: canAutoFix ? "执行安全修复" : "不可自动执行",
        onClick: () => runFix(action),
      });
      btn.dataset.prevDisabled = canAutoFix ? "0" : "1";
      children.push(el("div", null, [btn]));
      return el("div", { className: "fix-item" }, children);
    });
    box.replaceChildren(...nodes);
  }

  function renderLayerMatrix(report) {
    const tbody = document.getElementById("layer-matrix-body");
    const layers = (report.l2 && Array.isArray(report.l2.layers)) ? report.l2.layers : [];
    const byName = new Map(layers.map((l) => [String(l.layer || "").toLowerCase(), l]));
    const orderedNames = [...LAYER_ORDER];
    for (const key of byName.keys()) {
      if (!orderedNames.includes(key)) orderedNames.push(key);
    }
    const rows = orderedNames.map((name) => {
      const entry = byName.get(name);
      const label = LAYER_LABELS[name] || name;
      if (!entry) {
        return el("tr", null, [
          el("td", null, [el("strong", { text: label })]),
          el("td", null, [makeBadge("skipped")]),
          el("td", { text: "—" }),
          el("td", { className: "muted", text: "未采集" }),
          el("td", { text: "—" }),
        ]);
      }
      const eps = Array.isArray(entry.endpoints) ? entry.endpoints : [];
      const epCell = eps.length
        ? el("td", null, eps.map((ep) => el("div", { className: "mono", text: ep.raw_redacted || "—" })))
        : el("td", { className: "muted", text: "无" });
      const extras = [];
      if (Array.isArray(entry.bypass) && entry.bypass.length) extras.push("绕过: " + entry.bypass.join("; "));
      if (entry.pac_url) extras.push("PAC: " + entry.pac_url);
      if (entry.wpad_enabled !== null && entry.wpad_enabled !== undefined) {
        extras.push("WPAD: " + (entry.wpad_enabled ? "开启" : "关闭"));
      }
      if (entry.layer === "wsl2" && entry.details) {
        for (const k of ["networkingMode", "dnsTunneling", "autoProxy"]) {
          if (entry.details[k] !== null && entry.details[k] !== undefined) extras.push(k + "=" + entry.details[k]);
        }
      }
      return el("tr", null, [
        el("td", null, [el("strong", { text: label })]),
        el("td", null, [makeBadge(entry.status)]),
        el("td", null, [el("span", { className: "badge " + (entry.enabled ? "badge-info" : "badge-muted"), text: entry.enabled ? "已启用" : "未启用" })]),
        epCell,
        el("td", { className: "mono", text: extras.join(" | ") || (entry.note || "—") }),
      ]);
    });
    tbody.replaceChildren(...rows);
  }

  function makeTable(headers, rowsData) {
    const thead = el("thead", null, [el("tr", null, headers.map((h) => el("th", { text: h })))]);
    const tbody = el("tbody", null, rowsData.length
      ? rowsData.map((r) => el("tr", null, r.map((cell) => cell && cell.nodeType ? el("td", null, [cell]) : el("td", { className: "mono", text: cell }))))
      : [el("tr", null, [el("td", { colspan: headers.length, className: "muted", text: "无记录" })])]);
    return el("div", { className: "table-wrap" }, [el("table", null, [thead, tbody])]);
  }

  function renderDetailTabs(report) {
    const l1 = report.l1;
    const p1 = document.getElementById("tab-l1");
    if (l1) {
      const procs = Array.isArray(l1.processes) ? l1.processes : [];
      const ports = Array.isArray(l1.listening_ports) ? l1.listening_ports : [];
      p1.replaceChildren(
        el("div", { className: "kv" }, [
          el("span", null, ["状态：", makeBadge(l1.status)]),
          el("span", { text: "代理进程：" + procs.length }),
          el("span", { text: "监听端口：" + ports.length }),
        ]),
        makeTable(
          ["地址:端口", "PID", "进程", "协议", "握手错误"],
          ports.map((lp) => [
            (lp.address || "") + ":" + (lp.port || ""),
            String(lp.pid ?? ""),
            lp.process_name || "—",
            Array.isArray(lp.protocols) ? lp.protocols.join(", ") : "—",
            lp.handshake_error || "—",
          ])
        )
      );
    } else {
      p1.replaceChildren(el("div", { className: "muted", text: "无 L1 数据。" }));
    }

    const l3 = report.l3;
    const p3 = document.getElementById("tab-l3");
    if (l3) {
      const adapters = [...(l3.tun_adapters || []), ...(l3.vpn_adapters || [])];
      const routes = l3.default_routes || [];
      p3.replaceChildren(
        el("div", { className: "kv" }, [
          el("span", null, ["状态：", makeBadge(l3.status)]),
          el("span", { text: "TUN 活跃：" + (l3.tun_active ? "是" : "否") }),
          el("span", { text: "TUN 接管默认路由：" + (l3.tun_owns_default_route ? "是" : "否") }),
          el("span", { text: "Fake-IP 路由：" + (l3.has_fake_ip_route ? "是" : "否") }),
        ]),
        makeTable(
          ["网卡", "类别", "状态", "索引", "Metric"],
          adapters.map((a) => [a.name || "—", a.category || "—", a.status || "—", String(a.if_index ?? "—"), String(a.metric ?? "—")])
        ),
        el("div", { style: "height:10px" }),
        makeTable(
          ["默认路由", "下一跳", "接口", "综合 Metric"],
          routes.map((r) => [r.destination || "—", r.next_hop || "—", (r.interface_alias || "—") + " (#" + r.if_index + ")", String(r.effective_metric ?? "—")])
        )
      );
    } else {
      p3.replaceChildren(el("div", { className: "muted", text: "未执行 L3 探测。" }));
    }

    const l4 = report.l4;
    const p4 = document.getElementById("tab-l4");
    if (l4) {
      p4.replaceChildren(
        el("div", { className: "kv" }, [
          el("span", null, ["状态：", makeBadge(l4.status)]),
          el("span", { text: "localhost IPv6 优先：" + (l4.localhost_ipv6_first ? "是" : "否") }),
          el("span", { text: "Fake-IP 滞留：" + (l4.fake_ip_stale ? "是" : "否") }),
        ]),
        makeTable(
          ["域名", "解析 IP", "Fake-IP", "耗时", "错误"],
          (l4.resolutions || []).map((r) => [
            r.domain || "—",
            Array.isArray(r.ips) ? r.ips.join(", ") : "—",
            r.is_fake_ip ? "是" : "否",
            String(r.duration_ms ?? 0) + " ms",
            r.error || "—",
          ])
        )
      );
    } else {
      p4.replaceChildren(el("div", { className: "muted", text: "未执行 L4 探测。" }));
    }

    const l5 = report.l5;
    const p5 = document.getElementById("tab-l5");
    if (l5) {
      const clock = l5.clock || {};
      const probes = [...(l5.direct_probes || []), ...(l5.proxy_probes || [])];
      p5.replaceChildren(
        el("div", { className: "kv" }, [
          el("span", null, ["状态：", makeBadge(l5.status)]),
          el("span", { text: "时钟偏移：" + (typeof clock.drift_seconds === "number" && Number.isFinite(clock.drift_seconds) ? (clock.drift_seconds >= 0 ? "+" : "") + clock.drift_seconds.toFixed(1) + " s" : "未知") }),
          el("span", { text: "测速代理：" + (l5.proxy_used || "无") }),
        ]),
        makeTable(
          ["目标 URL", "路径", "结果", "耗时", "状态/错误"],
          probes.map((p) => [
            p.url || "—",
            PATH_LABELS[p.path] || p.path || "—",
            el("span", { className: "badge " + (p.ok ? "badge-ok" : "badge-error"), text: p.ok ? "连通" : "失败" }),
            String(p.latency_ms ?? 0) + " ms",
            p.status_code !== null && p.status_code !== undefined ? ("HTTP " + p.status_code) : (p.error || "—"),
          ])
        )
      );
    } else {
      p5.replaceChildren(el("div", { className: "muted", text: "未执行 L5 探测。" }));
    }
  }

  function renderSnapshots(snapshots) {
    const box = document.getElementById("snapshots-box");
    const list = Array.isArray(snapshots) ? snapshots : [];
    if (!list.length) {
      box.replaceChildren(el("div", { className: "muted", text: "暂无修复快照记录。" }));
      return;
    }
    box.replaceChildren(...list.map((snap) => {
      const btn = el("button", {
        type: "button",
        className: "btn btn-sm btn-danger-outline js-mut-btn",
        text: "一键回滚",
        onClick: () => runRollback(snap),
      });
      btn.dataset.prevDisabled = "0";
      return el("div", { className: "snap-item" }, [
        el("div", { className: "snap-meta" }, [
          el("div", null, [
            el("strong", { text: snap.action_id || "unknown" }),
            document.createTextNode(" · "),
            el("span", { className: "mono muted", text: snap.created_at || "" }),
          ]),
          el("div", { className: "mono muted", text: snap.changes_summary || snap.id || "" }),
        ]),
        btn,
      ]);
    }));
  }

  function renderReport(report) {
    currentReport = report;
    renderKpis(report);
    renderFindings(report);
    renderFixes(report);
    renderLayerMatrix(report);
    renderDetailTabs(report);
  }

  async function runDiagnose() {
    if (busy) return;
    setBusy(true, "体检中…");
    try {
      const report = await apiPost("/api/diagnose", {});
      renderReport(report);
      showBanner("ok", "体检完成，已更新诊断结果（耗时 " + (report.duration_ms || 0) + " ms）。");
    } catch (err) {
      showBanner("err", "体检失败：" + err.message);
    } finally {
      setBusy(false);
    }
  }

  async function runFix(action) {
    if (busy || !Boolean(action.safe_auto)) return;
    if (!window.confirm("确认执行「" + (action.title || action.id) + "」？\n修改前将自动写入原子快照，支持随时一键回滚。")) {
      return;
    }
    setBusy(true, "执行中…");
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

  async function init() {
    document.getElementById("btn-diagnose").addEventListener("click", runDiagnose);
    document.getElementById("btn-export").addEventListener("click", exportHtml);
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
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


def render_web_ui(csrf_token: str) -> str:
    """Render the zero-CDN localhost workbench HTML with escaped CSRF meta token."""
    escaped_token = html.escape(csrf_token, quote=True)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'<meta name="proxylens-token" content="{escaped_token}">\n'
        "<title>ProxyLens 诊断工作台</title>\n"
        f"<style>{_WEB_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '<div class="shell">\n'
        '<header class="topbar">\n'
        '<div class="brand">'
        "<h1>ProxyLens 诊断工作台</h1>"
        '<p class="sub">仅监听 127.0.0.1 · 会话 CSRF 令牌保护 · 绝不读取代理客户端节点配置或订阅链接</p>'
        "</div>\n"
        '<div class="toolbar">'
        '<button id="btn-diagnose" type="button" class="btn btn-primary">开始 / 重新体检</button>'
        '<label class="chk"><input id="chk-share-safe" type="checkbox" checked> 分享脱敏模式</label>'
        '<button id="btn-export" type="button" class="btn">导出离线 HTML 报告</button>'
        "</div></header>\n"
        '<div id="banner" class="banner" role="status" aria-live="polite"></div>\n'
        '<div id="kpi-grid" class="kpi-grid"></div>\n'
        '<div class="layout-2">\n'
        '<section class="card"><h2>根因诊断</h2><div id="findings-box" class="muted">等待加载…</div></section>\n'
        '<section class="card"><h2>安全自动修复（回环限定 + 原子快照）</h2><div id="fixes-box" class="muted">等待加载…</div></section>\n'
        "</div>\n"
        '<section class="card"><h2>7 层代理配置对比矩阵</h2>'
        '<div class="table-wrap"><table>'
        "<thead><tr><th>层级</th><th>状态</th><th>启用</th><th>代理端点</th><th>附加信息 / 备注</th></tr></thead>"
        '<tbody id="layer-matrix-body"></tbody>'
        "</table></div></section>\n"
        '<section class="card"><h2>分层诊断明细</h2>'
        '<div class="tabs" role="tablist">'
        '<button type="button" class="tab-btn active" role="tab" aria-selected="true" data-tab="l1">L1 进程与端口</button>'
        '<button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="l3">L3 TUN 与路由</button>'
        '<button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="l4">L4 Hosts 与 DNS</button>'
        '<button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="l5">L5 时钟与连通性</button>'
        "</div>"
        '<div id="tab-l1" class="tab-panel active"></div>'
        '<div id="tab-l3" class="tab-panel"></div>'
        '<div id="tab-l4" class="tab-panel"></div>'
        '<div id="tab-l5" class="tab-panel"></div>'
        "</section>\n"
        '<section class="card"><h2>快照历史与一键回滚</h2><div id="snapshots-box" class="muted">等待加载…</div></section>\n'
        "<footer>ProxyLens · 完全离线本机工作台 · 无任何外部 CDN 或统计请求</footer>\n"
        "</div>\n"
        f"<script>{_WEB_JS}</script>\n"
        "</body>\n</html>\n"
    )
