import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { esc, toast, openPwModal, installDelegation, dismissSplash } from "./ui.js";
import { ic } from "./icons.js";
import { init, t, lang, stripErr } from "./i18n.js";

const $app = document.getElementById("app");
let state = null;
let autostart = false;
let busy = false;
let appVer = "";

async function refresh() {
  state = await invoke("get_state");
  autostart = await invoke("autostart_status").catch(() => false);
  if (state?.language) init(state.language);
}

async function guard(fn) {
  if (busy) return;
  busy = true;
  try {
    await fn();
  } catch (e) {
    toast(stripErr(e), "err");
  } finally {
    busy = false;
  }
}

const actions = {
  async refresh() { await refresh(); render(); },

  async openGitHub() {
    await invoke("open_external", { url: "https://github.com/pjpv/zcode-switch" });
  },

  async setLang(l) {
    if (l === lang()) return;
    await guard(async () => {
      await invoke("set_language", { lang: l });
      await refresh(); render();
    });
  },

  async toggleAutostart() {
    await guard(async () => {
      const v = await invoke("autostart_set", { enable: !autostart });
      autostart = v;
      toast(v ? t("s.autostartOnToast") : t("s.autostartOffToast"));
      render();
    });
  },

  async toggleBehavior(key) {
    await guard(async () => {
      await invoke("set_behavior", {
        launchAfterSwitch: key === "launch" ? !state.launch_after_switch : null,
        closeToTray: key === "tray" ? !state.close_to_tray : null,
        hotSwitch: key === "hot" ? !state.hot_switch : null,
      });
      await refresh(); render();
      toast(t("s.savedToast"));
    });
  },

  async toggleAutoSwitch() {
    await guard(async () => {
      await invoke("set_behavior", { autoSwitch: !state.auto_switch });
      await refresh(); render();
      toast(state.auto_switch ? t("s.autoOnToast") : t("s.autoOffToast"), "ok",
        state.auto_switch ? t("s.autoOnDetail") : undefined);
    });
  },

  async toggleAutoForce() {
    await guard(async () => {
      await invoke("set_behavior", { autoSwitchForce: !state.auto_switch_force });
      await refresh(); render();
      toast(t("s.savedToast"));
    });
  },

  // quiet：输入框失焦时的静默保存，不重绘（否则会把焦点从下一个输入框里踢出去）
  async saveAutoSwitch(quiet) {
    const threshold = readAutoNum("#as-threshold", 1, 95);
    const intervalMin = readAutoNum("#as-interval", 1, 120);
    if (threshold == null || intervalMin == null) {
      toast(t("s.autoRangeErr"), "err");
      render();
      return;
    }
    await guard(async () => {
      await invoke("set_behavior", { autoSwitchThreshold: threshold, autoSwitchIntervalMin: intervalMin });
      await refresh();
      if (quiet) return;
      render();
      toast(t("s.savedToast"));
    });
  },

  async checkAutoSwitch() {
    await guard(async () => {
      await invoke("auto_switch_check");
      await refresh(); render();
      const last = state?.auto_switch_last;
      toast(t("s.autoCheckDone"), last?.status === "switched" ? "ok" : "warn",
        last ? autoStatusText(last) : undefined);
    });
  },

  async exportAll() {
    await guard(async () => {
      const p = await invoke("export_all_pick_path");
      if (!p.picked) { toast(t("m.exportCanceled")); return; }
      openPwModal({ mode: "exportAll", path: p.path, count: p.count, onDone: () => actions.refresh() });
    });
  },

  async importFiles() {
    await guard(async () => {
      const p = await invoke("import_pick_files");
      if (!p.picked) return;
      const sealed = p.sealed || [];
      const preErrors = p.errors || [];
      if (sealed.length) {
        openPwModal({ mode: "import", files: sealed, preErrors, onDone: (rep) => actions.finishImport(rep) });
        return;
      }
      actions.finishImport({ added: [], skipped: [], errors: preErrors });
    });
  },

  finishImport(report) {
    if (report.added.length === 0 && report.skipped.length === 0) {
      toast(t("s.importNone"), "err", report.errors.join(t("common.listSep")) || undefined);
    } else {
      const parts = [];
      if (report.added.length) parts.push(t("s.importAdded", { count: report.added.length, names: report.added.join(t("common.listSep")) }));
      if (report.skipped.length) parts.push(t("s.importSkipped", { count: report.skipped.length }));
      if (report.errors.length) parts.push(t("s.importFailed", { count: report.errors.length }));
      toast(parts[0], report.errors.length ? "err" : "ok", parts.slice(1).join(t("common.listSep")));
    }
    refresh().then(render);
  },

  async browsePath() {
    await guard(async () => {
      const r = await invoke("pick_zcode_path");
      if (r.picked) {
        await invoke("set_zcode_path", { path: r.path });
        toast(t("s.pathUpdated"));
        await refresh(); render();
      }
    });
  },

  async savePath() {
    const input = document.querySelector(".settings input.zcode-path:not(.auth-proxy)");
    if (!input) return;
    const v = input.value.trim();
    await guard(async () => {
      await invoke("set_zcode_path", { path: v });
      toast(v ? t("s.pathUpdated") : t("s.pathAuto"));
      await refresh(); render();
    });
  },

  async toggleAuthProxy() {
    const input = document.querySelector(".settings input.auth-proxy");
    const url = (input?.value || "").trim() || state.auth_proxy_url || null;
    await guard(async () => {
      await invoke("set_auth_proxy", { on: !state.auth_proxy_on, url });
      await refresh(); render();
      toast(state.auth_proxy_on ? t("s.proxyOnToast") : t("s.proxyOffToast"), "ok", t("s.proxyOnDetail"));
    });
  },

  async saveProxy() {
    const input = document.querySelector(".settings input.auth-proxy");
    if (!input) return;
    await guard(async () => {
      await invoke("set_auth_proxy", { on: state.auth_proxy_on, url: input.value.trim() });
      await refresh(); render();
      toast(t("s.proxySaved"), "ok",
        state.auth_proxy_on ? t("s.proxySavedOn") : t("s.proxySavedOff"));
    });
  },
};

const toggle = (on, onclickAttr, label, desc) => `
  <div class="tog-row">
    <div class="tog-info"><div class="tog-label">${label}</div><div class="tog-desc">${desc}</div></div>
    <button class="toggle${on ? " on" : ""}" role="switch" aria-checked="${on}" aria-label="${label}" click="${onclickAttr}">
      <span class="knob"></span>
    </button>
  </div>`;

const langSeg = (cur) => `
  <div class="tog-row">
    <div class="tog-info"><div class="tog-label">${t("s.langLabel")}</div></div>
    <div class="lang-seg" role="radiogroup" aria-label="${t("s.langLabel")}">
      <button class="lang-opt${cur === "zh" ? " on" : ""}" role="radio" aria-checked="${cur === "zh"}" click="actions.setLang('zh')">${t("s.langZh")}</button>
      <button class="lang-opt${cur === "en" ? " on" : ""}" role="radio" aria-checked="${cur === "en"}" click="actions.setLang('en')">${t("s.langEn")}</button>
    </div>
  </div>`;

const autoRow = (label, desc, control) => `
  <div class="as-row">
    <div class="tog-info"><div class="tog-label">${label}</div><div class="tog-desc">${desc}</div></div>
    ${control}
  </div>`;

const autoNum = (id, label, value, min, max) => `
    <input class="as-num" id="${id}" type="number" min="${min}" max="${max}" step="1" value="${value}"
      aria-label="${esc(label)}" keydown="onAutoKey(event)">`;

// 后端给的值先进属性，先规整成范围内的整数，免得 NaN / undefined 混进 HTML
const clampAuto = (v, min, max) => {
  const n = Number(v);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, Math.round(n))) : min;
};

function readAutoNum(sel, min, max) {
  const el = document.querySelector(sel);
  const n = el ? Number(el.value) : NaN;
  return Number.isInteger(n) && n >= min && n <= max ? n : null;
}

const autoSwitchRows = (s) => `
      ${autoRow(t("s.autoThreshold"), t("s.autoThresholdDesc"),
    `<div class="as-inputs">${autoNum("as-threshold", t("s.autoThreshold"), clampAuto(s.auto_switch_threshold, 1, 95), 1, 95)}<span class="as-unit">%</span></div>`)}
      ${autoRow(t("s.autoInterval"), t("s.autoIntervalDesc"),
    `<div class="as-inputs">${autoNum("as-interval", t("s.autoInterval"), clampAuto(s.auto_switch_interval_min, 1, 120), 1, 120)}<span class="as-unit">${t("s.autoMinutes")}</span></div>`)}
      <div class="as-row as-actions">
        <button class="btn-ghost" click="actions.saveAutoSwitch()">${t("common.save")}</button>
        <button class="btn-ghost" click="actions.checkAutoSwitch()">${t("s.autoCheckNow")}</button>
      </div>
      ${toggle(s.auto_switch_force, "actions.toggleAutoForce()", t("s.autoForce"), t("s.autoForceDesc"))}
      ${autoStatusHtml(s.auto_switch_last)}`;

const fmtRem = (v) => (v == null ? "?" : Number(v).toFixed(1) + "%");

function autoStatusText(r) {
  const name = r.current || "?";
  switch (r.status) {
    case "ok": return t("s.autoStOk", { name, rem: fmtRem(r.current_remaining) });
    case "unknown": return t("s.autoStUnknown", { name });
    case "switched": return t("s.autoStSwitched", { from: name, rem: fmtRem(r.current_remaining), to: r.target || "?", toRem: fmtRem(r.target_remaining) });
    case "already_active": return t("s.autoStAlready", { name: r.target || "?" });
    case "stale": return t("s.autoStStale");
    case "low_waiting": return t("s.autoStWaiting", { name, rem: fmtRem(r.current_remaining), target: r.target || "?" });
    case "low_no_candidate": return t("s.autoStNoCandidate", { name, rem: fmtRem(r.current_remaining) });
    case "check_failed": return t("s.autoStCheckFailed", { err: r.error || "" });
    case "failed": return t("s.autoStFailed", { err: r.error || "" });
    default: return t("s.autoStatusNone");
  }
}

function autoStatusHtml(last) {
  if (!last) return `<div class="as-status">${esc(t("s.autoStatusNone"))}</div>`;
  const calm = ["ok", "switched", "already_active", "stale"].includes(last.status);
  return `<div class="as-status${calm ? "" : " warn"}">${esc(t("s.autoStatusAt", { time: last.at }))} · ${esc(autoStatusText(last))}</div>`;
}

const editingAuto = () => !!document.activeElement?.classList?.contains("as-num");

function render() {
  if (!state) {
    $app.innerHTML = `<div class="loading">LOADING</div>`;
    return;
  }
  const s = state;
  document.title = `Z·SWITCH ${t("s.title")}`;
  $app.innerHTML = `
    <header class="topbar">
      <div class="wordmark">Z·SWITCH <span class="ver">/ ${t("s.title")}</span></div>
    </header>
    <section class="settings open">
      ${langSeg(s.language || "zh")}
      <label>BEHAVIOR · ${t("s.behaviorLabel")}</label>
      ${toggle(autostart, "actions.toggleAutostart()", t("s.autostart"), t("s.autostartDesc"))}
      ${toggle(s.launch_after_switch, "actions.toggleBehavior('launch')", t("s.launchAfter"), t("s.launchAfterDesc"))}
      ${toggle(s.close_to_tray, "actions.toggleBehavior('tray')", t("s.closeTray"), t("s.closeTrayDesc"))}
      ${toggle(s.hot_switch, "actions.toggleBehavior('hot')", t("s.hotSwitch"), t("s.hotSwitchDesc"))}
      <label style="margin-top:14px">AUTO SWITCH · ${t("s.autoLabel")}</label>
      ${toggle(s.auto_switch, "actions.toggleAutoSwitch()", t("s.autoSwitch"), t("s.autoSwitchDesc"))}
      ${s.auto_switch ? autoSwitchRows(s) : ""}
      <label style="margin-top:14px">${t("s.authLabel")}</label>
      ${toggle(s.auth_proxy_on, "actions.toggleAuthProxy()", t("s.proxyToggle"), t("s.proxyToggleDesc"))}
      <div class="path-line" style="margin-top:6px">
        <input class="zcode-path auth-proxy" type="text" value="${esc(s.auth_proxy_url || "")}"
          placeholder="${t("s.proxyPh")}" keydown="onProxyKey(event)">
        <button class="btn-ghost" click="actions.saveProxy()">${t("common.save")}</button>
      </div>
      <label style="margin-top:14px">${t("s.libLabel")}</label>
      <div class="lib-row">
        <button class="btn-ghost has-ic" click="actions.importFiles()">${ic("import", 14)} ${t("s.importBtn")}</button>
        <button class="btn-ghost has-ic" click="actions.exportAll()" ${s.accounts.length ? "" : "disabled"}>${ic("exportAll", 14)} ${t("s.exportAllBtn")}</button>
      </div>
      <label style="margin-top:14px">${t("s.pathLabel")}</label>
      <div class="path-line">
        <input class="zcode-path" type="text" value="${esc(s.zcode_path)}" placeholder="C:\\Program Files\\ZCode\\ZCode.exe" keydown="onPathKey(event)">
        <button class="btn-ghost" click="actions.browsePath()">${t("s.browse")}</button>
        <button class="btn-ghost" click="actions.savePath()">${t("common.save")}</button>
      </div>
      <div class="hint">${t("s.hint")}</div>
      <div class="gh-row"><a class="gh-link" href="https://github.com/pjpv/zcode-switch" target="_blank" rel="noopener" click="actions.openGitHub()">${t("s.githubLink")}</a>${appVer ? `<span class="ver">v${esc(appVer)}</span>` : ""}</div>
    </section>`;
}

window.actions = actions;
window.onPathKey = (e) => { if (e.key === "Enter") actions.savePath(); };
window.onProxyKey = (e) => { if (e.key === "Enter") actions.saveProxy(); };
window.onAutoKey = (e) => { if (e.key === "Enter") actions.saveAutoSwitch(); };
installDelegation();

// 阈值 / 间隔输入框改完失焦即静默保存
document.addEventListener("change", (e) => {
  if (e.target instanceof HTMLInputElement && e.target.classList.contains("as-num")) actions.saveAutoSwitch(true);
});

listen("state-changed", () => {
  refresh().then(() => { if (!editingAuto()) render(); }).catch(() => {});
});

// 后台每轮检测都会广播结果，用来刷新「上次检测」状态行
listen("auto-switch://result", () => {
  refresh().then(() => { if (!editingAuto()) render(); }).catch(() => {});
});

(async () => {
  try {
    appVer = await invoke("app_version").catch(() => "");
    await refresh();
    render();
    dismissSplash();
  } catch (e) {
    $app.innerHTML = `<div class="loading" style="color:var(--red)">${t("common.loadFail", { e: esc(String(e)) })}</div>`;
    dismissSplash();
  }
})();
