(function () {
  "use strict";

  const MODULE_TITLES = {
    overview: "运行总览",
    network: "网络与服务",
    accounts: "账号管理",
    distribution: "客户端分发",
    sessions: "会话与日志",
  };

  const DEFAULT_NET = {
    port: 1194,
    proto: "udp",
    bind_ip: "",
    vpn_network: "10.8.0.0/24",
    push_routes: [],
    redirect_gateway: false,
    dns_servers: [],
    dns_domain: "",
    client_to_client: false,
    duplicate_cn: false,
    mssfix: 1400,
    max_clients: 150,
    auth_token_hours: 24,
    verb: 3,
  };

  const WIN_SVC_CMD_TEMPLATE = 'Start-Process -Wait -NoNewWindow -FilePath ".\\<客户端文件名>" -ArgumentList "service","install","--user","<账号>"';
  const LINUX_SVC_CMD_TEMPLATE = "sudo ./<客户端文件名> service install --user <账号>";
  const DARWIN_SVC_CMD_TEMPLATE = "chmod +x ./<客户端文件名> && sudo ./<客户端文件名> service install --user <账号>";
  const ADMIN_LOCK_TITLE = "需管理员权限";

  const state = {
    activeModule: "overview",
    dashboard: null,
    accounts: [],
    accountFilter: "all",
    accountQuery: "",
    sessions: [],
    serverLogs: { lines: [], log_path: "", total_lines: 0 },
    opLogs: [],
    networkDraftDirty: false,
    networkFormInitialized: false,
    distSettingsDirty: false,
    pendingNetworkConfig: null,
    firewallCmds: {
      windows_powershell: "",
      linux_ufw: "",
      linux_firewalld: "",
      linux_iptables: "",
      linux_shell: "",
      darwin_shell: "",
      darwin_note: "",
    },
    activeFirewallTab: "windows",
    activeFirewallLinuxTool: "ufw",
    purgeToken: "",
    purgeNeedsSaveConfirm: false,
    purgeBackupFilename: "",
    purgeBackupSHA256: "",
    drawerMode: "create",
    editingUsername: "",
    accountDrawerInitialSig: "",
    lastOverviewSessionsSig: "",
    lastSessionsTableSig: "",
    lastAccountsTableSig: "",
    opLogScroller: null,
    serverLogScroller: null,
    sessionsTimer: null,
    transientPollTimer: null,
    transientPollAttempts: 0,
    confirmCallback: null,
    modalStack: [],
    dashboardReqGen: 0,
    sessionsReqGen: 0,
  };

  function extractSessionToken() {
    if (typeof window.__evpnConsumeSessionToken === "function") {
      // Windows WebView2 injects the session token purely in RAM on every load/reload.
      try {
        const injected = window.__evpnConsumeSessionToken();
        if (injected) return String(injected);
      } catch (_) {}
      return "";
    }
    // Non-WebView2 browsers (web / Unix GUI): keep the bearer token strictly in JS memory
    // (never persisted to cookies or browser storage) and strip the URL fragment immediately.
    let token = "";
    try {
      const hash = window.location.hash || "";
      const m = hash.match(/(?:^#|&)session=([0-9a-fA-F]{32,128})(?:&|$)/);
      if (m && m[1]) {
        token = m[1];
        if (window.history && typeof window.history.replaceState === "function") {
          window.history.replaceState(null, "", window.location.pathname + window.location.search);
        } else {
          window.location.hash = "";
        }
      }
    } catch (_) {}
    return token;
  }
  const SESSION_TOKEN = extractSessionToken();
  let sessionExpiredRendered = false;

  function renderSessionExpiredScreen() {
    if (sessionExpiredRendered) return;
    sessionExpiredRendered = true;
    try {
      if (state.pollTimer) {
        clearInterval(state.pollTimer);
        state.pollTimer = null;
      }
      if (state.sessionsTimer) {
        clearInterval(state.sessionsTimer);
        state.sessionsTimer = null;
      }
    } catch (_) {}
    document.body.innerHTML =
      '<div style="font-family:sans-serif;padding:48px;color:#1D2129;background:#F0F3F8;min-height:100vh;">' +
      '<div style="max-width:480px;margin:0 auto;background:#fff;border:1px solid #DCE2EC;border-radius:6px;padding:24px;">' +
      '<h2 style="margin:0 0 12px;font-size:18px;">管理会话已释放或已失效</h2>' +
      '<p style="margin:0 0 10px;color:#4E5969;line-height:1.6;">为保障本地安全，管理会话令牌仅驻留当前页面内存、不写入任何浏览器存储。</p>' +
      '<p style="margin:0;color:#4E5969;line-height:1.6;">若您刷新了普通浏览器标签页或重启了控制台进程，请重新运行控制台命令获取新的一次性认证链接（不会中断后台运行中的 VPN 系统服务）。</p>' +
      "</div></div>";
  }

  function $(id) {
    return document.getElementById(id);
  }

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function hasDrift(d, flag) {
    return !!(d && Array.isArray(d.drift_flags) && d.drift_flags.indexOf(flag) >= 0);
  }

  function isAdminNow() {
    return !(state.dashboard && state.dashboard.is_admin === false);
  }

  function formatHostPort(host, port) {
    const h = (host || "").trim();
    if (!h) return "";
    if (h.indexOf(":") >= 0 && h[0] !== "[") {
      return "[" + h + "]:" + port;
    }
    return h + ":" + port;
  }

  function formatBytes(n) {
    const v = Number(n) || 0;
    if (v <= 0) return "0 B";
    if (v < 1024) return v + " B";
    const units = ["KB", "MB", "GB", "TB"];
    let scaled = v;
    for (let i = 0; i < units.length; i++) {
      scaled /= 1024;
      if (scaled < 1024 || i === units.length - 1) {
        return scaled.toFixed(1) + " " + units[i];
      }
    }
    return v + " B";
  }

  function parseTokenList(raw) {
    if (!raw) return [];
    return raw
      .split(/[\s,;]+/)
      .map(function (s) { return s.trim(); })
      .filter(Boolean);
  }

  function setButtonLoading(btn, loadingText) {
    if (!btn) return function () {};
    const origText = btn.textContent;
    btn.disabled = true;
    btn.textContent = loadingText || "处理中...";
    return function restore(enable) {
      btn.textContent = origText;
      if (typeof enable === "boolean") {
        btn.disabled = !enable;
      } else {
        btn.disabled = false;
      }
    };
  }

  async function apiFetch(url, options) {
    const opts = Object.assign({ method: "GET", credentials: "omit", headers: {} }, options || {});
    opts.headers = Object.assign({}, opts.headers);
    if (SESSION_TOKEN) {
      opts.headers["X-Session-Token"] = SESSION_TOKEN;
    }
    if (opts.method !== "GET" && opts.method !== "HEAD") {
      if (opts.body !== undefined && !opts.headers["Content-Type"]) {
        opts.headers["Content-Type"] = "application/json";
      }
    }
    const resp = await fetch(url, opts);
    const text = await resp.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_) {
        data = null;
      }
    }
    if (!resp.ok) {
      if (resp.status === 401 || (resp.status === 403 && data && data.code === "invalid_session_token")) {
        renderSessionExpiredScreen();
      }
      const err = new Error((data && data.error) || ("请求失败（HTTP " + resp.status + "）"));
      err.status = resp.status;
      err.code = data && data.code ? data.code : "";
      err.field = data && data.field ? data.field : "";
      throw err;
    }
    return data;
  }

  function toastIconSvg(kind) {
    if (kind === "success") {
      return '<svg class="toast-icon" aria-hidden="true" viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="7.5"/><path d="M6.8 10.2L9 12.4L13.4 7.8"/></svg>';
    }
    if (kind === "error") {
      return '<svg class="toast-icon" aria-hidden="true" viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="7.5"/><path d="M10 6.5V10.5"/><circle cx="10" cy="13.4" r="0.6" fill="currentColor"/></svg>';
    }
    if (kind === "warn") {
      return '<svg class="toast-icon" aria-hidden="true" viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 3L17.5 16H2.5L10 3Z"/><path d="M10 8V11.6"/><circle cx="10" cy="14" r="0.6" fill="currentColor"/></svg>';
    }
    return '<svg class="toast-icon" aria-hidden="true" viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="7.5"/><path d="M10 9V13.5"/><circle cx="10" cy="6.6" r="0.6" fill="currentColor"/></svg>';
  }

  function bannerIconSvg(level) {
    if (level === "info") {
      return '<svg class="banner-icon" aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="7.5"/><path d="M10 9V13.5"/><circle cx="10" cy="6.6" r="0.6" fill="currentColor"/></svg>';
    }
    return '<svg class="banner-icon" aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M10 2.8L18 16.5H2L10 2.8Z"/><path d="M10 8V11.8"/><circle cx="10" cy="14.2" r="0.6" fill="currentColor"/></svg>';
  }

  function showToast(type, title, detail, opts) {
    const container = $("toast-container");
    while (container.children.length >= 4) {
      container.removeChild(container.firstElementChild);
    }
    const kind = type || "info";
    const el = document.createElement("div");
    el.className = "toast toast-" + kind;
    el.setAttribute("role", kind === "error" ? "alert" : "status");

    let actionHtml = "";
    if (opts && opts.actionText) {
      actionHtml = '<div class="mt-6"><button type="button" class="btn btn-default btn-xs toast-action-btn">' + escapeHtml(opts.actionText) + "</button></div>";
    }
    el.innerHTML =
      toastIconSvg(kind) +
      '<div class="toast-body">' +
        '<div class="toast-title">' + escapeHtml(title) + "</div>" +
        (detail ? '<div class="toast-detail mono">' + escapeHtml(detail) + "</div>" : "") +
        actionHtml +
      "</div>" +
      '<button type="button" class="toast-close" aria-label="关闭">&times;</button>';

    const baseDuration = (kind === "error" || kind === "warn") ? 8000 : 4600;
    let remaining = baseDuration;
    let startedAt = Date.now();
    let timer = null;

    const dismiss = function () {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (el.parentNode) el.parentNode.removeChild(el);
    };

    const schedule = function (ms) {
      if (timer) clearTimeout(timer);
      startedAt = Date.now();
      timer = setTimeout(dismiss, ms);
    };

    el.addEventListener("mouseenter", function () {
      if (timer) {
        clearTimeout(timer);
        timer = null;
        remaining = Math.max(2000, remaining - (Date.now() - startedAt));
      }
    });
    el.addEventListener("mouseleave", function () {
      schedule(Math.max(2000, remaining));
    });

    el.querySelector(".toast-close").addEventListener("click", dismiss);
    const actBtn = el.querySelector(".toast-action-btn");
    if (actBtn && opts && typeof opts.onAction === "function") {
      actBtn.addEventListener("click", function () {
        opts.onAction(actBtn);
      });
    }

    container.appendChild(el);
    schedule(remaining);
  }

  function flashCopiedButton(btn) {
    if (!btn) return;
    if (!btn.dataset.copyOrigText) {
      btn.dataset.copyOrigText = btn.textContent;
    }
    if (btn._copyResetTimer) {
      clearTimeout(btn._copyResetTimer);
    }
    btn.textContent = "已复制";
    btn.classList.add("is-copied");
    btn._copyResetTimer = setTimeout(function () {
      btn.textContent = btn.dataset.copyOrigText || btn.textContent;
      btn.classList.remove("is-copied");
      btn._copyResetTimer = null;
    }, 1500);
  }

  async function copyText(text, successTitle, triggerBtn) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.left = "-9999px";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      flashCopiedButton(triggerBtn);
      showToast("success", successTitle || "已复制到剪贴板");
    } catch (e) {
      showToast("error", "复制失败", e.message);
    }
  }

  function hasSelectionInside(container) {
    if (!container || typeof window.getSelection !== "function") return false;
    const sel = window.getSelection();
    if (!sel || sel.isCollapsed || !sel.toString()) return false;
    const anchor = sel.anchorNode;
    const focus = sel.focusNode;
    return Boolean((anchor && container.contains(anchor)) || (focus && container.contains(focus)));
  }

  function createSmartLogScroller(boxEl, jumpBtnEl) {
    let pinnedToBottom = true;
    let lastSig = "";
    let programmaticScroll = false;

    function hasOverflow() {
      return Boolean(boxEl && boxEl.clientHeight > 0 && (boxEl.scrollHeight - boxEl.clientHeight) > 2);
    }

    function isNearBottom() {
      if (!boxEl || boxEl.clientHeight === 0) return pinnedToBottom;
      return (boxEl.scrollHeight - boxEl.scrollTop - boxEl.clientHeight) <= 28;
    }

    function syncJumpButton() {
      if (!jumpBtnEl) return;
      const show = !pinnedToBottom && hasOverflow();
      jumpBtnEl.classList.toggle("hidden", !show);
    }

    function scrollToBottom() {
      if (!boxEl || boxEl.clientHeight === 0) return;
      programmaticScroll = true;
      boxEl.scrollTop = boxEl.scrollHeight;
      requestAnimationFrame(function () {
        programmaticScroll = false;
        syncJumpButton();
      });
    }

    if (boxEl) {
      boxEl.addEventListener("scroll", function () {
        if (programmaticScroll || boxEl.clientHeight === 0) return;
        pinnedToBottom = isNearBottom();
        syncJumpButton();
      });
      if (typeof ResizeObserver !== "undefined") {
        const ro = new ResizeObserver(function () {
          if (boxEl.clientHeight === 0) return;
          if (pinnedToBottom) {
            scrollToBottom();
          } else {
            syncJumpButton();
          }
        });
        ro.observe(boxEl);
      }
    }

    if (jumpBtnEl) {
      jumpBtnEl.addEventListener("click", function () {
        pinnedToBottom = true;
        syncJumpButton();
        scrollToBottom();
      });
    }

    return {
      update: function (sig, renderFn, force) {
        if (!boxEl) return;
        if (!force && sig === lastSig) {
          syncJumpButton();
          return;
        }
        if (!force && hasSelectionInside(boxEl)) {
          return;
        }
        const wasVisible = boxEl.clientHeight > 0;
        const prevScrollTop = boxEl.scrollTop;
        const shouldPin = pinnedToBottom;
        lastSig = sig;
        renderFn();
        if (!wasVisible) return;
        if (shouldPin) {
          scrollToBottom();
        } else {
          programmaticScroll = true;
          boxEl.scrollTop = prevScrollTop;
          requestAnimationFrame(function () {
            programmaticScroll = false;
            syncJumpButton();
          });
        }
      },
      syncOnShow: function () {
        if (!boxEl || boxEl.clientHeight === 0) return;
        if (pinnedToBottom) {
          scrollToBottom();
        } else {
          syncJumpButton();
        }
      },
    };
  }

  function syncClearButton(inputEl, clearBtnEl) {
    if (!inputEl || !clearBtnEl) return;
    clearBtnEl.classList.toggle("hidden", inputEl.value.length === 0);
  }

  function getFocusableElements(root) {
    if (!root) return [];
    const selector = 'button:not([disabled]), [href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';
    return Array.prototype.slice.call(root.querySelectorAll(selector)).filter(function (node) {
      return !node.closest(".hidden") && node.offsetParent !== null;
    });
  }

  function setAppShellInert(flag) {
    const shell = document.querySelector(".app-shell");
    if (shell) {
      shell.inert = !!flag;
    }
  }

  function openModal(id, focusTarget) {
    const el = $(id);
    if (!el) return;
    const opener = document.activeElement;
    state.modalStack = state.modalStack.filter(function (item) { return item.id !== id; });
    state.modalStack.push({ id: id, opener: opener });
    el.classList.remove("hidden");
    setAppShellInert(true);
    setTimeout(function () {
      if (focusTarget && !focusTarget.disabled && focusTarget.offsetParent !== null) {
        focusTarget.focus();
        return;
      }
      const focusables = getFocusableElements(el);
      if (focusables.length > 0) {
        focusables[0].focus();
      }
    }, 0);
  }

  function closeModal(id) {
    if (id === "purge-uninstall-modal") {
      state.purgeToken = "";
    }
    const el = $(id);
    if (el) el.classList.add("hidden");
    let popped = null;
    const nextStack = [];
    for (let i = 0; i < state.modalStack.length; i++) {
      if (state.modalStack[i].id === id) {
        popped = state.modalStack[i];
      } else {
        nextStack.push(state.modalStack[i]);
      }
    }
    state.modalStack = nextStack;
    if (state.modalStack.length === 0) {
      setAppShellInert(false);
    }
    if (popped && popped.opener && typeof popped.opener.focus === "function" && document.contains(popped.opener)) {
      if (!popped.opener.disabled && popped.opener.offsetParent !== null) {
        popped.opener.focus();
      }
    }
  }

  function showConfirm(opts) {
    $("confirm-title").textContent = opts.title || "操作确认";
    $("confirm-message").textContent = opts.message || "";
    const callout = $("confirm-callout");
    if (opts.callout) {
      callout.textContent = opts.callout;
      callout.className = "modal-callout" + (opts.danger ? " modal-callout-danger" : "");
      callout.classList.remove("hidden");
    } else {
      callout.classList.add("hidden");
    }
    const okBtn = $("confirm-ok");
    okBtn.textContent = opts.confirmText || "确认执行";
    okBtn.className = "btn " + (opts.danger ? "btn-danger" : "btn-primary");
    state.confirmCallback = opts.onConfirm || null;
    openModal("confirm-modal");
  }

  /* IPv4 CIDR 解析与地址池实时计算，与 internal/domain/validation.go 保持同构 */
  function parseIPv4Uint32(ip) {
    const parts = ip.split(".");
    if (parts.length !== 4) return null;
    let val = 0;
    for (let i = 0; i < 4; i++) {
      if (!/^\d+$/.test(parts[i])) return null;
      const num = Number(parts[i]);
      if (num < 0 || num > 255 || (parts[i].length > 1 && parts[i][0] === "0")) return null;
      val = ((val << 8) | num) >>> 0;
    }
    return val;
  }

  function uint32ToIPv4(v) {
    return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].join(".");
  }

  function isRFC1918(baseUint, bits) {
    const r10 = 0x0a000000;
    const r172 = 0xac100000;
    const r192 = 0xc0a80000;
    if (bits >= 8 && ((baseUint & 0xff000000) >>> 0) === r10) return true;
    if (bits >= 12 && ((baseUint & 0xfff00000) >>> 0) === r172) return true;
    if (bits >= 16 && ((baseUint & 0xffff0000) >>> 0) === r192) return true;
    return false;
  }

  function computePoolLayoutJS(raw) {
    const cleaned = (raw || "").trim();
    if (!cleaned) {
      return { error: "请填写 VPN 虚拟网段（如 10.8.0.0/24 或 10.8.0.0/22）。" };
    }
    const withSlash = cleaned.indexOf("/") >= 0 ? cleaned : cleaned + "/24";
    const parts = withSlash.split("/");
    if (parts.length !== 2 || !/^\d+$/.test(parts[1])) {
      return { error: "虚拟网段格式无效，请使用标准 IPv4 CIDR（如 10.8.0.0/24）。" };
    }
    const bits = Number(parts[1]);
    const ipVal = parseIPv4Uint32(parts[0]);
    if (ipVal === null) {
      return { error: "虚拟网段 IPv4 地址无效。" };
    }
    if (bits < 16 || bits > 24) {
      return { error: "虚拟网段掩码长度必须在 /16 到 /24 之间。" };
    }
    const mask = (0xffffffff << (32 - bits)) >>> 0;
    if (((ipVal & mask) >>> 0) !== ipVal) {
      return { error: "虚拟网段主机位必须归零，例如 " + uint32ToIPv4((ipVal & mask) >>> 0) + "/" + bits + "。" };
    }
    if (!isRFC1918(ipVal, bits)) {
      return { error: "虚拟网段必须属于私有地址段（10.x.x.x/8、172.16.x.x/12 或 192.168.x.x/16）。" };
    }
    const total = Math.pow(2, 32 - bits);
    let staticEnd = 99;
    if (bits !== 24) {
      staticEnd = Math.floor(total / 4) - 1;
      if (staticEnd < 99) staticEnd = 99;
      if (staticEnd > 4095) staticEnd = 4095;
    }
    const maxCap = Math.min(4096, total - 3);
    return {
      network: uint32ToIPv4(ipVal) + "/" + bits,
      gateway: uint32ToIPv4((ipVal + 1) >>> 0),
      staticMin: uint32ToIPv4((ipVal + 2) >>> 0),
      staticMax: uint32ToIPv4((ipVal + staticEnd) >>> 0),
      dynamicMin: uint32ToIPv4((ipVal + staticEnd + 1) >>> 0),
      dynamicMax: uint32ToIPv4((ipVal + total - 2) >>> 0),
      staticCount: staticEnd - 1,
      dynamicCount: (total - 2) - staticEnd,
      totalCapacity: total - 3,
      maxClientsCap: maxCap,
    };
  }

  function validateIRoutesInline(raw) {
    const tokens = parseTokenList(raw);
    if (tokens.length === 0) return "";
    if (tokens.length > 16) return "单个账号最多配置 16 条节点子网 iroute。";
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      const parts = tok.split("/");
      if (parts.length !== 2 || !/^\d+$/.test(parts[1])) {
        return "子网 " + tok + " 缺少合法掩码前缀（如 192.168.108.0/24）。";
      }
      const bits = Number(parts[1]);
      const ipVal = parseIPv4Uint32(parts[0]);
      if (ipVal === null) return "子网 " + tok + " 不是合法 IPv4 地址。";
      if (bits < 8 || bits > 30) return "子网 " + tok + " 掩码长度必须在 /8 到 /30 之间。";
      const mask = (0xffffffff << (32 - bits)) >>> 0;
      if (((ipVal & mask) >>> 0) !== ipVal) {
        return "子网 " + tok + " 主机位未归零，应为 " + uint32ToIPv4((ipVal & mask) >>> 0) + "/" + bits + "。";
      }
      if (!isRFC1918(ipVal, bits)) {
        return "子网 " + tok + " 必须属于私有地址段（10/8、172.16/12 或 192.168/16）。";
      }
    }
    return "";
  }

  function formatDateOffset(days) {
    const dt = new Date();
    dt.setDate(dt.getDate() + days);
    const y = dt.getFullYear();
    const m = String(dt.getMonth() + 1).padStart(2, "0");
    const day = String(dt.getDate()).padStart(2, "0");
    return y + "-" + m + "-" + day;
  }

  /* 全局框架与顶栏渲染 */
  function serviceStateMeta(st) {
    switch (st) {
      case "RUNNING":
        return { text: "运行中", dot: "dot-green", badge: "badge-green" };
      case "STOPPED":
        return { text: "已停止", dot: "dot-red", badge: "badge-red" };
      case "START_PENDING":
        return { text: "正在启动", dot: "dot-amber", badge: "badge-amber" };
      case "STOP_PENDING":
        return { text: "正在停止", dot: "dot-amber", badge: "badge-amber" };
      case "NOT_INSTALLED":
        return { text: "未部署", dot: "dot-amber", badge: "badge-amber" };
      default:
        return { text: st || "未知", dot: "dot-neutral", badge: "badge-neutral" };
    }
  }

  function setDotClass(el, dotClass) {
    el.className = "status-dot " + dotClass;
  }

  function setButtonDisabledWithReason(btn, disabled, reason) {
    if (!btn) return;
    btn.disabled = !!disabled;
    if (disabled && reason) {
      btn.title = reason;
    } else {
      btn.removeAttribute("title");
    }
  }

  function renderChrome(d) {
    if (!d) return;
    $("sidebar-product-name").textContent = d.product_name || "安全接入管理平台";
    $("sidebar-version").textContent = "v" + (d.app_version || "1.0.0");
    const osEl = $("sidebar-os");
    osEl.textContent = d.os_name || "-";
    osEl.title = d.os_name || "";
    const dirEl = $("sidebar-datadir");
    dirEl.textContent = d.data_dir || "-";
    dirEl.title = d.data_dir || "";

    const cert = d.cert || {};
    const hasCADays = typeof cert.ca_days_left === "number";
    let pkiIndText = "有效";
    if (!cert.present) {
      setDotClass($("ind-pki-dot"), "dot-red");
      pkiIndText = "未初始化";
    } else if (hasCADays && cert.ca_days_left < 0) {
      setDotClass($("ind-pki-dot"), "dot-red");
      pkiIndText = "CA 已过期";
    } else if (!cert.valid || cert.server_days_left < 0) {
      setDotClass($("ind-pki-dot"), "dot-red");
      pkiIndText = "已失效";
    } else if (hasCADays && cert.ca_days_left <= 90) {
      setDotClass($("ind-pki-dot"), "dot-amber");
      pkiIndText = "CA 临期 (" + cert.ca_days_left + "天)";
    } else if (cert.server_days_left === 0) {
      setDotClass($("ind-pki-dot"), "dot-amber");
      pkiIndText = "今日到期";
    } else if (cert.server_days_left <= 30) {
      setDotClass($("ind-pki-dot"), "dot-amber");
      pkiIndText = "临期 (" + cert.server_days_left + "天)";
    } else {
      setDotClass($("ind-pki-dot"), "dot-green");
      pkiIndText = "有效";
    }
    $("ind-pki-val").textContent = pkiIndText;
    if ($("ind-btn-pki")) $("ind-btn-pki").setAttribute("aria-label", "证书：" + pkiIndText);

    const svc = serviceStateMeta(d.service_state);
    setDotClass($("ind-service-dot"), svc.dot);
    $("ind-service-val").textContent = svc.text;
    if ($("ind-btn-service")) $("ind-btn-service").setAttribute("aria-label", "服务：" + svc.text);

    const protoUpper = (d.network && d.network.proto ? d.network.proto : "udp").toUpperCase();
    const port = d.network && d.network.port ? d.network.port : 1194;
    const listenReady = d.service_state === "RUNNING" && !!d.port_listening;
    setDotClass($("ind-listen-dot"), listenReady ? "dot-green" : (d.service_state === "RUNNING" ? "dot-red" : "dot-neutral"));
    $("ind-listen-val").textContent = protoUpper + " " + port;
    if ($("ind-btn-listen")) $("ind-btn-listen").setAttribute("aria-label", "监听：" + protoUpper + " " + port);

    setDotClass($("ind-mgmt-dot"), d.mgmt_connected ? "dot-green" : "dot-neutral");
    $("ind-mgmt-val").textContent = d.mgmt_connected ? "已连通" : "未连接";
    if ($("ind-btn-mgmt")) $("ind-btn-mgmt").setAttribute("aria-label", "通道：" + (d.mgmt_connected ? "已连通" : "未连接"));

    const privBar = $("privilege-bar");
    if (!d.is_admin) {
      privBar.classList.remove("hidden");
      const elevBtn = $("btn-elevate-admin");
      if (d.can_elevate) {
        elevBtn.classList.remove("hidden");
        $("privilege-bar-text").textContent = "当前非管理员权限，管理与配置操作已锁定。";
      } else {
        elevBtn.classList.add("hidden");
        const isWin = String(d.os_name || "").toLowerCase().indexOf("windows") >= 0;
        $("privilege-bar-text").textContent = isWin
          ? "当前为只读权限，请以管理员身份打开终端重新运行。"
          : "当前为只读权限，请使用 sudo 重新运行。";
      }
    } else {
      privBar.classList.add("hidden");
    }

    const configured = !hasDrift(d, "UNCONFIGURED");
    const serviceReady = d.runtime_installed && d.service_state !== "NOT_INSTALLED";
    const topbarActions = $("topbar-actions") || document.querySelector(".topbar-actions");
    if (topbarActions) {
      topbarActions.classList.toggle("hidden", !serviceReady);
    }

    const isStartPending = d.service_state === "START_PENDING";
    const isStopPending = d.service_state === "STOP_PENDING";

    let startReason = "";
    if (!d.is_admin) startReason = ADMIN_LOCK_TITLE;
    else if (!serviceReady) startReason = "请先部署引擎与服务";
    else if (isStartPending) startReason = "服务正在启动中";
    else if (isStopPending) startReason = "服务正在停止中";
    else if (!cert.present) startReason = "请先初始化 PKI 证书";
    else if (!configured) startReason = "请先在「网络与服务」应用配置";
    else if (d.service_state === "RUNNING") startReason = "服务已在运行中";

    let restartReason = "";
    if (!d.is_admin) restartReason = ADMIN_LOCK_TITLE;
    else if (!serviceReady) restartReason = "请先部署引擎与服务";
    else if (isStartPending) restartReason = "服务正在启动中";
    else if (isStopPending) restartReason = "服务正在停止中";
    else if (!cert.present) restartReason = "请先初始化 PKI 证书";
    else if (!configured) restartReason = "请先在「网络与服务」应用配置";

    let stopReason = "";
    if (!d.is_admin) stopReason = ADMIN_LOCK_TITLE;
    else if (!serviceReady) stopReason = "尚未部署系统服务";
    else if (isStartPending) stopReason = "服务正在启动中";
    else if (isStopPending) stopReason = "服务正在停止中";
    else if (d.service_state !== "RUNNING") stopReason = "服务当前未运行";

    setButtonDisabledWithReason($("btn-svc-start"), !!startReason, startReason);
    setButtonDisabledWithReason($("btn-svc-restart"), !!restartReason, restartReason);
    setButtonDisabledWithReason($("btn-svc-stop"), !!stopReason, stopReason);

    /* 非管理员统一锁定各模块写操作按钮 */
    setButtonDisabledWithReason($("btn-acct-create"), !d.is_admin, ADMIN_LOCK_TITLE);
    setButtonDisabledWithReason($("btn-acct-submit"), !d.is_admin, ADMIN_LOCK_TITLE);
    setButtonDisabledWithReason($("btn-save-settings"), !d.is_admin, ADMIN_LOCK_TITLE);
    setButtonDisabledWithReason($("btn-pki-init"), !d.is_admin, ADMIN_LOCK_TITLE);
    syncNetworkApplyButton();
    syncUninstallPurgeButton(d);
  }

  /* 模块 1：运行总览（2 步开通向导） */
  function renderWizard(d) {
    const card = $("overview-wizard");
    const listEl = $("wizard-steps-list");
    const badge = $("wizard-progress-badge");

    const engineAndSvcDone = !!(d.runtime_installed && d.service_state !== "NOT_INSTALLED");
    const certPresent = !!(d.cert && d.cert.present);
    const certValid = !!(certPresent && d.cert.valid);
    const certInvalid = !!(certPresent && !d.cert.valid);
    const caExpired = !!(certPresent && typeof d.cert.ca_days_left === "number" && d.cert.ca_days_left < 0);
    const pkiMismatch = hasDrift(d, "PKI_MISMATCH");
    const pathMismatch = hasDrift(d, "PATH_MISMATCH");
    const unconfigured = hasDrift(d, "UNCONFIGURED");
    const configured = !unconfigured && !pkiMismatch && !pathMismatch;
    const provisioned = engineAndSvcDone && certValid && configured;
    const step2Done = (d.accounts_total || 0) > 0;

    // 边界规则：只要尚未完成基础部署（缺引擎/服务、缺证书或未部署 server.ovpn）或尚未创建账号，
    // 统一由 2 步开通向导承接；基础部署与账号齐全后向导收起，后续停服或运行期告警交由状态栏与告警横幅呈现。
    const needsInitialDeploy = !engineAndSvcDone || !certPresent || unconfigured;
    if (!needsInitialDeploy && step2Done) {
      card.classList.add("hidden");
      return false;
    }

    const step1Done = provisioned && d.service_state === "RUNNING" && !!d.port_listening && !!d.mgmt_connected;
    const doneCount = (step1Done ? 1 : 0) + (step2Done ? 1 : 0);

    card.classList.remove("hidden");
    badge.textContent = "已完成 " + doneCount + " / 2 步";

    const adminLockedAttr = !d.is_admin ? ' disabled title="' + escapeHtml(ADMIN_LOCK_TITLE) + '"' : "";
    const protoUpper = (d.network && d.network.proto ? d.network.proto : "udp").toUpperCase();
    const port = d.network && d.network.port ? d.network.port : 1194;
    const activeNum = !step1Done ? 1 : 2;
    const stepBtnCls = function (num) { return num === activeNum ? "btn-primary" : "btn-default"; };

    let step1Desc = "自动部署引擎与证书，注册并启动服务。";
    if (certValid && configured) {
      step1Desc = "证书与网络配置已就绪，一键部署引擎、注册并启动服务。";
    } else if (certValid && !unconfigured && (pkiMismatch || pathMismatch)) {
      step1Desc = "证书与配置存在变更，一键部署引擎、重建配置并启动服务。";
    }
    let step1Actions =
      '<button type="button" class="btn ' + stepBtnCls(1) + ' btn-xs" data-banner-action="wizard-quick-provision"' + adminLockedAttr + ">一键部署并启动</button>" +
      '<button type="button" class="btn btn-default btn-xs" data-goto="network">自定义配置</button>';

    if (step1Done) {
      step1Desc = "引擎、证书与服务已就绪，正在监听 " + protoUpper + " " + port + "。";
      step1Actions = "";
    } else if (certInvalid) {
      if (caExpired) {
        step1Desc = "CA 根证书已过期，请先重建 PKI 并重新分发全部客户端。";
        step1Actions = '<button type="button" class="btn ' + stepBtnCls(1) + ' btn-xs" data-goto="network">前往重建 PKI</button>';
      } else {
        step1Desc = "服务端证书已过期或异常，请先续签或重新初始化。";
        step1Actions = '<button type="button" class="btn ' + stepBtnCls(1) + ' btn-xs" data-goto="network">前往续签证书</button>';
      }
    } else if (engineAndSvcDone && (pkiMismatch || pathMismatch)) {
      if (pkiMismatch && pathMismatch) {
        step1Desc = "已部署配置中的证书与运行路径均与当前数据目录不一致，请重新应用配置。";
      } else if (pkiMismatch) {
        step1Desc = "已部署证书与最新 PKI 不一致，请前往「网络与服务」重新应用配置使其生效。";
      } else {
        step1Desc = "当前 server.ovpn 中的运行路径与数据目录不一致，请前往「网络与服务」重新应用配置。";
      }
      step1Actions = '<button type="button" class="btn ' + stepBtnCls(1) + ' btn-xs" data-goto="network">前往重新应用</button>';
    } else if (provisioned) {
      if (d.service_state === "RUNNING") {
        const missingTarget = !d.port_listening && !d.mgmt_connected
          ? ("业务端口 " + protoUpper + " " + port + " 与本地管理通道")
          : (!d.port_listening ? ("业务端口 " + protoUpper + " " + port) : "本地管理通道 127.0.0.1:7505");
        step1Desc = "服务已启动，" + missingTarget + " 尚未就绪，可稍候或查看运行日志。";
        step1Actions =
          '<button type="button" class="btn ' + stepBtnCls(1) + ' btn-xs" data-goto="sessions">查看运行日志</button>' +
          '<button type="button" class="btn btn-default btn-xs" data-goto="network">自定义配置</button>';
      } else if (d.service_state === "START_PENDING") {
        step1Desc = "服务正在启动中，等待监听 " + protoUpper + " " + port + "。";
        step1Actions =
          '<button type="button" class="btn ' + stepBtnCls(1) + ' btn-xs" disabled title="服务正在启动中">正在启动...</button>' +
          '<button type="button" class="btn btn-default btn-xs" data-goto="network">自定义配置</button>';
      } else {
        const startLockedAttr = !d.is_admin
          ? adminLockedAttr
          : (d.service_state === "STOP_PENDING" ? ' disabled title="服务正在停止中"' : "");
        step1Desc = "配置已就绪，启动服务即可监听 " + protoUpper + " " + port + "。";
        step1Actions =
          '<button type="button" class="btn ' + stepBtnCls(1) + ' btn-xs" data-banner-action="wizard-start-service"' + startLockedAttr + ">启动服务</button>" +
          '<button type="button" class="btn btn-default btn-xs" data-goto="network">自定义配置</button>';
      }
    }

    const steps = [
      {
        num: 1,
        done: step1Done,
        title: "部署并启动服务",
        desc: step1Desc,
        actionsHtml: step1Actions,
      },
      {
        num: 2,
        done: step2Done,
        title: "创建账号并导出客户端",
        desc: step2Done
          ? ("已有 " + d.accounts_total + " 个账号，服务就绪后即可导出客户端并放行 " + protoUpper + " " + port + "。")
          : ("创建账号、导出客户端，并在防火墙放行 " + protoUpper + " " + port + "。"),
        actionsHtml: step2Done
          ? (
              '<button type="button" class="btn btn-default btn-xs" data-goto="accounts">管理账号</button>' +
              '<button type="button" class="btn btn-default btn-xs" data-banner-action="open-firewall">防火墙命令</button>'
            )
          : (
              '<button type="button" class="btn ' + stepBtnCls(2) + ' btn-xs" data-goto="accounts">创建账号</button>' +
              (step1Done ? '<button type="button" class="btn btn-default btn-xs" data-goto="distribution">导出客户端</button>' : "") +
              '<button type="button" class="btn btn-default btn-xs" data-banner-action="open-firewall">防火墙命令</button>'
            ),
      },
    ];

    let activeAssigned = false;
    listEl.innerHTML = steps
      .map(function (st) {
        let cls = "wizard-step";
        let statusTag = '<span class="badge badge-neutral">待办</span>';
        if (st.done) {
          cls += " done";
          statusTag = '<span class="badge badge-green">已完成</span>';
        } else if (!activeAssigned) {
          cls += " active";
          activeAssigned = true;
          statusTag = '<span class="badge badge-blue">当前步骤</span>';
        }
        return (
          '<div class="' + cls + '">' +
            '<div>' +
              '<div class="wizard-step-head">' +
                '<span class="wizard-step-num mono">' + st.num + "</span>" +
                statusTag +
              "</div>" +
              '<div class="wizard-step-title">' + escapeHtml(st.title) + "</div>" +
              '<div class="wizard-step-desc">' + escapeHtml(st.desc) + "</div>" +
            "</div>" +
            (st.actionsHtml ? '<div class="wizard-step-actions">' + st.actionsHtml + "</div>" : "") +
          "</div>"
        );
      })
      .join("");
    return true;
  }

  function driftBannerTitle(flag) {
    switch (flag) {
      case "PKI_MISMATCH":
        return "证书变更未生效";
      case "PATH_MISMATCH":
        return "配置路径与当前目录不一致";
      case "CONFLICTING_OVPN":
        return "存在多余配置文件";
      case "IROUTE_UNAPPLIED":
        return "节点子网路由待应用";
      default:
        return "服务端配置需要重新应用";
    }
  }

  function renderOverview(d) {
    const wizardShown = renderWizard(d);
    const alertsEl = $("overview-alerts");
    const banners = [];
    const adminLockedAttr = !d.is_admin ? ' disabled title="' + escapeHtml(ADMIN_LOCK_TITLE) + '"' : "";
    const svcInstalled = !!(d.runtime_installed && d.service_state !== "NOT_INSTALLED");
    const cert = d.cert || {};
    const hasCADays = typeof cert.ca_days_left === "number";
    const caExpired = !!(cert.present && hasCADays && cert.ca_days_left < 0);
    const caExpiringSoon = !!(cert.present && hasCADays && cert.ca_days_left >= 0 && cert.ca_days_left <= 90);

    if (!wizardShown && cert.present && !cert.valid) {
      if (caExpired) {
        banners.push({
          level: "danger",
          title: "CA 根证书已过期",
          text: cert.detail || "CA 根证书已过期，请前往「网络与服务」重建 PKI 并重新分发全部客户端。",
          btnText: "前往重建 PKI",
          action: "goto-network",
          needsAdmin: false,
        });
      } else {
        banners.push({
          level: "danger",
          title: "服务端证书已过期或异常",
          text: cert.detail || "服务端证书已失效或校验未通过，请前往「网络与服务」续签或重新初始化。",
          btnText: "前往续签证书",
          action: "goto-network",
          needsAdmin: false,
        });
      }
    }

    const flags = d.drift_flags || [];
    const details = d.drift_details || [];
    for (let i = 0; i < flags.length; i++) {
      const flag = flags[i];
      if (flag === "PKI_MISSING" || flag === "UNCONFIGURED") continue;
      if (wizardShown && (flag === "PKI_MISMATCH" || flag === "PATH_MISMATCH" || (!svcInstalled && flag === "IROUTE_UNAPPLIED"))) continue;
      const msg = details[i] || ("检测到配置异常状态：" + flag);
      if (flag === "USER_PROFILE_DIR") {
        banners.push({
          level: "danger",
          title: "数据目录位于用户个人或临时目录",
          text: msg,
          btnText: "",
          action: "",
          needsAdmin: false,
        });
      } else if (flag === "CONFLICTING_OVPN") {
        banners.push({
          level: "warn",
          title: driftBannerTitle(flag),
          text: msg,
          btnText: "",
          action: "",
          needsAdmin: false,
        });
      } else {
        banners.push({
          level: "warn",
          title: driftBannerTitle(flag),
          text: msg,
          btnText: "前往网络与服务",
          action: "goto-network",
          needsAdmin: false,
        });
      }
    }
    if (!wizardShown && d.service_state === "RUNNING" && (!d.port_listening || !d.mgmt_connected)) {
      const missingParts = [];
      if (!d.port_listening) missingParts.push("业务监听端口");
      if (!d.mgmt_connected) missingParts.push("本地管理通道 127.0.0.1:7505");
      banners.push({
        level: "danger",
        title: "隧道服务监听异常",
        text: "系统服务报告运行中，但未检测到" + missingParts.join("与") + "就绪，请查阅服务端运行日志排查或重新应用配置启动。",
        btnText: "查看运行日志",
        action: "goto-sessions",
        needsAdmin: false,
      });
    }
    if (d.ipv4_forwarding_needed && !d.ipv4_forwarding_enabled && !hasDrift(d, "UNCONFIGURED")) {
      banners.push({
        level: "warn",
        title: "宿主机未开启 IPv4 内核路由转发",
        text: "当前已配置推送内网路由、全局流量转发、节点 iroute 或允许节点互通，需在操作系统开启 IPv4 转发后终端方可正常互通与访问目标内网。",
        btnText: "查看开启命令",
        action: "open-firewall",
        needsAdmin: false,
      });
    }

    alertsEl.innerHTML = banners
      .map(function (b) {
        const cls = b.level === "danger" ? " alert-danger" : (b.level === "info" ? " alert-info" : "");
        const btnCls = b.level === "danger" ? "btn-danger" : "btn-amber";
        const disAttr = b.needsAdmin ? adminLockedAttr : "";
        return (
          '<div class="alert-banner' + cls + '">' +
          '<div class="alert-banner-main">' +
          bannerIconSvg(b.level) +
          '<div><span class="alert-banner-title">' + escapeHtml(b.title) + "</span><span>" + escapeHtml(b.text) + "</span></div>" +
          "</div>" +
          (b.btnText ? '<button type="button" class="btn ' + btnCls + ' btn-xs" data-banner-action="' + escapeHtml(b.action) + '"' + disAttr + ">" + escapeHtml(b.btnText) + "</button>" : "") +
          "</div>"
        );
      })
      .join("");

    const svc = serviceStateMeta(d.service_state);
    const svcBadge = $("kpi-service-badge");
    if (!svcInstalled) {
      svcBadge.className = "badge badge-amber";
      svcBadge.textContent = "未部署";
    } else if (d.service_autostart) {
      svcBadge.className = "badge badge-green";
      svcBadge.textContent = "开机自启";
    } else {
      svcBadge.className = "badge badge-neutral";
      svcBadge.textContent = "手动启动";
    }
    $("kpi-service-main").textContent = svc.text;
    const pathEl = $("kpi-service-sub");
    pathEl.textContent = svcInstalled
      ? (d.openvpn_version || "OpenVPN")
      : "待部署";
    pathEl.title = svcInstalled
      ? ((d.openvpn_version || "OpenVPN") + (d.openvpn_path ? " · " + d.openvpn_path : ""))
      : "待部署";

    const protoUpper = (d.network.proto || "udp").toUpperCase();
    $("kpi-listen-main").textContent = protoUpper + " " + d.network.port;
    const dpBadge = $("kpi-dataplane-badge");
    const listenSub = $("kpi-listen-sub");
    if (!svcInstalled) {
      dpBadge.className = "badge badge-neutral";
      dpBadge.textContent = "未部署";
      listenSub.textContent = "待部署";
    } else {
      if (d.data_plane_mode === "ovpn-dco") {
        dpBadge.className = "badge badge-green";
        dpBadge.textContent = "DCO 加速";
      } else if (d.data_plane_mode === "tap-windows6") {
        dpBadge.className = "badge badge-blue";
        dpBadge.textContent = "TAP 兼容";
      } else {
        dpBadge.className = "badge badge-neutral";
        dpBadge.textContent = "用户态";
      }
      const bindDisp = d.network.bind_ip
        ? (d.network.bind_ip.indexOf(":") >= 0 ? "[" + d.network.bind_ip + "]" : d.network.bind_ip)
        : "";
      listenSub.textContent = bindDisp ? "绑定 " + bindDisp : "监听全部网卡";
    }
    listenSub.title = listenSub.textContent;

    $("kpi-sessions-main").textContent = d.online_count + " / " + d.network.max_clients;
    $("kpi-sessions-sub").textContent =
      "接收 " + formatBytes(d.total_rx_bytes) + " · 发送 " + formatBytes(d.total_tx_bytes);

    const caExpiryNote = caExpired
      ? "CA 根证书已过期，须重建 PKI 并重新分发客户端"
      : (caExpiringSoon
        ? (cert.ca_days_left === 0
          ? "CA 根证书今日到期，须重建 PKI 并重新分发客户端"
          : ("CA 根证书将于 " + cert.ca_days_left + " 天后到期，须提前规划重建 PKI 并重新分发客户端"))
        : "");
    const pkiBadge = $("kpi-pki-badge");
    const pkiSub = $("kpi-pki-sub");
    pkiSub.className = "kpi-sub";
    if (!cert.present) {
      pkiBadge.className = "badge badge-red";
      pkiBadge.textContent = "未初始化";
      $("kpi-pki-main").textContent = "未签发";
      pkiSub.textContent = "前往「网络与服务」初始化";
      pkiSub.title = pkiSub.textContent;
    } else if (caExpired) {
      pkiBadge.className = "badge badge-red";
      pkiBadge.textContent = "CA 已过期";
      $("kpi-pki-main").textContent = "已失效";
      pkiSub.className = "kpi-sub kpi-sub-danger";
      pkiSub.textContent = caExpiryNote;
      pkiSub.title = caExpiryNote + (cert.ca_not_after ? "（到期日 " + cert.ca_not_after + "）" : "");
    } else if (!cert.valid || cert.server_days_left < 0) {
      pkiBadge.className = "badge badge-red";
      pkiBadge.textContent = cert.server_days_left < 0 ? "已过期" : "校验异常";
      $("kpi-pki-main").textContent = "已失效";
      if (caExpiringSoon) {
        pkiSub.className = "kpi-sub kpi-sub-warn";
        pkiSub.textContent = caExpiryNote;
      } else {
        pkiSub.textContent = "CA 到期：" + (cert.ca_not_after || "-");
      }
      pkiSub.title = pkiSub.textContent;
    } else if (cert.server_days_left === 0) {
      pkiBadge.className = "badge badge-amber";
      pkiBadge.textContent = caExpiringSoon ? ("CA 临期 (" + cert.ca_days_left + "天)") : "即将到期";
      $("kpi-pki-main").textContent = "今日到期";
      if (caExpiringSoon) {
        pkiSub.className = "kpi-sub kpi-sub-warn";
        pkiSub.textContent = caExpiryNote;
        pkiSub.title = "服务端证书不足 24 小时 · " + caExpiryNote;
      } else {
        pkiSub.textContent = "不足 24 小时 · CA 有效至 " + (cert.ca_not_after || "-");
        pkiSub.title = "服务端证书将在 24 小时内到期，请及时续签";
      }
    } else if (caExpiringSoon) {
      pkiBadge.className = "badge badge-amber";
      pkiBadge.textContent = "CA 临期 (" + cert.ca_days_left + "天)";
      $("kpi-pki-main").textContent = "剩余 " + cert.server_days_left + " 天";
      pkiSub.className = "kpi-sub kpi-sub-warn";
      pkiSub.textContent = caExpiryNote;
      pkiSub.title = "服务端证书剩余 " + cert.server_days_left + " 天 · CA 至 " + (cert.ca_not_after || "-") + "（剩余 " + cert.ca_days_left + " 天）";
    } else {
      pkiBadge.className = cert.server_days_left <= 30 ? "badge badge-amber" : "badge badge-green";
      pkiBadge.textContent = cert.server_days_left <= 30 ? "即将到期" : "有效";
      $("kpi-pki-main").textContent = "剩余 " + cert.server_days_left + " 天";
      pkiSub.textContent = "≤30 天自动续签 · CA 至 " + (cert.ca_not_after || "-");
      pkiSub.title = "服务端证书 825 天（剩余 ≤30 天自动续签） · CA 至 " + (cert.ca_not_after || "-") + "（剩余 " + cert.ca_days_left + " 天）";
    }

    const pool = d.pool_layout || {};
    $("ov-cfg-subnet").textContent = (pool.network || d.network.vpn_network) + "（网关 " + (pool.gateway || "-") + "，可用 " + (pool.total_capacity || 0) + " 地址）";
    $("ov-cfg-static").textContent = (pool.static_min || "-") + " - " + (pool.static_max || "-");
    $("ov-cfg-dynamic").textContent = (pool.dynamic_min || "-") + " - " + (pool.dynamic_max || "-");

    const pushRoutes = d.network.push_routes || [];
    const routesParts = [];
    if (pushRoutes.length > 0) {
      routesParts.push(
        '<span class="tag-list">' +
          pushRoutes.map(function (r) { return '<span class="tag tag-blue mono">' + escapeHtml(r) + "</span>"; }).join("") +
        "</span>"
      );
    }
    if (d.network.redirect_gateway) {
      routesParts.push('<span class="tag tag-amber">全局转发</span>');
    }
    if (routesParts.length === 0) {
      routesParts.push('<span class="muted-text">未配置</span>');
    }
    $("ov-cfg-routes").innerHTML = routesParts.join(" ");

    const iroutes = d.applied_iroutes || [];
    $("ov-cfg-iroutes").innerHTML =
      iroutes.length > 0
        ? '<span class="tag-list">' + iroutes.map(function (r) { return '<span class="tag tag-neutral mono">' + escapeHtml(r) + "</span>"; }).join("") + "</span>"
        : '<span class="muted-text">无</span>';

    const dnsServers = d.network.dns_servers || [];
    const dnsText = dnsServers.length > 0 ? dnsServers.join(", ") : "未配置";
    $("ov-cfg-dns").textContent = d.network.dns_domain ? dnsText + " · " + d.network.dns_domain : dnsText;

    $("ov-cfg-crypto").textContent = "TLS " + (d.tls_version_min || "1.3") + " · " + (d.data_ciphers || "AES-256-GCM:AES-128-GCM") + " · " + (d.tls_groups || "X25519:secp256r1");

    const policyTags = [
      "并发 " + d.network.max_clients,
      "令牌 " + d.network.auth_token_hours + "h",
      d.network.duplicate_cn ? "多端在线：允许" : "多端在线：单端",
      d.network.client_to_client ? "节点互通：开" : "节点互通：关",
    ];
    $("ov-cfg-policy").textContent = policyTags.join(" · ");

    const sessions = d.recent_sessions || [];
    $("ov-online-pill").textContent = String(d.online_count || 0);
    const tbody = $("ov-sessions-tbody");
    const ovTableWrap = tbody ? tbody.closest(".table-wrap") : null;
    if (ovTableWrap) {
      ovTableWrap.classList.toggle("is-empty", sessions.length === 0);
    }
    const ovSig = JSON.stringify(sessions.slice(0, 6));
    if (ovSig !== state.lastOverviewSessionsSig && !hasSelectionInside(tbody)) {
      state.lastOverviewSessionsSig = ovSig;
      if (sessions.length === 0) {
        tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">当前暂无在线终端</td></tr>';
      } else {
        tbody.innerHTML = sessions
          .slice(0, 6)
          .map(function (s) {
            return (
              "<tr>" +
              '<td class="mono"><strong>' + escapeHtml(s.cn) + "</strong></td>" +
              '<td><span class="tag tag-blue mono">' + escapeHtml(s.virtual_ip) + "</span></td>" +
              '<td class="mono muted-text">' + escapeHtml(s.real_addr) + "</td>" +
              '<td class="col-right mono">' + escapeHtml(formatBytes(s.bytes_rx)) + " / " + escapeHtml(formatBytes(s.bytes_tx)) + "</td>" +
              "</tr>"
            );
          })
          .join("");
      }
    }
    $("ov-account-summary").textContent = "共 " + d.accounts_total + " 个账号，" + d.accounts_enabled + " 个可用";
  }

  /* 模块 3：账号管理 */
  function accountStatusKey(a) {
    if (!a.enabled) return "disabled";
    if (a.expired) return "expired";
    return "enabled";
  }

  function renderAccounts(force) {
    const list = state.accounts || [];
    const admin = isAdminNow();
    const lockAttr = !admin ? ' disabled title="' + escapeHtml(ADMIN_LOCK_TITLE) + '"' : "";

    let cntEnabled = 0;
    let cntDisabled = 0;
    let cntExpired = 0;
    for (let i = 0; i < list.length; i++) {
      const k = accountStatusKey(list[i]);
      if (k === "enabled") cntEnabled++;
      else if (k === "disabled") cntDisabled++;
      else if (k === "expired") cntExpired++;
    }
    $("cnt-all").textContent = String(list.length);
    $("cnt-enabled").textContent = String(cntEnabled);
    $("cnt-disabled").textContent = String(cntDisabled);
    $("cnt-expired").textContent = String(cntExpired);

    const q = state.accountQuery.trim().toLowerCase();
    const filtered = list.filter(function (a) {
      const k = accountStatusKey(a);
      if (state.accountFilter !== "all" && k !== state.accountFilter) return false;
      if (!q) return true;
      if (a.username.toLowerCase().indexOf(q) >= 0) return true;
      if (a.fixed_ip && a.fixed_ip.toLowerCase().indexOf(q) >= 0) return true;
      if (a.iroutes && a.iroutes.some(function (r) { return r.toLowerCase().indexOf(q) >= 0; })) return true;
      return false;
    });

    $("acct-visible-count").textContent = "显示 " + filtered.length + " / " + list.length + " 条";

    const tbody = $("acct-tbody");
    const acctSig = admin + "|" + state.accountFilter + "|" + q + "|" + JSON.stringify(filtered);
    if (!force && acctSig === state.lastAccountsTableSig) {
      return;
    }
    if (!force && hasSelectionInside(tbody)) {
      return;
    }
    state.lastAccountsTableSig = acctSig;
    if (filtered.length === 0) {
      tbody.innerHTML =
        '<tr><td colspan="6" class="empty-cell">' +
        (list.length === 0
          ? "尚未创建账号，点击「新建账号」添加。"
          : '没有符合条件的账号。<button type="button" class="btn-link" data-acct-clear-filter="1">清空筛选</button>') +
        "</td></tr>";
      return;
    }

    tbody.innerHTML = filtered
      .map(function (a) {
        let statusHtml = "";
        if (!a.enabled) {
          statusHtml = '<span class="badge badge-neutral">禁用</span>';
        } else if (a.expired) {
          statusHtml = '<span class="badge badge-red">过期</span>';
        } else {
          statusHtml = '<span class="badge badge-green">启用</span>';
        }

        const ipHtml = a.fixed_ip
          ? '<span class="tag tag-blue mono">固定 ' + escapeHtml(a.fixed_ip) + "</span>"
          : '<span class="muted-text">动态分配</span>';

        const iroutesHtml =
          a.iroutes && a.iroutes.length > 0
            ? '<span class="tag-list">' + a.iroutes.map(function (r) { return '<span class="tag tag-neutral mono">' + escapeHtml(r) + "</span>"; }).join("") + "</span>"
            : '<span class="muted-text">—</span>';

        let expiryHtml = '<span class="muted-text">长期有效</span>';
        if (a.expires_at) {
          let extra = "";
          if (a.expired) {
            extra = '<span class="tag tag-red">已到期</span>';
          } else if (typeof a.expires_in_days === "number" && a.expires_in_days === 0) {
            extra = '<span class="tag tag-amber">今日到期</span>';
          } else if (typeof a.expires_in_days === "number" && a.expires_in_days <= 30) {
            extra = '<span class="tag tag-amber">余 ' + a.expires_in_days + " 天</span>";
          }
          expiryHtml = '<span class="expiry-cell"><span class="mono">' + escapeHtml(a.expires_at) + "</span>" + extra + "</span>";
        }

        const toggleLabel = a.enabled ? (a.online ? "禁用并下线" : "禁用") : "启用";
        const nameOnline = a.online ? '<span class="online-indicator">在线</span>' : "";

        return (
          "<tr>" +
          '<td><div class="acct-name-cell mono">' + escapeHtml(a.username) + nameOnline + "</div></td>" +
          "<td>" + statusHtml + "</td>" +
          "<td>" + ipHtml + "</td>" +
          "<td>" + iroutesHtml + "</td>" +
          "<td>" + expiryHtml + "</td>" +
          '<td class="col-right"><div class="row-actions">' +
          '<button type="button" class="btn-link" data-acct-act="edit" data-user="' + escapeHtml(a.username) + '"' + lockAttr + ">编辑</button>" +
          '<button type="button" class="btn-link" data-acct-act="toggle" data-user="' + escapeHtml(a.username) + '"' + lockAttr + ">" + toggleLabel + "</button>" +
          '<button type="button" class="btn-link btn-link-danger" data-acct-act="delete" data-user="' + escapeHtml(a.username) + '"' + lockAttr + ">删除</button>" +
          "</div></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function syncPasswordEyeIcon(visible) {
    const openSvg = $("acct-pw-eye-open");
    const offSvg = $("acct-pw-eye-off");
    const toggleBtn = $("btn-toggle-acct-pw");
    if (openSvg) openSvg.classList.toggle("hidden", !!visible);
    if (offSvg) offSvg.classList.toggle("hidden", !visible);
    if (toggleBtn) toggleBtn.setAttribute("aria-pressed", String(!!visible));
  }

  function computeNextAvailableStaticIP(pool, accounts) {
    if (!pool || !pool.static_min || !pool.static_max) return "";
    const minVal = parseIPv4Uint32(pool.static_min);
    const maxVal = parseIPv4Uint32(pool.static_max);
    if (minVal === null || maxVal === null || minVal > maxVal) return "";
    const used = new Set();
    (accounts || []).forEach(function (a) {
      if (a && a.fixed_ip) used.add(a.fixed_ip.trim());
    });
    for (let v = minVal; v <= maxVal; v++) {
      const ip = uint32ToIPv4(v >>> 0);
      if (!used.has(ip)) return ip;
    }
    return "";
  }

  function readAccountDrawerSig() {
    return JSON.stringify({
      u: $("acct-f-username") ? $("acct-f-username").value : "",
      p: $("acct-f-password") ? $("acct-f-password").value : "",
      e: $("acct-f-enabled") ? $("acct-f-enabled").checked : true,
      ip: $("acct-f-fixedip") ? $("acct-f-fixedip").value : "",
      ex: $("acct-f-expires") ? $("acct-f-expires").value : "",
      ir: $("acct-f-iroutes") ? $("acct-f-iroutes").value : "",
    });
  }

  function renderNextAvailableStaticIP(pool) {
    const row = $("acct-next-ip-row");
    const label = $("acct-next-ip-label");
    const pill = $("btn-fill-next-ip");
    if (!row || !label || !pill) return;
    if (!pool || !pool.static_min || !pool.static_max) {
      row.classList.add("hidden");
      return;
    }
    const nextIP = computeNextAvailableStaticIP(pool, state.accounts);
    row.classList.remove("hidden");
    if (nextIP) {
      label.textContent = "下一可用静态 IP：";
      pill.textContent = nextIP + "（点击填入）";
      pill.dataset.ip = nextIP;
      pill.classList.remove("hidden");
    } else {
      label.textContent = "当前静态保留池已全部分配";
      pill.dataset.ip = "";
      pill.classList.add("hidden");
    }
  }

  function openAccountDrawer(mode, account) {
    state.drawerMode = mode;
    state.editingUsername = account ? account.username : "";
    $("acct-form-error").classList.add("hidden");
    $("acct-iroute-error").classList.add("hidden");

    const pool = state.dashboard && state.dashboard.pool_layout ? state.dashboard.pool_layout : null;
    $("acct-static-range-hint").textContent = pool
      ? "当前网段静态保留池可用区间：" + pool.static_min + " - " + pool.static_max + "（动态池 " + pool.dynamic_min + " - " + pool.dynamic_max + "）"
      : "留空由服务端动态池自动分配";
    renderNextAvailableStaticIP(pool);

    const uInput = $("acct-f-username");
    const pwInput = $("acct-f-password");
    const advDetails = $("acct-advanced-details");
    pwInput.type = "password";
    syncPasswordEyeIcon(false);

    if (mode === "edit" && account) {
      $("drawer-title").textContent = "编辑账号：" + account.username;
      $("btn-acct-submit").textContent = "保存修改";
      uInput.value = account.username;
      uInput.disabled = true;
      pwInput.value = "";
      pwInput.placeholder = "留空则不修改";
      $("acct-f-pw-hint").textContent = "留空则不修改；重置密码至少 12 位，保存后将断开该账号当前会话。";
      $("acct-f-enabled").checked = !!account.enabled;
      $("acct-f-fixedip").value = account.fixed_ip || "";
      $("acct-f-expires").value = account.expires_at || "";
      $("acct-f-expires-picker").value = /^\d{4}-\d{2}-\d{2}$/.test(account.expires_at || "") ? account.expires_at : "";
      $("acct-f-iroutes").value = (account.iroutes || []).join("\n");
      if (advDetails) {
        advDetails.open = !!(account.fixed_ip || (account.iroutes && account.iroutes.length > 0));
      }
    } else {
      $("drawer-title").textContent = "新建账号";
      $("btn-acct-submit").textContent = "创建账号";
      uInput.value = "";
      uInput.disabled = false;
      pwInput.value = "";
      pwInput.placeholder = "至少 12 位密码";
      $("acct-f-pw-hint").textContent = "至少 12 位字符，服务端仅保存密码哈希。";
      $("acct-f-enabled").checked = true;
      $("acct-f-fixedip").value = "";
      $("acct-f-expires").value = "";
      $("acct-f-expires-picker").value = "";
      $("acct-f-iroutes").value = "";
      if (advDetails) {
        advDetails.open = false;
      }
    }
    setButtonDisabledWithReason($("btn-acct-submit"), !isAdminNow(), ADMIN_LOCK_TITLE);
    state.accountDrawerInitialSig = readAccountDrawerSig();
    openModal("account-drawer", mode === "edit" ? pwInput : uInput);
  }

  /* 模块 4：客户端分发 */
  function updateDistributionLivePreview(d) {
    const dash = d || state.dashboard;
    if (!dash) return;
    const settings = dash.settings || {};
    const hostInput = $("dist-public-host");
    const profInput = $("dist-profile-name");

    const prof = ((profInput && profInput.value.trim()) || (settings.profile_name || "corp-vpn").trim() || "corp-vpn");
    const host = ((hostInput && hostInput.value.trim()) || "").trim();
    const protoUpper = (dash.network && dash.network.proto ? dash.network.proto : "udp").toUpperCase();
    const port = dash.network && dash.network.port ? dash.network.port : 1194;

    $("dist-endpoint-preview").textContent = host
      ? "连接地址：" + formatHostPort(host, port) + " (" + protoUpper + ")"
      : "未预置默认地址（终端连接时填写 · " + port + "/" + protoUpper + "）";

    const winFile = "enterprise-vpn-client-" + prof + "-windows-amd64.exe";
    const linFile = "enterprise-vpn-client-" + prof + "-linux-amd64";
    const macFile = "enterprise-vpn-client-" + prof + "-darwin-arm64";
    const ovpnFile = prof + ".ovpn";

    $("art-file-win").textContent = winFile;
    $("art-file-win").title = winFile;
    $("art-file-linux").textContent = linFile;
    $("art-file-linux").title = linFile;
    if ($("art-file-darwin")) {
      $("art-file-darwin").textContent = macFile;
      $("art-file-darwin").title = macFile;
    }
    $("art-file-ovpn").textContent = ovpnFile;
    $("art-file-ovpn").title = ovpnFile;
    $("dist-svc-cmd-linux").textContent = LINUX_SVC_CMD_TEMPLATE;
    if ($("dist-svc-cmd-darwin")) $("dist-svc-cmd-darwin").textContent = DARWIN_SVC_CMD_TEMPLATE;
    $("dist-svc-cmd-win").textContent = WIN_SVC_CMD_TEMPLATE;
  }

  function renderDistribution(d) {
    if (!d) return;
    const settings = d.settings || {};
    const hostInput = $("dist-public-host");
    const profInput = $("dist-profile-name");

    if (!state.distSettingsDirty && document.activeElement !== hostInput) {
      hostInput.value = settings.public_host || "";
    }
    if (!state.distSettingsDirty && document.activeElement !== profInput) {
      profInput.value = settings.profile_name || "corp-vpn";
    }
    updateDistributionLivePreview(d);

    const blockers = [];
    let blocked = false;
    let blockReason = "";

    if (state.networkDraftDirty) {
      blocked = true;
      blockReason = blockReason || "请先应用或还原「网络与服务」中的未保存修改";
      blockers.push({
        level: "warn",
        title: "存在未应用的网络配置修改",
        text: "「网络与服务」页面存在尚未生效的修改，请先应用或还原后再导出客户端。",
        btnText: "前往网络与服务",
        action: "goto-network",
      });
    }
    const certMissing = !d.cert || !d.cert.present;
    const caExpired = !!(d.cert && d.cert.present && typeof d.cert.ca_days_left === "number" && d.cert.ca_days_left < 0);
    const certNotReady = certMissing || !d.cert.valid;
    const unconfigured = hasDrift(d, "UNCONFIGURED");

    if (certMissing && unconfigured) {
      blocked = true;
      blockReason = blockReason || "请先在「网络与服务」部署并启动服务";
      blockers.push({
        level: "danger",
        title: "服务端尚未完成初始化部署",
        text: "请先在「网络与服务」部署并启动服务，再导出客户端。",
        btnText: "前往网络与服务",
        action: "goto-network",
      });
    } else {
      if (certNotReady) {
        blocked = true;
        if (certMissing) {
          blockReason = blockReason || "请先初始化有效的 PKI 证书";
          blockers.push({
            level: "danger",
            title: "PKI 证书未就绪",
            text: "请先在「网络与服务」初始化 CA 根证书与密钥，再导出客户端。",
            btnText: "前往初始化 PKI",
            action: "goto-network",
          });
        } else if (caExpired) {
          blockReason = blockReason || "CA 根证书已过期，请先重建 PKI";
          blockers.push({
            level: "danger",
            title: "CA 根证书已过期",
            text: "CA 根证书已过期，请前往「网络与服务」重建 PKI 证书后再导出客户端。",
            btnText: "前往重建 PKI",
            action: "goto-network",
          });
        } else {
          blockReason = blockReason || "服务端证书已过期或异常，请先续签或重新初始化";
          blockers.push({
            level: "danger",
            title: "服务端证书已过期或异常",
            text: (d.cert && d.cert.detail) || "服务端证书已过期或校验未通过，请前往「网络与服务」续签后再导出客户端。",
            btnText: "前往续签证书",
            action: "goto-network",
          });
        }
      }
      if (unconfigured) {
        blocked = true;
        blockReason = blockReason || "尚未应用网络配置生成 server.ovpn";
        blockers.push({
          level: "danger",
          title: "尚未部署服务端配置（server.ovpn）",
          text: "请先在「网络与服务」完成配置部署并应用，使配置生效后再导出客户端。",
          btnText: "前往网络与服务",
          action: "goto-network",
        });
      }
    }
    if (hasDrift(d, "PKI_MISMATCH")) {
      blocked = true;
      blockReason = blockReason || "已部署证书与最新 PKI 不一致，请先重新应用配置";
      blockers.push({
        level: "danger",
        title: "已部署证书与最新 PKI 不一致",
        text: "服务端运行目录中的证书尚未与最新 PKI 同步，请重新应用配置后再导出客户端。",
        btnText: "前往重新应用",
        action: "goto-network",
      });
    }
    if (hasDrift(d, "PATH_MISMATCH")) {
      blocked = true;
      blockReason = blockReason || "server.ovpn 路径与当前数据目录不一致，请先重新应用配置";
      blockers.push({
        level: "danger",
        title: "服务端配置路径不一致",
        text: "当前 server.ovpn 中的运行路径与数据目录不一致，请先重新应用配置后再导出客户端。",
        btnText: "前往重新应用",
        action: "goto-network",
      });
    }
    if (!blocked && (d.accounts_total || 0) === 0) {
      blockers.push({
        level: "info",
        title: "尚未创建账号",
        text: "可先导出客户端，并前往「账号管理」创建登录账号。",
        btnText: "前往创建账号",
        action: "goto-accounts",
      });
    }

    $("dist-blockers").innerHTML = blockers
      .map(function (b) {
        const cls = b.level === "danger" ? " alert-danger" : (b.level === "info" ? " alert-info" : "");
        const btnCls = b.level === "danger" ? "btn-danger" : (b.level === "info" ? "btn-primary" : "btn-amber");
        return (
          '<div class="alert-banner' + cls + '">' +
          '<div class="alert-banner-main">' +
          bannerIconSvg(b.level) +
          '<div><span class="alert-banner-title">' + escapeHtml(b.title) + "</span><span>" + escapeHtml(b.text) + "</span></div>" +
          "</div>" +
          (b.btnText ? '<button type="button" class="btn ' + btnCls + ' btn-xs" data-banner-action="' + escapeHtml(b.action) + '">' + escapeHtml(b.btnText) + "</button>" : "") +
          "</div>"
        );
      })
      .join("");

    const avail = d.available_artifacts || {};
    const btnWin = $("btn-export-win");
    const btnLinux = $("btn-export-linux");
    const btnDarwin = $("btn-export-darwin");
    const btnOvpn = $("btn-export-ovpn");

    const winDisabled = blocked || !avail.windows_exe;
    btnWin.textContent = avail.windows_exe ? "导出 Windows 客户端" : "未内置 Windows 模板";
    setButtonDisabledWithReason(btnWin, winDisabled, !avail.windows_exe ? "当前构建未内置 Windows 客户端模板" : blockReason);

    const linDisabled = blocked || !avail.linux_bin;
    btnLinux.textContent = avail.linux_bin ? "导出 Linux 客户端" : "未内置 Linux 模板";
    setButtonDisabledWithReason(btnLinux, linDisabled, !avail.linux_bin ? "当前构建未内置 Linux 客户端模板" : blockReason);

    if (btnDarwin) {
      const macDisabled = blocked || !avail.darwin_bin;
      btnDarwin.textContent = avail.darwin_bin ? "导出 macOS 客户端" : "未内置 macOS 模板";
      setButtonDisabledWithReason(btnDarwin, macDisabled, !avail.darwin_bin ? "当前构建未内置 macOS 客户端模板" : blockReason);
    }

    setButtonDisabledWithReason(btnOvpn, blocked, blockReason);
  }

  /* 模块 2：网络与服务 */
  function setMetaText(id, text, tooltip) {
    const el = $(id);
    if (!el) return;
    el.textContent = text;
    el.title = tooltip !== undefined ? tooltip : text;
  }

  function hasBackupableData(d) {
    if (!d) return false;
    if (typeof d.has_backupable_data === "boolean") {
      return d.has_backupable_data;
    }
    return !!((d.cert && d.cert.present) || (d.accounts_total || 0) > 0);
  }

  function renderPKI(d) {
    const cert = (d && d.cert) || {};
    const admin = !!(d && d.is_admin);
    const badge = $("net-pki-badge");
    const renewBtn = $("btn-pki-renew");
    const caExpiryEl = $("pki-ca-expiry");
    const caNoticeEl = $("pki-ca-expiry-notice");
    const hasCADays = typeof cert.ca_days_left === "number";
    const caExpired = !!(cert.present && hasCADays && cert.ca_days_left < 0);
    const caExpiringSoon = !!(cert.present && hasCADays && cert.ca_days_left >= 0 && cert.ca_days_left <= 90);

    if (caExpiryEl) {
      caExpiryEl.classList.remove("pki-expiry-warn", "pki-expiry-danger");
    }
    if (caNoticeEl) {
      caNoticeEl.className = "field-hint mt-6 hidden";
      caNoticeEl.textContent = "";
    }

    if (!cert.present) {
      badge.className = "badge badge-red";
      badge.textContent = "未初始化";
      setMetaText("pki-ca-subject", "未签发");
      setMetaText("pki-ca-serial", "—", "");
      setMetaText("pki-ca-expiry", "—", "");
      setMetaText("pki-ta-status", "未生成");
      setMetaText("pki-srv-subject", "未签发");
      setMetaText("pki-srv-serial", "—", "");
      setMetaText("pki-srv-range", "—", "");
      setMetaText("pki-srv-detail", "请点击「初始化 PKI」");
      setButtonDisabledWithReason(renewBtn, true, !admin ? ADMIN_LOCK_TITLE : "请先初始化 PKI");
    } else {
      let badgeCls = "badge-green";
      let badgeText = "有效";
      let srvRemainText = "余 " + cert.server_days_left + " 天";
      if (caExpired) {
        badgeCls = "badge-red";
        badgeText = "CA 已过期";
        if (cert.server_days_left < 0) srvRemainText = "已过期";
        else if (cert.server_days_left === 0) srvRemainText = "不足 24 小时";
      } else if (!cert.valid || cert.server_days_left < 0) {
        badgeCls = "badge-red";
        badgeText = "证书异常";
        srvRemainText = cert.server_days_left < 0 ? "已过期" : "校验异常";
      } else if (caExpiringSoon) {
        badgeCls = "badge-amber";
        badgeText = "CA 临期 (" + cert.ca_days_left + "天)";
        if (cert.server_days_left === 0) srvRemainText = "不足 24 小时";
      } else if (cert.server_days_left === 0) {
        badgeCls = "badge-amber";
        badgeText = "今日到期";
        srvRemainText = "不足 24 小时";
      } else if (cert.server_days_left <= 30) {
        badgeCls = "badge-amber";
        badgeText = "即将到期";
      }
      badge.className = "badge " + badgeCls;
      badge.textContent = badgeText;

      const caSubj = cert.ca_subject || "CN=OpenVPN-CA";
      const caSerial = cert.ca_serial || "—";
      const caExpiry = cert.ca_range || cert.ca_expiry || (cert.ca_not_after ? (cert.ca_not_after + " (" + (cert.ca_days_left < 0 ? "已过期" : (cert.ca_days_left === 0 ? "不足 24 小时" : ("余 " + cert.ca_days_left + " 天"))) + ")") : "—");
      const taStatus = cert.ta_key_present ? "已就绪 (tls-crypt)" : "未生成";
      const srvSubj = cert.server_subject || "CN=server";
      const srvSerial = cert.server_serial || "—";
      const srvRange = (cert.server_not_before || "-") + " 至 " + (cert.server_not_after || "-") + " (" + srvRemainText + ")";
      const srvValid = !!(cert.valid && cert.server_days_left >= 0);
      const srvDetail = srvValid ? "校验通过" : (cert.detail || "证书校验异常");

      setMetaText("pki-ca-subject", caSubj);
      setMetaText("pki-ca-serial", caSerial, cert.ca_serial || "");
      setMetaText("pki-ca-expiry", caExpiry);
      setMetaText("pki-ta-status", taStatus);
      setMetaText("pki-srv-subject", srvSubj);
      setMetaText("pki-srv-serial", srvSerial, cert.server_serial || "");
      setMetaText("pki-srv-range", srvRange);
      setMetaText("pki-srv-detail", srvDetail, cert.detail || srvDetail);
      setButtonDisabledWithReason(
        renewBtn,
        !admin || caExpired,
        !admin ? ADMIN_LOCK_TITLE : "CA 根证书已过期，请点击「初始化 PKI」重建证书"
      );

      if (caExpired) {
        if (caExpiryEl) caExpiryEl.classList.add("pki-expiry-danger");
        if (caNoticeEl) {
          caNoticeEl.className = "field-error mt-6";
          caNoticeEl.textContent = "CA 根证书已过期，须点击「初始化 PKI」重建证书并重新分发全部客户端。";
        }
      } else if (caExpiringSoon) {
        if (caExpiryEl) caExpiryEl.classList.add("pki-expiry-warn");
        if (caNoticeEl) {
          caNoticeEl.className = "field-hint field-hint-warn mt-6";
          caNoticeEl.textContent = cert.ca_days_left === 0
            ? "CA 根证书今日到期，须重建 PKI 并重新分发全部客户端。"
            : ("CA 根证书将于 " + cert.ca_days_left + " 天后到期，须提前规划重建 PKI 并重新分发全部客户端。");
        }
      }
    }
  }

  function hasUninstallableEnv(d) {
    if (!d) return false;
    return !!(
      (d.service_state && d.service_state !== "NOT_INSTALLED") ||
      !hasDrift(d, "UNCONFIGURED") ||
      d.has_residual_env
    );
  }

  function hasPurgeableServerState(d) {
    if (!d) return false;
    if (hasUninstallableEnv(d) || hasBackupableData(d)) return true;
    if (typeof d.has_server_data === "boolean") {
      return d.has_server_data;
    }
    return false;
  }

  function syncUninstallPurgeButton(d) {
    if (!d) return;
    let purgeReason = "";
    if (!d.is_admin) purgeReason = ADMIN_LOCK_TITLE;
    else if (!hasPurgeableServerState(d)) purgeReason = "当前无运行环境或服务端数据可清理";
    setButtonDisabledWithReason($("btn-uninstall-purge"), !!purgeReason, purgeReason);
  }

  function renderLifecycle(d) {
    if (!d) return;
    const svcName = d.service_name || "EnterpriseVPN-Server";
    $("net-svc-name-badge").textContent = svcName;

    const installed = !!(d.runtime_installed && d.service_state !== "NOT_INSTALLED");
    const svc = serviceStateMeta(d.service_state);
    if ($("env-strip-service-dot")) {
      setDotClass($("env-strip-service-dot"), svc.dot);
    }
    setMetaText("env-strip-service", svc.text);
    const engineText = installed ? (d.openvpn_version || "OpenVPN 2.7.10") : "未部署";
    setMetaText("env-strip-engine", engineText, installed && d.openvpn_path ? engineText + " · " + d.openvpn_path : engineText);
    setMetaText("env-strip-adapter", d.adapter_name || "—");
    setMetaText("env-strip-driver", d.driver_name || "—");

    const autoToggle = $("net-autostart-toggle");
    const autoLabel = $("net-autostart-label");
    const autoWrap = $("net-autostart-wrap");

    if (!installed) {
      autoToggle.checked = false;
      autoToggle.disabled = true;
      if (autoLabel) autoLabel.textContent = "未部署";
      autoWrap.title = "请先部署引擎与服务";
    } else {
      autoToggle.checked = !!d.service_autostart;
      autoToggle.disabled = !d.is_admin;
      if (autoLabel) autoLabel.textContent = d.service_autostart ? "已开启" : "已关闭";
      autoWrap.title = d.is_admin ? "切换服务器重启后是否自动启动服务" : ADMIN_LOCK_TITLE;
    }

    const uninstallHint = $("net-uninstall-hint");
    if (uninstallHint) {
      const isWin = String(d.os_name || "").toLowerCase().indexOf("windows") >= 0;
      uninstallHint.textContent = isWin
        ? "停止并注销系统服务，清理运行引擎、虚拟网卡及全部服务端数据。"
        : "停止并注销系统服务，清理运行引擎及全部服务端数据。";
    }

    const canBackup = hasBackupableData(d);
    let exportReason = "";
    if (!d.is_admin) exportReason = ADMIN_LOCK_TITLE;
    else if (!canBackup) exportReason = "当前无证书或账号数据可备份";
    setButtonDisabledWithReason($("btn-backup-export"), !!exportReason, exportReason);
    setButtonDisabledWithReason($("btn-backup-import"), !d.is_admin, ADMIN_LOCK_TITLE);
    syncUninstallPurgeButton(d);
  }

  function setSelectedProto(proto, options) {
    const fromUser = !!(options && options.fromUser);
    const prevProto = getSelectedProto();
    const norm = proto === "tcp" ? "tcp" : "udp";
    const buttons = document.querySelectorAll("#net-proto-group .seg-btn");
    buttons.forEach(function (btn) {
      const isSelected = btn.getAttribute("data-proto") === norm;
      btn.classList.toggle("active", isSelected);
      btn.setAttribute("aria-pressed", String(isSelected));
    });
    const mssInput = $("net-mssfix");
    const mssHint = $("net-mssfix-hint");
    if (norm === "tcp") {
      mssInput.disabled = true;
      mssInput.value = "0";
      mssHint.textContent = "TCP 模式下不适用 mssfix，系统将自动置 0。";
    } else {
      mssInput.disabled = false;
      if (fromUser && prevProto === "tcp" && (mssInput.value === "0" || mssInput.value === "")) {
        const savedMss =
          state.dashboard && state.dashboard.network && state.dashboard.network.proto === "udp"
            ? state.dashboard.network.mssfix
            : 0;
        mssInput.value = String(savedMss > 0 ? savedMss : 1400);
      }
      mssHint.textContent = "默认 1400；填 0 关闭，或输入 1200–1472，避免公网分片丢包。";
    }
  }

  function getSelectedProto() {
    const active = document.querySelector("#net-proto-group .seg-btn.active");
    return active ? active.getAttribute("data-proto") : "udp";
  }

  function populateNetworkForm(cfg) {
    const c = Object.assign({}, DEFAULT_NET, cfg || {});
    $("net-port").value = String(c.port);
    $("net-vpn-network").value = c.vpn_network || DEFAULT_NET.vpn_network;
    $("net-push-routes").value = (c.push_routes || []).join(", ");
    $("net-redirect-gw").checked = !!c.redirect_gateway;
    $("net-dns-servers").value = (c.dns_servers || []).join(", ");
    $("net-dns-domain").value = c.dns_domain || "";
    $("net-bind-ip").value = c.bind_ip || "";
    $("net-mssfix").value = String(c.mssfix);
    $("net-max-clients").value = String(c.max_clients);
    $("net-auth-token").value = String(c.auth_token_hours);
    $("net-verb").value = String(c.verb);
    $("net-c2c").checked = !!c.client_to_client;
    $("net-dup-cn").checked = !!c.duplicate_cn;
    setSelectedProto(c.proto, { fromUser: false });
    updatePoolPreview();
    updateAdvancedSummary();
    updateNetworkDirtyState();
  }

  function readNetworkForm() {
    const proto = getSelectedProto();
    return {
      port: parseInt($("net-port").value, 10) || 0,
      proto: proto,
      bind_ip: $("net-bind-ip").value.trim(),
      vpn_network: $("net-vpn-network").value.trim(),
      push_routes: parseTokenList($("net-push-routes").value),
      redirect_gateway: $("net-redirect-gw").checked,
      dns_servers: parseTokenList($("net-dns-servers").value),
      dns_domain: $("net-dns-domain").value.trim(),
      client_to_client: $("net-c2c").checked,
      duplicate_cn: $("net-dup-cn").checked,
      mssfix: proto === "tcp" ? 0 : parseInt($("net-mssfix").value, 10) || 0,
      max_clients: parseInt($("net-max-clients").value, 10) || 0,
      auth_token_hours: parseInt($("net-auth-token").value, 10) || 0,
      verb: parseInt($("net-verb").value, 10) || 3,
    };
  }

  function normalizedNetSignature(c) {
    return JSON.stringify({
      port: c.port,
      proto: c.proto,
      bind_ip: c.bind_ip || "",
      vpn_network: c.vpn_network || "",
      push_routes: (c.push_routes || []).slice(),
      redirect_gateway: !!c.redirect_gateway,
      dns_servers: (c.dns_servers || []).slice(),
      dns_domain: c.dns_domain || "",
      client_to_client: !!c.client_to_client,
      duplicate_cn: !!c.duplicate_cn,
      mssfix: c.proto === "tcp" ? 0 : c.mssfix,
      max_clients: c.max_clients,
      auth_token_hours: c.auth_token_hours,
      verb: c.verb,
    });
  }

  function syncNetworkApplyButton() {
    const d = state.dashboard;
    const applyBtn = $("btn-net-apply");
    const resetBtn = $("btn-net-reset");
    if (!applyBtn || !d) return;
    const serviceReady = !!(d.runtime_installed && d.service_state !== "NOT_INSTALLED");
    const configured = !hasDrift(d, "UNCONFIGURED");
    const needsSync =
      !serviceReady ||
      !configured ||
      hasDrift(d, "PKI_MISMATCH") ||
      hasDrift(d, "PATH_MISMATCH") ||
      hasDrift(d, "IROUTE_UNAPPLIED");
    const dirty = !!state.networkDraftDirty;

    applyBtn.textContent = serviceReady ? "应用配置" : "部署并启动";
    if (!d.is_admin) {
      setButtonDisabledWithReason(applyBtn, true, ADMIN_LOCK_TITLE);
    } else if (!dirty && !needsSync) {
      setButtonDisabledWithReason(applyBtn, true, "当前配置已生效，修改参数后可应用");
    } else {
      setButtonDisabledWithReason(applyBtn, false, "");
    }
    if (resetBtn) {
      setButtonDisabledWithReason(resetBtn, !dirty, "当前无未应用修改");
    }
  }

  function updateNetworkDirtyState() {
    if (!state.dashboard || !state.dashboard.network) return;
    const draft = readNetworkForm();
    const dirty = normalizedNetSignature(draft) !== normalizedNetSignature(state.dashboard.network);
    state.networkDraftDirty = dirty;
    const badge = $("net-draft-badge");
    const unconfigured = hasDrift(state.dashboard, "UNCONFIGURED");
    if (dirty) {
      badge.className = "badge badge-amber";
      badge.textContent = "有未应用修改";
    } else if (unconfigured) {
      badge.className = "badge badge-neutral";
      badge.textContent = "未配置";
    } else {
      badge.className = "badge badge-neutral hidden";
      badge.textContent = "";
    }
    syncNetworkApplyButton();
    if (state.activeModule === "distribution") {
      renderDistribution(state.dashboard);
    }
  }

  function updatePoolPreview() {
    const res = computePoolLayoutJS($("net-vpn-network").value);
    const strip = $("pool-preview-strip");
    const errEl = $("pool-preview-error");
    if (res.error) {
      strip.classList.add("hidden");
      errEl.textContent = res.error;
      errEl.classList.remove("hidden");
      return null;
    }
    errEl.classList.add("hidden");
    strip.classList.remove("hidden");
    $("pool-gw").textContent = res.gateway;
    $("pool-static").textContent = res.staticMin + " - " + res.staticMax;
    $("pool-dynamic").textContent = res.dynamicMin + " - " + res.dynamicMax;
    $("pool-cap").textContent = res.totalCapacity + "（并发上限 " + res.maxClientsCap + "）";
    $("net-max-clients").max = String(res.maxClientsCap);
    const curMax = parseInt($("net-max-clients").value, 10) || 0;
    let maxHint = "当前网段允许范围：1–" + res.maxClientsCap + "（动态池 " + res.dynamicCount + " + 静态池 " + res.staticCount + "）";
    if (curMax > res.dynamicCount && curMax <= res.maxClientsCap) {
      maxHint += "；超出 " + res.dynamicCount + " 的名额仅固定 IP 账号可用";
    }
    $("net-max-clients-hint").textContent = maxHint;
    return res;
  }

  function updateAdvancedSummary() {
    const c = readNetworkForm();
    const tags = [];
    if (c.bind_ip) tags.push("绑定 " + c.bind_ip);
    if (c.proto === "udp" && c.mssfix !== DEFAULT_NET.mssfix) tags.push("mssfix " + c.mssfix);
    if (c.max_clients !== DEFAULT_NET.max_clients) tags.push("max-clients " + c.max_clients);
    if (c.auth_token_hours !== DEFAULT_NET.auth_token_hours) tags.push("令牌 " + c.auth_token_hours + "h");
    if (c.verb !== DEFAULT_NET.verb) tags.push("verb " + c.verb);
    if (c.duplicate_cn) tags.push("同账号多端在线");
    if (c.client_to_client) tags.push("允许节点互通");

    const box = $("net-advanced-summary");
    if (tags.length === 0) {
      box.innerHTML = '<span class="tag tag-neutral">默认</span>';
    } else {
      box.innerHTML = tags
        .map(function (t) {
          const cls = t === "允许节点互通" ? "tag tag-amber" : "tag tag-blue mono";
          return '<span class="' + cls + '">' + escapeHtml(t) + "</span>";
        })
        .join("");
    }
    $("net-c2c-notice").classList.toggle("warn", !!c.client_to_client);
    const rgHint = $("net-redirect-gw-hint");
    if (rgHint) {
      rgHint.classList.toggle("field-hint-warn", !!c.redirect_gateway);
    }
  }

  function renderOpLogs(entries, force) {
    state.opLogs = entries || [];
    const box = $("net-op-logs");
    const sig = JSON.stringify(state.opLogs);
    const draw = function () {
      if (state.opLogs.length === 0) {
        box.innerHTML = '<span class="log-ts">暂无操作记录</span>';
        return;
      }
      box.innerHTML = state.opLogs
        .map(function (e) {
          const lvl = (e.level || "info").toLowerCase();
          return (
            '<span class="log-line">' +
            '<span class="log-ts">' + escapeHtml(e.timestamp) + "</span>" +
            '<span class="log-lvl-' + escapeHtml(lvl) + '">[' + escapeHtml(e.action || lvl.toUpperCase()) + "]</span> " +
            escapeHtml(e.message) +
            "</span>"
          );
        })
        .join("");
    };
    if (state.opLogScroller) {
      state.opLogScroller.update(sig, draw, force);
    } else {
      draw();
      box.scrollTop = box.scrollHeight;
    }
  }

  /* 模块 5：会话与日志 */
  function renderSessions(list, errMsg, force) {
    state.sessions = list || [];
    const admin = isAdminNow();
    const lockAttr = !admin ? ' disabled title="' + escapeHtml(ADMIN_LOCK_TITLE) + '"' : "";

    $("sess-count-pill").textContent = String(state.sessions.length);
    const tbody = $("sess-tbody");
    const sessTableWrap = tbody ? tbody.closest(".table-wrap") : null;
    if (sessTableWrap) {
      sessTableWrap.classList.toggle("is-empty", state.sessions.length === 0);
    }
    const mgmtConnected = Boolean(state.dashboard && state.dashboard.mgmt_connected);
    const sessSig = admin + "|" + mgmtConnected + "|" + (errMsg || "") + "|" + JSON.stringify(state.sessions);
    if (!force && sessSig === state.lastSessionsTableSig) {
      return;
    }
    if (!force && hasSelectionInside(tbody)) {
      return;
    }
    state.lastSessionsTableSig = sessSig;

    if (state.sessions.length === 0) {
      let emptyText = "当前暂无在线会话";
      if (errMsg) {
        emptyText = "无法获取在线会话（" + errMsg + "），可查看下方运行日志";
      } else if (state.dashboard && !state.dashboard.mgmt_connected) {
        emptyText = "管理通道未连通（服务未启动或正在初始化），可查看下方运行日志";
      }
      tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">' + escapeHtml(emptyText) + "</td></tr>";
      return;
    }
    tbody.innerHTML = state.sessions
      .map(function (s) {
        return (
          "<tr>" +
          '<td class="mono"><strong>' + escapeHtml(s.cn) + "</strong></td>" +
          '<td><span class="tag tag-blue mono">' + escapeHtml(s.virtual_ip) + "</span></td>" +
          '<td class="mono">' + escapeHtml(s.real_addr) + "</td>" +
          '<td class="mono muted-text">' + escapeHtml(s.connected_since) + "</td>" +
          '<td class="col-right mono">' + escapeHtml(formatBytes(s.bytes_rx)) + " / " + escapeHtml(formatBytes(s.bytes_tx)) + "</td>" +
          '<td class="col-right"><button type="button" class="btn btn-danger-outline btn-xs" data-kick-cn="' + escapeHtml(s.cn) + '" data-kick-addr="' + escapeHtml(s.real_addr || "") + '"' + lockAttr + ">强制下线</button></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  function formatLogTailPath(fullPath) {
    if (!fullPath) return "";
    const sep = fullPath.indexOf("\\") >= 0 ? "\\" : "/";
    const parts = fullPath.split(/[\\/]+/).filter(Boolean);
    if (parts.length <= 2) return fullPath;
    return "…" + sep + parts[parts.length - 2] + sep + parts[parts.length - 1];
  }

  function isMgmtPollingNoiseLine(line) {
    if (!line || line.indexOf("MANAGEMENT:") < 0) return false;
    return (
      line.indexOf("MANAGEMENT: Client connected from [AF_INET]127.0.0.1") >= 0 ||
      line.indexOf("MANAGEMENT: Client connected from [AF_INET6]::1") >= 0 ||
      line.indexOf("MANAGEMENT: Client connected from 127.0.0.1") >= 0 ||
      line.indexOf("MANAGEMENT: CMD 'status 3'") >= 0 ||
      line.indexOf("MANAGEMENT: CMD 'quit'") >= 0 ||
      line.indexOf("MANAGEMENT: CMD 'version'") >= 0 ||
      line.indexOf("MANAGEMENT: Client disconnected") >= 0
    );
  }

  function getVisibleServerLogLines() {
    const snap = state.serverLogs || { lines: [] };
    const rawLines = snap.lines || [];
    const baseLines = rawLines.filter(function (line) { return !isMgmtPollingNoiseLine(line); });
    const capped = baseLines.length > 300 ? baseLines.slice(baseLines.length - 300) : baseLines;
    const kw = ($("log-filter-input").value || "").trim().toLowerCase();
    const matched = kw
      ? capped.filter(function (line) { return line.toLowerCase().indexOf(kw) >= 0; })
      : capped;
    return {
      rawTotal: rawLines.length,
      hiddenCount: rawLines.length - baseLines.length,
      baseTotal: capped.length,
      kw: kw,
      matched: matched,
    };
  }

  function renderServerLogs(force) {
    const snap = state.serverLogs || { lines: [], log_path: "", total_lines: 0 };
    const pathLabel = $("log-path-label");
    pathLabel.textContent = formatLogTailPath(snap.log_path || "");
    pathLabel.title = snap.log_path || "";

    const view = getVisibleServerLogLines();
    const countEl = $("log-match-count");
    countEl.textContent = view.kw
      ? view.matched.length + " / " + view.baseTotal + " 行"
      : view.baseTotal + " 行";
    countEl.title = view.hiddenCount > 0
      ? "已自动折叠 " + view.hiddenCount + " 条本机管理通道例行轮询记录"
      : "共 " + view.rawTotal + " 行";

    const box = $("server-log-box");
    const sig = view.kw + "|" + view.hiddenCount + "|" + view.matched.length + "|" + view.matched.join("\n");
    const draw = function () {
      if (view.matched.length === 0) {
        let emptyText = "暂无运行日志";
        if (view.kw) {
          emptyText = "无匹配关键字的日志记录";
        } else if (view.hiddenCount > 0) {
          emptyText = "暂无日志事件（已自动折叠本机轮询记录）";
        }
        box.innerHTML = '<span class="log-ts">' + escapeHtml(emptyText) + "</span>";
        return;
      }
      box.innerHTML = view.matched
        .map(function (line) {
          let cls = "";
          const lower = line.toLowerCase();
          if (lower.indexOf("error") >= 0 || lower.indexOf("failed") >= 0 || lower.indexOf("killed") >= 0) {
            cls = " log-lvl-error";
          } else if (lower.indexOf("warn") >= 0) {
            cls = " log-lvl-warn";
          }
          return '<span class="log-line' + cls + '">' + escapeHtml(line) + "</span>";
        })
        .join("");
    };
    if (state.serverLogScroller) {
      state.serverLogScroller.update(sig, draw, force);
    } else {
      draw();
      box.scrollTop = box.scrollHeight;
    }
  }

  /* 数据拉取调度 */
  function isDocumentHidden() {
    return Boolean(document.hidden || document.visibilityState === "hidden");
  }

  function resetTransientPoll() {
    if (state.transientPollTimer) {
      clearTimeout(state.transientPollTimer);
      state.transientPollTimer = null;
    }
    state.transientPollAttempts = 0;
  }

  function syncTransientPoll(d) {
    if (state.transientPollTimer) {
      clearTimeout(state.transientPollTimer);
      state.transientPollTimer = null;
    }
    const isTransient = Boolean(
      d &&
      (d.service_state === "START_PENDING" ||
        d.service_state === "STOP_PENDING" ||
        (d.service_state === "RUNNING" && (!d.port_listening || !d.mgmt_connected)))
    );
    if (!isTransient) {
      state.transientPollAttempts = 0;
      return;
    }
    if (state.transientPollAttempts >= 10 || isDocumentHidden()) {
      return;
    }
    state.transientPollTimer = setTimeout(function () {
      state.transientPollTimer = null;
      if (isDocumentHidden() || (state.activeModule === "sessions" && state.sessionsTimer)) {
        return;
      }
      state.transientPollAttempts += 1;
      refreshDashboard(false).catch(function () {});
    }, 1500);
  }

  async function refreshDashboard(forceResetNetworkForm) {
    const reqGen = ++state.dashboardReqGen;
    const d = await apiFetch("/api/dashboard");
    if (reqGen !== state.dashboardReqGen) return;
    state.dashboard = d;
    renderChrome(d);
    renderOverview(d);
    renderPKI(d);
    renderLifecycle(d);
    if (!state.networkFormInitialized || forceResetNetworkForm || !state.networkDraftDirty) {
      populateNetworkForm(d.network);
      state.networkFormInitialized = true;
    }
    renderDistribution(d);
    if (state.activeModule === "accounts") {
      renderAccounts();
    } else if (state.activeModule === "sessions") {
      renderSessions(state.sessions);
    }
    syncTransientPoll(d);
  }

  async function refreshAccounts() {
    const res = await apiFetch("/api/accounts");
    state.accounts = res.accounts || [];
    renderAccounts();
  }

  async function refreshSessionsAndLogs() {
    const reqGen = ++state.sessionsReqGen;
    const results = await Promise.allSettled([
      apiFetch("/api/sessions"),
      apiFetch("/api/logs/server?lines=1000"),
    ]);
    if (reqGen !== state.sessionsReqGen) return;
    const sessOutcome = results[0];
    const logOutcome = results[1];

    if (sessOutcome.status === "fulfilled") {
      renderSessions((sessOutcome.value && sessOutcome.value.sessions) || []);
    } else {
      const msg = (sessOutcome.reason && sessOutcome.reason.message) || "管理通道读取失败";
      renderSessions([], msg);
    }
    if (logOutcome.status === "fulfilled") {
      state.serverLogs = logOutcome.value || { lines: [], log_path: "", total_lines: 0 };
      renderServerLogs();
    }
    if (logOutcome.status === "rejected" && sessOutcome.status === "rejected") {
      throw logOutcome.reason;
    }
  }

  async function refreshOpLogs() {
    const res = await apiFetch("/api/logs/operations");
    renderOpLogs(res.entries || []);
  }

  function syncSessionsTimer() {
    if (state.sessionsTimer) {
      clearInterval(state.sessionsTimer);
      state.sessionsTimer = null;
    }
    if (state.activeModule === "sessions" && $("sess-auto-refresh").checked && !isDocumentHidden()) {
      state.sessionsTimer = setInterval(function () {
        if (state.activeModule !== "sessions" || isDocumentHidden()) return;
        refreshSessionsAndLogs().catch(function () {});
        refreshDashboard(false).catch(function () {});
      }, 5000);
    }
  }

  async function switchModule(modName) {
    if (!MODULE_TITLES[modName]) return;
    resetTransientPoll();
    state.activeModule = modName;
    $("topbar-title").textContent = MODULE_TITLES[modName];

    document.querySelectorAll(".nav-item").forEach(function (btn) {
      const isActive = btn.getAttribute("data-module") === modName;
      btn.classList.toggle("active", isActive);
      if (isActive) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    });
    document.querySelectorAll(".module-panel").forEach(function (panel) {
      panel.classList.toggle("active", panel.getAttribute("data-panel") === modName);
    });

    $("workspace").scrollTop = 0;
    syncSessionsTimer();
    if (modName === "network" && state.opLogScroller) {
      requestAnimationFrame(function () { state.opLogScroller.syncOnShow(); });
    } else if (modName === "sessions" && state.serverLogScroller) {
      requestAnimationFrame(function () { state.serverLogScroller.syncOnShow(); });
    }

    try {
      if (modName === "overview") {
        await refreshDashboard(false);
      } else if (modName === "network") {
        await Promise.all([refreshDashboard(false), refreshOpLogs()]);
      } else if (modName === "accounts") {
        await Promise.all([refreshAccounts(), refreshDashboard(false)]);
      } else if (modName === "distribution") {
        await refreshDashboard(false);
        renderDistribution(state.dashboard);
      } else if (modName === "sessions") {
        await Promise.all([refreshSessionsAndLogs(), refreshDashboard(false)]);
      }
    } catch (e) {
      showToast("error", "数据加载失败", e.message);
    }
  }

  /* 交互事件绑定 */
  async function handleExportArtifact(kind, triggerBtn) {
    const hostInput = $("dist-public-host");
    const profInput = $("dist-profile-name");
    const typedHost = hostInput ? hostInput.value.trim() : "";
    const typedProf = profInput ? profInput.value.trim() : "";

    if (kind === "client_ovpn" && !typedHost) {
      showToast(
        "warn",
        "导出标准 .ovpn 需填写默认连接地址",
        "请先在「默认连接地址」中填写服务器 IP 或域名后再导出通用 .ovpn"
      );
      if (hostInput) hostInput.focus();
      return;
    }

    const payload = {
      kind: kind,
      has_public_host: true,
      public_host: typedHost,
    };
    if (typedProf) {
      payload.profile_name = typedProf;
    }

    const restore = setButtonLoading(triggerBtn, "导出中...");
    try {
      /* 导出前自动保存未提交的连接参数，确保界面状态与导出产物一致 */
      if (state.distSettingsDirty && isAdminNow()) {
        const savedSettings = await apiFetch("/api/settings", {
          method: "PUT",
          body: JSON.stringify({
            public_host: typedHost,
            profile_name: typedProf || "corp-vpn",
          }),
        });
        state.distSettingsDirty = false;
        if (state.dashboard && savedSettings) {
          state.dashboard.settings = savedSettings;
        }
      }
      const res = await apiFetch("/api/distribution/export", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (res.canceled) {
        showToast("info", "已取消导出");
        return;
      }
      if (res.saved_path) {
        showToast("success", "产物已导出并保存（" + formatBytes(res.size) + "）", res.saved_path);
        return;
      }
      if (res.download_url) {
        const dlResp = await fetch(res.download_url, {
          method: "GET",
          credentials: "omit",
          headers: SESSION_TOKEN ? { "X-Session-Token": SESSION_TOKEN } : {},
        });
        if (!dlResp.ok) {
          throw new Error("下载导出产物失败（HTTP " + dlResp.status + "）");
        }
        const blob = await dlResp.blob();
        const blobUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = blobUrl;
        a.download = res.filename || "";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(function () { URL.revokeObjectURL(blobUrl); }, 5000);
        showToast("success", "已开始下载 " + (res.filename || ""), "文件大小：" + formatBytes(res.size));
      }
    } catch (e) {
      showToast("error", "导出失败", e.message);
    } finally {
      restore();
      if (state.dashboard) renderDistribution(state.dashboard);
    }
  }

  async function openFirewallModal(cfgOverride) {
    const cfg = cfgOverride || readNetworkForm();
    try {
      const cmds = await apiFetch("/api/network/firewall-commands", {
        method: "POST",
        body: JSON.stringify(cfg),
      });
      state.firewallCmds = cmds || {};
      const osLower = state.dashboard ? String(state.dashboard.os_name || "").toLowerCase() : "";
      if (osLower.indexOf("mac") >= 0 || osLower.indexOf("darwin") >= 0) {
        state.activeFirewallTab = "darwin";
      } else if (osLower.indexOf("linux") >= 0) {
        state.activeFirewallTab = "linux";
      } else {
        state.activeFirewallTab = "windows";
      }
      if (!state.activeFirewallLinuxTool) {
        state.activeFirewallLinuxTool = "ufw";
      }
      renderFirewallTab();
      openModal("firewall-modal");
    } catch (e) {
      showToast("error", "无法生成防火墙配置命令", e.message);
    }
  }

  function renderFirewallTab() {
    document.querySelectorAll("#fw-tabs .tab-btn").forEach(function (btn) {
      const isActive = btn.getAttribute("data-fw-tab") === state.activeFirewallTab;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-selected", String(isActive));
    });

    const linuxTabs = $("fw-linux-tabs");
    const emptyNoteEl = $("fw-empty-note");
    const codeEl = $("fw-code-output");
    const copyBtn = $("btn-fw-copy");
    const cmds = state.firewallCmds || {};

    if (linuxTabs) {
      linuxTabs.classList.toggle("hidden", state.activeFirewallTab !== "linux");
      linuxTabs.querySelectorAll("[data-fw-linux]").forEach(function (btn) {
        const isActive = btn.getAttribute("data-fw-linux") === state.activeFirewallLinuxTool;
        btn.classList.toggle("active", isActive);
        btn.setAttribute("aria-selected", String(isActive));
      });
    }

    let codeText = "";
    let noteText = "";
    if (state.activeFirewallTab === "linux") {
      if (state.activeFirewallLinuxTool === "firewalld") {
        codeText = cmds.linux_firewalld || cmds.linux_shell || "";
      } else if (state.activeFirewallLinuxTool === "iptables") {
        codeText = cmds.linux_iptables || cmds.linux_shell || "";
      } else {
        codeText = cmds.linux_ufw || cmds.linux_shell || "";
      }
    } else if (state.activeFirewallTab === "darwin") {
      codeText = cmds.darwin_shell || "";
      noteText = (cmds.darwin_note || "").trim();
    } else {
      codeText = cmds.windows_powershell || "";
    }

    if (state.activeFirewallTab === "darwin" && !codeText.trim() && noteText) {
      if (emptyNoteEl) {
        emptyNoteEl.textContent = noteText;
        emptyNoteEl.classList.remove("hidden");
      }
      if (codeEl) {
        codeEl.textContent = "";
        codeEl.classList.add("hidden");
      }
      if (copyBtn) {
        copyBtn.disabled = true;
        copyBtn.classList.add("hidden");
      }
    } else {
      if (emptyNoteEl) {
        emptyNoteEl.textContent = "";
        emptyNoteEl.classList.add("hidden");
      }
      if (codeEl) {
        codeEl.textContent = codeText;
        codeEl.classList.remove("hidden");
      }
      if (copyBtn) {
        copyBtn.disabled = false;
        copyBtn.classList.remove("hidden");
      }
    }
  }

  async function executeApplyNetwork(cfg, strategy) {
    resetTransientPoll();
    const applyBtn = $("btn-net-apply");
    const serviceReady = !!(state.dashboard && state.dashboard.runtime_installed && state.dashboard.service_state !== "NOT_INSTALLED");
    const restore = setButtonLoading(applyBtn, serviceReady ? "正在应用配置..." : "正在部署并启动...");
    try {
      const res = await apiFetch("/api/network/apply", {
        method: "POST",
        body: JSON.stringify({ config: cfg, migration_strategy: strategy || "abort" }),
      });
      state.networkDraftDirty = false;
      await Promise.allSettled([refreshDashboard(true), refreshAccounts(), refreshOpLogs()]);
      const protoUpper = (cfg.proto || "udp").toUpperCase();
      if (res && res.warning) {
        showToast("warn", "网络配置已应用，但存在注意事项", res.warning);
      } else {
        const extra = res.migrated_accounts > 0
          ? "已迁移 " + res.migrated_accounts + " 个冲突固定 IP；请确认防火墙与云安全组已放行 " + protoUpper + " " + cfg.port
          : "请确认宿主机防火墙与云服务器安全组已入站放行 " + protoUpper + " " + cfg.port + " 端口";
        showToast(
          "success",
          res.service_restarted ? "网络配置已应用并生效" : "网络配置已保存",
          extra
        );
      }
    } catch (e) {
      showToast("error", "应用网络配置失败", e.message);
      await Promise.allSettled([refreshDashboard(false), refreshOpLogs()]);
    } finally {
      restore(isAdminNow());
      syncNetworkApplyButton();
    }
  }

  function openMigrationModal(cfg, conflicts) {
    state.pendingNetworkConfig = cfg;
    $("mig-desc").textContent =
      "目标网段 " + cfg.vpn_network + " 与以下 " + conflicts.length + " 个账号现有固定虚拟 IP 不兼容，请选择迁移策略：";

    let allRemappable = true;
    $("mig-tbody").innerHTML = conflicts
      .map(function (c) {
        const canMap = !!c.remapped_ip;
        if (!canMap) allRemappable = false;
        return (
          "<tr>" +
          '<td class="mono">' + escapeHtml(c.username) + "</td>" +
          '<td class="mono">' + escapeHtml(c.old_ip) + "</td>" +
          '<td class="mono">' +
            (canMap
              ? '<span class="tag tag-blue mono">' + escapeHtml(c.remapped_ip) + "</span>"
              : '<span class="tag tag-red">超出静态池，无法平移</span>') +
          "</td>" +
          "</tr>"
        );
      })
      .join("");

    const remapRadio = $("mig-opt-remap");
    const clearRadio = $("mig-opt-clear");
    const remapWrap = $("mig-opt-remap-wrap");
    if (allRemappable) {
      remapRadio.disabled = false;
      remapWrap.classList.remove("disabled");
      remapRadio.checked = true;
      $("mig-remap-desc").textContent = "保持各账号在原网段中的主机位偏移，自动映射至新网段静态保留池。";
    } else {
      remapRadio.disabled = true;
      remapWrap.classList.add("disabled");
      clearRadio.checked = true;
      $("mig-remap-desc").textContent = "部分账号偏移超出目标静态池上限，无法自动平移，请改选清空固定 IP。";
    }
    openModal("migration-modal");
  }

  async function executeBackupExport(triggerBtn, opts) {
    const forPurge = !!(opts && opts.forPurge);
    const restore = setButtonLoading(triggerBtn, "导出中...");
    const isPurgeModalOpen = function () {
      const m = $("purge-uninstall-modal");
      return !!(m && !m.classList.contains("hidden"));
    };
    try {
      const res = await apiFetch("/api/backup/export", {
        method: "POST",
        body: JSON.stringify({ for_purge: forPurge }),
      });
      if (res && res.canceled) {
        if (forPurge) {
          state.purgeToken = "";
          state.purgeNeedsSaveConfirm = false;
          state.purgeBackupFilename = "";
          state.purgeBackupSHA256 = "";
        }
        showToast("info", res.message || "已取消导出备份");
        return { exported: false, canceled: true, purgeToken: "" };
      }
      if (res && res.saved_path) {
        const token = (forPurge && res.purge_token && isPurgeModalOpen()) ? String(res.purge_token) : "";
        if (forPurge) {
          state.purgeToken = token;
          state.purgeNeedsSaveConfirm = false;
          state.purgeBackupFilename = res.filename || "";
          state.purgeBackupSHA256 = "";
        }
        const sizeLabel = res.size_bytes ? "（" + formatBytes(res.size_bytes) + "）" : "";
        showToast("success", "服务端备份已导出并保存" + sizeLabel, res.saved_path);
        await Promise.all([refreshDashboard(false), refreshOpLogs()]);
        if (forPurge && !isPurgeModalOpen()) state.purgeToken = "";
        return { exported: true, purgeToken: state.purgeToken };
      }
      if (res && res.download_url) {
        const dlResp = await fetch(res.download_url, {
          method: "GET",
          credentials: "omit",
          headers: SESSION_TOKEN ? { "X-Session-Token": SESSION_TOKEN } : {},
        });
        if (!dlResp.ok) {
          throw new Error("下载备份文件失败（HTTP " + dlResp.status + "）");
        }
        const blob = await dlResp.blob();
        if (res.backup_sha256 && window.crypto && window.crypto.subtle && typeof window.crypto.subtle.digest === "function") {
          const buf = await blob.arrayBuffer();
          const digest = await window.crypto.subtle.digest("SHA-256", buf);
          const gotHex = Array.from(new Uint8Array(digest))
            .map(function (b) { return b.toString(16).padStart(2, "0"); })
            .join("");
          if (gotHex !== String(res.backup_sha256).toLowerCase()) {
            throw new Error("备份数据 SHA-256 完整性校验不一致，请重新导出");
          }
        }
        const blobUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = blobUrl;
        a.download = res.filename || "openvpn-server-backup.zip";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(function () { URL.revokeObjectURL(blobUrl); }, 5000);
        const token = (forPurge && res.purge_token && isPurgeModalOpen()) ? String(res.purge_token) : "";
        if (forPurge) {
          state.purgeToken = token;
          state.purgeNeedsSaveConfirm = !!(token && res.needs_save_confirm);
          state.purgeBackupFilename = res.filename || "";
          state.purgeBackupSHA256 = res.backup_sha256 ? String(res.backup_sha256) : "";
          const chk = $("purge-save-confirm-check");
          if (chk) chk.checked = false;
        }
        const sizeDetail = res.size_bytes ? "文件大小：" + formatBytes(res.size_bytes) : "";
        const dlTitle = (forPurge && res.needs_save_confirm)
          ? ("已获取备份数据 " + (res.filename || "") + "，请确认已保存")
          : ("已获取备份数据 " + (res.filename || ""));
        showToast("success", dlTitle, sizeDetail);
        await Promise.all([refreshDashboard(false), refreshOpLogs()]);
        if (forPurge && !isPurgeModalOpen()) {
          state.purgeToken = "";
          state.purgeNeedsSaveConfirm = false;
        }
        return { exported: true, purgeToken: state.purgeToken };
      }
      if (forPurge) {
        state.purgeToken = "";
        state.purgeNeedsSaveConfirm = false;
      }
      await Promise.all([refreshDashboard(false), refreshOpLogs()]);
      return { exported: false, purgeToken: "" };
    } catch (e) {
      if (forPurge) state.purgeToken = "";
      showToast("error", "导出备份失败", e.message);
      return { exported: false, error: e, purgeToken: "" };
    } finally {
      restore();
      if (state.dashboard) renderLifecycle(state.dashboard);
    }
  }

  function handleBackupImportFile(file) {
    if (!file) return;
    if (!/\.zip$/i.test(file.name || "")) {
      showToast("warn", "请选择 .zip 格式的备份文件");
      return;
    }
    if (file.size <= 0) {
      showToast("warn", "所选备份文件为空");
      return;
    }
    showConfirm({
      title: "导入恢复服务端备份",
      message: "确认导入备份并覆盖当前证书、账号与配置？导入失败会自动回滚。",
      callout: "已选文件：" + file.name + "（" + formatBytes(file.size) + "）。若当前服务正在运行，恢复完成后将自动重建配置并重载服务。",
      confirmText: "确认导入恢复",
      danger: true,
      onConfirm: async function () {
        resetTransientPoll();
        const restore = setButtonLoading($("btn-backup-import"), "恢复中...");
        try {
          const res = await apiFetch("/api/backup/import", {
            method: "POST",
            headers: { "Content-Type": "application/zip" },
            body: file,
          });
          state.networkDraftDirty = false;
          state.distSettingsDirty = false;
          await Promise.allSettled([refreshDashboard(true), refreshAccounts(), refreshOpLogs()]);
          if (res && res.warning) {
            showToast("warn", (res && res.message) || "服务端备份已导入，但存在注意事项", res.warning);
          } else {
            showToast("success", (res && res.message) || "服务端备份已导入并恢复");
          }
        } catch (e) {
          await Promise.allSettled([refreshDashboard(false), refreshOpLogs()]);
          throw e;
        } finally {
          restore(isAdminNow());
          if (state.dashboard) renderLifecycle(state.dashboard);
        }
      },
    });
  }

  function syncPurgeModalGate() {
    const d = state.dashboard || {};
    const hasData = hasBackupableData(d);
    const hasToken = !!state.purgeToken;
    const needsConfirm = !!(hasToken && state.purgeNeedsSaveConfirm);

    const gate = $("purge-backup-gate");
    const gateText = $("purge-gate-text");
    const confirmWrap = $("purge-save-confirm-wrap");
    const confirmCheck = $("purge-save-confirm-check");
    const exportBtn = $("btn-purge-export-backup");
    const okBtn = $("btn-purge-confirm");

    if (!hasData) {
      gate.classList.add("hidden");
      if (confirmWrap) confirmWrap.classList.add("hidden");
      if (confirmCheck) confirmCheck.checked = false;
      exportBtn.classList.add("hidden");
      okBtn.disabled = !isAdminNow();
      return false;
    }

    gate.classList.remove("hidden");
    if (!hasToken) {
      gate.className = "purge-backup-gate";
      gateText.textContent = "检测到本机存在证书、账号或配置数据。彻底清空前须在下方导出并保存一份最新备份。";
      if (confirmWrap) confirmWrap.classList.add("hidden");
      if (confirmCheck) confirmCheck.checked = false;
      exportBtn.classList.remove("hidden");
      exportBtn.disabled = !isAdminNow();
      okBtn.disabled = true;
      return true;
    }

    if (needsConfirm) {
      const confirmed = !!(confirmCheck && confirmCheck.checked);
      const filePart = state.purgeBackupFilename ? "（" + state.purgeBackupFilename + "）" : "";
      const shaPart = state.purgeBackupSHA256 ? " SHA-256: " + state.purgeBackupSHA256.slice(0, 16) + "…" : "";
      gate.className = confirmed ? "purge-backup-gate purge-gate-ready" : "purge-backup-gate";
      gateText.textContent = "已获取并校验最新备份数据" + filePart + shaPart + "，请确认已保存至本地磁盘。";
      if (confirmWrap) confirmWrap.classList.remove("hidden");
      exportBtn.classList.remove("hidden");
      exportBtn.disabled = !isAdminNow();
      okBtn.disabled = !isAdminNow() || !confirmed;
      return !confirmed;
    }

    gate.className = "purge-backup-gate purge-gate-ready";
    gateText.textContent = "最新备份已导出并保存，现可点击「确认彻底卸载」。";
    if (confirmWrap) confirmWrap.classList.add("hidden");
    if (confirmCheck) confirmCheck.checked = false;
    exportBtn.classList.add("hidden");
    okBtn.disabled = !isAdminNow();
    return false;
  }

  async function executeStartService(triggerBtn) {
    resetTransientPoll();
    const restore = setButtonLoading(triggerBtn, "启动中...");
    try {
      const res = await apiFetch("/api/service/start", { method: "POST" });
      if (res && res.warning) {
        showToast("warn", res.message || "服务已启动，但存在注意事项", res.warning);
      } else {
        showToast("success", (res && res.message) || "服务已启动");
      }
      await refreshDashboard(false).catch(function () {});
    } catch (e) {
      showToast("error", "启动服务失败", e.message);
      await refreshDashboard(false).catch(function () {});
    } finally {
      restore();
      if (state.dashboard) renderChrome(state.dashboard);
    }
  }

  function bindEvents() {
    state.opLogScroller = createSmartLogScroller($("net-op-logs"), $("btn-oplog-jump-bottom"));
    state.serverLogScroller = createSmartLogScroller($("server-log-box"), $("btn-log-jump-bottom"));

    document.querySelectorAll(".nav-item").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchModule(btn.getAttribute("data-module"));
      });
    });

    const copyDirBtn = $("btn-copy-datadir");
    if (copyDirBtn) {
      copyDirBtn.addEventListener("click", function () {
        const dir = state.dashboard && state.dashboard.data_dir ? state.dashboard.data_dir : "";
        if (dir) copyText(dir, "已复制数据目录路径", copyDirBtn);
      });
    }

    document.addEventListener("click", function (ev) {
      const gotoBtn = ev.target.closest("[data-goto]");
      if (gotoBtn) {
        switchModule(gotoBtn.getAttribute("data-goto"));
        return;
      }

      const closeBtn = ev.target.closest("[data-close-modal]");
      if (closeBtn) {
        closeModal(closeBtn.getAttribute("data-close-modal"));
        return;
      }

      const expirePreset = ev.target.closest("[data-expire-days]");
      if (expirePreset) {
        const days = parseInt(expirePreset.getAttribute("data-expire-days"), 10);
        if (days > 0) {
          const val = formatDateOffset(days);
          $("acct-f-expires").value = val;
          $("acct-f-expires-picker").value = val;
        }
        return;
      }

      const bannerBtn = ev.target.closest("[data-banner-action]");
      if (bannerBtn && !bannerBtn.disabled) {
        const act = bannerBtn.getAttribute("data-banner-action");
        if (act === "goto-network") {
          switchModule("network");
        } else if (act === "goto-accounts") {
          switchModule("accounts");
        } else if (act === "goto-sessions") {
          switchModule("sessions");
        } else if (act === "open-firewall") {
          openFirewallModal(state.dashboard ? state.dashboard.network : null);
        } else if (act === "wizard-start-service") {
          executeStartService(bannerBtn);
        } else if (act === "wizard-quick-provision") {
          resetTransientPoll();
          const restore = setButtonLoading(bannerBtn, "正在部署并启动...");
          const baseNet = (state.dashboard && state.dashboard.network) ? state.dashboard.network : {
            port: 1194,
            proto: "udp",
            vpn_network: "10.8.0.0/24",
            mssfix: 1400,
            max_clients: 150,
            auth_token_hours: 24,
            verb: 3,
          };
          apiFetch("/api/network/apply", {
            method: "POST",
            body: JSON.stringify({
              config: baseNet,
              migration_strategy: "abort",
            }),
          })
            .then(function (res) {
              state.networkDraftDirty = false;
              const started = !!(res && res.service_restarted);
              if (res && res.warning) {
                showToast("warn", started ? "服务已部署并启动（含提示）" : "配置已应用，请点击启动服务", res.warning);
              } else {
                showToast("success", started ? "服务已部署并启动" : "配置已应用，请点击启动服务");
              }
              return Promise.allSettled([refreshDashboard(true), refreshOpLogs()]);
            })
            .catch(function (e) {
              showToast("error", "部署失败", e.message);
              return Promise.allSettled([refreshDashboard(false), refreshOpLogs()]);
            })
            .finally(function () { restore(isAdminNow()); });
        }
        return;
      }

      const exportBtn = ev.target.closest("[data-export]");
      if (exportBtn && !exportBtn.disabled) {
        handleExportArtifact(exportBtn.getAttribute("data-export"), exportBtn);
        return;
      }

      const clearFilterBtn = ev.target.closest("[data-acct-clear-filter]");
      if (clearFilterBtn) {
        state.accountQuery = "";
        state.accountFilter = "all";
        $("acct-search").value = "";
        syncClearButton($("acct-search"), $("btn-acct-search-clear"));
        document.querySelectorAll("#acct-filters .pill").forEach(function (p) {
          const isAll = p.getAttribute("data-filter") === "all";
          p.classList.toggle("active", isAll);
          p.setAttribute("aria-selected", String(isAll));
        });
        renderAccounts(true);
        $("acct-search").focus();
        return;
      }

      const acctBtn = ev.target.closest("[data-acct-act]");
      if (acctBtn && !acctBtn.disabled) {
        const act = acctBtn.getAttribute("data-acct-act");
        const username = acctBtn.getAttribute("data-user");
        const target = state.accounts.find(function (a) { return a.username === username; });
        if (!target) return;

        if (act === "edit") {
          openAccountDrawer("edit", target);
        } else if (act === "toggle") {
          if (target.enabled) {
            showConfirm({
              title: "禁用账号",
              message: "确认禁用账号「" + target.username + "」？禁用后无法重新登录。",
              callout: target.online ? "该账号当前在线，禁用后将立即断开连接。" : "",
              confirmText: target.online ? "禁用并下线" : "确认禁用",
              danger: true,
              onConfirm: async function () {
                const res = await apiFetch("/api/accounts/" + encodeURIComponent(target.username) + "/enabled", {
                  method: "POST",
                  body: JSON.stringify({ enabled: false }),
                });
                showToast(
                  "success",
                  res.message || "账号已禁用",
                  res.iroute_drift ? "该账号包含节点子网，请前往「网络与服务」重新应用配置" : ""
                );
                await Promise.all([refreshAccounts(), refreshDashboard(false)]);
              },
            });
          } else {
            apiFetch("/api/accounts/" + encodeURIComponent(target.username) + "/enabled", {
              method: "POST",
              body: JSON.stringify({ enabled: true }),
            })
              .then(function (res) {
                showToast(
                  "success",
                  res.message || "账号已启用",
                  res.iroute_drift ? "该账号包含节点子网，请前往「网络与服务」重新应用配置" : ""
                );
                return Promise.all([refreshAccounts(), refreshDashboard(false)]);
              })
              .catch(function (e) { showToast("error", "启用失败", e.message); });
          }
        } else if (act === "delete") {
          showConfirm({
            title: "删除账号",
            message: "确认永久删除账号「" + target.username + "」？固定 IP 与节点子网将一并移除。",
            callout: target.online ? "该账号当前在线，删除后将立即断开连接。" : "",
            confirmText: "永久删除",
            danger: true,
            onConfirm: async function () {
              const res = await apiFetch("/api/accounts/" + encodeURIComponent(target.username), { method: "DELETE" });
              showToast("success", res.message || "账号已删除");
              await Promise.all([refreshAccounts(), refreshDashboard(false)]);
            },
          });
        }
        return;
      }

      const kickBtn = ev.target.closest("[data-kick-cn]");
      if (kickBtn && !kickBtn.disabled) {
        const cn = kickBtn.getAttribute("data-kick-cn") || "";
        const realAddr = kickBtn.getAttribute("data-kick-addr") || "";
        const targetDesc = realAddr ? "账号「" + cn + "」（" + realAddr + "）" : "账号「" + cn + "」";
        showConfirm({
          title: "强制断开在线会话",
          message: "确认立即断开" + targetDesc + "的当前隧道连接？",
          callout: "强制下线后，该终端将立即断开并停止自动重连，需重新手动认证方可再次接入。",
          confirmText: "确认强制下线",
          danger: true,
          onConfirm: async function () {
            const payload = { cn: cn };
            if (realAddr) payload.real_addr = realAddr;
            const res = await apiFetch("/api/sessions/disconnect", {
              method: "POST",
              body: JSON.stringify(payload),
            });
            showToast("success", (res && res.message) || ("已强制下线" + targetDesc));
            await Promise.all([refreshSessionsAndLogs(), refreshDashboard(false)]);
          },
        });
      }
    });

    /* 全局确认框按钮 */
    $("confirm-cancel").addEventListener("click", function () {
      state.confirmCallback = null;
      closeModal("confirm-modal");
    });
    $("confirm-ok").addEventListener("click", async function () {
      const cb = state.confirmCallback;
      state.confirmCallback = null;
      closeModal("confirm-modal");
      if (!cb) return;
      try {
        await cb();
      } catch (e) {
        showToast("error", "操作执行失败", e.message);
      }
    });

    /* 顶栏服务启停与提权 */
    $("btn-svc-start").addEventListener("click", function () {
      executeStartService($("btn-svc-start"));
    });

    $("btn-svc-restart").addEventListener("click", function () {
      const online = state.dashboard ? state.dashboard.online_count : 0;
      showConfirm({
        title: "重启服务",
        message: "确认重启 OpenVPN 服务？重启期间连接将短暂中断。",
        callout: online > 0 ? "当前有 " + online + " 个在线会话，重启将导致短暂重连。" : "",
        confirmText: "确认重启",
        danger: false,
        onConfirm: async function () {
          resetTransientPoll();
          const restore = setButtonLoading($("btn-svc-restart"), "重启中...");
          try {
            const res = await apiFetch("/api/service/restart", { method: "POST" });
            if (res && res.warning) {
              showToast("warn", res.message || "服务已重启，但存在注意事项", res.warning);
            } else {
              showToast("success", (res && res.message) || "服务已重启");
            }
            await refreshDashboard(false).catch(function () {});
          } catch (e) {
            await refreshDashboard(false).catch(function () {});
            throw e;
          } finally {
            restore();
            if (state.dashboard) renderChrome(state.dashboard);
          }
        },
      });
    });

    $("btn-svc-stop").addEventListener("click", function () {
      const online = state.dashboard ? state.dashboard.online_count : 0;
      showConfirm({
        title: "停止服务",
        message: "确认停止 OpenVPN 服务？停止后所有终端将断开连接。",
        callout: online > 0 ? "当前有 " + online + " 个在线终端，停止服务将立即断开连接。" : "",
        confirmText: "确认停止",
        danger: true,
        onConfirm: async function () {
          resetTransientPoll();
          const restore = setButtonLoading($("btn-svc-stop"), "停止中...");
          try {
            const res = await apiFetch("/api/service/stop", { method: "POST" });
            if (res && res.warning) {
              showToast("warn", res.message || "服务已停止，但存在注意事项", res.warning);
            } else {
              showToast("success", (res && res.message) || "服务已停止");
            }
            await refreshDashboard(false).catch(function () {});
          } catch (e) {
            await refreshDashboard(false).catch(function () {});
            throw e;
          } finally {
            restore();
            if (state.dashboard) renderChrome(state.dashboard);
          }
        },
      });
    });

    $("btn-elevate-admin").addEventListener("click", async function () {
      const btn = $("btn-elevate-admin");
      const restore = setButtonLoading(btn, "正在请求提权...");
      try {
        await apiFetch("/api/system/elevate", { method: "POST" });
        showToast("info", "正在以管理员身份重启管理平台，当前窗口即将关闭");
      } catch (e) {
        restore(true);
        showToast("error", "权限提升失败", e.message);
      }
    });

    /* 账号模块搜索、筛选与抽屉表单 */
    const acctSearchInput = $("acct-search");
    const acctSearchClear = $("btn-acct-search-clear");
    acctSearchInput.addEventListener("input", function (ev) {
      state.accountQuery = ev.target.value;
      syncClearButton(acctSearchInput, acctSearchClear);
      renderAccounts(true);
    });
    acctSearchInput.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && acctSearchInput.value.length > 0) {
        ev.preventDefault();
        ev.stopPropagation();
        acctSearchInput.value = "";
        state.accountQuery = "";
        syncClearButton(acctSearchInput, acctSearchClear);
        renderAccounts(true);
      }
    });
    if (acctSearchClear) {
      acctSearchClear.addEventListener("click", function () {
        acctSearchInput.value = "";
        state.accountQuery = "";
        syncClearButton(acctSearchInput, acctSearchClear);
        renderAccounts(true);
        acctSearchInput.focus();
      });
    }

    document.querySelectorAll("#acct-filters .pill").forEach(function (pill) {
      pill.addEventListener("click", function () {
        state.accountFilter = pill.getAttribute("data-filter");
        document.querySelectorAll("#acct-filters .pill").forEach(function (p) {
          const isActive = p === pill;
          p.classList.toggle("active", isActive);
          p.setAttribute("aria-selected", String(isActive));
        });
        renderAccounts(true);
      });
    });

    const fillNextIPBtn = $("btn-fill-next-ip");
    if (fillNextIPBtn) {
      fillNextIPBtn.addEventListener("click", function () {
        const ip = fillNextIPBtn.dataset.ip || "";
        if (!ip) return;
        const ipInput = $("acct-f-fixedip");
        ipInput.value = ip;
        ipInput.focus();
      });
    }

    /* 遮罩点击关闭安全边界：信息查看类弹窗与无未保存草稿的表单抽屉可自然关闭 */
    const fwModalOverlay = $("firewall-modal");
    if (fwModalOverlay) {
      fwModalOverlay.addEventListener("click", function (ev) {
        if (ev.target === fwModalOverlay) closeModal("firewall-modal");
      });
    }
    const acctDrawerOverlay = $("account-drawer");
    if (acctDrawerOverlay) {
      acctDrawerOverlay.addEventListener("click", function (ev) {
        if (ev.target === acctDrawerOverlay && readAccountDrawerSig() === state.accountDrawerInitialSig) {
          closeModal("account-drawer");
        }
      });
    }

    $("btn-acct-refresh").addEventListener("click", function () {
      refreshAccounts().then(function () { showToast("info", "账号列表已刷新"); }).catch(function (e) { showToast("error", "刷新失败", e.message); });
    });

    $("btn-acct-create").addEventListener("click", function () {
      openAccountDrawer("create", null);
    });

    $("btn-toggle-acct-pw").addEventListener("click", function () {
      const inp = $("acct-f-password");
      const show = inp.type === "password";
      inp.type = show ? "text" : "password";
      syncPasswordEyeIcon(show);
    });

    $("btn-gen-pw").addEventListener("click", async function () {
      try {
        const res = await apiFetch("/api/utils/generate-password", { method: "POST" });
        const inp = $("acct-f-password");
        inp.value = res.password;
        inp.type = "text";
        syncPasswordEyeIcon(true);
        showToast("info", "已生成随机密码");
      } catch (e) {
        showToast("error", "生成密码失败", e.message);
      }
    });

    $("btn-copy-creds").addEventListener("click", function () {
      const u = $("acct-f-username").value.trim();
      const p = $("acct-f-password").value;
      if (!u || !p) {
        showToast("warn", "请先填写账号与密码后再复制");
        return;
      }
      copyText("账号：" + u + "\n密码：" + p, "已复制账号与密码", $("btn-copy-creds"));
    });

    $("btn-pick-expires").addEventListener("click", function () {
      const picker = $("acct-f-expires-picker");
      const current = $("acct-f-expires").value.trim();
      picker.value = /^\d{4}-\d{2}-\d{2}$/.test(current) ? current : "";
      if (typeof picker.showPicker === "function") {
        try {
          picker.showPicker();
          return;
        } catch (_) {}
      }
      picker.focus();
      picker.click();
    });

    $("acct-f-expires-picker").addEventListener("change", function (ev) {
      if (ev.target.value) {
        $("acct-f-expires").value = ev.target.value;
      }
      $("acct-f-expires").focus();
    });

    $("btn-clear-expires").addEventListener("click", function () {
      $("acct-f-expires").value = "";
      $("acct-f-expires-picker").value = "";
    });

    $("acct-f-iroutes").addEventListener("input", function (ev) {
      const msg = validateIRoutesInline(ev.target.value);
      const errEl = $("acct-iroute-error");
      if (msg) {
        errEl.textContent = msg;
        errEl.classList.remove("hidden");
      } else {
        errEl.classList.add("hidden");
      }
    });

    $("account-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const formErr = $("acct-form-error");
      formErr.classList.add("hidden");

      const irouteMsg = validateIRoutesInline($("acct-f-iroutes").value);
      if (irouteMsg) {
        $("acct-iroute-error").textContent = irouteMsg;
        $("acct-iroute-error").classList.remove("hidden");
        const adv = $("acct-advanced-details");
        if (adv) adv.open = true;
        return;
      }

      const payload = {
        username: $("acct-f-username").value.trim(),
        password: $("acct-f-password").value,
        enabled: $("acct-f-enabled").checked,
        fixed_ip: $("acct-f-fixedip").value.trim(),
        expires_at: $("acct-f-expires").value.trim(),
        iroutes: parseTokenList($("acct-f-iroutes").value),
      };

      const submitBtn = $("btn-acct-submit");
      const isCreate = state.drawerMode !== "edit";
      const restore = setButtonLoading(submitBtn, isCreate ? "创建中..." : "保存中...");
      try {
        let res;
        if (!isCreate) {
          res = await apiFetch("/api/accounts/" + encodeURIComponent(state.editingUsername), {
            method: "PUT",
            body: JSON.stringify(payload),
          });
        } else {
          res = await apiFetch("/api/accounts", {
            method: "POST",
            body: JSON.stringify(payload),
          });
        }
        closeModal("account-drawer");
        await Promise.all([refreshAccounts(), refreshDashboard(false)]);
        const toastOpts = (isCreate && payload.username && payload.password)
          ? {
              actionText: "复制账号与密码",
              onAction: function (btn) {
                copyText("账号：" + payload.username + "\n密码：" + payload.password, "已复制账号与密码", btn);
              },
            }
          : null;
        showToast(
          "success",
          res.message || "账号已保存",
          res.iroute_drift ? "节点子网已变动，请前往「网络与服务」重新应用配置" : "",
          toastOpts
        );
      } catch (e) {
        formErr.textContent = e.message;
        formErr.classList.remove("hidden");
      } finally {
        restore(isAdminNow());
      }
    });

    /* 分发页实时预览、网关参数保存与服务命令复制 */
    function syncDistDirty() {
      const saved = (state.dashboard && state.dashboard.settings) || {};
      const curHost = $("dist-public-host").value.trim();
      const curProf = $("dist-profile-name").value.trim();
      state.distSettingsDirty =
        curHost !== (saved.public_host || "").trim() ||
        curProf !== (saved.profile_name || "corp-vpn").trim();
      updateDistributionLivePreview(state.dashboard);
    }
    $("dist-public-host").addEventListener("input", syncDistDirty);
    $("dist-profile-name").addEventListener("input", syncDistDirty);

    $("btn-copy-linux-svc-cmd").addEventListener("click", function () {
      copyText($("dist-svc-cmd-linux").textContent, "已复制 Linux 后台服务安装命令", $("btn-copy-linux-svc-cmd"));
    });
    if ($("btn-copy-darwin-svc-cmd")) {
      $("btn-copy-darwin-svc-cmd").addEventListener("click", function () {
        copyText($("dist-svc-cmd-darwin").textContent, "已复制 macOS 后台服务安装命令", $("btn-copy-darwin-svc-cmd"));
      });
    }
    $("btn-copy-win-svc-cmd").addEventListener("click", function () {
      copyText($("dist-svc-cmd-win").textContent, "已复制 Windows 系统服务安装命令", $("btn-copy-win-svc-cmd"));
    });

    $("dist-settings-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const btn = $("btn-save-settings");
      const restore = setButtonLoading(btn, "保存中...");
      try {
        await apiFetch("/api/settings", {
          method: "PUT",
          body: JSON.stringify({
            public_host: $("dist-public-host").value.trim(),
            profile_name: $("dist-profile-name").value.trim(),
          }),
        });
        state.distSettingsDirty = false;
        await refreshDashboard(false);
        showToast("success", "连接参数已保存");
      } catch (e) {
        showToast("error", "保存连接参数失败", e.message);
      } finally {
        restore(isAdminNow());
      }
    });

    /* PKI 初始化与续签 */
    $("btn-pki-init").addEventListener("click", function () {
      const btn = $("btn-pki-init");
      const exists = state.dashboard && state.dashboard.cert && state.dashboard.cert.present;
      if (exists) {
        showConfirm({
          title: "覆盖初始化 PKI 证书与密钥",
          message: "检测到当前已存在 CA 根证书与服务端密钥。继续执行将自动备份现有 PKI 目录并签发全新的根证书与通信密钥。",
          callout: "重建 CA 与通信密钥后，已分发的所有客户端必须重新导出并替换，否则将无法通过 TLS 握手。",
          confirmText: "确认备份并重建 PKI",
          danger: true,
          onConfirm: async function () {
            resetTransientPoll();
            const restore = setButtonLoading(btn, "重建中...");
            try {
              const res = await apiFetch("/api/pki/init", { method: "POST", body: JSON.stringify({ overwrite: true }) });
              await Promise.allSettled([refreshDashboard(false), refreshOpLogs()]);
              if (res && res.warning) {
                const detail = res.backup_path
                  ? res.warning + "（原证书已备份至 " + res.backup_path + "）"
                  : res.warning;
                showToast("warn", "已重新初始化 PKI 证书体系，但存在注意事项", detail);
              } else {
                showToast("success", "已重新初始化 PKI 证书体系", res && res.backup_path ? "原证书已备份至 " + res.backup_path : "");
              }
            } catch (e) {
              await Promise.allSettled([refreshDashboard(false), refreshOpLogs()]);
              throw e;
            } finally {
              restore(isAdminNow());
            }
          },
        });
      } else {
        resetTransientPoll();
        const restore = setButtonLoading(btn, "生成中...");
        apiFetch("/api/pki/init", { method: "POST", body: JSON.stringify({ overwrite: false }) })
          .then(function (res) {
            if (res && res.warning) {
              showToast("warn", "PKI 证书已初始化，但存在注意事项", res.warning);
            } else {
              showToast("success", "已完成 PKI 根证书、服务端证书与通信密钥初始化");
            }
            return Promise.allSettled([refreshDashboard(false), refreshOpLogs()]);
          })
          .catch(function (e) {
            showToast("error", "初始化 PKI 失败", e.message);
            return Promise.allSettled([refreshDashboard(false), refreshOpLogs()]);
          })
          .finally(function () { restore(isAdminNow()); });
      }
    });

    $("btn-pki-renew").addEventListener("click", function () {
      const btn = $("btn-pki-renew");
      showConfirm({
        title: "续签服务端证书",
        message: "将轮换服务端私钥并签发新的 825 天有效期服务端证书，原有 CA 根证书与控制通道密钥保持不变。",
        callout: "已分发的客户端程序无需重新下发。若服务端正在运行，续签完成后将自动重载服务。",
        confirmText: "确认续签服务端证书",
        danger: false,
        onConfirm: async function () {
          resetTransientPoll();
          const restore = setButtonLoading(btn, "续签中...");
          try {
            const res = await apiFetch("/api/pki/renew", { method: "POST" });
            await Promise.allSettled([refreshDashboard(false), refreshOpLogs()]);
            if (res && res.warning) {
              showToast("warn", "服务端证书已续签，但服务重载未成功", res.warning);
            } else {
              showToast("success", "服务端证书已续签完成");
            }
          } catch (e) {
            await Promise.allSettled([refreshDashboard(false), refreshOpLogs()]);
            throw e;
          } finally {
            restore(isAdminNow());
            if (state.dashboard) renderPKI(state.dashboard);
          }
        },
      });
    });

    /* 开机自启切换、数据备份与彻底卸载 */
    $("net-autostart-toggle").addEventListener("change", async function (ev) {
      const toggle = ev.target;
      const desired = !!toggle.checked;
      toggle.disabled = true;
      try {
        const res = await apiFetch("/api/service/autostart", {
          method: "POST",
          body: JSON.stringify({ enabled: desired }),
        });
        await Promise.allSettled([refreshDashboard(false), refreshOpLogs()]);
        showToast("success", (res && res.message) || (desired ? "已开启开机自动启动" : "已关闭开机自动启动"));
      } catch (e) {
        toggle.checked = !desired;
        showToast("error", "修改开机自启失败", e.message);
        await Promise.allSettled([refreshDashboard(false), refreshOpLogs()]);
      } finally {
        if (state.dashboard) renderLifecycle(state.dashboard);
      }
    });

    $("btn-backup-export").addEventListener("click", function () {
      executeBackupExport($("btn-backup-export"), { forPurge: false });
    });

    $("btn-backup-import").addEventListener("click", function () {
      const fileInp = $("input-backup-file");
      if (!fileInp) return;
      fileInp.value = "";
      fileInp.click();
    });

    $("input-backup-file").addEventListener("change", function (ev) {
      const file = ev.target.files && ev.target.files[0];
      ev.target.value = "";
      if (file) {
        handleBackupImportFile(file);
      }
    });

    $("btn-uninstall-purge").addEventListener("click", function () {
      state.purgeToken = "";
      state.purgeNeedsSaveConfirm = false;
      state.purgeBackupFilename = "";
      state.purgeBackupSHA256 = "";
      const chk = $("purge-save-confirm-check");
      if (chk) chk.checked = false;
      const blocked = syncPurgeModalGate();
      const cancelBtn = document.querySelector('#purge-uninstall-modal .modal-footer [data-close-modal="purge-uninstall-modal"]');
      openModal("purge-uninstall-modal", blocked ? $("btn-purge-export-backup") : cancelBtn);
    });

    const purgeSaveConfirmCheck = $("purge-save-confirm-check");
    if (purgeSaveConfirmCheck) {
      purgeSaveConfirmCheck.addEventListener("change", function () {
        syncPurgeModalGate();
      });
    }

    $("btn-purge-export-backup").addEventListener("click", async function () {
      const outcome = await executeBackupExport($("btn-purge-export-backup"), { forPurge: true });
      const blocked = syncPurgeModalGate();
      if (!blocked && outcome && outcome.exported && state.purgeToken) {
        const okBtn = $("btn-purge-confirm");
        if (okBtn && !okBtn.disabled) okBtn.focus();
      } else if (state.purgeNeedsSaveConfirm && $("purge-save-confirm-check")) {
        $("purge-save-confirm-check").focus();
      }
    });

    $("btn-purge-confirm").addEventListener("click", async function () {
      const btn = $("btn-purge-confirm");
      if (btn.disabled) return;
      if (hasBackupableData(state.dashboard) && !state.purgeToken) {
        syncPurgeModalGate();
        return;
      }
      const saveConfirmed = state.purgeNeedsSaveConfirm ? !!($("purge-save-confirm-check") && $("purge-save-confirm-check").checked) : true;
      if (hasBackupableData(state.dashboard) && state.purgeNeedsSaveConfirm && !saveConfirmed) {
        syncPurgeModalGate();
        return;
      }
      resetTransientPoll();
      const restore = setButtonLoading(btn, "正在彻底清理...");
      try {
        const res = await apiFetch("/api/service/uninstall", {
          method: "POST",
          body: JSON.stringify({
            purge_token: state.purgeToken || "",
            backup_saved_confirmed: saveConfirmed,
          }),
        });
        state.purgeToken = "";
        state.purgeNeedsSaveConfirm = false;
        state.purgeBackupFilename = "";
        state.purgeBackupSHA256 = "";
        state.distSettingsDirty = false;
        closeModal("purge-uninstall-modal");
        await Promise.allSettled([refreshDashboard(true), refreshAccounts(), refreshOpLogs()]);
        if (res && res.warning) {
          showToast("warn", (res && res.message) || "已卸载服务并清空数据，但部分清理项未完全完成", res.warning);
        } else {
          showToast("success", (res && res.message) || "已彻底卸载并销毁全部服务端数据");
        }
      } catch (e) {
        state.purgeToken = "";
        state.purgeNeedsSaveConfirm = false;
        showToast("error", "彻底卸载失败", e.message);
        await Promise.allSettled([refreshDashboard(false), refreshOpLogs()]);
        syncPurgeModalGate();
        const modal = $("purge-uninstall-modal");
        const exportBtn = $("btn-purge-export-backup");
        if (modal && !modal.classList.contains("hidden") && exportBtn && !exportBtn.classList.contains("hidden") && !exportBtn.disabled) {
          exportBtn.focus();
        }
      } finally {
        restore();
        syncPurgeModalGate();
        if (state.dashboard) syncUninstallPurgeButton(state.dashboard);
      }
    });

    /* 网络配置表单监听 */
    document.querySelectorAll("#net-proto-group .seg-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        setSelectedProto(btn.getAttribute("data-proto"), { fromUser: true });
        updateAdvancedSummary();
        updateNetworkDirtyState();
      });
    });

    $("net-vpn-network").addEventListener("input", function () {
      updatePoolPreview();
      updateNetworkDirtyState();
    });

    $("net-max-clients").addEventListener("input", function () {
      updatePoolPreview();
    });

    $("network-form").addEventListener("input", function () {
      updateAdvancedSummary();
      updateNetworkDirtyState();
    });
    $("network-form").addEventListener("change", function () {
      updateAdvancedSummary();
      updateNetworkDirtyState();
    });

    $("btn-toggle-advanced").addEventListener("click", function () {
      const acc = $("net-advanced-accordion");
      const body = $("net-advanced-body");
      const isOpen = acc.classList.toggle("open");
      body.classList.toggle("hidden", !isOpen);
      $("btn-toggle-advanced").setAttribute("aria-expanded", String(isOpen));
    });

    $("btn-net-reset").addEventListener("click", function () {
      if (state.dashboard && state.dashboard.network) {
        populateNetworkForm(state.dashboard.network);
        showToast("info", "已还原为当前生效配置");
      }
    });

    $("btn-net-firewall").addEventListener("click", function () {
      openFirewallModal(null);
    });

    $("network-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      if (!isAdminNow()) {
        showToast("warn", ADMIN_LOCK_TITLE);
        return;
      }
      const pool = updatePoolPreview();
      if (!pool) {
        showToast("error", "VPN 虚拟网段格式有误，请修正后再应用");
        return;
      }
      const cfg = readNetworkForm();
      try {
        const res = await apiFetch("/api/network/check-conflicts", {
          method: "POST",
          body: JSON.stringify({ vpn_network: cfg.vpn_network }),
        });
        const conflicts = res.conflicts || [];
        if (conflicts.length > 0) {
          openMigrationModal(cfg, conflicts);
          return;
        }
        await executeApplyNetwork(cfg, "abort");
      } catch (e) {
        showToast("error", "校验网络配置失败", e.message);
      }
    });

    $("btn-mig-confirm").addEventListener("click", async function () {
      const selected = document.querySelector('input[name="mig_strategy"]:checked');
      const strategy = selected ? selected.value : "clear";
      const cfg = state.pendingNetworkConfig;
      closeModal("migration-modal");
      if (cfg) {
        await executeApplyNetwork(cfg, strategy);
      }
    });

    /* 防火墙命令标签页 */
    document.querySelectorAll("#fw-tabs .tab-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.activeFirewallTab = btn.getAttribute("data-fw-tab");
        renderFirewallTab();
      });
    });
    document.querySelectorAll("#fw-linux-tabs [data-fw-linux]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.activeFirewallLinuxTool = btn.getAttribute("data-fw-linux") || "ufw";
        renderFirewallTab();
      });
    });
    $("btn-fw-copy").addEventListener("click", function () {
      const text = $("fw-code-output").textContent;
      if (!text) return;
      copyText(text, "已复制防火墙与转发命令", $("btn-fw-copy"));
    });

    /* 操作记录按钮 */
    $("btn-oplog-refresh").addEventListener("click", function () {
      refreshOpLogs().catch(function (e) { showToast("error", "刷新操作记录失败", e.message); });
    });
    $("btn-oplog-copy").addEventListener("click", function () {
      const text = state.opLogs
        .map(function (e) { return e.timestamp + " [" + e.action + "] " + e.message; })
        .join("\n");
      copyText(text, "已复制操作记录", $("btn-oplog-copy"));
    });

    /* 会话与日志控件 */
    $("sess-auto-refresh").addEventListener("change", syncSessionsTimer);
    $("btn-sess-refresh").addEventListener("click", function () {
      refreshSessionsAndLogs().then(function () { showToast("info", "在线会话已刷新"); }).catch(function (e) { showToast("error", "刷新会话失败", e.message); });
    });
    const logFilterInput = $("log-filter-input");
    const logFilterClear = $("btn-log-filter-clear");
    logFilterInput.addEventListener("input", function () {
      syncClearButton(logFilterInput, logFilterClear);
      renderServerLogs(true);
    });
    logFilterInput.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && logFilterInput.value.length > 0) {
        ev.preventDefault();
        ev.stopPropagation();
        logFilterInput.value = "";
        syncClearButton(logFilterInput, logFilterClear);
        renderServerLogs(true);
      }
    });
    if (logFilterClear) {
      logFilterClear.addEventListener("click", function () {
        logFilterInput.value = "";
        syncClearButton(logFilterInput, logFilterClear);
        renderServerLogs(true);
        logFilterInput.focus();
      });
    }
    $("btn-log-refresh").addEventListener("click", function () {
      refreshSessionsAndLogs().catch(function (e) { showToast("error", "刷新日志失败", e.message); });
    });
    $("btn-log-copy").addEventListener("click", function () {
      const view = getVisibleServerLogLines();
      copyText(view.matched.join("\n"), "已复制运行日志", $("btn-log-copy"));
    });

    /* 窗口隐藏时暂停后台轮询，重新可见时立即刷新一次 */
    document.addEventListener("visibilitychange", function () {
      if (isDocumentHidden()) {
        if (state.sessionsTimer) {
          clearInterval(state.sessionsTimer);
          state.sessionsTimer = null;
        }
        if (state.transientPollTimer) {
          clearTimeout(state.transientPollTimer);
          state.transientPollTimer = null;
        }
        return;
      }
      syncSessionsTimer();
      if (state.activeModule === "sessions") {
        if ($("sess-auto-refresh").checked) {
          refreshSessionsAndLogs().catch(function () {});
        }
        refreshDashboard(false).catch(function () {});
      } else if (state.activeModule === "accounts") {
        refreshAccounts().catch(function () {});
        refreshDashboard(false).catch(function () {});
      } else {
        refreshDashboard(false).catch(function () {});
      }
    });

    /* ESC 键仅关闭最顶层弹层，Tab 键锁定在当前弹层内 */
    document.addEventListener("keydown", function (ev) {
      if (state.modalStack.length === 0) return;
      const top = state.modalStack[state.modalStack.length - 1];
      const topEl = top ? $(top.id) : null;
      if (ev.key === "Escape") {
        ev.preventDefault();
        closeModal(top.id);
        return;
      }
      if (ev.key === "Tab" && topEl) {
        const focusables = getFocusableElements(topEl);
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (ev.shiftKey) {
          if (document.activeElement === first || !topEl.contains(document.activeElement)) {
            ev.preventDefault();
            last.focus();
          }
        } else if (document.activeElement === last || !topEl.contains(document.activeElement)) {
          ev.preventDefault();
          first.focus();
        }
      }
    });
  }

  async function init() {
    if (!SESSION_TOKEN) {
      renderSessionExpiredScreen();
      return;
    }
    bindEvents();
    try {
      await Promise.all([refreshDashboard(true), refreshAccounts(), refreshOpLogs()]);
    } catch (e) {
      showToast("error", "初始化控制台数据失败", e.message);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
