(function () {
  "use strict";

  function extractClientSessionToken() {
    if (typeof window.__evpnConsumeSessionToken === "function") {
      // Windows WebView2 injects the session token purely in RAM on every load/reload.
      try {
        const injected = window.__evpnConsumeSessionToken();
        if (injected) return String(injected);
      } catch (_) {}
      return "";
    }
    // Non-WebView2 browsers: keep the session token strictly in JS memory (never written
    // to cookies or browser storage) and strip the URL fragment immediately.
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
  const CSRF_TOKEN = extractClientSessionToken();
  let clientSessionExpiredRendered = false;
  const SAVED_PASS_SENTINEL = "••••••••••••";

  const state = {
    bootstrap: null,
    status: null,
    runtime: null,
    environment: null,
    envLoading: false,
    envLoadFailed: false,
    envRefreshSeq: 0,
    statusRefreshSeq: 0,
    useSavedPassword: false,
    editingGateway: false,
    cleanupConfirmOpen: false,
    cleanupBusy: false,
    autostartBusy: false,
    vaultClearBusy: false,
    elevateBusy: false,
    uninstalled: false,
    autoLoginAttempted: false,
    pollTimer: null,
    clockTimer: null,
    hintTimer: null,
    localConnectedAtMs: 0,
    previewLogScroller: null,
    drawerLogScroller: null,
    drawerOpener: null,
    activeDrawer: null,
    lastRenderedFailureKey: "",
    lastPushedNetworkSig: "",
  };

  let hostWindowVisible = true;
  if (window.__evpnInitialHidden === true) {
    hostWindowVisible = false;
  }
  let hostVisibilityExplicitlySet = false;

  const els = {
    viewLogin: document.getElementById("view-login"),
    viewConnected: document.getElementById("view-connected"),
    loginProfileTitle: document.getElementById("login-profile-title"),
    loginStatusPill: document.getElementById("login-status-pill"),
    loginStatusText: document.getElementById("login-status-text"),
    unboundCard: document.getElementById("unbound-card"),
    unboundDesc: document.getElementById("unbound-desc"),
    unboundErr: document.getElementById("unbound-err"),
    boundSection: document.getElementById("bound-section"),

    gatewayView: document.getElementById("gateway-view"),
    gatewayEditor: document.getElementById("gateway-editor"),
    gatewayEditActions: document.getElementById("gateway-edit-actions"),
    gatewayAddrText: document.getElementById("gateway-addr-text"),
    gatewayProtoBadge: document.getElementById("gateway-proto-badge"),
    btnEditGateway: document.getElementById("btn-edit-gateway"),
    inputGwHost: document.getElementById("input-gw-host"),
    inputGwPort: document.getElementById("input-gw-port"),
    gatewayEditError: document.getElementById("gateway-edit-error"),
    btnResetGateway: document.getElementById("btn-reset-gateway"),
    btnCancelGateway: document.getElementById("btn-cancel-gateway"),
    btnSaveGateway: document.getElementById("btn-save-gateway"),

    loginForm: document.getElementById("login-form"),
    inputUsername: document.getElementById("input-username"),
    inputPassword: document.getElementById("input-password"),
    btnClearSavedCreds: document.getElementById("btn-clear-saved-creds"),
    passwordHint: document.getElementById("password-hint"),
    btnTogglePass: document.getElementById("btn-toggle-pass"),
    iconEyeOpen: document.getElementById("icon-eye-open"),
    iconEyeClosed: document.getElementById("icon-eye-closed"),
    chkRememberPass: document.getElementById("chk-remember-pass"),
    chkAutoLogin: document.getElementById("chk-auto-login"),
    rememberPassLabel: document.getElementById("remember-pass-label"),
    loginError: document.getElementById("login-error"),
    loginErrorText: document.getElementById("login-error-text"),
    btnInlineElevate: document.getElementById("btn-inline-elevate"),
    btnConnect: document.getElementById("btn-connect"),
    btnConnectText: document.getElementById("btn-connect-text"),
    connectSpinner: document.getElementById("connect-spinner"),
    btnCancelConnect: document.getElementById("btn-cancel-connect"),

    envBar: document.getElementById("env-bar"),
    envIconOk: document.getElementById("env-icon-ok"),
    envIconWarn: document.getElementById("env-icon-warn"),
    envSummary: document.getElementById("env-summary"),
    btnElevate: document.getElementById("btn-elevate"),
    btnOpenLogs: document.getElementById("btn-open-logs"),
    btnOpenEnv: document.getElementById("btn-open-env"),
    loginLogCount: document.getElementById("login-log-count"),
    loginVersion: document.getElementById("login-version"),

    connProfileTitle: document.getElementById("conn-profile-title"),
    connProtocolSpec: document.getElementById("conn-protocol-spec"),
    connStatusPill: document.getElementById("conn-status-pill"),
    connStatusDot: document.getElementById("conn-status-dot"),
    connStatusText: document.getElementById("conn-status-text"),
    reconnectBanner: document.getElementById("reconnect-banner"),
    reconnectBannerText: document.getElementById("reconnect-banner-text"),
    dnsWarningBanner: document.getElementById("dns-warning-banner"),
    dnsWarningBannerText: document.getElementById("dns-warning-banner-text"),
    connDuration: document.getElementById("conn-duration"),
    connUsername: document.getElementById("conn-username"),
    statVip: document.getElementById("stat-vip"),
    btnCopyIp: document.getElementById("btn-copy-ip"),
    copyIpText: document.getElementById("copy-ip-text"),
    statGateway: document.getElementById("stat-gateway"),
    statProto: document.getElementById("stat-proto"),
    statRxRate: document.getElementById("stat-rx-rate"),
    statRxTotal: document.getElementById("stat-rx-total"),
    statTxRate: document.getElementById("stat-tx-rate"),
    statTxTotal: document.getElementById("stat-tx-total"),
    pushedNetBar: document.getElementById("pushed-net-bar"),
    pushedDnsRow: document.getElementById("pushed-dns-row"),
    pushedDnsVal: document.getElementById("pushed-dns-val"),
    pushedRoutesRow: document.getElementById("pushed-routes-row"),
    pushedRoutesVal: document.getElementById("pushed-routes-val"),
    connLogCount: document.getElementById("conn-log-count"),
    connLogPreview: document.getElementById("conn-log-preview"),
    btnPreviewJumpBottom: document.getElementById("btn-preview-jump-bottom"),
    btnCopyLogsInline: document.getElementById("btn-copy-logs-inline"),
    btnExpandLogs: document.getElementById("btn-expand-logs"),
    disconnectConfirmBar: document.getElementById("disconnect-confirm-bar"),
    btnCancelDisconnectConfirm: document.getElementById("btn-cancel-disconnect-confirm"),
    btnConfirmDisconnect: document.getElementById("btn-confirm-disconnect"),
    btnDisconnect: document.getElementById("btn-disconnect"),
    trayHint: document.getElementById("tray-hint"),
    btnConnOpenEnv: document.getElementById("btn-conn-open-env"),
    connVersion: document.getElementById("conn-version"),

    drawerBackdrop: document.getElementById("log-drawer-backdrop"),
    drawerLogList: document.getElementById("drawer-log-list"),
    btnDrawerJumpBottom: document.getElementById("btn-drawer-jump-bottom"),
    btnCopyLogsDrawer: document.getElementById("btn-copy-logs-drawer"),
    btnClearLogs: document.getElementById("btn-clear-logs"),
    btnCloseDrawer: document.getElementById("btn-close-drawer"),

    envDrawerBackdrop: document.getElementById("env-drawer-backdrop"),
    btnRefreshEnv: document.getElementById("btn-refresh-env"),
    btnCloseEnvDrawer: document.getElementById("btn-close-env-drawer"),
    envAutostartBadge: document.getElementById("env-autostart-badge"),
    envAutostartSummary: document.getElementById("env-autostart-summary"),
    btnAutostartToggle: document.getElementById("btn-autostart-toggle"),
    envDriverBadge: document.getElementById("env-driver-badge"),
    envDriverSummary: document.getElementById("env-driver-summary"),
    envAdapterBadge: document.getElementById("env-adapter-badge"),
    envAdapterSummary: document.getElementById("env-adapter-summary"),
    envVaultBadge: document.getElementById("env-vault-badge"),
    envVaultSummary: document.getElementById("env-vault-summary"),
    envElevateBanner: document.getElementById("env-elevate-banner"),
    envElevateText: document.getElementById("env-elevate-text"),
    btnEnvElevate: document.getElementById("btn-env-elevate"),
    envConfirmBox: document.getElementById("env-confirm-box"),
    envConfirmTitle: document.getElementById("env-confirm-title"),
    envConfirmDesc: document.getElementById("env-confirm-desc"),
    btnEnvConfirmCancel: document.getElementById("btn-env-confirm-cancel"),
    btnEnvConfirmRun: document.getElementById("btn-env-confirm-run"),
    envErrorBox: document.getElementById("env-error-box"),
    envErrorText: document.getElementById("env-error-text"),
    btnCleanupPurge: document.getElementById("btn-cleanup-purge"),
  };

  function renderClientSessionExpiredScreen() {
    if (clientSessionExpiredRendered) return;
    clientSessionExpiredRendered = true;
    try {
      if (state.pollTimer) {
        clearTimeout(state.pollTimer);
        state.pollTimer = null;
      }
      if (state.clockTimer) {
        clearInterval(state.clockTimer);
        state.clockTimer = null;
      }
    } catch (_) {}
    document.body.innerHTML =
      '<div style="font-family:sans-serif;padding:32px;color:#1D2129;background:#F4F6FA;min-height:100vh;">' +
      '<div style="max-width:380px;margin:0 auto;background:#fff;border:1px solid #DCE2EC;border-radius:8px;padding:20px;">' +
      '<h2 style="margin:0 0 10px;font-size:16px;">本地会话已释放或已失效</h2>' +
      '<p style="margin:0;color:#4E5969;line-height:1.6;font-size:13px;">为保障本地安全，会话令牌仅驻留当前页面内存、不写入任何浏览器存储。若您刷新了普通浏览器标签页或重启了客户端，请重新打开客户端窗口（Windows 桌面版支持直接刷新）。</p>' +
      "</div></div>";
  }

  async function apiRequest(path, options) {
    const opts = Object.assign({ method: "GET", credentials: "omit", headers: {} }, options || {});
    opts.headers = Object.assign(
      CSRF_TOKEN ? { "X-CSRF-Token": CSRF_TOKEN } : {},
      opts.body ? { "Content-Type": "application/json" } : {},
      opts.headers
    );
    const resp = await fetch(path, opts);
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {
      data = {};
    }
    if (!resp.ok) {
      if (resp.status === 401 || (resp.status === 403 && /CSRF/.test(data.error || ""))) {
        renderClientSessionExpiredScreen();
      }
      const err = new Error(data.error || ("请求失败 (" + resp.status + ")"));
      err.code = data.error_code || "";
      err.bootstrap = data.bootstrap || null;
      throw err;
    }
    return data;
  }

  function formatDuration(sec) {
    const total = Math.max(0, Math.floor(sec || 0));
    const h = Math.floor(total / 3600);
    const m = Math.floor((total % 3600) / 60);
    const s = total % 60;
    return [h, m, s].map((v) => String(v).padStart(2, "0")).join(":");
  }

  function formatBytes(bytes) {
    const n = Math.max(0, Number(bytes || 0));
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + " MB";
    return (n / (1024 * 1024 * 1024)).toFixed(2) + " GB";
  }

  function formatRate(bps) {
    const n = Math.max(0, Number(bps || 0));
    if (n < 1024) return n + " B/s";
    if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10 * 1024 ? 1 : 0) + " KB/s";
    return (n / (1024 * 1024)).toFixed(2) + " MB/s";
  }

  function formatHostPort(host, port) {
    const h = String(host || "").trim();
    if (!h) return "";
    if (!port) return h;
    if (h.indexOf(":") >= 0 && h[0] !== "[") {
      return "[" + h + "]:" + port;
    }
    return h + ":" + port;
  }

  function setLoginError(msg, errorCode) {
    if (!msg) {
      els.loginError.classList.add("hidden");
      els.btnInlineElevate.classList.add("hidden");
      return;
    }
    els.loginErrorText.textContent = msg;
    els.loginError.classList.remove("hidden");
    const canElevate = state.runtime && state.runtime.can_elevate;
    if (errorCode === "ELEVATION_REQUIRED" && canElevate) {
      els.btnInlineElevate.classList.remove("hidden");
    } else {
      els.btnInlineElevate.classList.add("hidden");
    }
  }

  function setPasswordHint(msg, autoClearMs) {
    if (state.hintTimer) {
      clearTimeout(state.hintTimer);
      state.hintTimer = null;
    }
    if (!msg) {
      els.passwordHint.textContent = "";
      els.passwordHint.classList.add("hidden");
      return;
    }
    els.passwordHint.textContent = msg;
    els.passwordHint.classList.remove("hidden");
    if (autoClearMs > 0) {
      state.hintTimer = setTimeout(() => {
        els.passwordHint.classList.add("hidden");
        state.hintTimer = null;
      }, autoClearMs);
    }
  }

  function resetPasswordMaskUI() {
    els.inputPassword.type = "password";
    els.iconEyeOpen.classList.remove("hidden");
    els.iconEyeClosed.classList.add("hidden");
    if (els.btnTogglePass) els.btnTogglePass.setAttribute("aria-pressed", "false");
  }

  function setInputInvalid(el, invalid) {
    if (!el) return;
    if (invalid) {
      el.setAttribute("aria-invalid", "true");
    } else {
      el.removeAttribute("aria-invalid");
    }
  }

  function clearFormInvalidState() {
    setInputInvalid(els.inputGwHost, false);
    setInputInvalid(els.inputGwPort, false);
    setInputInvalid(els.inputUsername, false);
    setInputInvalid(els.inputPassword, false);
  }

  function getDrawerFocusables(backdropEl) {
    if (!backdropEl) return [];
    const selector = 'button:not([disabled]), [href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    return Array.prototype.slice.call(backdropEl.querySelectorAll(selector)).filter((node) => {
      return !node.closest(".hidden") && node.offsetParent !== null;
    });
  }

  function setMainViewsInert(flag) {
    const active = Boolean(flag);
    if (els.viewLogin) {
      els.viewLogin.inert = active;
      if (active) els.viewLogin.setAttribute("aria-hidden", "true");
      else els.viewLogin.removeAttribute("aria-hidden");
    }
    if (els.viewConnected) {
      els.viewConnected.inert = active;
      if (active) els.viewConnected.setAttribute("aria-hidden", "true");
      else els.viewConnected.removeAttribute("aria-hidden");
    }
  }

  function activateDrawerFocus(backdropEl, preferredFocus) {
    state.drawerOpener = document.activeElement;
    state.activeDrawer = backdropEl;
    setMainViewsInert(true);
    setTimeout(() => {
      if (preferredFocus && !preferredFocus.disabled && preferredFocus.offsetParent !== null) {
        preferredFocus.focus();
        return;
      }
      const focusables = getDrawerFocusables(backdropEl);
      if (focusables.length > 0) focusables[0].focus();
    }, 0);
  }

  function releaseDrawerFocus(backdropEl) {
    const anyOpen =
      (els.drawerBackdrop && !els.drawerBackdrop.classList.contains("hidden")) ||
      (els.envDrawerBackdrop && !els.envDrawerBackdrop.classList.contains("hidden"));
    if (!anyOpen) {
      setMainViewsInert(false);
      state.activeDrawer = null;
      const opener = state.drawerOpener;
      state.drawerOpener = null;
      if (opener && typeof opener.focus === "function" && document.contains(opener) && !opener.disabled && opener.offsetParent !== null) {
        opener.focus();
      }
    } else if (state.activeDrawer === backdropEl) {
      state.activeDrawer = !els.envDrawerBackdrop.classList.contains("hidden") ? els.envDrawerBackdrop : els.drawerBackdrop;
    }
  }

  function syncVaultClearButton() {
    if (!els.btnClearSavedCreds) return;
    const hasVaultData = Boolean(state.environment && state.environment.vault_has_data);
    const busy = Boolean(state.vaultClearBusy || state.cleanupBusy || state.autostartBusy || state.uninstalled);
    els.btnClearSavedCreds.classList.toggle("hidden", !hasVaultData);
    els.btnClearSavedCreds.disabled = busy;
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

    const hasOverflow = () => Boolean(boxEl && boxEl.clientHeight > 0 && (boxEl.scrollHeight - boxEl.clientHeight) > 2);
    const isNearBottom = () => {
      if (!boxEl || boxEl.clientHeight === 0) return pinnedToBottom;
      return (boxEl.scrollHeight - boxEl.scrollTop - boxEl.clientHeight) <= 28;
    };
    const syncJumpButton = () => {
      if (!jumpBtnEl) return;
      jumpBtnEl.classList.toggle("hidden", pinnedToBottom || !hasOverflow());
    };
    const scrollToBottom = () => {
      if (!boxEl || boxEl.clientHeight === 0) return;
      programmaticScroll = true;
      boxEl.scrollTop = boxEl.scrollHeight;
      requestAnimationFrame(() => {
        programmaticScroll = false;
        syncJumpButton();
      });
    };

    if (boxEl) {
      boxEl.addEventListener("scroll", () => {
        if (programmaticScroll || boxEl.clientHeight === 0) return;
        pinnedToBottom = isNearBottom();
        syncJumpButton();
      });
      if (typeof ResizeObserver !== "undefined") {
        const ro = new ResizeObserver(() => {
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
      jumpBtnEl.addEventListener("click", () => {
        pinnedToBottom = true;
        syncJumpButton();
        scrollToBottom();
      });
    }

    return {
      update(sig, renderFn, force) {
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
          requestAnimationFrame(() => {
            programmaticScroll = false;
            syncJumpButton();
          });
        }
      },
      syncOnShow() {
        if (!boxEl || boxEl.clientHeight === 0) return;
        if (pinnedToBottom) {
          scrollToBottom();
        } else {
          syncJumpButton();
        }
      },
    };
  }

  function renderLogs(logs, force) {
    const items = Array.isArray(logs) ? logs : [];
    els.loginLogCount.textContent = String(items.length);
    els.connLogCount.textContent = String(items.length);

    const sig = items.length + "|" + (items.length > 0 ? items[items.length - 1].timestamp + items[items.length - 1].message : "");

    const buildFragment = (slice) => {
      const frag = document.createDocumentFragment();
      if (slice.length === 0) {
        const empty = document.createElement("div");
        empty.className = "log-ts";
        empty.textContent = "暂无连接日志";
        frag.appendChild(empty);
        return frag;
      }
      for (const entry of slice) {
        const row = document.createElement("div");
        row.className = "log-line";
        const ts = document.createElement("span");
        ts.className = "log-ts";
        ts.textContent = entry.timestamp || "--:--:--";
        const msg = document.createElement("span");
        const lvl = entry.level === "error" ? "error" : entry.level === "warn" ? "warn" : "info";
        msg.className = "log-msg-" + lvl;
        msg.textContent = entry.message || "";
        row.appendChild(ts);
        row.appendChild(msg);
        frag.appendChild(row);
      }
      return frag;
    };

    const drawPreview = () => {
      els.connLogPreview.innerHTML = "";
      els.connLogPreview.appendChild(buildFragment(items.slice(-20)));
    };
    const drawDrawer = () => {
      els.drawerLogList.innerHTML = "";
      els.drawerLogList.appendChild(buildFragment(items));
    };

    if (state.previewLogScroller) {
      state.previewLogScroller.update(sig, drawPreview, force);
    } else {
      drawPreview();
      els.connLogPreview.scrollTop = els.connLogPreview.scrollHeight;
    }

    if (state.drawerLogScroller) {
      state.drawerLogScroller.update(sig, drawDrawer, force);
    } else {
      drawDrawer();
      els.drawerLogList.scrollTop = els.drawerLogList.scrollHeight;
    }
  }

  function renderRuntime(rt) {
    if (!rt) return;
    state.runtime = rt;
    els.envSummary.textContent = rt.summary || "运行环境就绪";
    if (!rt.is_elevated || !rt.engine_ready) {
      els.envBar.className = "env-bar " + (!rt.is_elevated ? "env-warn" : "env-ok");
      els.envIconOk.classList.toggle("hidden", !rt.is_elevated);
      els.envIconWarn.classList.toggle("hidden", rt.is_elevated);
      els.btnElevate.classList.toggle("hidden", !rt.can_elevate);
    } else {
      els.envBar.className = "env-bar env-ok";
      els.envIconOk.classList.remove("hidden");
      els.envIconWarn.classList.add("hidden");
      els.btnElevate.classList.add("hidden");
    }
  }

  function isEditingExistingGateway() {
    const prof = state.bootstrap && state.bootstrap.profile;
    return Boolean(prof && prof.bound && prof.effective_host && state.editingGateway);
  }

  function syncConnectButtonState() {
    if (!els.btnConnect) return;
    const snap = state.status;
    const isConnecting = Boolean(
      snap && snap.active && snap.stage !== "connected" && snap.stage !== "reconnecting" && snap.stage !== "disconnecting"
    );
    if (isConnecting) {
      els.btnConnect.disabled = true;
      els.btnConnect.removeAttribute("title");
      return;
    }
    if (isEditingExistingGateway()) {
      els.btnConnect.disabled = true;
      els.btnConnect.title = "请先保存或取消网关修改";
    } else {
      els.btnConnect.disabled = false;
      els.btnConnect.removeAttribute("title");
    }
  }

  function renderGateway(profile) {
    if (!profile || !profile.bound) return;
    const hasDefault = Boolean(profile.default_host);
    const hasEffective = Boolean(profile.effective_host);
    if (hasEffective) {
      const addr = formatHostPort(profile.effective_host, profile.effective_port);
      els.gatewayAddrText.textContent = addr;
      els.gatewayAddrText.title = addr;
    } else {
      els.gatewayAddrText.textContent = "未设置（请填写网关地址）";
      els.gatewayAddrText.title = "未预置默认网关地址，请填写服务器 IP 或域名";
    }
    els.gatewayProtoBadge.textContent = profile.proto || "UDP";
    els.btnResetGateway.classList.toggle("hidden", !profile.overridden || !hasDefault);
    els.btnCancelGateway.classList.toggle("hidden", !hasEffective);

    if (!hasEffective) {
      const enteringUnset = els.gatewayEditor.classList.contains("hidden");
      state.editingGateway = false;
      if (els.gatewayEditActions) {
        els.gatewayEditActions.classList.add("hidden");
      }
      if (enteringUnset) {
        els.inputGwHost.value = "";
        els.inputGwPort.value = String(profile.effective_port || profile.default_port || 1194);
        setInputInvalid(els.inputGwHost, false);
        setInputInvalid(els.inputGwPort, false);
        els.gatewayEditError.classList.add("hidden");
      }
      els.gatewayView.classList.add("hidden");
      els.gatewayEditor.classList.remove("hidden");
    } else if (state.editingGateway) {
      if (els.gatewayEditActions) {
        els.gatewayEditActions.classList.remove("hidden");
      }
      els.gatewayView.classList.add("hidden");
      els.gatewayEditor.classList.remove("hidden");
    } else {
      if (els.gatewayEditActions) {
        els.gatewayEditActions.classList.remove("hidden");
      }
      els.gatewayEditor.classList.add("hidden");
      els.gatewayView.classList.remove("hidden");
    }
    syncConnectButtonState();
  }

  function formatProtocolSpec(osName) {
    const isWin = String(osName || "").toLowerCase() === "windows";
    const drvName = (state.bootstrap && state.bootstrap.runtime && state.bootstrap.runtime.driver_name) ||
      (state.environment && state.environment.driver_name) || "";
    if (isWin && drvName === "tap-windows6") {
      return "TLS 1.3 · AES-256-GCM · TAP";
    }
    return isWin ? "TLS 1.3 · AES-256-GCM · DCO" : "TLS 1.3 · AES-256-GCM";
  }

  function updateProtocolSpec(osName) {
    const label = formatProtocolSpec(osName);
    if (els.connProtocolSpec) els.connProtocolSpec.textContent = label;
  }

  function hideDisconnectConfirm(restoreFocus) {
    if (els.disconnectConfirmBar) {
      const wasVisible = !els.disconnectConfirmBar.classList.contains("hidden");
      els.disconnectConfirmBar.classList.add("hidden");
      if (els.btnDisconnect && (!state.status || state.status.stage !== "disconnecting")) {
        els.btnDisconnect.disabled = false;
      }
      if (restoreFocus && wasVisible && els.btnDisconnect && !els.btnDisconnect.disabled) {
        els.btnDisconnect.focus();
      }
    }
  }

  function renderPushedNetwork(snap) {
    if (!els.pushedNetBar) return;
    const dnsList = Array.isArray(snap.pushed_dns) ? snap.pushed_dns : [];
    const routeList = Array.isArray(snap.pushed_routes) ? snap.pushed_routes : [];
    const dnsDomain = snap.pushed_dns_domain || "";
    const redirectGw = Boolean(snap.redirect_gateway);
    const sig = JSON.stringify([dnsList, dnsDomain, routeList, redirectGw]);
    if (sig === state.lastPushedNetworkSig) {
      return;
    }
    state.lastPushedNetworkSig = sig;
    const hasDNS = dnsList.length > 0;
    const hasRoutes = routeList.length > 0 || redirectGw;
    if (!hasDNS && !hasRoutes) {
      els.pushedNetBar.classList.add("hidden");
      return;
    }
    els.pushedNetBar.classList.remove("hidden");
    if (hasDNS) {
      const dnsFrag = document.createDocumentFragment();
      for (const ip of dnsList) {
        const chip = document.createElement("span");
        chip.className = "pushed-chip";
        chip.textContent = ip;
        dnsFrag.appendChild(chip);
      }
      if (dnsDomain) {
        const dom = document.createElement("span");
        dom.className = "pushed-chip pushed-chip-domain";
        dom.textContent = dnsDomain;
        dnsFrag.appendChild(dom);
      }
      els.pushedDnsVal.innerHTML = "";
      els.pushedDnsVal.appendChild(dnsFrag);
      els.pushedDnsVal.title = dnsList.join(", ") + (dnsDomain ? " (" + dnsDomain + ")" : "");
      els.pushedDnsRow.classList.remove("hidden");
    } else {
      els.pushedDnsRow.classList.add("hidden");
    }
    if (hasRoutes) {
      const routeFrag = document.createDocumentFragment();
      const parts = [];
      if (redirectGw) {
        const gwChip = document.createElement("span");
        gwChip.className = "pushed-chip pushed-chip-gw";
        gwChip.textContent = "全局转发";
        routeFrag.appendChild(gwChip);
        parts.push("全局转发");
      }
      for (const cidr of routeList) {
        const chip = document.createElement("span");
        chip.className = "pushed-chip";
        chip.textContent = cidr;
        routeFrag.appendChild(chip);
      }
      if (routeList.length > 0) parts.push(routeList.join(", "));
      els.pushedRoutesVal.innerHTML = "";
      els.pushedRoutesVal.appendChild(routeFrag);
      els.pushedRoutesVal.title = parts.join(" · ");
      els.pushedRoutesRow.classList.remove("hidden");
    } else {
      els.pushedRoutesRow.classList.add("hidden");
    }
  }

  function renderStatus(snap) {
    if (!snap) return;
    state.status = snap;
    if (snap.stage !== "failed") {
      state.lastRenderedFailureKey = "";
    }
    renderLogs(snap.logs);

    const bootOS = state.bootstrap ? state.bootstrap.os : "";
    updateProtocolSpec(bootOS);

    const isConnected = snap.stage === "connected";
    const isReconnecting = snap.stage === "reconnecting";
    const isConnecting = snap.active && !isConnected && !isReconnecting && snap.stage !== "disconnecting";
    const isDisconnecting = snap.stage === "disconnecting";

    if (isConnected || isReconnecting) {
      const wasHidden = els.viewConnected.classList.contains("hidden");
      els.viewLogin.classList.add("hidden");
      els.viewConnected.classList.remove("hidden");
      if (wasHidden && state.previewLogScroller) {
        requestAnimationFrame(() => state.previewLogScroller.syncOnShow());
      }

      els.connUsername.textContent = snap.username || "—";
      const gwFull = formatHostPort(snap.gateway_host, snap.gateway_port);
      els.statGateway.textContent = gwFull || "—";
      els.statGateway.title = gwFull || "";
      els.statProto.textContent = snap.proto || "UDP";
      els.statRxTotal.textContent = "累计 " + formatBytes(snap.bytes_rx);
      els.statTxTotal.textContent = "累计 " + formatBytes(snap.bytes_tx);
      const confirmOpen = els.disconnectConfirmBar && !els.disconnectConfirmBar.classList.contains("hidden");
      els.btnDisconnect.disabled = Boolean(confirmOpen);
      renderPushedNetwork(snap);

      if (isReconnecting) {
        hideDisconnectConfirm(false);
        state.localConnectedAtMs = 0;
        els.connStatusPill.className = "status-pill pill-connecting";
        els.connStatusDot.className = "status-dot";
        els.connStatusText.textContent = "重连中";
        const attemptSuffix = snap.reconnect_attempt > 0 ? ("（第 " + snap.reconnect_attempt + " 次）") : "";
        els.reconnectBannerText.textContent = (snap.stage_text || "连接中断，正在自动重连") + attemptSuffix + "...";
        els.reconnectBanner.classList.remove("hidden");
        if (els.dnsWarningBanner) els.dnsWarningBanner.classList.add("hidden");
        els.connDuration.classList.add("timer-reconnecting");
        els.connDuration.textContent = "重连中";
        els.statVip.textContent = snap.virtual_ip || "等待分配";
        els.statRxRate.textContent = formatRate(0);
        els.statTxRate.textContent = formatRate(0);
        els.btnDisconnect.textContent = "取消重连并断开";
        els.trayHint.textContent = (bootOS && bootOS !== "windows")
          ? "断开后自动恢复网络路由"
          : "关闭窗口后将在托盘继续重连";
        return;
      }

      els.connStatusPill.className = "status-pill pill-online";
      els.connStatusDot.className = "status-dot dot-online";
      els.connStatusText.textContent = "已连接";
      els.reconnectBanner.classList.add("hidden");
      if (els.dnsWarningBanner && els.dnsWarningBannerText) {
        const dnsWarn = String(snap.dns_warning || "").trim();
        if (dnsWarn) {
          els.dnsWarningBannerText.textContent = "DNS 降级警告：" + dnsWarn;
          els.dnsWarningBanner.classList.remove("hidden");
        } else {
          els.dnsWarningBannerText.textContent = "";
          els.dnsWarningBanner.classList.add("hidden");
        }
      }
      els.connDuration.classList.remove("timer-reconnecting");

      const baseSec = Number(snap.duration_seconds || 0);
      if (snap.connected_at_unix) {
        state.localConnectedAtMs = snap.connected_at_unix * 1000;
      } else {
        state.localConnectedAtMs = Date.now() - baseSec * 1000;
      }
      els.connDuration.textContent = formatDuration(baseSec);
      els.statVip.textContent = snap.virtual_ip || "正在分配";
      els.statRxRate.textContent = formatRate(snap.rate_rx_bps);
      els.statTxRate.textContent = formatRate(snap.rate_tx_bps);
      els.btnDisconnect.textContent = "断开连接";
      els.trayHint.textContent = (bootOS && bootOS !== "windows")
        ? "断开后自动恢复网络路由"
        : "关闭窗口后将在托盘保持连接";
      return;
    }

    if (isDisconnecting) {
      hideDisconnectConfirm();
      els.reconnectBanner.classList.add("hidden");
      if (els.dnsWarningBanner) els.dnsWarningBanner.classList.add("hidden");
      els.btnDisconnect.disabled = true;
      els.btnDisconnect.textContent = "正在断开...";
      els.btnCancelConnect.disabled = true;
      els.btnCancelConnect.textContent = "断开中...";
      return;
    }

    hideDisconnectConfirm();
    els.viewConnected.classList.add("hidden");
    els.viewLogin.classList.remove("hidden");

    if (isConnecting) {
      els.loginStatusPill.className = "status-pill pill-connecting";
      els.loginStatusText.textContent = "连接中";
      els.connectSpinner.classList.remove("hidden");
      els.btnConnectText.textContent = (snap.stage_text || "正在连接") + "...";
      els.btnCancelConnect.disabled = false;
      els.btnCancelConnect.textContent = "取消";
      els.btnCancelConnect.classList.remove("hidden");
      els.inputGwHost.disabled = true;
      els.inputGwPort.disabled = true;
      els.inputUsername.disabled = true;
      els.inputPassword.disabled = true;
      els.btnEditGateway.disabled = true;
      syncConnectButtonState();
      setLoginError("", "");
    } else {
      els.loginStatusPill.className = "status-pill pill-idle";
      els.loginStatusText.textContent = state.bootstrap && state.bootstrap.profile && !state.bootstrap.profile.bound ? "未绑定" : "未连接";
      els.connectSpinner.classList.add("hidden");
      els.btnConnectText.textContent = "连接";
      els.btnCancelConnect.disabled = false;
      els.btnCancelConnect.textContent = "取消";
      els.btnCancelConnect.classList.add("hidden");
      els.inputGwHost.disabled = false;
      els.inputGwPort.disabled = false;
      els.inputUsername.disabled = false;
      els.inputPassword.disabled = false;
      els.btnEditGateway.disabled = false;
      syncConnectButtonState();

      if (snap.stage === "failed" && snap.last_error) {
        const failureKey = [snap.stage, snap.error_code || "", snap.last_error].join("|");
        if (failureKey !== state.lastRenderedFailureKey) {
          state.lastRenderedFailureKey = failureKey;
          setLoginError(snap.last_error, snap.error_code || "");
        }
      }
    }
  }

  function applyBootstrap(data, initial) {
    state.bootstrap = data;
    if (initial && !hostVisibilityExplicitlySet && typeof data.host_hidden === "boolean") {
      hostWindowVisible = !data.host_hidden;
    }
    const verText = "v" + (data.version || "1.0.0");
    els.loginVersion.textContent = verText;
    els.connVersion.textContent = verText;

    if (data.os && data.os !== "windows") {
      els.trayHint.textContent = "断开后自动恢复网络路由";
    }

    const isDPAPI = Boolean(data.vault && data.vault.protection_mode === "windows-dpapi");
    const protectTip = isDPAPI ? "受 Windows 本机凭据保护，仅当前登录用户可读" : "仅当前登录用户可读";
    if (els.rememberPassLabel) {
      els.rememberPassLabel.textContent = "记住密码";
      els.rememberPassLabel.title = protectTip;
    }

    const prof = data.profile || {};
    updateProtocolSpec(data.os);
    if (prof.bound) {
      els.loginProfileTitle.textContent = prof.profile_name || data.product_name;
      els.connProfileTitle.textContent = prof.profile_name || data.product_name;
      els.unboundCard.classList.add("hidden");
      els.boundSection.classList.remove("hidden");
      renderGateway(prof);
    } else {
      els.loginProfileTitle.textContent = data.product_name || "安全接入客户端";
      els.unboundCard.classList.remove("hidden");
      els.boundSection.classList.add("hidden");
      if (prof.unbound_notice) {
        els.unboundDesc.textContent = prof.unbound_notice;
      }
      if (prof.error) {
        els.unboundErr.textContent = "配置校验异常：" + prof.error;
        els.unboundErr.classList.remove("hidden");
      } else {
        els.unboundErr.classList.add("hidden");
      }
    }

    if (initial && data.vault) {
      els.chkRememberPass.checked = Boolean(data.vault.remember_password);
      els.chkAutoLogin.checked = Boolean(data.vault.auto_login && data.vault.remember_password);
      const draftUser = (data.vault.draft_username || "").trim();
      const savedUser = (data.vault.username || "").trim();
      const restoredUser = draftUser || savedUser;
      if (restoredUser) {
        els.inputUsername.value = restoredUser;
      }
      const draftOverridesSaved = Boolean(draftUser && draftUser !== savedUser);
      if (data.vault.has_saved_password && !draftOverridesSaved) {
        state.useSavedPassword = true;
        resetPasswordMaskUI();
        els.inputPassword.value = SAVED_PASS_SENTINEL;
      } else {
        state.useSavedPassword = false;
        els.inputPassword.value = "";
        resetPasswordMaskUI();
      }
    } else if (!initial && data.vault && state.useSavedPassword && !data.vault.has_saved_password) {
      state.useSavedPassword = false;
      els.inputPassword.value = "";
      resetPasswordMaskUI();
    }
    if (initial && data.autostart_attempted) {
      state.autoLoginAttempted = true;
    }
    syncVaultClearButton();

    renderRuntime(data.runtime);
    renderStatus(data.status);

    if (initial && data.open_env) {
      openEnvDrawer();
    } else if (initial && prof.bound && !els.viewLogin.classList.contains("hidden")) {
      requestAnimationFrame(() => applySmartLoginFocus(prof));
    }
  }

  function applyEnvBadge(badgeEl, status, installedLabel, cleanLabel, systemLabel, cleanClass) {
    if (!badgeEl) return;
    switch (status) {
      case "installed":
        badgeEl.className = "env-badge badge-installed";
        badgeEl.textContent = installedLabel;
        break;
      case "system":
        badgeEl.className = "env-badge badge-system";
        badgeEl.textContent = systemLabel || "系统原生";
        break;
      case "unknown":
        badgeEl.className = "env-badge badge-unknown";
        badgeEl.textContent = "待确认";
        break;
      default:
        badgeEl.className = "env-badge " + (cleanClass || "badge-clean");
        badgeEl.textContent = cleanLabel;
        break;
    }
  }

  function syncCleanupButtonsState() {
    const busy = Boolean(state.cleanupBusy || state.autostartBusy || state.vaultClearBusy);
    if (!els.btnCleanupPurge) return;
    if (state.uninstalled) {
      els.btnCleanupPurge.textContent = "已完成卸载，可关闭此页面";
      els.btnCleanupPurge.title = "";
      els.btnCleanupPurge.disabled = true;
      return;
    }
    els.btnCleanupPurge.textContent = "卸载并清理本机数据";
    if (state.envLoading && !state.environment) {
      els.btnCleanupPurge.title = "正在检查本机运行环境...";
      els.btnCleanupPurge.disabled = true;
      return;
    }
    els.btnCleanupPurge.title = "";
    els.btnCleanupPurge.disabled = busy;
  }

  function syncAutostartControl(env) {
    const bound = Boolean(state.bootstrap && state.bootstrap.profile && state.bootstrap.profile.bound);
    const busy = Boolean(state.autostartBusy || state.cleanupBusy || state.vaultClearBusy || state.uninstalled);
    if (!els.btnAutostartToggle) return;
    els.btnAutostartToggle.classList.toggle("hidden", !bound);
    const enabled = Boolean(env && env.autostart_enabled);
    els.btnAutostartToggle.setAttribute("aria-checked", enabled ? "true" : "false");
    els.btnAutostartToggle.disabled = busy || !bound || !env;
  }

  function renderEnvironment(env) {
    if (!env) return;
    state.environment = env;
    state.envLoading = false;
    state.envLoadFailed = false;

    const vaultData = state.bootstrap && state.bootstrap.vault;
    const autoLoginActive = Boolean(vaultData && vaultData.auto_login && vaultData.has_saved_password);
    if (env.autostart_enabled) {
      els.envAutostartBadge.className = "env-badge badge-running";
      els.envAutostartBadge.textContent = "已开启";
      els.envAutostartSummary.textContent = autoLoginActive
        ? "已联动「自动登录」，开机后自动静默连接"
        : "开机后自动启动客户端；勾选「自动登录」可自动连接";
    } else {
      applyEnvBadge(els.envAutostartBadge, env.autostart_status, "已开启", "未开启", "系统原生", "badge-neutral");
      els.envAutostartSummary.textContent = env.autostart_summary || "未开启，关闭窗口即退出";
    }

    applyEnvBadge(els.envDriverBadge, env.driver_status, "已安装", "未安装", "系统原生", "badge-neutral");
    els.envDriverSummary.textContent = env.driver_summary || "—";

    applyEnvBadge(els.envAdapterBadge, env.adapter_status, "已创建", "未创建", "系统原生", "badge-neutral");
    els.envAdapterSummary.textContent = env.adapter_summary || "—";

    applyEnvBadge(els.envVaultBadge, env.vault_status, "已保存", "无记录", "系统原生", "badge-neutral");
    els.envVaultSummary.textContent = env.vault_summary || "—";

    syncAutostartControl(env);
    syncVaultClearButton();
    syncCleanupButtonsState();

    const needElevate = Boolean(!env.is_elevated && (env.needs_elevation_for_system_cleanup || env.autostart_needs_elevation));
    els.envElevateBanner.classList.toggle("hidden", !needElevate);
    if (needElevate) {
      els.envElevateText.textContent = env.can_elevate
        ? "管理开机自启或卸载虚拟网卡需要管理员权限。"
        : "管理开机自启或卸载虚拟网卡需要管理员或 sudo 权限。";
      els.btnEnvElevate.classList.toggle("hidden", !env.can_elevate);
    }
  }

  async function toggleAutostart() {
    if (state.autostartBusy || state.cleanupBusy || state.uninstalled) return;
    const bound = Boolean(state.bootstrap && state.bootstrap.profile && state.bootstrap.profile.bound);
    if (!bound || !state.environment) return;

    els.envErrorBox.classList.add("hidden");
    els.envConfirmBox.classList.add("hidden");
    state.cleanupConfirmOpen = false;

    const targetEnabled = !Boolean(state.environment.autostart_enabled);
    state.autostartBusy = true;
    syncAutostartControl(state.environment);
    syncVaultClearButton();
    syncCleanupButtonsState();

    try {
      const res = await apiRequest("/api/autostart", {
        method: "POST",
        body: JSON.stringify({ enabled: targetEnabled }),
      });
      if (res.bootstrap) {
        applyBootstrap(res.bootstrap, false);
      }
      if (res.environment) {
        renderEnvironment(res.environment);
      } else {
        await refreshEnvironment();
      }
    } catch (err) {
      if (err.code === "ELEVATION_REQUIRED") {
        const canElevate = Boolean(state.environment && state.environment.can_elevate);
        els.envElevateText.textContent = canElevate
          ? "管理开机自启需要管理员权限。"
          : "管理开机自启需要管理员或 sudo 权限。";
        els.btnEnvElevate.classList.toggle("hidden", !canElevate);
        els.envElevateBanner.classList.remove("hidden");
        els.envErrorBox.classList.add("hidden");
        els.envElevateBanner.scrollIntoView({ behavior: "smooth", block: "nearest" });
      } else {
        els.envErrorText.textContent = err.message;
        els.envErrorBox.classList.remove("hidden");
        els.envErrorBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    } finally {
      state.autostartBusy = false;
      syncAutostartControl(state.environment);
      syncVaultClearButton();
      syncCleanupButtonsState();
    }
  }

  function setEnvCardsFallbackState(badgeClass, badgeText, summaryText) {
    const pairs = [
      [els.envAutostartBadge, els.envAutostartSummary],
      [els.envDriverBadge, els.envDriverSummary],
      [els.envAdapterBadge, els.envAdapterSummary],
      [els.envVaultBadge, els.envVaultSummary],
    ];
    for (const [badgeEl, summaryEl] of pairs) {
      if (badgeEl) {
        badgeEl.className = "env-badge " + badgeClass;
        badgeEl.textContent = badgeText;
      }
      if (summaryEl) {
        summaryEl.textContent = summaryText;
      }
    }
  }

  async function refreshEnvironment() {
    const reqSeq = ++state.envRefreshSeq;
    const retryingAfterFailure = state.envLoadFailed && !state.environment;
    state.envLoading = true;
    state.envLoadFailed = false;
    if (retryingAfterFailure) {
      setEnvCardsFallbackState("badge-neutral", "检测中", "正在重新检查...");
    }
    syncCleanupButtonsState();
    try {
      const data = await apiRequest("/api/environment");
      if (reqSeq !== state.envRefreshSeq) return;
      state.envLoading = false;
      state.envLoadFailed = false;
      renderEnvironment(data);
    } catch (err) {
      if (reqSeq !== state.envRefreshSeq) return;
      state.envLoading = false;
      state.envLoadFailed = true;
      if (!state.environment) {
        setEnvCardsFallbackState("badge-neutral", "待确认", "检查失败，请点击「刷新」重试");
      }
      syncCleanupButtonsState();
      els.envErrorText.textContent = "检查本机环境状态失败：" + err.message;
      els.envErrorBox.classList.remove("hidden");
      els.envErrorBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }

  function openEnvDrawer() {
    els.envErrorBox.classList.add("hidden");
    els.envConfirmBox.classList.add("hidden");
    state.cleanupConfirmOpen = false;
    syncAutostartControl(state.environment);
    syncCleanupButtonsState();
    els.envDrawerBackdrop.classList.remove("hidden");
    activateDrawerFocus(els.envDrawerBackdrop, els.btnCloseEnvDrawer);
    refreshEnvironment();
  }

  function closeEnvDrawer() {
    els.envDrawerBackdrop.classList.add("hidden");
    els.envConfirmBox.classList.add("hidden");
    state.cleanupConfirmOpen = false;
    releaseDrawerFocus(els.envDrawerBackdrop);
  }

  function joinZhList(items) {
    if (!Array.isArray(items) || items.length === 0) return "";
    if (items.length === 1) return items[0];
    if (items.length === 2) return items[0] + " 与 " + items[1];
    return items.slice(0, -1).join("、") + " 与 " + items[items.length - 1];
  }

  function showEnvConfirm() {
    if (state.cleanupBusy || state.autostartBusy || state.vaultClearBusy || state.uninstalled) return;
    if (state.envLoading && !state.environment) return;
    if (!state.environment && !state.envLoadFailed) return;
    state.cleanupConfirmOpen = true;
    els.envErrorBox.classList.add("hidden");
    els.envConfirmTitle.textContent = "确认卸载并清理本机数据？";

    const env = state.environment;
    if (!env && state.envLoadFailed) {
      const disconnectNote = (state.status && state.status.active) ? "将先断开当前连接。" : "";
      els.envConfirmDesc.textContent =
        disconnectNote +
        "本机环境检查未能完成，仍将继续清理已部署的客户端运行环境、虚拟网卡、自启项与本地配置数据。";
    } else {
      const items = [];
      if (env && env.adapter_installed) {
        items.push("虚拟网卡");
      }
      if (env && env.autostart_enabled) {
        items.push("开机自启");
      }
      if (env && env.service_installed) {
        items.push("后台服务");
      }
      if (env && env.vault_has_data) {
        items.push("本机记录");
      }

      const prefix = (state.status && state.status.active) ? "将先断开当前连接，" : "将";
      const core = items.length > 0
        ? ("移除" + joinZhList(items) + "后退出")
        : "清理残留运行文件后退出";
      els.envConfirmDesc.textContent = prefix + core + "。";
    }

    els.btnEnvConfirmRun.textContent = "确认卸载";
    els.envConfirmBox.classList.remove("hidden");
    els.envConfirmBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  async function executeCleanup() {
    if (state.cleanupBusy || state.autostartBusy || state.uninstalled) return;
    state.cleanupBusy = true;
    els.btnEnvConfirmRun.disabled = true;
    els.btnEnvConfirmRun.textContent = "正在卸载...";
    syncAutostartControl(state.environment);
    syncVaultClearButton();
    syncCleanupButtonsState();
    els.envErrorBox.classList.add("hidden");

    try {
      const res = await apiRequest("/api/environment/cleanup", {
        method: "POST",
        body: JSON.stringify({ purge_user_data: true }),
      });
      els.envConfirmBox.classList.add("hidden");
      state.cleanupConfirmOpen = false;

      if (res.bootstrap) {
        applyBootstrap(res.bootstrap, false);
        state.useSavedPassword = false;
        els.inputUsername.value = "";
        els.inputPassword.value = "";
        resetPasswordMaskUI();
        els.chkRememberPass.checked = false;
        els.chkAutoLogin.checked = false;
        syncVaultClearButton();
      }
      if (res.result && res.result.environment) {
        renderEnvironment(res.result.environment);
      }
      state.uninstalled = true;
      if (state.pollTimer) {
        clearTimeout(state.pollTimer);
        state.pollTimer = null;
      }
      if (state.clockTimer) {
        clearInterval(state.clockTimer);
        state.clockTimer = null;
      }
      syncAutostartControl(state.environment);
      syncVaultClearButton();
      syncCleanupButtonsState();
      try {
        window.close();
      } catch (_) {}
      return;
    } catch (err) {
      els.envConfirmBox.classList.add("hidden");
      state.cleanupConfirmOpen = false;
      if (err.code === "ELEVATION_REQUIRED") {
        await refreshEnvironment();
        if (els.envElevateBanner && !els.envElevateBanner.classList.contains("hidden")) {
          els.envErrorBox.classList.add("hidden");
          els.envElevateBanner.scrollIntoView({ behavior: "smooth", block: "nearest" });
        } else {
          els.envErrorText.textContent = err.message;
          els.envErrorBox.classList.remove("hidden");
          els.envErrorBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
      } else {
        els.envErrorText.textContent = err.message;
        els.envErrorBox.classList.remove("hidden");
        els.envErrorBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    } finally {
      state.cleanupBusy = false;
      els.btnEnvConfirmRun.disabled = false;
      els.btnEnvConfirmRun.textContent = "确认卸载";
      syncAutostartControl(state.environment);
      syncVaultClearButton();
      syncCleanupButtonsState();
    }
  }

  function collectElevatePayload(openEnv) {
    const payload = { open_env: Boolean(openEnv) };
    const username = els.inputUsername ? els.inputUsername.value.trim() : "";
    if (username) {
      payload.username = username;
    }
    const editorVisible = Boolean(els.gatewayEditor && !els.gatewayEditor.classList.contains("hidden"));
    if ((state.editingGateway || editorVisible) && els.inputGwHost) {
      const host = els.inputGwHost.value.trim();
      const port = parseInt(els.inputGwPort.value, 10);
      if (host) payload.host = host;
      if (Number.isInteger(port) && port >= 1 && port <= 65535) payload.port = port;
    }
    return payload;
  }

  function isWindowsPlatform() {
    return Boolean(state.bootstrap && String(state.bootstrap.os || "").toLowerCase() === "windows");
  }

  function isUIHidden() {
    return Boolean(document.hidden || document.visibilityState === "hidden" || !hostWindowVisible);
  }

  function clearPollTimer() {
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function stopDurationClock() {
    if (state.clockTimer) {
      clearInterval(state.clockTimer);
      state.clockTimer = null;
    }
  }

  async function refreshStatus() {
    if (state.cleanupBusy || state.autostartBusy || state.uninstalled) return;
    const reqSeq = ++state.statusRefreshSeq;
    try {
      const data = await apiRequest("/api/status");
      if (reqSeq !== state.statusRefreshSeq) return;
      renderRuntime(data.runtime);
      renderStatus(data.status);
    } catch (_) {
      // Transient loopback poll failure is ignored until next tick.
    }
  }

  function schedulePoll() {
    if (state.uninstalled) return;
    clearPollTimer();
    if (isUIHidden()) {
      if (isWindowsPlatform() || !hostWindowVisible) {
        // Hidden in Windows system tray (SW_HIDE): pause polling completely until restored.
        return;
      }
      // Linux/macOS external browser tab: throttle to 25000ms (well inside 90s watchdog).
      state.pollTimer = setTimeout(async () => {
        if (state.uninstalled) return;
        await refreshStatus();
        schedulePoll();
      }, 25000);
      return;
    }
    const interval = state.status && state.status.active ? 800 : 2200;
    state.pollTimer = setTimeout(async () => {
      if (state.uninstalled) return;
      await refreshStatus();
      schedulePoll();
    }, interval);
  }

  function startDurationClock() {
    if (state.uninstalled) return;
    if (isUIHidden()) {
      stopDurationClock();
      return;
    }
    if (state.clockTimer) return;
    state.clockTimer = setInterval(() => {
      if (isUIHidden()) {
        stopDurationClock();
        return;
      }
      if (state.status && state.status.stage === "connected" && state.localConnectedAtMs > 0) {
        const sec = Math.floor((Date.now() - state.localConnectedAtMs) / 1000);
        els.connDuration.textContent = formatDuration(sec);
      }
    }, 1000);
  }

  function syncPollingForVisibility() {
    if (state.uninstalled) return;
    if (isUIHidden()) {
      stopDurationClock();
      schedulePoll();
      return;
    }
    if (state.status && state.status.stage === "connected" && state.localConnectedAtMs > 0 && els.connDuration) {
      const sec = Math.floor((Date.now() - state.localConnectedAtMs) / 1000);
      els.connDuration.textContent = formatDuration(sec);
    }
    startDurationClock();
    if (!state.bootstrap) {
      return;
    }
    clearPollTimer();
    refreshStatus().finally(() => {
      schedulePoll();
    });
  }

  window.__evpnSetHostVisible = function (visible) {
    hostVisibilityExplicitlySet = true;
    hostWindowVisible = !!visible;
    syncPollingForVisibility();
  };

  async function copyText(text) {
    if (!text) return false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) {
      // Fallback below for restricted webview contexts.
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  function collectLogText() {
    const items = (state.status && Array.isArray(state.status.logs)) ? state.status.logs : [];
    return items.map((e) => "[" + e.timestamp + "] [" + String(e.level || "info").toUpperCase() + "] " + e.message).join("\n");
  }

  function applySmartLoginFocus(prof) {
    if (!prof || !prof.bound) return;
    if (state.editingGateway || !prof.effective_host) {
      if (els.inputGwHost && !els.inputGwHost.disabled) els.inputGwHost.focus();
      return;
    }
    if (!els.inputUsername.value.trim()) {
      if (!els.inputUsername.disabled) els.inputUsername.focus();
      return;
    }
    if (!state.useSavedPassword && !els.inputPassword.value) {
      if (!els.inputPassword.disabled) els.inputPassword.focus();
      return;
    }
    if (els.btnConnect && !els.btnConnect.disabled) {
      els.btnConnect.focus();
    }
  }

  function flashCopiedButton(btn, textTarget) {
    if (!btn) return;
    const labelEl = textTarget || btn;
    if (!labelEl.dataset.copyOrigText) {
      labelEl.dataset.copyOrigText = labelEl.textContent;
    }
    if (btn._copyResetTimer) {
      clearTimeout(btn._copyResetTimer);
    }
    labelEl.textContent = "已复制";
    btn.classList.add("is-copied");
    btn._copyResetTimer = setTimeout(() => {
      labelEl.textContent = labelEl.dataset.copyOrigText || labelEl.textContent;
      btn.classList.remove("is-copied");
      btn._copyResetTimer = null;
    }, 1500);
  }

  async function saveGatewayAction() {
    const host = els.inputGwHost.value.trim();
    const rawPort = els.inputGwPort.value.trim();
    const port = /^\d+$/.test(rawPort) ? Number(rawPort) : NaN;
    setInputInvalid(els.inputGwHost, false);
    setInputInvalid(els.inputGwPort, false);
    if (!host) {
      els.gatewayEditError.textContent = "请输入服务器地址（IP 或域名）";
      els.gatewayEditError.classList.remove("hidden");
      setInputInvalid(els.inputGwHost, true);
      els.inputGwHost.focus();
      return;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      els.gatewayEditError.textContent = "端口必须是 1–65535 之间的整数";
      els.gatewayEditError.classList.remove("hidden");
      setInputInvalid(els.inputGwPort, true);
      els.inputGwPort.focus();
      return;
    }
    try {
      const res = await apiRequest("/api/gateway", {
        method: "POST",
        body: JSON.stringify({ host, port, reset: false }),
      });
      state.editingGateway = false;
      setInputInvalid(els.inputGwHost, false);
      setInputInvalid(els.inputGwPort, false);
      els.gatewayEditError.classList.add("hidden");
      els.gatewayEditor.classList.add("hidden");
      els.gatewayView.classList.remove("hidden");
      if (res.bootstrap) {
        applyBootstrap(res.bootstrap, false);
      }
      syncConnectButtonState();
      setLoginError("", "");
      if (state.bootstrap && state.bootstrap.profile) {
        applySmartLoginFocus(state.bootstrap.profile);
      }
    } catch (err) {
      els.gatewayEditError.textContent = err.message;
      els.gatewayEditError.classList.remove("hidden");
      setInputInvalid(els.inputGwHost, true);
    }
  }

  function bindEvents() {
    state.previewLogScroller = createSmartLogScroller(els.connLogPreview, els.btnPreviewJumpBottom);
    state.drawerLogScroller = createSmartLogScroller(els.drawerLogList, els.btnDrawerJumpBottom);

    els.btnEditGateway.addEventListener("click", () => {
      const prof = state.bootstrap && state.bootstrap.profile;
      if (!prof || !prof.bound) return;
      state.editingGateway = true;
      els.inputGwHost.value = prof.effective_host || prof.default_host || "";
      els.inputGwPort.value = String(prof.effective_port || prof.default_port || 1194);
      setInputInvalid(els.inputGwHost, false);
      setInputInvalid(els.inputGwPort, false);
      els.gatewayEditError.classList.add("hidden");
      if (els.gatewayEditActions) {
        els.gatewayEditActions.classList.remove("hidden");
      }
      els.gatewayView.classList.add("hidden");
      els.gatewayEditor.classList.remove("hidden");
      syncConnectButtonState();
      els.inputGwHost.focus();
    });

    els.btnCancelGateway.addEventListener("click", () => {
      state.editingGateway = false;
      setInputInvalid(els.inputGwHost, false);
      setInputInvalid(els.inputGwPort, false);
      els.gatewayEditError.classList.add("hidden");
      els.gatewayEditor.classList.add("hidden");
      els.gatewayView.classList.remove("hidden");
      syncConnectButtonState();
      if (els.btnEditGateway && !els.btnEditGateway.disabled) {
        els.btnEditGateway.focus();
      }
    });

    els.btnSaveGateway.addEventListener("click", saveGatewayAction);

    const handleGatewayKeydown = (evt) => {
      const prof = state.bootstrap && state.bootstrap.profile;
      const hasEffective = Boolean(prof && prof.bound && prof.effective_host);
      if (evt.key === "Enter") {
        evt.preventDefault();
        if (!hasEffective) {
          const hasUser = Boolean(els.inputUsername && els.inputUsername.value.trim());
          const hasPass = Boolean(state.useSavedPassword || (els.inputPassword && els.inputPassword.value));
          if (hasUser && hasPass) {
            submitLoginForm();
          } else if (!hasUser && els.inputUsername && !els.inputUsername.disabled) {
            els.inputUsername.focus();
          } else if (!hasPass && els.inputPassword && !els.inputPassword.disabled) {
            els.inputPassword.focus();
          } else {
            submitLoginForm();
          }
        } else {
          saveGatewayAction();
        }
      } else if (evt.key === "Escape") {
        if (hasEffective && state.editingGateway) {
          evt.preventDefault();
          evt.stopPropagation();
          els.btnCancelGateway.click();
        }
      }
    };
    els.inputGwHost.addEventListener("keydown", handleGatewayKeydown);
    els.inputGwPort.addEventListener("keydown", handleGatewayKeydown);
    els.inputGwHost.addEventListener("input", () => {
      setInputInvalid(els.inputGwHost, false);
      els.gatewayEditError.classList.add("hidden");
    });
    els.inputGwPort.addEventListener("input", () => {
      setInputInvalid(els.inputGwPort, false);
      els.gatewayEditError.classList.add("hidden");
    });

    els.btnResetGateway.addEventListener("click", async () => {
      try {
        const res = await apiRequest("/api/gateway", {
          method: "POST",
          body: JSON.stringify({ reset: true }),
        });
        state.editingGateway = false;
        setInputInvalid(els.inputGwHost, false);
        setInputInvalid(els.inputGwPort, false);
        els.gatewayEditError.classList.add("hidden");
        els.gatewayEditor.classList.add("hidden");
        els.gatewayView.classList.remove("hidden");
        if (res.bootstrap) {
          applyBootstrap(res.bootstrap, false);
        }
        syncConnectButtonState();
      } catch (err) {
        els.gatewayEditError.textContent = err.message;
        els.gatewayEditError.classList.remove("hidden");
      }
    });

    els.inputPassword.addEventListener("focus", () => {
      if (state.useSavedPassword) {
        els.inputPassword.select();
      }
    });

    els.inputPassword.addEventListener("keydown", (evt) => {
      if (state.useSavedPassword && (evt.key === "Backspace" || evt.key === "Delete")) {
        evt.preventDefault();
        state.useSavedPassword = false;
        els.inputPassword.value = "";
        setInputInvalid(els.inputPassword, false);
        setPasswordHint("", 0);
      }
    });

    els.inputPassword.addEventListener("input", () => {
      setInputInvalid(els.inputPassword, false);
      setPasswordHint("", 0);
      if (state.useSavedPassword) {
        state.useSavedPassword = false;
        const val = els.inputPassword.value;
        if (val.indexOf(SAVED_PASS_SENTINEL) === 0) {
          els.inputPassword.value = val.slice(SAVED_PASS_SENTINEL.length);
        } else if (val.endsWith(SAVED_PASS_SENTINEL)) {
          els.inputPassword.value = val.slice(0, val.length - SAVED_PASS_SENTINEL.length);
        } else if (val.indexOf("•") >= 0) {
          els.inputPassword.value = val.replace(/•/g, "");
        }
      }
    });

    els.inputUsername.addEventListener("input", () => {
      setInputInvalid(els.inputUsername, false);
      const savedUser = state.bootstrap && state.bootstrap.vault && state.bootstrap.vault.username;
      if (state.useSavedPassword && els.inputUsername.value.trim() !== savedUser) {
        state.useSavedPassword = false;
        els.inputPassword.value = "";
        resetPasswordMaskUI();
        setPasswordHint("", 0);
      }
    });

    els.btnTogglePass.addEventListener("click", () => {
      if (state.useSavedPassword) {
        setPasswordHint("已保存的密码不可查看，直接输入即可覆盖", 6000);
        return;
      }
      const isHidden = els.inputPassword.type === "password";
      els.inputPassword.type = isHidden ? "text" : "password";
      els.iconEyeOpen.classList.toggle("hidden", isHidden);
      els.iconEyeClosed.classList.toggle("hidden", !isHidden);
      els.btnTogglePass.setAttribute("aria-pressed", String(isHidden));
    });

    if (els.btnClearSavedCreds) {
      els.btnClearSavedCreds.addEventListener("click", async () => {
        if (state.vaultClearBusy || state.cleanupBusy || state.autostartBusy || state.uninstalled) return;
        state.vaultClearBusy = true;
        els.envErrorBox.classList.add("hidden");
        els.envConfirmBox.classList.add("hidden");
        state.cleanupConfirmOpen = false;
        syncAutostartControl(state.environment);
        syncVaultClearButton();
        syncCleanupButtonsState();
        try {
          setLoginError("", "");
          const res = await apiRequest("/api/vault/clear", {
            method: "POST",
            body: JSON.stringify({ clear_all: true }),
          });
          state.useSavedPassword = false;
          els.inputUsername.value = "";
          els.inputPassword.value = "";
          resetPasswordMaskUI();
          setPasswordHint("", 0);
          els.chkRememberPass.checked = false;
          els.chkAutoLogin.checked = false;
          state.editingGateway = false;
          clearFormInvalidState();
          els.gatewayEditor.classList.add("hidden");
          els.gatewayView.classList.remove("hidden");
          els.gatewayEditError.classList.add("hidden");
          if (res.bootstrap) {
            applyBootstrap(res.bootstrap, false);
          } else {
            const boot = await apiRequest("/api/bootstrap");
            applyBootstrap(boot, false);
          }
          syncConnectButtonState();
          if (res.environment) {
            renderEnvironment(res.environment);
          } else {
            await refreshEnvironment();
          }
        } catch (err) {
          els.envErrorText.textContent = err.message;
          els.envErrorBox.classList.remove("hidden");
          els.envErrorBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
        } finally {
          state.vaultClearBusy = false;
          syncAutostartControl(state.environment);
          syncVaultClearButton();
          syncCleanupButtonsState();
        }
      });
    }

    els.chkAutoLogin.addEventListener("change", () => {
      if (els.chkAutoLogin.checked) {
        els.chkRememberPass.checked = true;
      }
    });

    els.chkRememberPass.addEventListener("change", () => {
      if (!els.chkRememberPass.checked) {
        els.chkAutoLogin.checked = false;
      }
    });

    async function submitLoginForm() {
      setLoginError("", "");
      setPasswordHint("", 0);
      els.gatewayEditError.classList.add("hidden");
      clearFormInvalidState();

      const prof = state.bootstrap && state.bootstrap.profile;
      const hasEffective = Boolean(prof && prof.bound && prof.effective_host);
      if (hasEffective && state.editingGateway) {
        els.gatewayEditError.textContent = "请先保存或取消网关修改";
        els.gatewayEditError.classList.remove("hidden");
        if (els.btnSaveGateway && !els.btnSaveGateway.disabled) {
          els.btnSaveGateway.focus();
        }
        return;
      }

      const needsInitialGateway = Boolean(prof && prof.bound && !prof.effective_host);
      let connectHost = "";
      let connectPort = 0;
      if (needsInitialGateway) {
        const typedHost = els.inputGwHost.value.trim();
        const rawPort = els.inputGwPort.value.trim();
        const typedPort = /^\d+$/.test(rawPort) ? Number(rawPort) : NaN;
        if (!typedHost) {
          els.gatewayEditError.textContent = "请先填写接入网关地址（IP 或域名）";
          els.gatewayEditError.classList.remove("hidden");
          setInputInvalid(els.inputGwHost, true);
          els.inputGwHost.focus();
          return;
        }
        if (!Number.isInteger(typedPort) || typedPort < 1 || typedPort > 65535) {
          els.gatewayEditError.textContent = "端口必须是 1–65535 之间的整数";
          els.gatewayEditError.classList.remove("hidden");
          setInputInvalid(els.inputGwPort, true);
          els.inputGwPort.focus();
          return;
        }
        connectHost = typedHost;
        connectPort = typedPort;
      }

      const username = els.inputUsername.value.trim();
      const password = state.useSavedPassword ? "" : els.inputPassword.value;
      if (!username) {
        setLoginError("请输入账号", "");
        setInputInvalid(els.inputUsername, true);
        els.inputUsername.focus();
        return;
      }
      if (!state.useSavedPassword && !password) {
        setLoginError("请输入密码", "");
        setInputInvalid(els.inputPassword, true);
        els.inputPassword.focus();
        return;
      }

      els.btnConnect.disabled = true;
      els.connectSpinner.classList.remove("hidden");
      els.btnConnectText.textContent = "正在连接...";

      if (needsInitialGateway) {
        try {
          const gwRes = await apiRequest("/api/gateway", {
            method: "POST",
            body: JSON.stringify({ host: connectHost, port: connectPort, reset: false }),
          });
          els.gatewayEditError.classList.add("hidden");
          state.editingGateway = false;
          els.gatewayEditor.classList.add("hidden");
          els.gatewayView.classList.remove("hidden");
          if (gwRes.bootstrap) {
            applyBootstrap(gwRes.bootstrap, false);
          }
          els.btnConnect.disabled = true;
          els.connectSpinner.classList.remove("hidden");
          els.btnConnectText.textContent = "正在连接...";
        } catch (err) {
          els.connectSpinner.classList.add("hidden");
          els.btnConnectText.textContent = "连接";
          syncConnectButtonState();
          els.gatewayEditError.textContent = err.message;
          els.gatewayEditError.classList.remove("hidden");
          setInputInvalid(els.inputGwHost, true);
          els.inputGwHost.focus();
          return;
        }
      }

      try {
        const rememberPass = Boolean(els.chkRememberPass.checked || els.chkAutoLogin.checked);
        const autoLogin = Boolean(rememberPass && els.chkAutoLogin.checked);
        const payload = {
          username,
          password,
          use_saved_password: state.useSavedPassword,
          remember_password: rememberPass,
          auto_login: autoLogin,
        };
        if (connectHost) payload.host = connectHost;
        if (connectPort > 0) payload.port = connectPort;
        const res = await apiRequest("/api/connect", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        state.lastRenderedFailureKey = "";
        if (rememberPass && res.bootstrap && res.bootstrap.vault && res.bootstrap.vault.has_saved_password) {
          state.useSavedPassword = true;
          resetPasswordMaskUI();
          els.inputPassword.value = SAVED_PASS_SENTINEL;
        } else if (!rememberPass) {
          state.useSavedPassword = false;
          els.inputPassword.value = "";
          resetPasswordMaskUI();
        }
        if (res.bootstrap) {
          applyBootstrap(res.bootstrap, false);
        }
        if (res.status) {
          renderStatus(res.status);
        }
        schedulePoll();
      } catch (err) {
        if (err.bootstrap) {
          applyBootstrap(err.bootstrap, false);
        } else if (!Boolean(els.chkRememberPass.checked || els.chkAutoLogin.checked) && state.useSavedPassword) {
          apiRequest("/api/bootstrap").then((boot) => applyBootstrap(boot, false)).catch(() => {});
        }
        els.connectSpinner.classList.add("hidden");
        els.btnConnectText.textContent = "连接";
        syncConnectButtonState();
        setLoginError(err.message, err.code || "");
      }
    }
    state.submitLoginForm = submitLoginForm;

    els.loginForm.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      await submitLoginForm();
    });

    const performDisconnect = async () => {
      hideDisconnectConfirm();
      try {
        await apiRequest("/api/disconnect", { method: "POST" });
        await refreshStatus();
        schedulePoll();
      } catch (err) {
        setLoginError(err.message, "");
      }
    };

    // Connecting / cancelling: immediate disconnect without confirmation.
    els.btnCancelConnect.addEventListener("click", performDisconnect);

    // Connected state: lightweight confirmation against accidental disconnect; reconnecting cancels immediately.
    els.btnDisconnect.addEventListener("click", () => {
      if (state.status && state.status.stage === "connected") {
        els.disconnectConfirmBar.classList.remove("hidden");
        els.btnDisconnect.disabled = true;
        els.btnCancelDisconnectConfirm.focus();
        return;
      }
      performDisconnect();
    });
    els.btnCancelDisconnectConfirm.addEventListener("click", () => hideDisconnectConfirm(true));
    els.btnConfirmDisconnect.addEventListener("click", performDisconnect);

    const setElevateButtonsDisabled = (disabled) => {
      if (els.btnElevate) els.btnElevate.disabled = disabled;
      if (els.btnInlineElevate) els.btnInlineElevate.disabled = disabled;
      if (els.btnEnvElevate) els.btnEnvElevate.disabled = disabled;
    };

    const handleElevateClick = async (openEnv) => {
      if (state.elevateBusy || state.uninstalled) return;
      state.elevateBusy = true;
      setElevateButtonsDisabled(true);
      try {
        setLoginError("", "");
        els.envErrorBox.classList.add("hidden");
        const res = await apiRequest("/api/elevate", {
          method: "POST",
          body: JSON.stringify(collectElevatePayload(openEnv)),
        });
        if (res && res.relaunching) {
          state.uninstalled = true;
          if (state.pollTimer) {
            clearTimeout(state.pollTimer);
            state.pollTimer = null;
          }
          if (state.clockTimer) {
            clearInterval(state.clockTimer);
            state.clockTimer = null;
          }
          if (openEnv) {
            els.envErrorText.textContent = "正在以管理员权限重新启动，若新窗口已打开可关闭此页面。";
            els.envErrorBox.classList.remove("hidden");
          } else {
            setLoginError("正在以管理员权限重新启动，若新窗口已打开可关闭此页面。", "");
          }
          try {
            window.close();
          } catch (_) {}
          return;
        }
      } catch (err) {
        if (openEnv) {
          els.envErrorText.textContent = err.message;
          els.envErrorBox.classList.remove("hidden");
          els.envErrorBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
        } else {
          setLoginError(err.message, "");
        }
      } finally {
        if (!state.uninstalled) {
          state.elevateBusy = false;
          setElevateButtonsDisabled(false);
        }
      }
    };

    els.btnElevate.addEventListener("click", () => handleElevateClick(false));
    els.btnInlineElevate.addEventListener("click", () => handleElevateClick(false));
    els.btnEnvElevate.addEventListener("click", () => handleElevateClick(true));

    els.btnCopyIp.addEventListener("click", async () => {
      const vip = els.statVip.textContent.trim();
      if (!vip || vip === "—") return;
      if (await copyText(vip)) {
        flashCopiedButton(els.btnCopyIp, els.copyIpText);
      }
    });

    const copyLogsAction = async (btn) => {
      const txt = collectLogText();
      if (!txt) return;
      if (await copyText(txt)) {
        flashCopiedButton(btn, btn);
      }
    };

    els.btnCopyLogsInline.addEventListener("click", () => copyLogsAction(els.btnCopyLogsInline));
    els.btnCopyLogsDrawer.addEventListener("click", () => copyLogsAction(els.btnCopyLogsDrawer));

    const openLogDrawer = () => {
      els.drawerBackdrop.classList.remove("hidden");
      activateDrawerFocus(els.drawerBackdrop, els.btnCloseDrawer);
      if (state.drawerLogScroller) {
        requestAnimationFrame(() => state.drawerLogScroller.syncOnShow());
      }
    };
    const closeLogDrawer = () => {
      els.drawerBackdrop.classList.add("hidden");
      releaseDrawerFocus(els.drawerBackdrop);
    };
    els.btnOpenLogs.addEventListener("click", openLogDrawer);
    els.btnExpandLogs.addEventListener("click", openLogDrawer);
    els.btnCloseDrawer.addEventListener("click", closeLogDrawer);
    els.drawerBackdrop.addEventListener("click", (evt) => {
      if (evt.target === els.drawerBackdrop) closeLogDrawer();
    });

    els.btnOpenEnv.addEventListener("click", openEnvDrawer);
    if (els.btnConnOpenEnv) {
      els.btnConnOpenEnv.addEventListener("click", openEnvDrawer);
    }
    els.btnCloseEnvDrawer.addEventListener("click", closeEnvDrawer);
    els.btnRefreshEnv.addEventListener("click", () => {
      els.envErrorBox.classList.add("hidden");
      refreshEnvironment();
    });
    els.envDrawerBackdrop.addEventListener("click", (evt) => {
      if (evt.target === els.envDrawerBackdrop && !state.cleanupBusy && !state.autostartBusy && !state.vaultClearBusy) closeEnvDrawer();
    });
    if (els.btnAutostartToggle) {
      els.btnAutostartToggle.addEventListener("click", toggleAutostart);
    }
    els.btnCleanupPurge.addEventListener("click", () => showEnvConfirm());
    els.btnEnvConfirmCancel.addEventListener("click", () => {
      els.envConfirmBox.classList.add("hidden");
      state.cleanupConfirmOpen = false;
    });
    els.btnEnvConfirmRun.addEventListener("click", () => {
      if (state.cleanupConfirmOpen) {
        executeCleanup();
      }
    });

    els.btnClearLogs.addEventListener("click", async () => {
      try {
        await apiRequest("/api/logs/clear", { method: "POST" });
        const data = await apiRequest("/api/status");
        renderRuntime(data.runtime);
        state.status = data.status;
        renderLogs(data.status ? data.status.logs : [], true);
      } catch (_) {}
    });

    // ESC closes open drawers / confirmation prompts; Tab traps focus inside open drawers.
    document.addEventListener("keydown", (evt) => {
      if (evt.key === "Tab" && state.activeDrawer && !state.activeDrawer.classList.contains("hidden")) {
        const focusables = getDrawerFocusables(state.activeDrawer);
        if (focusables.length > 0) {
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          if (evt.shiftKey) {
            if (document.activeElement === first || !state.activeDrawer.contains(document.activeElement)) {
              evt.preventDefault();
              last.focus();
            }
          } else if (document.activeElement === last || !state.activeDrawer.contains(document.activeElement)) {
            evt.preventDefault();
            first.focus();
          }
        }
        return;
      }
      if (evt.key !== "Escape") return;
      if (!els.envConfirmBox.classList.contains("hidden") && !state.cleanupBusy) {
        els.envConfirmBox.classList.add("hidden");
        state.cleanupConfirmOpen = false;
        return;
      }
      if (!els.envDrawerBackdrop.classList.contains("hidden") && !state.cleanupBusy && !state.autostartBusy && !state.vaultClearBusy) {
        closeEnvDrawer();
        return;
      }
      if (!els.drawerBackdrop.classList.contains("hidden")) {
        closeLogDrawer();
        return;
      }
      if (!els.disconnectConfirmBar.classList.contains("hidden")) {
        hideDisconnectConfirm(true);
      }
    });

    // Pause/throttle polling when hidden in tray or background tab, and refresh immediately on reveal.
    document.addEventListener("visibilitychange", syncPollingForVisibility);

    // Notify local backend when browser window closes so idle Linux/macOS desktop instances release instance lock cleanly.
    let closingSent = false;
    const notifyClosing = () => {
      if (closingSent || !CSRF_TOKEN) return;
      closingSent = true;
      try {
        fetch("/api/ui/closing", {
          method: "POST",
          keepalive: true,
          credentials: "omit",
          headers: { "X-CSRF-Token": CSRF_TOKEN },
        });
      } catch (_) {}
    };
    window.addEventListener("pagehide", notifyClosing);
    window.addEventListener("beforeunload", notifyClosing);
  }

  function maybeTriggerAutoLogin(data) {
    if (state.autoLoginAttempted || !data) return;
    if (data.open_env || data.autostart_attempted) {
      state.autoLoginAttempted = true;
      return;
    }
    const prof = data.profile || {};
    const vault = data.vault || {};
    const rt = data.runtime || {};
    const st = data.status || {};
    if (
      prof.bound &&
      prof.effective_host &&
      rt.is_elevated &&
      !st.active &&
      st.stage === "disconnected" &&
      vault.auto_login &&
      vault.has_saved_password &&
      vault.username &&
      state.useSavedPassword &&
      typeof state.submitLoginForm === "function"
    ) {
      state.autoLoginAttempted = true;
      state.submitLoginForm();
    }
  }

  async function init() {
    if (!CSRF_TOKEN) {
      renderClientSessionExpiredScreen();
      return;
    }
    bindEvents();
    try {
      const data = await apiRequest("/api/bootstrap");
      applyBootstrap(data, true);
      maybeTriggerAutoLogin(data);
      schedulePoll();
      startDurationClock();
    } catch (err) {
      setLoginError("初始化本地客户端接口失败：" + err.message, "");
    }
  }

  init();
})();
