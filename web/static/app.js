(() => {
  "use strict";

  const form = document.querySelector("#signup-form");
  const formStatus = document.querySelector("#form-status");
  const sourceList = document.querySelector("#source-list");
  const coverageStatus = document.querySelector("#coverage-status-label");
  const turnstileSlot = document.querySelector("#turnstile-widget");
  const turnstileToken = document.querySelector("#turnstile-token");
  const turnstileKey = document.querySelector('meta[name="turnstile-site-key"]')?.content?.trim() || "";
  let turnstileWidgetId = null;

  const sourceItems = (payload) => {
    if (Array.isArray(payload)) return payload;
    if (!payload || typeof payload !== "object") return [];
    if (Array.isArray(payload.items)) return payload.items;
    if (Array.isArray(payload.sources)) return payload.sources;
    if (Array.isArray(payload.data)) return payload.data;
    if (payload.data && Array.isArray(payload.data.items)) return payload.data.items;
    return [];
  };

  const textValue = (value, fallback) => {
    if (value === null || value === undefined || value === "") return fallback;
    return String(value);
  };

  const formatSync = (value) => {
    if (!value) return "Not reported";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return textValue(value, "Not reported");
    return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(date);
  };

  const SOURCE_NAMES = {
    cisco_openvuln: "Cisco PSIRT (openVuln)",
    cisco_csaf: "Cisco CSAF",
    cisco_asa_compatibility: "Cisco ASA compatibility",
    cisco_eox: "Cisco end of life",
    fortinet_psirt_rss: "Fortinet PSIRT",
    arista_csaf: "Arista CSAF",
    cvelistv5: "CVE List V5",
    cisa_kev: "CISA KEV",
    first_epss: "FIRST EPSS",
    nvd: "NVD",
    endoflife_date_fortios: "FortiOS end of life",
  };
  const KIND_LABELS = { advisory: "Advisory", enrichment: "Enrichment", eol: "End of life" };

  const isDisabled = (item) => String(item.status || "").toLowerCase() === "disabled" || item.metadata?.enabled === false;

  const sourceStatus = (item) => {
    const raw = String(item.status || item.health || item.state || "").toLowerCase();
    if (isDisabled(item)) return ["pending", item.metadata?.redistribution === "review" ? "Pending terms review" : "Not enabled"];
    if (raw === "running") return ["pending", item.last_success_at ? "Syncing" : "First sync running"];
    if (raw === "idle") return ["pending", item.last_success_at ? "Idle" : "Awaiting first sync"];
    if (["ok", "healthy", "live", "ready", "success", "synced"].includes(raw)) return ["live", "Healthy"];
    if (["error", "failed", "stale", "degraded"].includes(raw)) return ["error", textValue(item.status || item.health, "Needs review")];
    return ["pending", textValue(item.status || item.health, "Pending")];
  };

  const renderSources = (items) => {
    if (!sourceList || !items.length) return;
    const ordered = items.filter((item) => item && typeof item === "object")
      .sort((x, y) => Number(isDisabled(x)) - Number(isDisabled(y)));
    sourceList.replaceChildren();
    ordered.forEach((item) => {
      const row = document.createElement("tr");
      const cells = [
        ["Source", SOURCE_NAMES[item.source_id] || textValue(item.name || item.id || item.source || item.source_id, "Unnamed source")],
        ["Role", KIND_LABELS[item.kind] || textValue(item.role || item.type || item.kind, "Advisory")],
        ["Last successful sync", item.last_success_at || item.last_synced_at || item.last_sync ? formatSync(item.last_success_at || item.last_synced_at || item.last_sync) : "—"],
      ];
      cells.forEach(([label, value]) => {
        const cell = document.createElement("td");
        cell.dataset.label = label;
        cell.textContent = value;
        row.append(cell);
      });
      const statusCell = document.createElement("td");
      const status = document.createElement("span");
      const [statusClass, statusText] = sourceStatus(item);
      statusCell.dataset.label = "Status";
      status.className = `table-status table-status-${statusClass}`;
      status.textContent = statusText;
      statusCell.append(status);
      row.append(statusCell);
      sourceList.append(row);
    });
  };

  const loadSources = async () => {
    if (!coverageStatus) return;
    try {
      const response = await fetch("/api/v1/sources", { headers: { Accept: "application/json" }, credentials: "omit" });
      if (!response.ok) throw new Error("source request failed");
      const items = sourceItems(await response.json());
      if (!items.length) throw new Error("source response was empty");
      renderSources(items);
      const active = items.filter((item) => !isDisabled(item)).length;
      coverageStatus.textContent = `${active} of ${items.length} sources enabled`;
    } catch (_) {
      coverageStatus.textContent = "Live status unavailable";
      document.querySelectorAll("#source-list .table-status").forEach((el) => { el.textContent = "Unavailable"; });
    }
  };
  loadSources();

  document.querySelectorAll("[data-tabs]").forEach((group) => {
    const tabs = [...group.querySelectorAll('[role="tab"]')];
    const select = (tab, focus) => {
      tabs.forEach((item) => {
        const active = item === tab;
        item.setAttribute("aria-selected", String(active));
        item.tabIndex = active ? 0 : -1;
        const panel = document.getElementById(item.getAttribute("aria-controls") || "");
        if (panel) panel.hidden = !active;
      });
      if (focus) tab.focus();
    };
    tabs.forEach((tab, index) => {
      tab.addEventListener("click", () => select(tab, false));
      tab.addEventListener("keydown", (event) => {
        const keys = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1 };
        if (!(event.key in keys)) return;
        event.preventDefault();
        select(tabs[(keys[event.key] + tabs.length) % tabs.length], true);
      });
    });
  });

  const getTextForCopy = (target) => {
    if (!target) return "";
    return target.textContent.trim();
  };

  document.querySelectorAll("[data-copy-target]").forEach((button) => {
    button.addEventListener("click", async () => {
      const target = document.getElementById(button.dataset.copyTarget || "");
      const text = getTextForCopy(target);
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
      } catch (_) {
        const range = document.createRange();
        range.selectNodeContents(target);
        const selection = window.getSelection();
        selection?.removeAllRanges();
        selection?.addRange(range);
        document.execCommand("copy");
        selection?.removeAllRanges();
      }
      const previous = button.textContent;
      button.textContent = "Copied";
      window.setTimeout(() => { button.textContent = previous; }, 1400);
    });
  });

  const clearTurnstileToken = (state) => {
    if (turnstileToken) turnstileToken.value = "";
    if (turnstileSlot && state) turnstileSlot.dataset.state = state;
  };

  const resetTurnstileWidget = () => {
    clearTurnstileToken("reset");
    if (window.turnstile && turnstileWidgetId !== null) window.turnstile.reset(turnstileWidgetId);
  };

  window.onTurnstileSuccess = (token) => {
    if (turnstileToken) turnstileToken.value = token || "";
    if (turnstileSlot) turnstileSlot.dataset.state = token ? "ready" : "empty";
  };
  window.onTurnstileExpired = () => clearTurnstileToken("expired");
  window.onTurnstileError = () => clearTurnstileToken("error");
  window.onTurnstileReset = () => clearTurnstileToken("reset");

  const initTurnstile = () => {
    if (!turnstileSlot || !turnstileKey) return;
    turnstileSlot.dataset.sitekey = turnstileKey;
    turnstileSlot.replaceChildren();
    const script = document.createElement("script");
    script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
    script.async = true;
    script.onload = () => {
      if (window.turnstile) {
        turnstileWidgetId = window.turnstile.render(turnstileSlot, {
          sitekey: turnstileKey,
          callback: window.onTurnstileSuccess,
          "expired-callback": window.onTurnstileExpired,
          "error-callback": window.onTurnstileError,
          "timeout-callback": window.onTurnstileExpired,
        });
      }
    };
    document.head.append(script);
  };
  initTurnstile();

  const setFormStatus = (message, state = "") => {
    if (!formStatus) return;
    formStatus.textContent = message;
    if (state) formStatus.dataset.state = state; else delete formStatus.dataset.state;
  };

  form?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!form.checkValidity()) {
      form.reportValidity();
      setFormStatus("Complete the required fields, then try again.", "error");
      return;
    }
    const token = turnstileToken?.value?.trim() || "";
    if (!token) {
      setFormStatus("Spam protection is not ready yet. Configure Turnstile before requesting a key.", "error");
      return;
    }
    const button = form.querySelector("button[type=submit]");
    if (button) button.disabled = true;
    setFormStatus("Sending your API key email…");
    const formData = new FormData(form);
    const body = {
      name: String(formData.get("name") || "").trim(),
      organization: String(formData.get("organization") || "").trim(),
      email: String(formData.get("email") || "").trim(),
      turnstile_token: token,
      accept_terms: formData.has("accept_terms"),
      accepted_terms_version: "v1",
    };
    try {
      const response = await fetch("/api/v1/signup", {
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        credentials: "omit",
        body: JSON.stringify(body),
      });
      if (!response.ok) throw new Error("signup failed");
      setFormStatus("If eligible, we’ll send one email containing your API key. If this address already has an active key, we won’t revoke it or issue a second one.");
      form.reset();
      resetTurnstileWidget();
    } catch (_) {
      setFormStatus("The request could not be sent. Check your connection and try again.", "error");
    } finally {
      if (button) button.disabled = false;
    }
  });
})();
