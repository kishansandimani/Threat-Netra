"use strict";

(() => {
  const api = async (path, options = {}) => {
    const response = await fetch(`/api/v1${path}`, {
      ...options,
      credentials: "include",
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    });
    const data = await response.json().catch(() => ({}));
    if (response.status === 401 && !location.pathname.endsWith("/login/code.html")) {
      location.replace("/pages/login/code.html");
    }
    if (!response.ok) throw new Error(data.detail || `API request failed (${response.status})`);
    return data;
  };
  const page = location.pathname.split("/").filter(Boolean).at(-2) || "dashboard";
  const notice = document.getElementById("demo-content-notice");
  const create = (tag, text, className = "") => {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  };
  const message = (text, tone = "neutral") => {
    let box = document.getElementById("netra-live-message");
    if (!box) {
      box = create("div");
      box.id = "netra-live-message";
      box.setAttribute("role", "status");
      box.style.cssText = "position:fixed;right:16px;top:132px;z-index:48;max-width:min(420px,calc(100vw - 32px));padding:10px 14px;border:1px solid #cbd5e1;border-radius:12px;background:rgba(255,255,255,.97);color:#334155;font:500 12px/1.45 ui-sans-serif,system-ui;box-shadow:0 8px 24px rgba(15,23,42,.12)";
      document.body.append(box);
    }
    box.style.borderColor = tone === "error" ? "#fca5a5" : tone === "success" ? "#86efac" : "#cbd5e1";
    box.style.color = tone === "error" ? "#991b1b" : tone === "success" ? "#166534" : "#334155";
    box.textContent = text;
  };
  const appendNoticeText = (text) => {
    if (!notice) return;
    const status = create("span", text);
    status.style.cssText = "display:block;margin-top:4px;font:500 10px/1.3 ui-sans-serif,system-ui";
    notice.append(status);
  };

  function addSignOutButton() {
    const actions = document.querySelector("header .flex.items-center.gap-space-sm.shrink-0");
    if (!actions || document.getElementById("netra-sign-out")) return;
    const button = create("button", "Sign out", "rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:border-purple-300 hover:text-purple-700");
    button.id = "netra-sign-out";
    button.type = "button";
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        await fetch("/api/v1/auth/logout", { method: "POST", credentials: "include" });
        location.replace("/pages/login/code.html");
      } catch {
        message("Could not sign out. Check that the local API is running.", "error");
        button.disabled = false;
      }
    });
    actions.append(button);
  }

  function addResponsiveNavigation() {
    if (page === "login" || document.getElementById("netra-mobile-nav-toggle")) return;
    const nav = document.querySelector("header nav");
    const links = [...(nav?.querySelectorAll("a[href]") || [])];
    const navContainer = nav?.parentElement;
    if (!nav || !navContainer || !links.length) return;

    const toggle = create("button", null, "xl:hidden inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-sm");
    toggle.id = "netra-mobile-nav-toggle";
    toggle.type = "button";
    toggle.setAttribute("aria-label", "Open navigation");
    toggle.setAttribute("aria-expanded", "false");
    toggle.setAttribute("aria-controls", "netra-mobile-nav");
    const icon = create("span", "menu", "material-symbols-outlined text-[18px]");
    icon.setAttribute("aria-hidden", "true");
    toggle.append(icon, create("span", "Menu"));

    const panel = create("nav", null, "fixed left-4 right-4 top-24 z-[60] rounded-2xl border border-slate-200 bg-white/95 p-2 shadow-xl backdrop-blur-xl xl:hidden");
    panel.id = "netra-mobile-nav";
    panel.setAttribute("aria-label", "Primary navigation");
    panel.hidden = true;
    for (const link of links) {
      const item = link.cloneNode(true);
      item.removeAttribute("aria-current");
      item.className = "block rounded-lg px-3 py-2.5 text-sm font-semibold text-slate-700 hover:bg-purple-50 hover:text-purple-800";
      if (link.hasAttribute("aria-current")) {
        item.setAttribute("aria-current", "page");
        item.classList.add("bg-purple-50", "text-purple-800");
      }
      item.addEventListener("click", () => close());
      panel.append(item);
    }
    const close = () => {
      panel.hidden = true;
      toggle.setAttribute("aria-expanded", "false");
      toggle.setAttribute("aria-label", "Open navigation");
      icon.textContent = "menu";
    };
    toggle.addEventListener("click", () => {
      const open = panel.hidden;
      panel.hidden = !open;
      toggle.setAttribute("aria-expanded", String(open));
      toggle.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
      icon.textContent = open ? "close" : "menu";
    });
    document.addEventListener("click", (event) => {
      if (!panel.hidden && !panel.contains(event.target) && !toggle.contains(event.target)) close();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !panel.hidden) { close(); toggle.focus(); }
    });
    window.addEventListener("resize", () => { if (window.matchMedia("(min-width: 1280px)").matches) close(); });
    navContainer.insertBefore(toggle, nav);
    document.body.append(panel);
  }

  function riskLabel(score) {
    if (score === null || score === undefined) return "Unscored";
    if (score >= 90) return `Critical · ${score}`;
    if (score >= 80) return `High · ${score}`;
    if (score >= 50) return `Elevated · ${score}`;
    if (score >= 25) return `Moderate · ${score}`;
    return `Low · ${score}`;
  }

  function hideStaticDashboardPanels() {
    document.getElementById("stitch-demo-dashboard-metrics")?.setAttribute("hidden", "");
    const unsupportedHeadings = [
      "Threat Ingestion & Mitigation Timeline",
      "Risk Triage Split",
      "Top Threats Under Active Neutralization",
      "Streaming Edge Feed",
    ];
    for (const heading of document.querySelectorAll("h1,h2,h3")) {
      if (!unsupportedHeadings.includes((heading.textContent || "").trim())) continue;
      let node = heading.parentElement;
      while (node && node !== document.querySelector("main")) {
        const classes = String(node.className || "");
        if (classes.includes("rounded-2xl") && classes.includes("bg-white/90") && classes.includes("shadow")) {
          node.hidden = true;
          break;
        }
        node = node.parentElement;
      }
    }
    const heroTitle = document.querySelector("main h1");
    let heroCard = heroTitle?.parentElement;
    while (heroCard && heroCard !== document.querySelector("main")) {
      const classes = String(heroCard.className || "");
      if (classes.includes("rounded-2xl") && classes.includes("bg-white/90") && classes.includes("shadow-md")) {
        heroCard.hidden = true;
        break;
      }
      heroCard = heroCard.parentElement;
    }
    const questTitle = [...document.querySelectorAll("span")].find((item) => (item.textContent || "").trim() === "Daily Hunter Quests");
    let gamification = questTitle?.parentElement;
    while (gamification && !String(gamification.className || "").includes("grid-cols-1 lg:grid-cols-12")) gamification = gamification.parentElement;
    if (gamification) gamification.hidden = true;
    const mascot = document.querySelector(".mascot-btn");
    let mascotGrid = mascot?.parentElement;
    while (mascotGrid && !String(mascotGrid.className || "").includes("grid-cols-2 sm:grid-cols-3 lg:grid-cols-5")) mascotGrid = mascotGrid.parentElement;
    if (mascotGrid) mascotGrid.hidden = true;
  }

  function hideUnverifiedStitchPanels() {
    if (page === "dashboard") {
      hideStaticDashboardPanels();
      const body = document.getElementById("triage-tbody");
      if (body) {
        const row = create("tr"); const cell = create("td", "Connecting to the local API…", "py-8 px-3 text-slate-500"); cell.colSpan = 6; row.append(cell); body.replaceChildren(row);
      }
    }
    if (page === "explorer") {
      const body = document.getElementById("indicator-results");
      if (body) {
        const row = create("tr"); const cell = create("td", "Connecting to the local API…", "py-8 px-4 text-center text-slate-500"); cell.colSpan = 8; row.append(cell); body.replaceChildren(row);
      }
    }
    if (page === "feed-monitor") {
      const body = document.getElementById("feed-run-results");
      if (body) {
        const row = create("tr"); const cell = create("td", "Connecting to the local API…", "py-8 px-4 text-center text-slate-500"); cell.colSpan = 6; row.append(cell); body.replaceChildren(row);
      }
      const subtitle = [...document.querySelectorAll("main p")].find((item) => /real-time telemetry connectors/i.test(item.textContent || ""));
      if (subtitle) subtitle.textContent = "On-demand sync for configured intelligence feeds. Review each source’s latest attempt, stored results, and any error or missing-key status.";
      const hubLabel = [...document.querySelectorAll("span")].find((item) => (item.textContent || "").trim() === "Ingestion Hub #04");
      const hubBadge = hubLabel?.parentElement;
      if (hubBadge?.textContent?.includes("Region AP-South")) hubBadge.hidden = true;
      const heading = [...document.querySelectorAll("h2,h3")].find((item) => /Active Ingestion Pipelines & Connectors|Configured Intelligence Sources/i.test(item.textContent || ""));
      if (heading) heading.textContent = "Configured Intelligence Sources";
      const container = heading?.parentElement?.parentElement?.parentElement;
      const grid = [...(container?.querySelectorAll("div") || [])].find((node) => String(node.className || "").includes("grid-cols-1 md:grid-cols-2 xl:grid-cols-4"));
      if (grid) grid.hidden = true;
    }
    if (page === "reports") {
      const heading = [...document.querySelectorAll("h1,h2,h3")].find((item) => /Recent Dossiers/i.test(item.textContent || ""));
      const row = heading?.parentElement;
      const panel = row?.parentElement;
      if (panel && row) panel.replaceChildren(row);
      document.getElementById("stitch-demo-dossier")?.setAttribute("hidden", "");
      document.getElementById("stitch-demo-engine-status")?.setAttribute("hidden", "");
      document.querySelector("main > div.fixed.inset-0.pointer-events-none.z-30")?.setAttribute("hidden", "");
      for (const button of document.querySelectorAll("button")) {
        const label = (button.querySelector("span:last-child")?.textContent || button.textContent || "").replace(/\s+/g, " ").trim();
        if (/^Export STIX 2\.1$|^Confidence: >90%$|^All Levels$/i.test(label)) button.hidden = true;
      }
    }
    if (page === "indicator-detail") {
      document.querySelector("main")?.childNodes.forEach((node) => { if (node.nodeType === Node.ELEMENT_NODE) node.hidden = true; });
    }
    if (page === "clusters") {
      const deepDive = document.getElementById("deepDiveTitle");
      let panel = deepDive;
      while (panel && panel.tagName !== "SECTION") panel = panel.parentElement;
      if (panel) panel.hidden = true;
      for (const sample of document.querySelectorAll(".cluster-card")) sample.hidden = true;
      const mascot = document.querySelector(".mascot-interactive");
      let mascotPanel = mascot;
      while (mascotPanel && !String(mascotPanel.className || "").includes("bg-gradient-to-r from-purple-100/50")) mascotPanel = mascotPanel.parentElement;
      if (mascotPanel) mascotPanel.hidden = true;
      const title = [...document.querySelectorAll("main h1")].find((item) => item.textContent.trim() === "Potential Threat Clusters");
      const description = title?.parentElement?.querySelector("p");
      if (description) description.textContent = "Candidate groupings are computed from indicators co-reported in source records. A cluster is evidence for investigation, not proof of common control or attribution.";
      const countBadge = [...document.querySelectorAll("main span")].find((item) => /\d+ Active Clusters Detected/.test(item.textContent || ""));
      if (countBadge) countBadge.textContent = "Candidate clusters · loading stored results";
    }
    if (page === "graph") {
      document.getElementById("graph-viewport")?.setAttribute("hidden", "");
      document.querySelector("main > div")?.setAttribute("hidden", "");
    }
    if (page === "explorer") {
      document.getElementById("stitch-demo-type-chips")?.setAttribute("hidden", "");
      document.getElementById("stitch-demo-context-tiles")?.setAttribute("hidden", "");
      document.getElementById("stitch-demo-pagination")?.setAttribute("hidden", "");
      document.getElementById("netrabot-bubble")?.parentElement?.setAttribute("hidden", "");
      for (const mascot of document.querySelectorAll(".mascot-interactive")) mascot.hidden = true;
      const inspector = document.getElementById("stitch-demo-inspector");
      if (inspector) {
        inspector.replaceChildren(
          create("h2", "Indicator Inspector", "text-lg font-bold text-slate-900"),
          create("p", "Select an indicator to load its saved risk assessment and source evidence.", "mt-2 text-sm text-slate-600")
        );
      }
      const selectAll = document.getElementById("indicator-select-all");
      if (selectAll) selectAll.checked = false;
      const unsupportedLabels = ["Export STIX 2.1", "Add Indicator (+)", "All (126.8k)", "2 indicators selected"];
      for (const button of document.querySelectorAll("button")) {
        if (unsupportedLabels.some((label) => (button.textContent || "").replace(/\s+/g, " ").trim().includes(label))) button.hidden = true;
      }
      const attribution = [...document.querySelectorAll("th")].find((item) => /Attribution \/ Actor/i.test(item.textContent || ""));
      if (attribution) attribution.textContent = "Sources";
    }
    if (page === "reports") {
      for (const heading of document.querySelectorAll("h1,h2,h3")) {
        const label = heading.textContent || "";
        if (!/Midnight Blizzard|NetraBot Copilot/i.test(label)) continue;
        let panel = heading;
        const targetTag = /Midnight Blizzard/i.test(label) ? "SECTION" : "DIV";
        while (panel && (panel.tagName !== targetTag || !String(panel.className || "").includes("rounded-2xl"))) panel = panel.parentElement;
        if (panel) panel.hidden = true;
      }
    }
    if (page === "feed-monitor") {
      document.getElementById("runDiagnosticBtn")?.setAttribute("hidden", "");
      document.getElementById("rotateKeyBtn")?.setAttribute("hidden", "");
      for (const heading of document.querySelectorAll("h1,h2,h3")) {
        if (!/Ingestion Velocity & Deduplication Efficacy|Dedup Engine #7|Live Ingested Threat Stream/i.test(heading.textContent || "")) continue;
        let panel = heading.parentElement;
        while (panel && panel !== document.querySelector("main")) {
          const classes = String(panel.className || "");
          if (classes.includes("rounded-2xl") && classes.includes("bg-white/90") && classes.includes("shadow")) {
            panel.hidden = true;
            break;
          }
          panel = panel.parentElement;
        }
      }
    }
  }

  function renderDashboardMetrics(summary) {
    const main = document.querySelector("main");
    if (!main || document.getElementById("netra-live-dashboard")) return;
    const section = create("section", null, "mx-auto w-full max-w-[1600px] px-4 lg:px-8 mt-6");
    section.id = "netra-live-dashboard";
    const heading = create("h2", "Threat Intelligence Overview", "mb-3 text-lg font-bold text-slate-900");
    const cards = create("div", null, "grid grid-cols-2 gap-3 lg:grid-cols-5");
    const metrics = [
      ["Indicators", summary.indicator_count],
      ["High risk · 80+", summary.high_risk_indicator_count],
      ["Critical · 90+", summary.critical_indicator_count],
      ["Evidence relationships", summary.relationship_count],
      ["Potential clusters", summary.candidate_cluster_count],
    ];
    for (const [label, value] of metrics) {
      const card = create("article", null, "rounded-xl border border-slate-200 bg-white p-4 shadow-sm");
      card.append(create("p", String(value ?? 0), "text-2xl font-bold text-slate-900"));
      card.append(create("p", label, "mt-1 text-xs font-medium text-slate-500"));
      cards.append(card);
    }
    const sourceList = create("div", null, "mt-3 grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-4");
    for (const feed of summary.feeds || []) {
      const card = create("article", null, "rounded-xl border border-slate-200 bg-white px-4 py-3");
      const status = feed.latest_status || "never synced";
      const detail = feed.last_attempt_at ? `Last attempt: ${feed.last_attempt_at}` : "No sync attempt recorded";
      card.append(create("p", feed.display_name, "text-sm font-semibold text-slate-800"));
      card.append(create("p", status, `mt-1 text-xs font-semibold ${status === "succeeded" ? "text-emerald-700" : status === "failed" ? "text-red-700" : "text-slate-500"}`));
      card.append(create("p", detail, "mt-1 break-all text-[11px] text-slate-500"));
      if (feed.error_summary) card.append(create("p", feed.error_summary, "mt-1 text-xs text-red-700"));
      sourceList.append(card);
    }
    const distributions = create("div", null, "mt-5 grid grid-cols-1 gap-3 lg:grid-cols-2");
    const addDistribution = (title, values, tone) => {
      const panel = create("article", null, "rounded-xl border border-slate-200 bg-white p-4");
      panel.append(create("h3", title, "text-sm font-bold text-slate-800"));
      const entries = Object.entries(values || {}).sort((a, b) => b[1] - a[1]);
      if (!entries.length) panel.append(create("p", "No stored observations yet.", "mt-2 text-xs text-slate-500"));
      const maxValue = Math.max(1, ...entries.map(([, value]) => Number(value) || 0));
      for (const [label, count] of entries.slice(0, 8)) {
        const row = create("div", null, "mt-2 grid grid-cols-[120px_1fr_44px] items-center gap-2 text-xs");
        row.append(create("span", label, "truncate text-slate-600"));
        const track = create("div", null, "h-2 overflow-hidden rounded-full bg-slate-100");
        const bar = create("div", null, `h-full rounded-full ${tone}`);
        bar.style.width = `${Math.max(2, (Number(count) / maxValue) * 100)}%`;
        track.append(bar);
        row.append(track, create("span", count, "text-right font-mono text-slate-700"));
        panel.append(row);
      }
      distributions.append(panel);
    };
    addDistribution("Indicator types", summary.indicator_types, "bg-purple-600");
    addDistribution("Latest risk scores", summary.risk_distribution, "bg-sky-600");
    section.append(heading, cards, create("h3", "Intelligence sources", "mb-2 mt-5 text-sm font-bold text-slate-800"), sourceList, distributions);
    main.prepend(section);
  }

  async function updateOverview() {
    const summary = await api("/summary");
    appendNoticeText(`${summary.indicator_count} stored indicators · ${summary.enabled_feed_count} configured feeds`);
    hideStaticDashboardPanels();
    renderDashboardMetrics(summary);
    const body = document.getElementById("triage-tbody");
    if (!body) return;
    const result = await api("/indicators?limit=8");
    const count = document.getElementById("dashboard-triage-count");
    if (count) count.textContent = `Showing ${result.items.length} of ${summary.indicator_count} stored indicators`;
    body.replaceChildren();
    if (!result.items.length) {
      const row = create("tr");
      const cell = create("td", "No ingested indicators yet. Open Feed Monitor and sync a source to populate this table.", "py-8 px-3 text-slate-500");
      cell.colSpan = 6;
      row.append(cell);
      body.append(row);
      return;
    }
    for (const item of result.items) {
      const row = create("tr", null, "hover:bg-slate-50/80 transition-colors");
      const values = [item.normalized_value, item.indicator_type.toUpperCase(), item.source_names || "Attribution unavailable", riskLabel(item.risk_score), item.max_confidence == null ? "Not reported" : `${Math.round(item.max_confidence * 100)}%`];
      for (const value of values) row.append(create("td", value, "py-3 px-2 text-slate-700"));
      const actionCell = create("td", null, "py-3 px-2 text-right");
      const link = create("a", "Inspect", "text-purple-700 underline");
      link.href = `../indicator-detail/code.html?id=${encodeURIComponent(item.id)}`;
      actionCell.append(link);
      row.append(actionCell);
      body.append(row);
    }
  }

  let explorerOffset = 0;
  const explorerLimit = 50;
  let feedRunRecords = [];

  function getSelectedIndicators() {
    try {
      const ids = JSON.parse(sessionStorage.getItem("netra-selected-indicators") || "[]");
      return new Set(ids.map(Number).filter((id) => Number.isInteger(id) && id > 0));
    } catch {
      return new Set();
    }
  }

  function saveSelectedIndicators(selected) {
    sessionStorage.setItem("netra-selected-indicators", JSON.stringify([...selected]));
    const bar = document.getElementById("stitch-demo-bulk-actions");
    if (bar) {
      bar.replaceChildren(
        create("p", `${selected.size} indicator${selected.size === 1 ? "" : "s"} selected for evidence reporting`, "text-sm font-semibold text-purple-900"),
      );
      const reportLink = create("a", "Create report from selection", "rounded-lg bg-purple-700 px-3 py-2 text-xs font-bold text-white hover:bg-purple-800");
      reportLink.href = "../reports/code.html";
      reportLink.addEventListener("click", (event) => {
        if (!selected.size) {
          event.preventDefault();
          message("Select one or more indicators before opening the report generator.");
        }
      });
      bar.append(reportLink);
    }
  }

  function wireExplorerSelection() {
    if (page !== "explorer") return;
    saveSelectedIndicators(getSelectedIndicators());
    const selectAll = document.getElementById("indicator-select-all");
    if (selectAll && selectAll.dataset.netraBound !== "true") {
      selectAll.dataset.netraBound = "true";
      selectAll.addEventListener("change", () => {
        const selected = getSelectedIndicators();
        for (const checkbox of document.querySelectorAll("#indicator-results input[type=checkbox]")) {
          checkbox.checked = selectAll.checked;
          const id = Number(checkbox.value);
          if (selectAll.checked) selected.add(id);
          else selected.delete(id);
        }
        saveSelectedIndicators(selected);
        const firstId = [...selected][0];
        renderExplorerInspector(firstId).catch((error) => message(error.message, "error"));
      });
    }
  }

  function syncExplorerSelectAll(items) {
    const selectAll = document.getElementById("indicator-select-all");
    if (!selectAll) return;
    const selected = getSelectedIndicators();
    const visibleIds = items.map((item) => item.id);
    const selectedVisible = visibleIds.filter((id) => selected.has(id)).length;
    selectAll.checked = visibleIds.length > 0 && selectedVisible === visibleIds.length;
    selectAll.indeterminate = selectedVisible > 0 && selectedVisible < visibleIds.length;
  }

  async function renderExplorerInspector(indicatorId) {
    const panel = document.getElementById("stitch-demo-inspector");
    if (!panel) return;
    if (!indicatorId) {
      panel.replaceChildren(
        create("h2", "Indicator Inspector", "text-lg font-bold text-slate-900"),
        create("p", "Select an indicator to load its saved risk assessment and source evidence.", "mt-2 text-sm text-slate-600")
      );
      return;
    }
    try {
      const detail = await api(`/indicators/${indicatorId}`);
      panel.replaceChildren(
        create("h2", "Indicator Inspector", "text-lg font-bold text-slate-900"),
        create("p", `${detail.indicator_type.toUpperCase()} · ${detail.display_value}`, "mt-2 break-all font-mono text-sm font-semibold text-purple-800"),
        create("p", `Risk ${riskLabel(detail.risk_score)} · ${detail.observations.length} stored observations`, "mt-2 text-sm text-slate-700"),
      );
      if (detail.risk_explanation) panel.append(create("p", detail.risk_explanation, "mt-2 text-xs leading-relaxed text-slate-600"));
      const evidence = create("div", null, "mt-4 space-y-2");
      evidence.append(create("h3", "Source evidence", "text-sm font-semibold text-slate-900"));
      for (const observation of detail.observations) {
        const item = create("article", null, "rounded-lg border border-slate-200 bg-slate-50 p-3");
        item.append(create("p", observation.display_name || observation.feed_key, "text-xs font-semibold text-slate-800"));
        item.append(create("p", `Observed ${observation.observed_at || "at an unreported time"} · confidence ${observation.confidence == null ? "not reported" : `${Math.round(observation.confidence * 100)}%`}`, "mt-1 text-[11px] text-slate-600"));
        if (observation.source_url) {
          const link = create("a", "Open source reference", "mt-1 inline-block break-all text-[11px] text-purple-700 underline");
          link.href = observation.source_url;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          item.append(link);
        }
        evidence.append(item);
      }
      panel.append(evidence);
      const fullRecord = create("a", "Open full evidence record", "mt-4 inline-block rounded-lg bg-purple-700 px-3 py-2 text-xs font-bold text-white");
      fullRecord.href = `../indicator-detail/code.html?id=${encodeURIComponent(indicatorId)}`;
      panel.append(fullRecord);
    } catch (error) {
      message(error.message, "error");
    }
  }

  function addThreatTextAnalysis(table) {
    if (!table || document.getElementById("netra-text-analysis")) return;
    const panel = create("section", null, "my-4 rounded-xl border border-purple-100 bg-white p-4 shadow-sm");
    panel.id = "netra-text-analysis";
    panel.append(
      create("h2", "Analyze threat report text", "text-base font-bold text-slate-900"),
      create("p", "Extract validated technical indicators and optional unverified entity suggestions. This text is analyzed by the local API and is not saved to your indicator collection.", "mt-1 text-xs text-slate-600")
    );
    const input = document.createElement("textarea");
    input.maxLength = 12000;
    input.rows = 4;
    input.placeholder = "Paste an advisory or report excerpt (up to 12,000 characters)…";
    input.setAttribute("aria-label", "Threat report text to analyze");
    input.className = "mt-3 w-full resize-y rounded-lg border border-slate-200 p-3 text-sm text-slate-800 focus:border-purple-400 focus:outline-none focus:ring-2 focus:ring-purple-100";
    const controls = create("div", null, "mt-2 flex flex-wrap items-center gap-3");
    const analyze = create("button", "Analyze text", "rounded-lg bg-purple-700 px-4 py-2 text-xs font-semibold text-white hover:bg-purple-800 disabled:opacity-50");
    analyze.type = "button";
    const status = create("p", "", "text-xs text-slate-600");
    status.setAttribute("role", "status");
    controls.append(analyze, status);
    const output = create("div", null, "mt-3 space-y-3 text-sm");
    analyze.addEventListener("click", async () => {
      const text = input.value.trim();
      if (!text) { status.textContent = "Enter report text before analyzing."; return; }
      analyze.disabled = true;
      status.textContent = "Analyzing with deterministic extraction and the optional local NER model…";
      output.replaceChildren();
      try {
        const result = await api("/nlp/analyze", { method: "POST", body: JSON.stringify({ text }) });
        status.textContent = result.contextual_ner.loaded
          ? `Pretrained NER loaded: ${result.contextual_ner.model}. Entity suggestions are unverified.`
          : `Pretrained NER unavailable; deterministic IOC extraction still completed. ${result.contextual_ner.message || ""}`;
        const iocList = create("ul", null, "mt-2 space-y-1");
        for (const item of result.indicators) iocList.append(create("li", `${item.type.toUpperCase()} · ${item.value}`, "break-all font-mono text-xs"));
        const iocSection = create("section", null, "rounded-lg bg-slate-50 p-3");
        iocSection.append(create("h3", `Validated indicators (${result.indicators.length})`, "font-semibold text-slate-800"));
        iocSection.append(iocList);
        if (!result.indicators.length) iocList.append(create("li", "No validated indicators found.", "text-slate-500"));
        const entitySection = create("section", null, "rounded-lg bg-slate-50 p-3");
        entitySection.append(create("h3", `Unverified model suggestions (${result.contextual_ner.entities.length})`, "font-semibold text-slate-800"));
        const entityList = create("ul", null, "mt-2 space-y-1");
        for (const entity of result.contextual_ner.entities) entityList.append(create("li", `${entity.model_label}: ${entity.text} · ${Math.round(entity.score * 100)}% model score`, "text-xs text-slate-700"));
        if (!result.contextual_ner.entities.length) entityList.append(create("li", "No model entity suggestions available.", "text-xs text-slate-500"));
        entitySection.append(entityList);
        const classifications = result.text_classification.candidates;
        const categoryText = classifications.length
          ? classifications.map((item) => `${item.label.replaceAll("_", " ")} (matched: ${item.matched_terms.join(", ")})`).join(" · ")
          : "No keyword-rule category matches.";
        const categorySection = create("section", null, "rounded-lg bg-slate-50 p-3");
        categorySection.append(create("h3", "Rule-based category candidates", "font-semibold text-slate-800"), create("p", categoryText, "mt-1 text-xs text-slate-600"));
        output.append(iocSection, entitySection, categorySection);
      } catch (error) {
        status.textContent = `Analysis failed: ${error.message}`;
      } finally { analyze.disabled = false; }
    });
    table.parentElement?.before(panel);
    panel.append(input, controls, output);
  }

  async function updateExplorer(query = "", filters = {}) {
    const body = document.getElementById("indicator-results");
    if (!body) return;
    const params = new URLSearchParams({ limit: String(explorerLimit), offset: String(explorerOffset) });
    if (query.trim()) params.set("q", query.trim());
    for (const key of ["type", "min_risk", "max_risk", "source", "min_confidence", "seen_after", "seen_before", "sort"]) {
      if (filters[key] !== undefined && filters[key] !== "") params.set(key, filters[key]);
    }
    const result = await api(`/indicators?${params.toString()}`);
    const { items } = result;
    body.replaceChildren();
    if (!items.length) {
      const row = create("tr");
      const cell = create("td", "No matching indicators have been ingested. Sync a feed or change the search.", "py-8 px-4 text-center text-slate-500");
      cell.colSpan = 8;
      row.append(cell);
      body.append(row);
      syncExplorerSelectAll(items);
      return;
    }
    const selected = getSelectedIndicators();
    for (const item of items) {
      const row = create("tr", null, "hover:bg-purple-50/50 transition-colors");
      const selectCell = create("td", null, "py-3 px-3 text-center");
      const check = document.createElement("input");
      check.type = "checkbox";
      check.className = "rounded border-slate-300 text-purple-600";
      check.value = String(item.id);
      check.checked = selected.has(item.id);
      check.setAttribute("aria-label", `Select ${item.normalized_value}`);
      check.addEventListener("change", () => {
        const selectedNow = getSelectedIndicators();
        check.checked ? selectedNow.add(item.id) : selectedNow.delete(item.id);
        saveSelectedIndicators(selectedNow);
        renderExplorerInspector(check.checked ? item.id : [...selectedNow][0]).catch((error) => message(error.message, "error"));
        syncExplorerSelectAll(items);
      });
      selectCell.append(check);
      row.append(selectCell);
      const indicator = create("td", item.normalized_value, "py-3 px-4 font-mono font-semibold text-purple-700");
      row.append(indicator);
      row.append(create("td", item.indicator_type.toUpperCase(), "py-3 px-3"));
      row.append(create("td", item.source_names || "Source unavailable", "py-3 px-4 text-slate-600"));
      row.append(create("td", riskLabel(item.risk_score), "py-3 px-3"));
      row.append(create("td", item.max_confidence == null ? "Not reported" : `${Math.round(item.max_confidence * 100)}%`, "py-3 px-3"));
      row.append(create("td", `${item.first_seen_at || "Unknown"} / ${item.last_seen_at || "Unknown"}`, "py-3 px-4 text-xs font-mono"));
      const action = create("td", null, "py-3 px-4 text-right");
      const link = create("a", "Inspect", "text-purple-700 underline");
      link.href = `../indicator-detail/code.html?id=${encodeURIComponent(item.id)}`;
      action.append(link);
      row.append(action);
      body.append(row);
    }
    syncExplorerSelectAll(items);
    saveSelectedIndicators(selected);
    const selectedId = [...selected][0];
    if (selectedId) renderExplorerInspector(selectedId).catch((error) => message(error.message, "error"));
    const paging = document.getElementById("netra-indicator-paging");
    if (paging) {
      paging.replaceChildren();
      paging.append(create("span", `${result.pagination.total ? explorerOffset + 1 : 0}–${Math.min(explorerOffset + items.length, result.pagination.total)} of ${result.pagination.total}`, "text-xs text-slate-500"));
      for (const [label, delta, disabled] of [["Previous", -explorerLimit, explorerOffset === 0], ["Next", explorerLimit, explorerOffset + explorerLimit >= result.pagination.total]]) {
        const button = create("button", label, "rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-700 disabled:opacity-40");
        button.type = "button";
        button.disabled = disabled;
        button.addEventListener("click", () => { explorerOffset = Math.max(0, explorerOffset + delta); updateExplorer(query, filters).catch((error) => message(error.message, "error")); });
        paging.append(button);
      }
    }
  }

  function renderFeedRunRows(filterText = "") {
    const body = document.getElementById("feed-run-results");
    if (!body) return;
    const query = filterText.trim().toLocaleLowerCase();
    const runs = feedRunRecords.filter((item) => [
      item.started_at, item.display_name, item.status, item.error_summary,
      item.records_seen, item.records_added,
    ].some((value) => String(value ?? "").toLocaleLowerCase().includes(query)));
    body.replaceChildren();
    if (!runs.length) {
      const row = create("tr");
      const cell = create("td", feedRunRecords.length ? "No feed runs match this filter." : "No feed runs yet. Use Sync Feeds to fetch current source data.", "py-8 px-4 text-center text-slate-500");
      cell.colSpan = 6;
      row.append(cell);
      body.append(row);
      return;
    }
    for (const item of runs) {
      const row = create("tr", null, "border-b border-slate-100");
      const values = [item.started_at, item.display_name, `${item.records_seen || 0} records`, `${item.records_added || 0} observations`, item.status + (item.error_summary ? ` · ${item.error_summary}` : ""), "Source evidence stored"];
      for (const value of values) row.append(create("td", value, "py-3 px-4 text-xs"));
      body.append(row);
    }
  }

  function exportFeedRunCsv() {
    if (!feedRunRecords.length) {
      message("There are no feed runs to export yet.");
      return;
    }
    const escapeCell = (value) => {
      let text = String(value ?? "");
      if (/^\s*[=+\-@]/.test(text)) text = `'${text}`;
      return `"${text.replace(/"/g, '""')}"`;
    };
    const rows = [
      ["Started at", "Source", "Records seen", "Observations added", "Status", "Error summary"],
      ...feedRunRecords.map((run) => [run.started_at, run.display_name, run.records_seen, run.records_added, run.status, run.error_summary]),
    ];
    const csv = `\uFEFF${rows.map((row) => row.map(escapeCell).join(",")).join("\r\n")}`;
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = create("a");
    link.href = url;
    link.download = `threat-netra-feed-runs-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    message(`Exported ${feedRunRecords.length} recent feed runs.`, "success");
  }

  async function updateFeedMonitor() {
    const [{ items: runs }, { items: feeds }] = await Promise.all([api("/feed-runs?limit=200"), api("/feeds")]);
    feedRunRecords = runs;
    const search = [...document.querySelectorAll('input[type="text"]')].find((item) => item.placeholder === "Filter source, status, or summary…");
    if (search && search.dataset.netraBound !== "true") {
      search.dataset.netraBound = "true";
      search.addEventListener("input", () => renderFeedRunRows(search.value));
    }
    const exportButton = [...document.querySelectorAll("button")].find((button) => (button.textContent || "").replace(/\s+/g, " ").trim() === "Export Recent Runs CSV");
    if (exportButton && exportButton.dataset.netraBound !== "true") {
      exportButton.dataset.netraBound = "true";
      exportButton.addEventListener("click", exportFeedRunCsv);
    }
    renderFeedRunRows(search?.value || "");
    const heading = [...document.querySelectorAll("h2,h3")].find((item) => /Active Ingestion Pipelines & Connectors|Configured Intelligence Sources/i.test(item.textContent || ""));
    let grid;
    if (heading) {
      const container = heading.parentElement?.parentElement?.parentElement;
      grid = container?.querySelector(".grid.grid-cols-1.md\\:grid-cols-2.xl\\:grid-cols-4");
      if (!grid) grid = [...(container?.querySelectorAll("div") || [])].find((node) => String(node.className || "").includes("grid-cols-1 md:grid-cols-2 xl:grid-cols-4"));
    }
    let statusGrid = document.getElementById("netra-feed-status-grid");
    if (!statusGrid) {
      statusGrid = create("div", null, "grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4");
      statusGrid.id = "netra-feed-status-grid";
      if (grid?.parentElement) grid.parentElement.insertBefore(statusGrid, grid);
      else document.querySelector("main")?.prepend(statusGrid);
    }
    if (grid) grid.hidden = true;
    statusGrid.replaceChildren();
    for (const feed of feeds) {
      const card = create("article", null, "rounded-xl border border-slate-200 bg-white p-4 shadow-sm");
      const runStatus = feed.latest_run_status || "never synced";
      card.append(create("h3", feed.display_name, "text-sm font-bold text-slate-900"));
      card.append(create("p", runStatus, `mt-2 text-xs font-semibold ${runStatus === "succeeded" ? "text-emerald-700" : runStatus === "failed" ? "text-red-700" : runStatus === "skipped" ? "text-amber-700" : "text-slate-500"}`));
      card.append(create("p", feed.latest_run_started_at ? `Last attempt: ${feed.latest_run_started_at}` : "No collection attempt recorded", "mt-1 break-all text-[11px] text-slate-500"));
      card.append(create("p", feed.latest_run_message || `${feed.latest_run_records_seen || 0} records seen · ${feed.latest_run_records_added || 0} observations added`, "mt-1 text-[11px] text-slate-600"));
      const refresh = create("button", "Refresh source", "mt-3 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:border-purple-300 hover:text-purple-700 disabled:opacity-50");
      refresh.type = "button";
      refresh.addEventListener("click", async () => {
        refresh.disabled = true;
        try {
          const result = await api(`/feeds/${encodeURIComponent(feed.feed_key)}/sync`, { method: "POST" });
          message(`${feed.display_name}: ${result.status}${result.message ? ` · ${result.message}` : ` · ${result.observations_added || 0} observations added`}`, result.status === "succeeded" ? "success" : "neutral");
          await updateFeedMonitor();
          if (page === "dashboard") await updateOverview();
        } catch (error) { message(`${feed.display_name}: ${error.message}`, "error"); }
        finally { refresh.disabled = false; }
      });
      card.append(refresh);
      statusGrid.append(card);
    }
  }

  async function syncAllFeeds() {
    const keys = ["cisa-kev", "urlhaus", "threatfox", "otx"];
    let succeeded = 0;
    const results = [];
    for (const key of keys) {
      try {
        const result = await api(`/feeds/${key}/sync`, { method: "POST" });
        results.push(`${key}: ${result.status}${result.observations_added !== undefined ? ` (${result.observations_added} new observations)` : ` — ${result.message}`}`);
        if (result.status === "succeeded") succeeded += 1;
      } catch (error) {
        results.push(`${key}: failed — ${error.message}`);
      }
    }
    message(`Feed sync finished (${succeeded}/${keys.length} succeeded). ${results.join(" · ")}`, succeeded ? "success" : "error");
    await updateFeedMonitor();
    await updateOverview();
  }

  async function updateSettings() {
    const status = await api("/settings/status");
    const health = await api("/health");
    const models = await api("/models/status");
    const settingsLayout = document.getElementById("settings-main-layout");
    const settingsPanels = document.getElementById("settings-main-panels");
    if (settingsLayout && settingsPanels) {
      settingsLayout.classList.remove("lg:grid-cols-12");
      settingsLayout.classList.add("grid-cols-1");
      settingsPanels.classList.remove("lg:col-span-9");
      settingsPanels.classList.add("lg:col-span-1");
    }
    const configured = Object.entries(status.credentials).filter(([, ready]) => ready).map(([name]) => name);
    appendNoticeText(configured.length ? `Configured integrations: ${configured.join(", ")}` : "No optional API keys configured. CISA KEV works without a key; other providers need credentials in the backend .env file.");
    const configurationPanel = create("section", null, "mx-auto mt-6 max-w-5xl rounded-2xl border border-slate-200 bg-white p-5 shadow-sm");
    configurationPanel.append(create("h2", "Service configuration", "text-lg font-bold text-slate-900"));
    const services = [
      ["Graph database", status.graph_database?.mode === "neo4j" ? (status.graph_database.connected ? "Neo4j connected" : "Neo4j configured but unavailable") : "SQLite compatibility mode · Neo4j not configured", status.graph_database?.connected],
      ["Hugging Face NER", models.hugging_face_ner?.loaded ? `Loaded · ${models.hugging_face_ner.model}` : "Optional model not loaded; deterministic extraction is active", models.hugging_face_ner?.loaded],
      ["Gemini reports", status.credentials?.gemini ? "API key configured" : "API key not configured", status.credentials?.gemini],
      ["CISA KEV", "Public feed · no key required", true],
      ["URLhaus", status.credentials?.urlhaus ? "Auth-Key configured" : "Auth-Key not configured", status.credentials?.urlhaus],
      ["ThreatFox", status.credentials?.threatfox ? "Auth-Key configured" : "Auth-Key not configured", status.credentials?.threatfox],
      ["AlienVault OTX", status.credentials?.otx ? "API key configured" : "API key not configured", status.credentials?.otx],
    ];
    const servicesList = create("div", null, "mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2");
    for (const [name, description, ready] of services) {
      const item = create("article", null, "rounded-lg border border-slate-200 p-3");
      item.append(create("p", name, "text-sm font-semibold text-slate-800"));
      item.append(create("p", description, `mt-1 text-xs ${ready ? "text-emerald-700" : "text-slate-500"}`));
      servicesList.append(item);
    }
    configurationPanel.append(servicesList, create("p", `API status: ${health.status} · graph storage: ${health.storage?.mode || "unknown"}`, "mt-3 text-xs text-slate-500"));
    const graphSetup = status.graph_database || {};
    const backfillPanel = create("section", null, "mt-4 rounded-xl border border-slate-200 p-4");
    backfillPanel.append(create("h3", "Existing graph evidence", "text-sm font-semibold text-slate-800"));
    if (!graphSetup.configured) {
      backfillPanel.append(create("p", "Configure Neo4j in the backend .env file to mirror stored evidence into the graph.", "mt-1 text-xs text-slate-500"));
    } else if (!graphSetup.connected) {
      backfillPanel.append(create("p", "Neo4j is unavailable. Start the graph database before copying existing evidence.", "mt-1 text-xs text-amber-700"));
    } else {
      const backfillMessage = create("p", "Copy existing SQLite evidence into Neo4j in batches of 250 source records.", "mt-1 text-xs text-slate-500");
      const backfillButton = create("button", "Copy next batch", "mt-3 rounded-lg bg-purple-700 px-3 py-2 text-xs font-bold text-white disabled:opacity-50");
      backfillButton.type = "button";
      let backfillAfterId = 0;
      let backfillComplete = false;
      backfillButton.addEventListener("click", async () => {
        if (backfillComplete) return;
        backfillButton.disabled = true;
        try {
          const result = await api(`/database/graph/backfill?limit=250&after_id=${backfillAfterId}`, { method: "POST" });
          backfillAfterId = result.next_after_id;
          backfillMessage.textContent = `${result.raw_records} records and ${result.indicator_observations} indicator observations mirrored; last record ID ${backfillAfterId}.`;
          if (!result.has_more) {
            backfillComplete = true;
            backfillButton.textContent = "Backfill complete";
          }
        } catch (error) {
          message(error.message, "error");
        } finally {
          backfillButton.disabled = backfillComplete;
        }
      });
      backfillPanel.append(backfillMessage, backfillButton);
    }
    configurationPanel.append(backfillPanel);
    document.querySelector("main")?.append(configurationPanel);
    const [sourceReportedAliases, unverifiedAliases] = await Promise.all([
      api("/entities/aliases?status=source_reported&limit=100"),
      api("/entities/aliases?status=unverified&limit=100"),
    ]);
    const aliases = [...sourceReportedAliases.items, ...unverifiedAliases.items]
      .sort((left, right) => right.id - left.id)
      .slice(0, 100);
    const panel = create("section", null, "mx-auto mt-6 max-w-5xl rounded-2xl border border-slate-200 bg-white p-5 shadow-sm");
    panel.append(create("h2", "Source-reported threat actor and malware aliases", "text-lg font-bold text-slate-900"));
    panel.append(create("p", "Feed-provided aliases remain unverified until an analyst checks an authoritative reference and records it below.", "mt-1 text-sm text-slate-600"));
    if (!aliases.length) panel.append(create("p", "No source-reported aliases are stored.", "mt-4 text-sm text-slate-500"));
    for (const alias of aliases) {
      const card = create("article", null, "mt-4 rounded-xl border border-slate-200 p-4");
      const provenance = alias.verification_status === "source_reported" ? "source reports alias" : "unverified alias";
      card.append(create("p", `${alias.entity_name} · ${provenance} “${alias.alias}”`, "font-semibold text-slate-900"));
      if (alias.evidence_source_url) { const source = create("a", "Open originating feed record", "mt-1 block text-xs text-purple-700 underline"); source.href = alias.evidence_source_url; source.target = "_blank"; source.rel = "noopener noreferrer"; card.append(source); }
      const form = document.createElement("form"); form.className = "mt-3 flex flex-wrap gap-2";
      const sourceInput = document.createElement("input"); sourceInput.type = "url"; sourceInput.required = true; sourceInput.placeholder = "Authoritative verification URL (https://…)"; sourceInput.className = "min-w-[250px] flex-1 rounded-lg border border-slate-200 px-3 py-2 text-xs";
      const noteInput = document.createElement("input"); noteInput.type = "text"; noteInput.required = true; noteInput.minLength = 10; noteInput.maxLength = 1000; noteInput.placeholder = "What did you verify?"; noteInput.className = sourceInput.className;
      const verify = create("button", "Mark verified", "rounded-lg bg-purple-700 px-3 py-2 text-xs font-bold text-white"); verify.type = "submit";
      form.append(sourceInput, noteInput, verify);
      form.addEventListener("submit", async (event) => { event.preventDefault(); verify.disabled = true; try { await api(`/entities/aliases/${alias.id}/verify`, { method: "POST", body: JSON.stringify({ verification_source_url: sourceInput.value, review_note: noteInput.value }) }); card.remove(); message(`Alias “${alias.alias}” marked verified with a source reference.`, "success"); } catch (error) { message(error.message, "error"); } finally { verify.disabled = false; } });
      card.append(form); panel.append(card);
    }
    document.querySelector("main")?.append(panel);
    const verifiedAliases = await api("/entities/aliases?status=verified&limit=100");
    const verifiedPanel = create("section", null, "mx-auto mt-6 max-w-5xl rounded-2xl border border-emerald-200 bg-white p-5 shadow-sm");
    verifiedPanel.append(create("h2", "Analyst-verified aliases", "text-lg font-bold text-slate-900"));
    if (!verifiedAliases.items.length) {
      verifiedPanel.append(create("p", "No aliases have an analyst verification record yet.", "mt-2 text-sm text-slate-500"));
    } else {
      const verifiedList = create("ul", null, "mt-3 space-y-3");
      for (const alias of verifiedAliases.items) {
        const item = create("li", null, "rounded-lg border border-emerald-100 bg-emerald-50/50 p-3");
        item.append(create("p", `${alias.entity_name} · verified alias “${alias.alias}”`, "text-sm font-semibold text-slate-800"));
        item.append(create("p", alias.verification_note || "Analyst note not available.", "mt-1 text-xs text-slate-600"));
        if (alias.verification_source_url) {
          const reference = create("a", alias.verification_source_url, "mt-1 block break-all text-xs text-purple-700 underline");
          reference.href = alias.verification_source_url;
          reference.target = "_blank";
          reference.rel = "noopener noreferrer";
          item.append(reference);
        }
        verifiedList.append(item);
      }
      verifiedPanel.append(verifiedList);
    }
    document.querySelector("main")?.append(verifiedPanel);
  }

  async function updateGraph() {
    const data = await api("/graph?limit=500");
    const section = create("section", null, "mt-6 rounded-2xl border border-purple-100 bg-white p-5 shadow-sm");
    section.id = "netra-evidence-graph";
    document.getElementById(section.id)?.remove();
    section.append(create("h2", "Stored evidence relationships", "text-lg font-bold text-slate-900"));
    section.append(create("p", `Graph source: ${data.source || "stored relationships"}. Relationships are shown only when backed by stored feed evidence. Indicator colors show the stored risk band.`, "mt-1 text-sm text-slate-600"));
    const controls = create("div", null, "mt-4 flex flex-wrap items-center gap-2");
    const search = document.createElement("input");
    search.type = "search";
    search.placeholder = "Filter node labels…";
    search.setAttribute("aria-label", "Filter graph nodes by label");
    search.className = "min-w-[220px] flex-1 rounded-lg border border-slate-200 px-3 py-2 text-xs";
    const kindFilter = document.createElement("select");
    kindFilter.setAttribute("aria-label", "Filter graph node type");
    kindFilter.className = "rounded-lg border border-slate-200 px-3 py-2 text-xs";
    const relationshipFilter = document.createElement("select");
    relationshipFilter.setAttribute("aria-label", "Filter graph relationship type");
    relationshipFilter.className = kindFilter.className;
    const addOptions = (select, values, allLabel) => {
      const all = create("option", allLabel); all.value = ""; select.append(all);
      for (const value of values) { const option = create("option", value); option.value = value; select.append(option); }
    };
    addOptions(kindFilter, [...new Set(data.nodes.map((node) => node.kind).filter(Boolean))].sort(), "All node types");
    addOptions(relationshipFilter, [...new Set(data.edges.map((edge) => edge.relationship_type).filter(Boolean))].sort(), "All relationship types");
    const jsonExport = create("button", "Export JSON", "rounded-lg border border-slate-200 px-3 py-2 text-xs font-semibold text-slate-700 hover:border-purple-300");
    jsonExport.type = "button";
    const svgExport = create("button", "Export SVG", "rounded-lg border border-slate-200 px-3 py-2 text-xs font-semibold text-slate-700 hover:border-purple-300");
    svgExport.type = "button";
    const reset = create("button", "Reset graph filters", "rounded-lg border border-slate-200 px-3 py-2 text-xs font-semibold text-slate-700 hover:border-purple-300");
    reset.type = "button";
    reset.addEventListener("click", () => { search.value = ""; kindFilter.value = ""; relationshipFilter.value = ""; render(); });
    controls.append(search, kindFilter, relationshipFilter, reset, jsonExport, svgExport);
    const counts = create("p", "", "mt-2 text-xs text-slate-500");
    const relationshipPanel = create("aside", "Select an edge to inspect its evidence and explanation.", "mt-3 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-600");
    const ns = "http://www.w3.org/2000/svg";
    let currentSvg = null;
    let filteredGraph = { nodes: [], edges: [] };
    const download = (filename, content, type) => {
      const url = URL.createObjectURL(new Blob([content], { type }));
      const anchor = create("a"); anchor.href = url; anchor.download = filename; anchor.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    };
    const exportGraph = (format) => {
      if (format === "json") {
        download("threat-netra-evidence-graph.json", JSON.stringify({ source: data.source, exported_at: new Date().toISOString(), ...filteredGraph }, null, 2), "application/json;charset=utf-8");
        return;
      }
      if (currentSvg) download("threat-netra-evidence-graph.svg", new XMLSerializer().serializeToString(currentSvg), "image/svg+xml;charset=utf-8");
    };
    jsonExport.addEventListener("click", () => exportGraph("json"));
    svgExport.addEventListener("click", () => exportGraph("svg"));
    const render = () => {
      const query = search.value.trim().toLocaleLowerCase();
      const matchingNodes = data.nodes.filter((node) => (!kindFilter.value || node.kind === kindFilter.value)
        && (!query || String(node.label || "").toLocaleLowerCase().includes(query)));
      const matchIds = new Set(matchingNodes.map((node) => node.id));
      const edges = data.edges.filter((edge) => (!relationshipFilter.value || edge.relationship_type === relationshipFilter.value)
        && (matchIds.has(edge.source) || matchIds.has(edge.target)));
      const includedIds = new Set(matchIds);
      for (const edge of edges) { includedIds.add(edge.source); includedIds.add(edge.target); }
      const graphNodes = data.nodes.filter((node) => includedIds.has(node.id));
      filteredGraph = { nodes: graphNodes, edges };
      counts.textContent = `${matchingNodes.length} matching nodes · ${graphNodes.length} nodes including linked context · ${edges.length} matching evidence edges · visualization shows up to 100 nodes`;
      const svg = document.createElementNS(ns, "svg");
      currentSvg = svg;
      svg.setAttribute("xmlns", ns);
      svg.setAttribute("viewBox", "0 0 900 480");
      svg.setAttribute("role", "group");
      svg.setAttribute("aria-label", "Filtered evidence-backed threat relationship graph. Use Tab to select a node.");
      svg.style.cssText = "width:100%;height:auto;max-height:560px;margin-top:16px;border:1px solid #e2e8f0;border-radius:12px;background:#f8fafc;touch-action:none";
      const group = document.createElementNS(ns, "g");
      svg.append(group);
      const visible = graphNodes.slice(0, 100);
      const byId = new Map(visible.map((node, index) => [node.id, { node, x: 450 + Math.cos(index * 2 * Math.PI / Math.max(visible.length, 1)) * 195, y: 240 + Math.sin(index * 2 * Math.PI / Math.max(visible.length, 1)) * 165 }]));
      const showEdge = (edge) => {
        relationshipPanel.replaceChildren(
          create("p", edge.relationship_type, "font-semibold text-slate-900"),
          create("p", edge.explanation, "mt-1"),
          ...(edge.verification_status ? [create("p", `Alias status: ${edge.verification_status}`, "mt-1 font-semibold")] : []),
          create("p", `Method: ${edge.method || "source evidence"} · Confidence: ${edge.confidence == null ? "not reported" : edge.confidence}`, "mt-1"),
          create("pre", JSON.stringify(edge.evidence || {}, null, 2), "mt-2 overflow-auto whitespace-pre-wrap text-[10px]")
        );
      };
      const showNode = (node) => {
        const related = edges.filter((edge) => edge.source === node.id || edge.target === node.id);
        const details = [
          create("h3", `${node.kind}: ${node.label || "unnamed entity"}`, "font-semibold text-slate-900"),
          create("p", `${related.length} visible evidence-backed relationship${related.length === 1 ? "" : "s"}.`, "mt-1"),
        ];
        if (node.kind === "indicator") {
          details.push(create("p", `Explainable risk: ${riskLabel(node.risk_score)}`, "mt-1"));
          if (node.risk_explanation) details.push(create("p", node.risk_explanation, "mt-1"));
          if (node.risk_breakdown) details.push(create("pre", JSON.stringify(node.risk_breakdown, null, 2), "mt-2 overflow-auto whitespace-pre-wrap text-[10px]"));
        }
        if (node.verification_status) details.push(create("p", `Attribution status: ${node.verification_status}`, "mt-1"));
        if (node.database_id) {
          const link = create("a", "Open indicator evidence record", "mt-2 inline-block font-semibold text-purple-800 underline");
          link.href = `../indicator-detail/code.html?id=${encodeURIComponent(node.database_id)}`;
          details.push(link);
        }
        if (related.length) {
          const list = create("ul", null, "mt-2 space-y-2");
          for (const edge of related.slice(0, 20)) {
            const otherId = edge.source === node.id ? edge.target : edge.source;
            const other = data.nodes.find((candidate) => candidate.id === otherId);
            const item = create("li", null, "rounded-md border border-slate-200 bg-white p-2");
            const inspect = create("button", `${edge.relationship_type}: ${other?.label || otherId}`, "text-left font-semibold text-purple-800 underline");
            inspect.type = "button";
            inspect.addEventListener("click", () => showEdge(edge));
            item.append(inspect, create("p", edge.explanation, "mt-1"));
            list.append(item);
          }
          details.push(list);
        } else {
          details.push(create("p", "No visible relationships match the current filters.", "mt-2"));
        }
        relationshipPanel.replaceChildren(...details);
      };
      for (const edge of edges) {
        const from = byId.get(edge.source); const to = byId.get(edge.target);
        if (!from || !to) continue;
        const line = document.createElementNS(ns, "line");
        line.setAttribute("x1", from.x); line.setAttribute("y1", from.y); line.setAttribute("x2", to.x); line.setAttribute("y2", to.y);
        line.setAttribute("stroke", "#a78bfa"); line.setAttribute("stroke-width", "2"); line.setAttribute("opacity", "0.65"); line.style.cursor = "pointer";
        const edgeTitle = document.createElementNS(ns, "title"); edgeTitle.textContent = `${edge.relationship_type}: ${edge.explanation}`; line.append(edgeTitle);
        line.addEventListener("click", (event) => { event.stopPropagation(); showEdge(edge); });
        group.append(line);
      }
      for (const position of byId.values()) {
        const circle = document.createElementNS(ns, "circle");
        circle.setAttribute("cx", position.x); circle.setAttribute("cy", position.y); circle.setAttribute("r", "9");
        const score = position.node.risk_score == null ? null : Number(position.node.risk_score);
        const indicatorColor = score == null ? "#94a3b8" : score >= 90 ? "#dc2626" : score >= 80 ? "#ea580c" : score >= 50 ? "#d97706" : score >= 25 ? "#2563eb" : "#7c3aed";
        circle.setAttribute("fill", position.node.kind === "indicator" ? indicatorColor : "#db2777"); circle.setAttribute("stroke", "white"); circle.setAttribute("stroke-width", "3");
        const title = document.createElementNS(ns, "title"); title.textContent = `${position.node.kind}: ${position.node.label}${position.node.kind === "indicator" ? ` · ${riskLabel(position.node.risk_score)}` : ""}${position.node.verification_status ? ` · ${position.node.verification_status}` : ""}`; circle.append(title);
        circle.setAttribute("role", "button"); circle.setAttribute("tabindex", "0");
        circle.setAttribute("aria-label", `Inspect ${position.node.kind}: ${position.node.label || "unnamed entity"}`);
        circle.style.cursor = "pointer";
        circle.addEventListener("click", () => showNode(position.node));
        circle.addEventListener("keydown", (event) => {
          if (event.key === "Enter" || event.key === " ") { event.preventDefault(); showNode(position.node); }
        });
        group.append(circle);
        const label = document.createElementNS(ns, "text"); label.setAttribute("x", position.x + 13); label.setAttribute("y", position.y + 4); label.setAttribute("font-size", "10"); label.setAttribute("fill", "#334155");
        label.textContent = String(position.node.label || "entity").slice(0, 26); group.append(label);
      }
      let scale = 1; let offsetX = 0; let offsetY = 0; let drag = null;
      const transform = () => { group.setAttribute("transform", `translate(${offsetX} ${offsetY}) scale(${scale})`); };
      svg.addEventListener("wheel", (event) => { event.preventDefault(); scale = Math.min(3, Math.max(0.6, scale + (event.deltaY < 0 ? 0.1 : -0.1))); transform(); }, { passive: false });
      svg.addEventListener("pointerdown", (event) => { drag = { x: event.clientX, y: event.clientY, ox: offsetX, oy: offsetY }; svg.setPointerCapture(event.pointerId); });
      svg.addEventListener("pointermove", (event) => { if (drag) { offsetX = drag.ox + event.clientX - drag.x; offsetY = drag.oy + event.clientY - drag.y; transform(); } });
      svg.addEventListener("pointerup", () => { drag = null; });
      const list = create("ul", null, "mt-4 space-y-2");
      for (const edge of edges.slice(0, 100)) {
        const from = data.nodes.find((node) => node.id === edge.source)?.label || edge.source;
        const to = data.nodes.find((node) => node.id === edge.target)?.label || edge.target;
        const item = create("li", null, "rounded-lg bg-slate-50 p-3 text-sm text-slate-700");
        const button = create("button", `${from} → ${to} · ${edge.relationship_type}`, "text-left font-semibold text-purple-800 underline");
        button.type = "button"; button.addEventListener("click", () => showEdge(edge));
        item.append(button, create("p", edge.explanation, "mt-1 text-xs")); list.append(item);
      }
      section.replaceChildren(
        create("h2", "Stored evidence relationships", "text-lg font-bold text-slate-900"),
        create("p", `Graph source: ${data.source || "stored relationships"}. Relationships are shown only when backed by stored feed evidence. Indicator colors: gray unscored, purple low, blue moderate, amber elevated, orange high, red critical.`, "mt-1 text-sm text-slate-600"),
        controls, counts, relationshipPanel, svg,
        create("p", "Scroll to zoom · drag to pan · select any node to inspect its links; indicator details include a direct evidence-record link", "mt-2 text-xs text-slate-500"),
        ...(edges.length ? [list] : [create("p", "No evidence-backed relationships match these filters. Ingest a feed with multiple indicators in one source record.", "mt-4 text-sm text-slate-500")])
      );
    };
    for (const control of [search, kindFilter, relationshipFilter]) control.addEventListener("input", render);
    for (const control of [kindFilter, relationshipFilter]) control.addEventListener("change", render);
    render();
    const main = document.querySelector("main");
    if (main) main.append(section);
  }

  async function updateClusters() {
    const { items } = await api("/clusters?status=candidate&limit=100");
    const section = create("section", null, "mt-6 rounded-2xl border border-purple-100 bg-white p-5 shadow-sm");
    section.id = "netra-live-clusters";
    document.getElementById(section.id)?.remove();
    section.append(create("h2", "Evidence-backed cluster candidates", "text-lg font-bold text-slate-900"));
    section.append(create("p", "Candidate groupings use stored source-evidence relationships and require analyst review.", "mt-1 text-sm text-slate-600"));
    const countBadge = [...document.querySelectorAll("main span")].find((item) => /Candidate clusters · loading stored results|\d+ candidate clusters stored/.test(item.textContent || ""));
    if (countBadge) countBadge.textContent = `${items.length} candidate clusters stored`;
    if (!items.length) section.append(create("p", "No candidate clusters have been computed from stored evidence yet.", "mt-4 text-sm text-slate-500"));
    else {
      const list = create("div", null, "mt-4 space-y-3");
      for (const item of items) {
        const card = create("article", null, "rounded-xl border border-slate-200 p-4");
        card.append(create("h3", item.name, "font-semibold text-slate-900"));
        card.append(create("p", item.rationale, "mt-1 text-sm text-slate-600"));
        const members = create("ul", null, "mt-2 space-y-1 text-xs text-slate-700");
        for (const member of item.members) members.append(create("li", member.normalized_value || member.display_name || `${member.entity_type || "entity"} · ${member.entity_id || member.indicator_id}`));
        const reviewForm = document.createElement("form"); reviewForm.className = "mt-3 flex flex-wrap gap-2";
        const note = document.createElement("input"); note.type = "text"; note.required = true; note.minLength = 5; note.maxLength = 1000; note.placeholder = "Analyst review note"; note.setAttribute("aria-label", "Analyst review note"); note.className = "min-w-[220px] flex-1 rounded-lg border border-slate-200 px-3 py-2 text-xs";
        const reviewed = create("button", "Mark reviewed", "rounded-lg bg-purple-700 px-3 py-2 text-xs font-semibold text-white"); reviewed.type = "submit";
        const reject = create("button", "Reject candidate", "rounded-lg border border-slate-300 px-3 py-2 text-xs font-semibold text-slate-700"); reject.type = "button";
        const submitReview = async (status) => {
          if (!note.reportValidity()) return;
          reviewed.disabled = reject.disabled = true;
          try {
            await api(`/clusters/${item.id}/review`, { method: "POST", body: JSON.stringify({ status, review_note: note.value }) });
            message(`Cluster ${item.name} marked ${status}.`, "success");
            section.remove();
            await updateClusters();
          } catch (error) { message(error.message, "error"); }
          finally { reviewed.disabled = reject.disabled = false; }
        };
        reviewForm.addEventListener("submit", (event) => { event.preventDefault(); submitReview("reviewed"); });
        reject.addEventListener("click", () => submitReview("rejected"));
        reviewForm.append(note, reviewed, reject);
        card.append(members, reviewForm);
        list.append(card);
      }
      section.append(list);
    }
    document.querySelector("main")?.prepend(section);
  }

  async function renderIndicatorDetail() {
    const id = Number(new URLSearchParams(location.search).get("id"));
    if (!Number.isInteger(id) || id < 1) {
      const empty = create("section", null, "mx-auto mt-6 max-w-4xl rounded-2xl border border-slate-200 bg-white p-6 shadow-sm");
      empty.append(create("h1", "Indicator details", "text-xl font-bold text-slate-900"));
      empty.append(create("p", "Open an indicator from Threat Explorer to view its stored evidence and risk assessment.", "mt-2 text-sm text-slate-600"));
      document.querySelector("main")?.prepend(empty);
      return;
    }
    const detail = await api(`/indicators/${id}`);
    const panel = create("section", null, "mx-auto mt-6 max-w-6xl rounded-2xl border border-purple-100 bg-white p-6 shadow-sm");
    panel.append(create("p", "DATABASE RECORD · Source evidence", "font-mono text-xs font-semibold uppercase tracking-wide text-purple-700"));
    panel.append(create("h1", `${detail.indicator_type.toUpperCase()} · ${detail.display_value}`, "mt-2 text-2xl font-bold text-slate-900 break-all"));
    panel.append(create("p", `Risk: ${riskLabel(detail.risk_score)} · ${detail.observations.length} observations`, "mt-2 text-sm text-slate-600"));
    if (detail.risk_explanation) panel.append(create("p", detail.risk_explanation, "mt-2 text-sm text-slate-700"));
    const assess = create("button", "Calculate explainable risk", "mt-4 rounded-lg bg-purple-700 px-4 py-2 text-sm font-semibold text-white");
    assess.type = "button";
    assess.addEventListener("click", async () => {
      try { const result = await api(`/indicators/${id}/assess-risk`, { method: "POST" }); message(`Risk ${result.score}/100 · ${result.explanation}`, "success"); location.reload(); }
      catch (error) { message(error.message, "error"); }
    });
    panel.append(assess);
    if (detail.risk_breakdown) {
      const breakdown = create("pre", JSON.stringify(detail.risk_breakdown, null, 2), "mt-4 overflow-auto rounded-lg bg-slate-50 p-3 text-xs text-slate-700");
      panel.append(create("h2", "Risk score breakdown", "mt-5 font-semibold text-slate-900"), breakdown);
    }
    const list = create("div", null, "mt-5 space-y-3");
    for (const observation of detail.observations) {
      const card = create("article", null, "rounded-xl border border-slate-200 bg-slate-50 p-4");
      card.append(create("h2", observation.display_name || observation.feed_key, "font-semibold text-slate-900"));
      if (observation.source_url) {
        const source = create("a", observation.source_url, "mt-1 block break-all text-xs text-purple-700 underline");
        source.href = observation.source_url;
        source.target = "_blank";
        source.rel = "noopener noreferrer";
        card.append(source);
      }
      card.append(create("p", `Seen: ${observation.source_first_seen_at || "unknown"} · confidence: ${observation.confidence == null ? "not reported" : `${Math.round(observation.confidence * 100)}%`}`, "mt-2 text-xs text-slate-600"));
      const payload = create("details", null, "mt-3");
      payload.append(create("summary", "Show preserved source record", "cursor-pointer text-sm text-purple-700"));
      const pre = create("pre", JSON.stringify(observation.source_evidence, null, 2), "mt-2 max-h-72 overflow-auto whitespace-pre-wrap rounded bg-slate-900 p-3 text-xs text-slate-100");
      payload.append(pre);
      card.append(payload);
      list.append(card);
    }
    panel.append(list);
    const main = document.querySelector("main");
    if (main) {
      main.prepend(panel);
      for (const child of main.children) if (child !== panel) child.hidden = true;
    }
  }

  function renderReportDocument(section, report) {
    const status = `${report.status || "complete"} · ${report.model_name || "evidence summary"} · analyst review required`;
    const header = create("div", null, "flex flex-wrap items-start justify-between gap-3");
    header.append(create("div", null, "min-w-0"));
    header.firstChild.append(create("h2", report.title, "text-xl font-bold text-slate-900"));
    header.firstChild.append(create("p", status, "mt-1 text-xs font-semibold text-amber-700"));
    const actions = create("div", null, "flex gap-2");
    const copy = create("button", "Copy", "rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-700");
    copy.type = "button";
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(report.content || ""); message("Report copied to clipboard.", "success"); }
      catch { message("Clipboard access is unavailable in this browser context.", "error"); }
    });
    const download = create("button", "Download .txt", "rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-700");
    download.type = "button";
    download.addEventListener("click", () => {
      const blob = new Blob([`${report.title}\n\n${report.content || ""}`], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const anchor = create("a"); anchor.href = url; anchor.download = `threat-netra-report-${report.id || "draft"}.txt`; anchor.click();
      URL.revokeObjectURL(url);
    });
    actions.append(copy, download);
    header.append(actions);
    const content = create("pre", report.content || report.error_summary || "No report body was saved.", "mt-4 whitespace-pre-wrap break-words text-sm text-slate-800");
    section.replaceChildren(header, content);
  }

  async function generateReport() {
    let ids;
    try {
      ids = JSON.parse(sessionStorage.getItem("netra-selected-indicators") || "[]")
        .map(Number).filter((id) => Number.isInteger(id) && id > 0);
    } catch {
      ids = [];
    }
    ids = [...new Set(ids)];
    const clusterValue = document.getElementById("netra-report-cluster")?.value || "";
    const clusterId = clusterValue ? Number(clusterValue) : null;
    if (!ids.length && !clusterId) return message("Select indicators in Threat Explorer or choose a stored candidate cluster. No evidence was sent.", "error");
    if (ids.length > 30) return message("A report can include at most 30 indicators. Reduce the Explorer selection first.", "error");
    message("Generating an evidence-grounded Gemini report…");
    try {
      const report = await api("/reports/generate", { method: "POST", body: JSON.stringify({ indicator_ids: ids, ...(clusterId ? { cluster_id: clusterId } : {}), title: clusterId ? "Threat Netra candidate-cluster report" : "Threat Netra evidence report" }) });
      let section = document.getElementById("netra-report-result");
      if (!section) { section = create("section", null, "mx-auto mt-6 max-w-5xl rounded-2xl border border-purple-100 bg-white p-6 shadow-sm"); section.id = "netra-report-result"; document.querySelector("main")?.prepend(section); }
      renderReportDocument(section, report);
      message(`Report #${report.id} saved with ${report.evidence_refs.length} evidence references.`, "success");
      await loadReportHistory();
    } catch (error) { message(error.message, "error"); }
  }

  async function loadReportHistory() {
    const { items } = await api("/reports?limit=20");
    const heading = [...document.querySelectorAll("h1,h2,h3")].find((el) => /Recent Dossiers/i.test(el.textContent));
    const guidance = [...document.querySelectorAll("main p")].find((el) => /Choose a stored candidate cluster or select indicators/i.test(el.textContent || ""));
    if (guidance) guidance.textContent = "Choose a stored candidate cluster or select indicators in Threat Explorer. Only linked stored evidence is sent to Gemini.";
    let clusterSelect = document.getElementById("netra-report-cluster");
    if (!clusterSelect) {
      clusterSelect = document.createElement("select");
      clusterSelect.id = "netra-report-cluster";
      clusterSelect.setAttribute("aria-label", "Choose a potential threat cluster for report generation");
      clusterSelect.className = "max-w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-700";
      const button = document.getElementById("synthesisBtn");
      button?.before(clusterSelect);
    }
    const previousCluster = clusterSelect.value;
    try {
      const clusters = await api("/clusters?status=candidate&limit=100");
      const reportableClusters = clusters.items.filter((cluster) => cluster.members?.some((member) => member.indicator_id));
      clusterSelect.replaceChildren();
      clusterSelect.append(create("option", reportableClusters.length ? "Optional: report a candidate cluster" : "No reportable candidate clusters available"));
      clusterSelect.options[0].value = "";
      for (const cluster of reportableClusters) {
        const memberCount = cluster.members.filter((member) => member.indicator_id).length;
        const option = create("option", `${cluster.name} · ${memberCount} members`);
        option.value = String(cluster.id);
        clusterSelect.append(option);
      }
      if (reportableClusters.some((cluster) => String(cluster.id) === previousCluster)) clusterSelect.value = previousCluster;
      clusterSelect.disabled = reportableClusters.length === 0;
    } catch (error) {
      clusterSelect.replaceChildren(create("option", "Candidate clusters unavailable"));
      clusterSelect.disabled = true;
      clusterSelect.title = error.message;
    }
    if (!heading) return;
    const headingRow = heading.parentElement;
    const dossierPanel = headingRow?.parentElement;
    if (dossierPanel) dossierPanel.replaceChildren(headingRow);
    const count = [...(headingRow?.querySelectorAll("span") || [])].find((item) => /\d+ New Today/.test(item.textContent || ""));
    if (count) count.textContent = `${items.length} saved reports`;
    const existing = document.getElementById("netra-report-history");
    existing?.remove();
    const list = create("div", null, "mt-3 space-y-2");
    list.id = "netra-report-history";
    if (!items.length) list.append(create("p", "No reports generated yet. Generate one from selected indicators or a stored candidate cluster.", "text-sm text-slate-500"));
    for (const report of items) {
      const link = create("a", `${report.title} · ${report.status} · ${report.created_at}`, "block rounded-lg border border-slate-200 bg-white p-3 text-sm text-slate-700 hover:border-purple-300");
      link.href = `#report-${report.id}`;
      link.addEventListener("click", async (event) => {
        event.preventDefault();
        const detail = await api(`/reports/${report.id}`);
        let output = document.getElementById("netra-report-result");
        if (!output) { output = create("section", null, "mt-6 rounded-2xl border bg-white p-6"); output.id = "netra-report-result"; document.querySelector("main")?.prepend(output); }
        renderReportDocument(output, detail);
      });
      list.append(link);
    }
    heading.after(list);
  }

  function wireActions() {
    document.addEventListener("click", async (event) => {
      const target = event.target.closest("button");
      if (!target) return;
      const text = (target.textContent || "").replace(/\s+/g, " ").trim().toLowerCase();
      if (text.includes("trigger new heuristic run")) {
        target.disabled = true;
        const originalText = target.querySelector("span:nth-child(2)");
        const originalLabel = originalText?.textContent || "Trigger New Heuristic Run";
        if (originalText) originalText.textContent = "Computing from stored evidence…";
        try {
          const result = await api("/clusters/recompute", { method: "POST" });
          message(`Cluster computation complete: ${result.candidate_clusters.length} candidates from ${result.edges_considered} evidence edges (${result.graph_source}).`, "success");
          await updateClusters();
        }
        catch (error) { message(error.message, "error"); }
        finally { if (originalText) originalText.textContent = originalLabel; target.disabled = false; }
      } else if (target.id === "synthesisBtn" || text.includes("generate evidence report")) {
        target.disabled = true;
        try { await generateReport(); } finally { target.disabled = false; }
      }
    });
  }

  function addFeedSyncButton() {
    if (!notice || page !== "feed-monitor") return;
    const button = create("button", "Sync Feeds", "mt-2 rounded-md bg-purple-700 px-3 py-1.5 text-xs font-bold text-white");
    button.type = "button";
    button.addEventListener("click", () => syncAllFeeds());
    notice.append(button);
  }

  async function init() {
    wireActions();
    addResponsiveNavigation();
    addSignOutButton();
    hideUnverifiedStitchPanels();
    wireExplorerSelection();
    addFeedSyncButton();
    try {
      const health = await api("/health");
      const storage = health.storage?.mode === "neo4j" ? (health.storage.connected ? "Neo4j graph" : "Neo4j unavailable") : "SQLite compatibility mode";
      if (notice) {
        const initialLabel = [...notice.childNodes].find((node) => node.nodeType === Node.TEXT_NODE && node.textContent.includes("DEMO DATA"));
        if (initialLabel) initialLabel.textContent = "API CONNECTED · Stored intelligence status shown below";
      }
      appendNoticeText(`API ${health.status} · ${storage}`);
      const demoBadge = [...document.querySelectorAll("header span")].find((item) => /Demo Content\s*•\s*Not Live/i.test(item.textContent || ""));
      if (demoBadge) demoBadge.textContent = `API ONLINE · ${storage}`;
      if (page === "dashboard") await updateOverview();
      if (page === "explorer") {
        const search = [...document.querySelectorAll('input[type="text"]')].find((item) => /Search IP|SHA256|FQDN/i.test(item.placeholder));
        const body = document.getElementById("indicator-results");
        const table = body?.closest("table");
        addThreatTextAnalysis(table);
        const explorerFilters = { type: "", min_risk: "", max_risk: "", source: "", min_confidence: "", seen_after: "", seen_before: "", sort: "risk" };
        if (table && !document.getElementById("netra-indicator-filters")) {
          const filters = create("div", null, "my-3 flex flex-wrap items-center gap-3 rounded-xl border border-slate-200 bg-white p-3");
          filters.id = "netra-indicator-filters";
          const makeSelect = (label, choices) => {
            const select = document.createElement("select");
            select.setAttribute("aria-label", label);
            select.className = "rounded-lg border border-slate-200 px-3 py-2 text-xs";
            for (const [value, text] of choices) { const option = create("option", text); option.value = value; select.append(option); }
            return select;
          };
          const type = makeSelect("Filter by indicator type", [["", "All indicator types"], ["ip", "IP addresses"], ["ip_port", "IP and port"], ["domain", "Domains"], ["url", "URLs"], ["md5", "MD5"], ["sha1", "SHA1"], ["sha256", "SHA256"], ["cve", "CVE"]]);
          const minRisk = makeSelect("Filter by minimum risk score", [["", "Any risk score"], ["0", "Scored only"], ["25", "Risk 25+"], ["50", "Risk 50+"], ["80", "Risk 80+"]]);
          const maxRisk = makeSelect("Filter by maximum risk score", [["", "Any maximum risk"], ["24", "Risk up to 24"], ["49", "Risk up to 49"], ["79", "Risk up to 79"], ["100", "Risk up to 100"]]);
          const minConfidence = makeSelect("Filter by minimum source confidence", [["", "Any confidence"], ["0.25", "Confidence 25%+"], ["0.5", "Confidence 50%+"], ["0.75", "Confidence 75%+"], ["1", "Confidence 100%"]]);
          const sort = makeSelect("Sort indicators", [["risk", "Sort: highest risk"], ["last_seen", "Sort: latest seen"], ["first_seen", "Sort: oldest first"], ["value", "Sort: value A–Z"]]);
          const seenAfter = document.createElement("input");
          seenAfter.type = "date"; seenAfter.setAttribute("aria-label", "Last seen on or after");
          seenAfter.className = "rounded-lg border border-slate-200 px-3 py-2 text-xs";
          seenAfter.title = "Last seen on or after";
          const seenBefore = document.createElement("input");
          seenBefore.type = "date"; seenBefore.setAttribute("aria-label", "Last seen on or before");
          seenBefore.className = seenAfter.className;
          seenBefore.title = "Last seen on or before";
          const source = makeSelect("Filter by intelligence source", [["", "All sources"]]);
          try {
            const feeds = await api("/feeds");
            for (const feed of feeds.items) {
              const option = create("option", feed.display_name);
              option.value = feed.feed_key;
              source.append(option);
            }
          } catch (error) { message(error.message, "error"); }
          const paging = create("div", null, "ml-auto flex items-center gap-3"); paging.id = "netra-indicator-paging";
          const refresh = () => {
            explorerOffset = 0;
            Object.assign(explorerFilters, {
              type: type.value, min_risk: minRisk.value, max_risk: maxRisk.value,
              source: source.value, min_confidence: minConfidence.value, sort: sort.value,
              seen_after: seenAfter.value ? `${seenAfter.value}T00:00:00Z` : "",
              seen_before: seenBefore.value ? `${seenBefore.value}T23:59:59.999999Z` : "",
            });
            updateExplorer(search?.value || "", explorerFilters).catch((error) => message(error.message, "error"));
          };
          for (const control of [type, minRisk, maxRisk, minConfidence, source, sort, seenAfter, seenBefore]) control.addEventListener("change", refresh);
          const reset = create("button", "Reset filters", "rounded-lg border border-slate-200 px-3 py-2 text-xs font-semibold text-slate-700 hover:border-purple-300");
          reset.type = "button";
          reset.addEventListener("click", () => {
            if (search) search.value = "";
            type.value = ""; minRisk.value = ""; maxRisk.value = ""; source.value = ""; minConfidence.value = "";
            seenAfter.value = ""; seenBefore.value = ""; sort.value = "risk";
            explorerOffset = 0;
            refresh();
          });
          filters.append(type, minRisk, maxRisk, minConfidence, source, seenAfter, seenBefore, sort, reset, paging); table.parentElement?.before(filters);
        }
        if (search) {
          search.value = "";
          let timer;
          search.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => { explorerOffset = 0; updateExplorer(search.value, explorerFilters).catch((error) => message(error.message, "error")); }, 250); });
        }
        await updateExplorer(search?.value || "", explorerFilters);
      }
      if (page === "feed-monitor") await updateFeedMonitor();
      if (page === "settings") await updateSettings();
      if (page === "graph") await updateGraph();
      if (page === "clusters") await updateClusters();
      if (page === "indicator-detail") await renderIndicatorDetail();
      if (page === "reports") await loadReportHistory();
    } catch (error) {
      appendNoticeText(`Backend unavailable: ${error.message}`);
    }
  }

  document.addEventListener("DOMContentLoaded", init, { once: true });
})();
