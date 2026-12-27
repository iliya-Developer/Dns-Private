/* Dns-Private Live Web Control Panel */
(() => {
  const I18N = {
    en: {
      login_sub: "Sign in to manage your private gaming DNS node.",
      username: "Username",
      password: "Password",
      sign_in: "Sign in",
      nav_overview: "Overview",
      nav_queries: "Queries",
      nav_upstreams: "Upstreams",
      nav_routing: "Routing",
      nav_access: "Access",
      nav_clients: "Clients",
      nav_settings: "Settings",
      nav_more: "More",
      overview_title: "Dns-Private",
      run_benchmark: "Run benchmark",
      apply_restart: "Apply & restart",
      strip_engine: "DNS engine",
      strip_profile: "Gaming profile",
      strip_access: "Access guard",
      strip_doh: "Encrypted DoH",
      kpi_qps: "Queries / sec",
      kpi_latency: "Avg latency",
      kpi_cache: "Cache hit rate",
      kpi_blocked: "Blocked / dropped",
      kpi_system: "System load",
      chart_live_title: "Live query throughput",
      rolling_window: "60-sample rolling window",
      cache_latency_title: "Cache & latency buckets",
      live_label: "Live",
      recent_queries_title: "Recent DNS queries",
      view_all: "View all",
      top_domains_title: "Top queried domains",
      upstreams_link: "Upstreams",
      copy_btn: "Copy",
      queries_title: "Live query stream",
      queries_sub: "Real-time DNS ringbuffer from dnsdist and panel probes.",
      upstreams_title: "Upstreams & latency racing",
      upstreams_sub: "Measure real UDP latency and jitter from this node to gaming resolvers.",
      routing_title: "Game routing & local zones",
      routing_sub: "Split-DNS game packs, IPv6 AAAA filtering, and local authoritative records.",
      access_title: "Access guard & DDNS",
      access_sub: "Prevent open-resolver abuse with IP whitelisting, DDNS sync, and QPS limits.",
      clients_title: "Client setup & live DNS test",
      clients_sub: "Encrypted DoH/DoT endpoints, device profiles, and live resolution diagnostics.",
      settings_title: "Settings & system",
      settings_sub: "Domain, TLS ports, service lifecycle, panel security, and config previews.",
    },
    fa: {
      login_sub: "برای مدیریت سرور DNS اختصاصی گیمینگ وارد شوید.",
      username: "نام کاربری",
      password: "رمز عبور",
      sign_in: "ورود به پنل",
      nav_overview: "نمای کلی",
      nav_queries: "کوئری‌ها",
      nav_upstreams: "آپ‌استریم",
      nav_routing: "روتینگ",
      nav_access: "دسترسی",
      nav_clients: "کلاینت‌ها",
      nav_settings: "تنظیمات",
      nav_more: "بیشتر",
      overview_title: "Dns-Private",
      run_benchmark: "تست سرعت سرورها",
      apply_restart: "اعمال و ری‌استارت",
      strip_engine: "موتور DNS",
      strip_profile: "پروفایل گیمینگ",
      strip_access: "محافظ دسترسی",
      strip_doh: "لینک رمزنگاری DoH",
      kpi_qps: "کوئری در ثانیه",
      kpi_latency: "میانگین تاخیر",
      kpi_cache: "نرخ کش",
      kpi_blocked: "مسدود / دراپ",
      kpi_system: "مصرف سرور",
      chart_live_title: "نمودار زنده ترافیک DNS",
      rolling_window: "بازه ۶۰ نمونه اخیر",
      cache_latency_title: "کش و توزیع تاخیر",
      live_label: "زنده",
      recent_queries_title: "آخرین کوئری‌های DNS",
      view_all: "مشاهده همه",
      top_domains_title: "دامنه‌های پرتکرار",
      upstreams_link: "آپ‌استریم‌ها",
      copy_btn: "کپی",
      queries_title: "جریان زنده کوئری‌ها",
      queries_sub: "مانیتورینگ لحظه‌ای درخواست‌های DNS و تست‌های پنل.",
      upstreams_title: "آپ‌استریم‌ها و بنچمارک گیمینگ",
      upstreams_sub: "اندازه‌گیری پینگ و جیتر واقعی از سرور به DNSهای گیمینگ و ضدتحریم.",
      routing_title: "روتینگ گیم و رکوردهای محلی",
      routing_sub: "پک‌های بازی، فیلتر IPv6 و رکوردهای اختصاصی با تاخیر صفر.",
      access_title: "لیست سفید IP و DDNS",
      access_sub: "جلوگیری از سوءاستفاده Open Resolver با محدودیت IP و QPS.",
      clients_title: "اتصال دستگاه‌ها و تست زنده",
      clients_sub: "لینک‌های DoH/DoT، پروفایل آیفون/ویندوز و تست مستقیم DNS.",
      settings_title: "تنظیمات و سیستم",
      settings_sub: "دامنه، پورت‌های TLS، کنترل سرویس‌ها، امنیت پنل و پیش‌نمایش کانفیگ.",
    },
  };

  const SUN_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" stroke-linecap="round"/></svg>';
  const MOON_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" stroke-linecap="round" stroke-linejoin="round"/></svg>';

  const state = {
    view: "overview",
    lang: "en",
    theme: localStorage.getItem("dns_private_theme") || "dark",
    metric: "qps",
    qFilter: "all",
    qSearch: "",
    streamPaused: false,
    sse: null,
    overview: null,
    telemetry: null,
    upstreams: null,
    routing: null,
    access: null,
    clients: null,
    settings: null,
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => [...document.querySelectorAll(sel)];
  const esc = (v) =>
    String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  let toastTimer = null;
  function toast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 3200);
  }

  async function copyText(val) {
    try {
      await navigator.clipboard.writeText(val);
      toast("Copied to clipboard");
    } catch {
      toast("Copy failed");
    }
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    if (res.status === 401) {
      showLogin();
      throw new Error("Unauthorized");
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.detail || `Request failed (${res.status})`);
    }
    return data;
  }

  function applyTheme(theme) {
    state.theme = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    localStorage.setItem("dns_private_theme", state.theme);
    const icon = state.theme === "dark" ? SUN_SVG : MOON_SVG;
    if ($("#theme-toggle")) $("#theme-toggle").innerHTML = icon;
    if ($("#m-theme-btn")) $("#m-theme-btn").innerHTML = icon;
    if (state.telemetry) renderOverviewCharts();
  }

  function applyLang(lang) {
    state.lang = lang === "fa" ? "fa" : "en";
    document.documentElement.lang = state.lang;
    document.documentElement.dir = state.lang === "fa" ? "rtl" : "ltr";
    const dict = I18N[state.lang];
    $$("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (dict[key]) el.textContent = dict[key];
    });
    const nextLabel = state.lang === "en" ? "FA" : "EN";
    if ($("#lang-toggle")) $("#lang-toggle").textContent = nextLabel;
    if ($("#m-lang-btn")) $("#m-lang-btn").textContent = nextLabel;
  }

  function openDrawer() {
    $("#mobile-drawer-backdrop").classList.remove("hidden");
    $("#mobile-drawer").classList.remove("hidden");
  }

  function closeDrawer() {
    $("#mobile-drawer-backdrop").classList.add("hidden");
    $("#mobile-drawer").classList.add("hidden");
  }

  function showLogin() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    closeDrawer();
    $("#app-shell").classList.add("hidden");
    $("#login-view").classList.remove("hidden");
  }

  function showApp() {
    $("#login-view").classList.add("hidden");
    $("#app-shell").classList.remove("hidden");
  }

  function switchView(view) {
    state.view = view;
    closeDrawer();
    $$(".view").forEach((v) => v.classList.add("hidden"));
    const target = $(`#view-${view}`);
    if (target) target.classList.remove("hidden");
    $$(".rail-btn[data-view], .mnav-btn[data-view], .drawer-item[data-view]").forEach((b) => {
      b.setAttribute("aria-current", b.dataset.view === view ? "page" : "false");
    });
    const moreBtn = $("#m-more-btn");
    if (moreBtn) {
      const inMore = ["upstreams", "access", "settings"].includes(view);
      moreBtn.setAttribute("aria-current", inMore ? "page" : "false");
    }
    loadViewData(view);
  }

  async function loadViewData(view) {
    try {
      if (view === "overview") {
        const data = await api("/api/overview");
        state.overview = data;
        state.telemetry = data.telemetry;
        renderOverview();
      } else if (view === "queries") {
        if (!state.telemetry) {
          const data = await api("/api/overview");
          state.overview = data;
          state.telemetry = data.telemetry;
        }
        renderQueriesView();
      } else if (view === "upstreams") {
        state.upstreams = await api("/api/upstreams");
        renderUpstreamsView();
      } else if (view === "routing") {
        state.routing = await api("/api/routing");
        renderRoutingView();
      } else if (view === "access") {
        state.access = await api("/api/access");
        renderAccessView();
      } else if (view === "clients") {
        state.clients = await api("/api/clients");
        renderClientsView();
      } else if (view === "settings") {
        state.settings = await api("/api/settings");
        renderSettingsView();
      }
    } catch (err) {
      if (err.message !== "Unauthorized") toast(err.message);
    }
  }

  function startStream() {
    if (state.sse) state.sse.close();
    const es = new EventSource("/api/stream");
    state.sse = es;
    es.addEventListener("telemetry", (ev) => {
      if (state.streamPaused) return;
      try {
        state.telemetry = JSON.parse(ev.data);
        if (state.view === "overview") renderOverviewTelemetry();
        if (state.view === "queries") renderQueriesView();
      } catch {}
    });
    es.onerror = () => {
      const stamp = $("#ov-stream-stamp");
      if (stamp) stamp.textContent = "Stream: Reconnecting...";
    };
  }

  function renderOverview() {
    const ov = state.overview;
    if (!ov) return;
    const srv = ov.server || {};
    const cfg = ov.config || {};
    const ep = ov.endpoints || {};
    const gaming = cfg.gaming || {};

    $("#ov-server-sub").textContent = `${srv.ip || "-"} · ${srv.country || "-"} · ${srv.isp || "-"} · ${srv.cpu_cores || 1} vCPU`;
    $("#strip-profile-val").textContent = gaming.profile || "competitive";
    $("#strip-profile-sub").textContent = `${gaming.block_ipv6_aaaa ? "IPv6 AAAA filtered" : "Dual-stack"} · EDNS ${gaming.edns_buffer_size || 1232}B`;

    const wlCount = (cfg.whitelist || []).length;
    const ddnsCount = (cfg.ddns_clients || []).length;
    $("#strip-access-val").textContent = `${wlCount} ${wlCount === 1 ? "CIDR" : "CIDRs"} · ${ddnsCount} DDNS`;
    $("#strip-access-sub").textContent = `Max ${gaming.max_qps_per_ip || 150} QPS/IP`;
    $("#strip-doh-val").textContent = cfg.doh_enabled ? (cfg.require_doh_secret ? "Secret path active" : "Public /dns-query") : "Disabled";
    $("#strip-doh-sub").textContent = ep.doh_url || "-";
    $("#strip-doh-copy").dataset.copy = ep.doh_url || "";

    renderOverviewTelemetry();
  }

  function renderOverviewTelemetry() {
    const t = state.telemetry;
    if (!t) return;
    const dns = t.dns || {};
    const sys = t.system || {};
    const stack = t.stack || {};

    const pill = $("#ov-status-pill");
    const applyBtn = $("#ov-apply-btn");
    const isFa = state.lang === "fa";
    if (dns.running) {
      pill.textContent = isFa ? "موتور: فعال" : "Engine: Running";
      pill.className = "pill pos";
      if (applyBtn) applyBtn.textContent = isFa ? "اعمال و ری‌استارت" : "Apply & restart";
    } else {
      pill.textContent = isFa ? "موتور: آماده به کار" : "Engine: Standby";
      pill.className = "pill warn";
      if (applyBtn) applyBtn.textContent = isFa ? "راه‌اندازی DNS" : "Start DNS stack";
    }
    $("#ov-stream-stamp").textContent = `Stream: Live · ${t.time_label || "-"} UTC`;

    const ddState = stack.dnsdist?.active ? "dnsdist up" : "dnsdist off";
    const ubState = stack.unbound?.active ? "unbound up" : "unbound off";
    $("#strip-engine-val").textContent = `${ddState} · ${ubState}`;
    $("#strip-engine-sub").textContent = `Ports ${stack.ports?.dns || 53} / ${stack.ports?.dot || 853} / ${stack.ports?.doh || 443}`;

    $("#kpi-qps-val").textContent = String(dns.qps ?? 0);
    $("#kpi-qps-sub").textContent = `${Charts.fmt.int(dns.total_queries || 0)} total`;
    $("#kpi-lat-val").innerHTML = `${esc(dns.avg_latency_ms ?? 0)}<small>ms</small>`;
    $("#kpi-cache-val").innerHTML = `${esc(dns.cache_hit_rate ?? 0)}<small>%</small>`;
    $("#kpi-cache-sub").textContent = `${Charts.fmt.int(dns.cache_hits || 0)} hits`;
    $("#kpi-blocked-val").textContent = Charts.fmt.int(dns.blocked || 0);
    $("#kpi-sys-val").innerHTML = `${esc(sys.cpu_percent ?? 0)}<small>%</small>`;
    $("#kpi-sys-sub").textContent = `RAM ${Math.round(sys.ram_used_mb || 0)} / ${Math.round(sys.ram_total_mb || 0)} MB`;

    renderOverviewCharts();
    renderRecentQueriesTable();
    renderTopDomains();
  }

  function renderOverviewCharts() {
    const t = state.telemetry;
    if (!t) return;
    const hist = t.history || [];
    const labels = hist.map((h) => h.time);
    const isFa = state.lang === "fa";
    const metricMap = {
      qps: { title: isFa ? "نمودار زنده ترافیک DNS" : "Live query throughput", values: hist.map((h) => h.qps), fmt: Charts.fmt.qps, integerFloor: true },
      latency_ms: { title: isFa ? "میانگین تاخیر DNS" : "Average DNS latency", values: hist.map((h) => h.latency_ms), fmt: Charts.fmt.ms, integerFloor: false },
      cache_hit_rate: { title: isFa ? "نرخ کش" : "Cache hit ratio", values: hist.map((h) => h.cache_hit_rate), fmt: Charts.fmt.pct, integerFloor: false },
      blocked: { title: isFa ? "کوئری‌های مسدودشده" : "Blocked & dropped queries", values: hist.map((h) => h.blocked), fmt: Charts.fmt.int, integerFloor: true },
      cpu: { title: isFa ? "مصرف پردازنده سرور" : "System CPU load", values: hist.map(() => t.system?.cpu_percent || 0), fmt: Charts.fmt.pct, integerFloor: false },
    };
    const spec = metricMap[state.metric] || metricMap.qps;
    $("#main-chart-title").textContent = spec.title;
    Charts.line($("#ov-main-chart"), {
      labels,
      values: spec.values,
      format: spec.fmt,
      height: 210,
      integerFloor: spec.integerFloor,
    });

    const dns = t.dns || {};
    const hitPct = Number(dns.cache_hit_rate || 0);
    Charts.ring($("#ov-cache-ring"), { value: hitPct / 100, label: `${hitPct}%`, sub: "cache hit", size: 118 });

    const b = dns.latency_buckets || {};
    $("#ov-latency-kv").innerHTML = `
      <div class="kv-row"><span>&lt; 1 ms</span><span>${Charts.fmt.int(b.lt1 || 0)}</span></div>
      <div class="kv-row"><span>1 - 10 ms</span><span>${Charts.fmt.int(b["1_10"] || 0)}</span></div>
      <div class="kv-row"><span>10 - 50 ms</span><span>${Charts.fmt.int(b["10_50"] || 0)}</span></div>
      <div class="kv-row"><span>50+ ms</span><span>${Charts.fmt.int((b["50_100"] || 0) + (b["100p"] || 0))}</span></div>
    `;

    const ub = dns.unbound || {};
    const upCount = (dns.upstream_states || []).filter((u) => u.state === "up").length;
    const upTotal = (dns.upstream_states || []).length;
    $("#ov-sys-kv").innerHTML = `
      <div class="kv-row"><span>${isFa ? "پیش‌بارگذاری Unbound" : "Unbound prefetch"}</span><span class="num">${Charts.fmt.int(ub.prefetch || 0)}</span></div>
      <div class="kv-row"><span>${isFa ? "آپ‌استریم‌های فعال" : "Active upstreams"}</span><span class="num">${upTotal ? `${upCount} / ${upTotal}` : (isFa ? "آماده به کار" : "Standby")}</span></div>
    `;
  }

  function renderRecentQueriesTable() {
    const wrap = $("#ov-recent-wrap");
    const rows = (state.telemetry?.recent_queries || []).slice(0, 6);
    if (!rows.length) {
      const running = state.telemetry?.dns?.running;
      const isFa = state.lang === "fa";
      wrap.innerHTML = running
        ? `<div class="empty">${isFa ? "هنوز کوئری ثبت نشده است. از بخش کلاینت‌ها یک تست اجرا کنید." : "No queries captured yet. Run a lookup in Clients or send DNS traffic to port 53."}</div>`
        : `<div class="empty">${isFa ? "موتور DNS در حالت آماده به کار است. سرویس را راه‌اندازی کنید یا در بخش کلاینت‌ها تست بگیرید." : "DNS engine is in standby. Start the stack or run a lookup test in Clients."}</div>`;
      return;
    }
    wrap.innerHTML = `
      <table>
        <thead><tr><th>Time</th><th>Domain</th><th>Type</th><th>Client</th><th class="n">Latency</th><th class="n">Status</th></tr></thead>
        <tbody>
          ${rows
            .map(
              (r) => `<tr>
                <td class="num">${esc(r.time)}</td>
                <td class="truncate">${esc(r.domain)}</td>
                <td>${esc(r.qtype)}</td>
                <td class="num">${esc(r.client)}</td>
                <td class="n num">${esc(r.latency_ms)} ms</td>
                <td class="n"><span class="pill ${r.status === "blocked" ? "neg" : r.status === "cached" ? "pos" : ""}">${esc(r.rcode)}</span></td>
              </tr>`
            )
            .join("")}
        </tbody>
      </table>
    `;
  }

  function renderTopDomains() {
    const rows = (state.telemetry?.top_domains || []).map((d) => ({ label: d.label, value: d.count }));
    const emptyText = state.lang === "fa"
      ? "دامنه‌های پرتکرار پس از دریافت ترافیک DNS نمایش داده می‌شوند."
      : "Top domains appear once dnsdist handles traffic.";
    Charts.barList($("#ov-top-domains"), rows, { emptyText });
  }

  function renderQueriesView() {
    const all = state.telemetry?.recent_queries || [];
    const q = state.qSearch.trim().toLowerCase();
    const filtered = all.filter((r) => {
      if (state.qFilter !== "all" && r.status !== state.qFilter) return false;
      if (q && !`${r.domain} ${r.client} ${r.qtype} ${r.rcode}`.toLowerCase().includes(q)) return false;
      return true;
    });
    $("#q-count").textContent = `${filtered.length} queries`;
    const wrap = $("#q-table-wrap");
    if (!filtered.length) {
      wrap.innerHTML = '<div class="empty">No matching queries in the current ringbuffer.</div>';
      return;
    }
    wrap.innerHTML = `
      <table>
        <thead><tr><th>Time</th><th>Domain</th><th>Type</th><th>Client</th><th>Upstream</th><th class="n">Latency</th><th class="n">Status</th></tr></thead>
        <tbody>
          ${filtered
            .map(
              (r) => `<tr>
                <td class="num">${esc(r.time)}</td>
                <td class="truncate">${esc(r.domain)}</td>
                <td>${esc(r.qtype)}</td>
                <td class="num">${esc(r.client)}</td>
                <td class="num">${esc(r.server)}</td>
                <td class="n num">${esc(r.latency_ms)} ms</td>
                <td class="n"><span class="pill ${r.status === "blocked" ? "neg" : r.status === "cached" ? "pos" : ""}">${esc(r.rcode)}</span></td>
              </tr>`
            )
            .join("")}
        </tbody>
      </table>
    `;
  }

  function renderUpstreamsView() {
    const data = state.upstreams;
    if (!data) return;
    $("#up-policy-select").value = data.routing_policy || "leastOutstanding";
    const bench = data.last_benchmark || {};
    const results = bench.results || [];
    $("#up-bench-stamp").textContent = bench.timestamp ? `Last run: ${bench.timestamp}` : "Not benchmarked yet";

    const reachable = results.filter((r) => r.reachable);
    Charts.bars($("#up-bench-chart"), {
      labels: reachable.map((r) => r.name),
      values: reachable.map((r) => r.avg_ms),
      highlight: 0,
      format: Charts.fmt.ms,
      height: 190,
    });

    const benchById = Object.fromEntries(results.map((r) => [r.id, r]));
    $("#up-table-wrap").innerHTML = `
      <table>
        <thead><tr><th>Resolver</th><th>Address</th><th>Pool</th><th class="n">Avg</th><th class="n">Jitter</th><th class="n">Loss</th><th>Enabled</th><th></th></tr></thead>
        <tbody>
          ${data.upstreams
            .map((u) => {
              const b = benchById[u.id];
              const avg = b ? (b.reachable ? `${b.avg_ms} ms` : "Timeout") : "-";
              const jit = b && b.reachable ? `${b.jitter_ms} ms` : "-";
              const loss = b ? `${b.loss_pct}%` : "-";
              return `<tr>
                <td>${esc(u.name)}<span class="cell-sub">${esc(u.category)}</span></td>
                <td class="num">${esc(u.address)}:${esc(u.port)}</td>
                <td>
                  <select class="input up-pool-sel" data-id="${esc(u.id)}" style="height:30px">
                    ${["fast", "gaming", "anti-sanction", "privacy"]
                      .map((p) => `<option value="${p}" ${u.pool === p ? "selected" : ""}>${p}</option>`)
                      .join("")}
                  </select>
                </td>
                <td class="n num">${esc(avg)}</td>
                <td class="n num">${esc(jit)}</td>
                <td class="n num">${esc(loss)}</td>
                <td><input class="switch up-toggle" type="checkbox" data-id="${esc(u.id)}" ${u.enabled ? "checked" : ""}></td>
                <td class="n">${u.id.startsWith("custom-") ? `<button class="btn sm danger up-del" data-id="${esc(u.id)}" type="button">Remove</button>` : ""}</td>
              </tr>`;
            })
            .join("")}
        </tbody>
      </table>
    `;

    $$(".up-toggle").forEach((el) =>
      el.addEventListener("change", async () => {
        await api(`/api/upstreams/${el.dataset.id}`, { method: "PATCH", body: JSON.stringify({ enabled: el.checked }) });
        toast("Upstream updated");
      })
    );
    $$(".up-pool-sel").forEach((el) =>
      el.addEventListener("change", async () => {
        await api(`/api/upstreams/${el.dataset.id}`, { method: "PATCH", body: JSON.stringify({ pool: el.value }) });
        toast("Upstream pool updated");
      })
    );
    $$(".up-del").forEach((el) =>
      el.addEventListener("click", async () => {
        await api(`/api/upstreams/${el.dataset.id}`, { method: "DELETE" });
        loadViewData("upstreams");
        toast("Upstream removed");
      })
    );
  }

  function renderRoutingView() {
    const data = state.routing;
    if (!data) return;
    const g = data.gaming || {};
    $("#rt-profile-select").value = g.profile || "competitive";

    const toggles = [
      ["block_ipv6_aaaa", "Filter IPv6 (AAAA)", "Return empty NOERROR for AAAA to prevent broken IPv6 game routes."],
      ["prefetch", "Unbound prefetch", "Refresh popular game domains before TTL expires for 0 ms hits."],
      ["serve_expired", "Serve expired cache", "Return stale cache immediately during brief upstream hiccups."],
      ["use_unbound_cache", "Use Unbound local cache", "Chain dnsdist packet cache with Unbound recursive cache."],
      ["kernel_tuning", "Kernel UDP & BBR tuning", "Increase Linux UDP socket buffers and enable BBR congestion control."],
    ];
    $("#rt-toggles").innerHTML = toggles
      .map(
        ([key, title, desc]) => `
        <div class="switch-row">
          <div><div class="switch-title">${esc(title)}</div><div class="switch-desc">${esc(desc)}</div></div>
          <input class="switch rt-g-toggle" type="checkbox" data-key="${key}" ${g[key] ? "checked" : ""}>
        </div>`
      )
      .join("");

    $$(".rt-g-toggle").forEach((el) =>
      el.addEventListener("change", async () => {
        await api("/api/routing/gaming", { method: "PATCH", body: JSON.stringify({ [el.dataset.key]: el.checked }) });
        toast("Gaming setting saved");
      })
    );

    $("#rt-packs-wrap").innerHTML = `
      <table>
        <thead><tr><th>Game pack</th><th>Pool</th><th>Override IP</th><th class="n">Enabled</th></tr></thead>
        <tbody>
          ${data.game_packs
            .map(
              (p) => `<tr>
                <td>${esc(p.name)}<span class="cell-sub">${esc(p.domains.slice(0, 3).join(", "))}</span></td>
                <td>
                  <select class="input pk-pool" data-id="${esc(p.id)}" style="height:30px">
                    ${["fast", "gaming", "anti-sanction", "unbound"]
                      .map((pool) => `<option value="${pool}" ${p.target_pool === pool ? "selected" : ""}>${pool}</option>`)
                      .join("")}
                  </select>
                </td>
                <td><input class="input num pk-ip" data-id="${esc(p.id)}" value="${esc(p.override_ip || "")}" placeholder="Optional IP" style="height:30px;width:130px"></td>
                <td class="n"><input class="switch pk-toggle" type="checkbox" data-id="${esc(p.id)}" ${p.enabled ? "checked" : ""}></td>
              </tr>`
            )
            .join("")}
        </tbody>
      </table>
    `;

    $$(".pk-toggle").forEach((el) =>
      el.addEventListener("change", async () => {
        await api(`/api/routing/packs/${el.dataset.id}`, { method: "PATCH", body: JSON.stringify({ enabled: el.checked }) });
        toast("Game pack updated");
      })
    );
    $$(".pk-pool").forEach((el) =>
      el.addEventListener("change", async () => {
        await api(`/api/routing/packs/${el.dataset.id}`, { method: "PATCH", body: JSON.stringify({ target_pool: el.value }) });
        toast("Game pack pool updated");
      })
    );
    $$(".pk-ip").forEach((el) =>
      el.addEventListener("change", async () => {
        try {
          await api(`/api/routing/packs/${el.dataset.id}`, { method: "PATCH", body: JSON.stringify({ override_ip: el.value }) });
          toast("Override IP saved");
        } catch (err) {
          toast(err.message);
        }
      })
    );

    const customWrap = $("#rt-custom-wrap");
    if (!data.custom_routes.length) {
      customWrap.innerHTML = '<div class="empty">No custom split-DNS rules added.</div>';
    } else {
      customWrap.innerHTML = `
        <table>
          <thead><tr><th>Domain</th><th>Action</th><th>Target</th><th></th></tr></thead>
          <tbody>
            ${data.custom_routes
              .map(
                (r) => `<tr>
                  <td>${esc(r.domain)}</td>
                  <td><span class="pill">${esc(r.action)}</span></td>
                  <td class="num">${esc(r.target)}</td>
                  <td class="n"><button class="btn sm danger rt-del-custom" data-id="${esc(r.id)}" type="button">Remove</button></td>
                </tr>`
              )
              .join("")}
          </tbody>
        </table>
      `;
      $$(".rt-del-custom").forEach((b) =>
        b.addEventListener("click", async () => {
          await api(`/api/routing/custom/${b.dataset.id}`, { method: "DELETE" });
          loadViewData("routing");
          toast("Rule removed");
        })
      );
    }

    const recWrap = $("#rt-rec-wrap");
    if (!data.local_records.length) {
      recWrap.innerHTML = '<div class="empty">No local DNS records configured.</div>';
    } else {
      recWrap.innerHTML = `
        <table>
          <thead><tr><th>Host</th><th>Type</th><th>Value</th><th class="n">TTL</th><th></th></tr></thead>
          <tbody>
            ${data.local_records
              .map(
                (r) => `<tr>
                  <td>${esc(r.name)}</td>
                  <td><span class="pill">${esc(r.rtype)}</span></td>
                  <td class="num">${esc(r.value)}</td>
                  <td class="n num">${esc(r.ttl)}</td>
                  <td class="n"><button class="btn sm danger rt-del-rec" data-id="${esc(r.id)}" type="button">Remove</button></td>
                </tr>`
              )
              .join("")}
          </tbody>
        </table>
      `;
      $$(".rt-del-rec").forEach((b) =>
        b.addEventListener("click", async () => {
          await api(`/api/routing/records/${b.dataset.id}`, { method: "DELETE" });
          loadViewData("routing");
          toast("Record removed");
        })
      );
    }
  }

  function renderAccessView() {
    const data = state.access;
    if (!data) return;
    $("#ac-my-ip-meta").textContent = `Your IP: ${data.client_ip}`;
    $("#ac-max-qps").value = data.gaming?.max_qps_per_ip || 150;
    $("#ac-dyn-qps").value = data.gaming?.dyn_block_qps || 300;
    $("#ac-drop-any").checked = Boolean(data.gaming?.drop_any ?? true);

    $("#ac-wl-wrap").innerHTML = `
      <table>
        <thead><tr><th>Allowed CIDR</th><th class="n">Action</th></tr></thead>
        <tbody>
          ${data.whitelist
            .map(
              (c) => `<tr>
                <td class="num">${esc(c)}</td>
                <td class="n">${c === "127.0.0.1/32" ? '<span class="pill">Loopback</span>' : `<button class="btn sm danger ac-del-wl" data-cidr="${esc(c)}" type="button">Remove</button>`}</td>
              </tr>`
            )
            .join("")}
        </tbody>
      </table>
    `;
    $$(".ac-del-wl").forEach((b) =>
      b.addEventListener("click", async () => {
        await api(`/api/access/whitelist?cidr=${encodeURIComponent(b.dataset.cidr)}`, { method: "DELETE" });
        loadViewData("access");
        toast("IP removed from whitelist");
      })
    );

    const ddnsWrap = $("#ac-ddns-wrap");
    if (!data.ddns_clients.length) {
      ddnsWrap.innerHTML = '<div class="empty">No DDNS hostnames configured.</div>';
    } else {
      ddnsWrap.innerHTML = `
        <table>
          <thead><tr><th>Hostname</th><th>Resolved IP</th><th></th></tr></thead>
          <tbody>
            ${data.ddns_clients
              .map(
                (d) => `<tr>
                  <td>${esc(d.hostname)}<span class="cell-sub">${esc(d.label)}</span></td>
                  <td class="num">${esc(d.resolved_ip || d.last_error || "Pending")}</td>
                  <td class="n"><button class="btn sm danger ac-del-ddns" data-id="${esc(d.id)}" type="button">Remove</button></td>
                </tr>`
              )
              .join("")}
          </tbody>
        </table>
      `;
      $$(".ac-del-ddns").forEach((b) =>
        b.addEventListener("click", async () => {
          await api(`/api/access/ddns/${b.dataset.id}`, { method: "DELETE" });
          loadViewData("access");
          toast("DDNS client removed");
        })
      );
    }
  }

  function renderClientsView() {
    const data = state.clients;
    if (!data) return;
    const ep = data.endpoints || {};
    const items = [
      ["Standard DNS (IPv4)", ep.dns_address],
      ["DoH Secret URL", ep.doh_url],
      ["DoT Hostname", ep.dot_hostname],
    ];
    $("#cl-endpoints").innerHTML = items
      .map(
        ([label, val]) => `
        <div class="field">
          <label>${esc(label)}</label>
          <div class="code-box">
            <code>${esc(val)}</code>
            <button class="btn sm copy-btn" data-copy="${esc(val)}" type="button">Copy</button>
          </div>
        </div>`
      )
      .join("");

    $$(".copy-btn").forEach((b) => b.addEventListener("click", () => copyText(b.dataset.copy)));

    $("#cl-guides").innerHTML = (data.platforms || [])
      .map(
        (p) => `
        <div class="panel span-6">
          <div class="panel-head"><h2>${esc(p.name)}</h2></div>
          <ol class="guide-list">
            ${p.steps.map((s) => `<li>${esc(s)}</li>`).join("")}
          </ol>
        </div>`
      )
      .join("");
  }

  function renderSettingsView() {
    const data = state.settings;
    if (!data) return;
    const cfg = data.config || {};
    $("#st-domain").value = cfg.domain || "";
    $("#st-ip").value = cfg.server_ip || "";
    $("#st-dns-port").value = cfg.dns_port || 53;
    $("#st-doh-port").value = cfg.doh_port || 443;
    $("#st-dot-port").value = cfg.dot_port || 853;
    $("#st-lang").value = cfg.panel?.language || "en";
    $("#st-doh-en").checked = Boolean(cfg.doh_enabled);
    $("#st-doh-sec").checked = Boolean(cfg.require_doh_secret);
    $("#st-dot-en").checked = Boolean(cfg.dot_enabled);
    $("#st-prev-dnsdist").textContent = data.previews?.dnsdist || "";
    $("#st-prev-unbound").textContent = data.previews?.unbound || "";
  }

  function bindEvents() {
    $("#login-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const errBox = $("#login-error");
      errBox.classList.add("hidden");
      try {
        const res = await api("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ username: $("#login-user").value, password: $("#login-pass").value }),
        });
        applyLang(res.language || "en");
        showApp();
        startStream();
        switchView("overview");
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    });

    const doLogout = async () => {
      await api("/api/auth/logout", { method: "POST" }).catch(() => {});
      showLogin();
    };
    $("#logout-btn").addEventListener("click", doLogout);
    $("#m-drawer-logout").addEventListener("click", doLogout);

    $$(".rail-btn[data-view], .mnav-btn[data-view], .drawer-item[data-view]").forEach((b) =>
      b.addEventListener("click", () => switchView(b.dataset.view))
    );
    $$("[data-jump]").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.jump)));

    $("#m-more-btn").addEventListener("click", openDrawer);
    $("#m-menu-btn").addEventListener("click", openDrawer);
    $("#m-drawer-close").addEventListener("click", closeDrawer);
    $("#mobile-drawer-backdrop").addEventListener("click", closeDrawer);

    $("#strip-doh-copy").addEventListener("click", () => {
      const val = $("#strip-doh-copy").dataset.copy;
      if (val) copyText(val);
    });

    $$(".kpis .kpi").forEach((k) =>
      k.addEventListener("click", () => {
        state.metric = k.dataset.metric;
        $$(".kpis .kpi").forEach((x) => x.setAttribute("aria-selected", x === k ? "true" : "false"));
        renderOverviewCharts();
      })
    );

    const toggleLang = async () => {
      const next = state.lang === "en" ? "fa" : "en";
      applyLang(next);
      if (state.view === "overview" && state.overview) renderOverview();
      await api("/api/settings", { method: "PATCH", body: JSON.stringify({ language: next }) }).catch(() => {});
    };
    $("#lang-toggle").addEventListener("click", toggleLang);
    $("#m-lang-btn").addEventListener("click", toggleLang);

    const toggleTheme = () => applyTheme(state.theme === "dark" ? "light" : "dark");
    $("#theme-toggle").addEventListener("click", toggleTheme);
    $("#m-theme-btn").addEventListener("click", toggleTheme);

    $("#ov-bench-btn").addEventListener("click", async () => {
      toast("Running upstream benchmark...");
      await api("/api/benchmark", { method: "POST", body: JSON.stringify({ rounds: 3 }) });
      toast("Benchmark complete");
      switchView("upstreams");
    });

    $("#ov-apply-btn").addEventListener("click", async () => {
      try {
        const running = state.telemetry?.dns?.running;
        await api(`/api/system/service/${running ? "apply" : "install"}`, { method: "POST" });
        toast(running ? "Configs applied and services restarted" : "DNS stack started");
        loadViewData("overview");
      } catch (err) {
        toast(err.message);
      }
    });

    // Queries view
    $$("[data-qfilter]").forEach((b) =>
      b.addEventListener("click", () => {
        state.qFilter = b.dataset.qfilter;
        $$("[data-qfilter]").forEach((x) => x.setAttribute("aria-selected", x === b ? "true" : "false"));
        renderQueriesView();
      })
    );
    $("#q-search").addEventListener("input", (ev) => {
      state.qSearch = ev.target.value;
      renderQueriesView();
    });
    $("#q-pause-btn").addEventListener("click", () => {
      state.streamPaused = !state.streamPaused;
      $("#q-pause-btn").textContent = state.streamPaused ? "Resume stream" : "Pause stream";
    });
    $("#q-probe-btn").addEventListener("click", async () => {
      const res = await api("/api/tools/dns-test", {
        method: "POST",
        body: JSON.stringify({ domain: "riotgames.com", qtype: "A", target: "local" }),
      });
      toast(`riotgames.com -> ${res.result.rcode} (${res.result.latency_ms} ms)`);
      loadViewData("overview");
    });

    // Upstreams view
    $("#up-run-bench").addEventListener("click", async () => {
      toast("Benchmarking all upstreams...");
      const res = await api("/api/benchmark", { method: "POST", body: JSON.stringify({ rounds: 3 }) });
      state.upstreams.last_benchmark = res.benchmark;
      renderUpstreamsView();
      toast("Benchmark finished");
    });
    $("#up-apply-fastest").addEventListener("click", async () => {
      const res = await api("/api/upstreams/apply-fastest", { method: "POST" });
      toast(`Enabled fastest: ${res.selected.join(", ")}`);
      loadViewData("upstreams");
    });
    $("#up-policy-select").addEventListener("change", async (ev) => {
      await api("/api/routing/gaming", { method: "PATCH", body: JSON.stringify({ routing_policy: ev.target.value }) });
      toast("Routing policy updated");
    });
    $("#up-add-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        await api("/api/upstreams", {
          method: "POST",
          body: JSON.stringify({
            name: $("#up-name").value,
            address: $("#up-addr").value,
            port: Number($("#up-port").value),
            pool: $("#up-pool").value,
          }),
        });
        ev.target.reset();
        $("#up-port").value = "53";
        loadViewData("upstreams");
        toast("Upstream added");
      } catch (err) {
        toast(err.message);
      }
    });

    // Routing view
    $("#rt-profile-select").addEventListener("change", async (ev) => {
      await api("/api/routing/gaming", { method: "PATCH", body: JSON.stringify({ profile: ev.target.value }) });
      loadViewData("routing");
      toast("Gaming profile applied");
    });
    $("#rt-custom-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        await api("/api/routing/custom", {
          method: "POST",
          body: JSON.stringify({
            domain: $("#rt-custom-dom").value,
            action: $("#rt-custom-act").value,
            target: $("#rt-custom-tgt").value,
          }),
        });
        ev.target.reset();
        loadViewData("routing");
        toast("Split-DNS rule added");
      } catch (err) {
        toast(err.message);
      }
    });
    $("#rt-rec-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        await api("/api/routing/records", {
          method: "POST",
          body: JSON.stringify({
            name: $("#rt-rec-name").value,
            rtype: $("#rt-rec-type").value,
            value: $("#rt-rec-val").value,
          }),
        });
        ev.target.reset();
        loadViewData("routing");
        toast("Local DNS record added");
      } catch (err) {
        toast(err.message);
      }
    });

    // Access view
    $("#ac-add-my-ip").addEventListener("click", async () => {
      const ip = state.access?.client_ip;
      if (!ip) return;
      await api("/api/access/whitelist", { method: "POST", body: JSON.stringify({ cidr: ip }) });
      loadViewData("access");
      toast(`Whitelisted ${ip}`);
    });
    $("#ac-wl-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        await api("/api/access/whitelist", { method: "POST", body: JSON.stringify({ cidr: $("#ac-wl-input").value }) });
        ev.target.reset();
        loadViewData("access");
        toast("IP added to whitelist");
      } catch (err) {
        toast(err.message);
      }
    });
    $("#ac-ddns-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        await api("/api/access/ddns", {
          method: "POST",
          body: JSON.stringify({ hostname: $("#ac-ddns-host").value, label: $("#ac-ddns-label").value }),
        });
        ev.target.reset();
        loadViewData("access");
        toast("DDNS client added");
      } catch (err) {
        toast(err.message);
      }
    });
    $("#ac-ddns-sync").addEventListener("click", async () => {
      await api("/api/access/ddns/sync", { method: "POST" });
      loadViewData("access");
      toast("DDNS synced");
    });
    $("#ac-rate-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      await api("/api/routing/gaming", {
        method: "PATCH",
        body: JSON.stringify({
          max_qps_per_ip: Number($("#ac-max-qps").value),
          dyn_block_qps: Number($("#ac-dyn-qps").value),
          drop_any: $("#ac-drop-any").checked,
        }),
      });
      toast("Rate limits saved");
    });

    // Clients view
    $("#cl-rotate-btn").addEventListener("click", async () => {
      await api("/api/clients/rotate-secret", { method: "POST" });
      loadViewData("clients");
      toast("DoH secret path rotated");
    });
    $("#cl-test-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const box = $("#cl-test-result");
      box.innerHTML = '<div class="panel-meta">Querying...</div>';
      try {
        const res = await api("/api/tools/dns-test", {
          method: "POST",
          body: JSON.stringify({
            domain: $("#cl-test-dom").value,
            qtype: $("#cl-test-type").value,
            target: "local",
          }),
        });
        const r = res.result;
        const ans = (r.answers || []).map((a) => `${a.type} ${a.value} (TTL ${a.ttl}s)`).join("<br>") || r.error || "No records";
        box.innerHTML = `
          <div class="code-box" style="display:grid;gap:6px">
            <div><span class="pill ${r.ok ? "pos" : "neg"}">${esc(r.rcode)}</span> <span class="num">${esc(r.latency_ms)} ms</span> via <code>${esc(res.target)}</code></div>
            <div class="num" style="font-size:12px">${ans}</div>
          </div>
        `;
      } catch (err) {
        box.innerHTML = `<div class="login-error">${esc(err.message)}</div>`;
      }
    });

    // Settings view
    $("#st-copy-dnsdist").addEventListener("click", () => copyText($("#st-prev-dnsdist").textContent));
    $("#st-copy-unbound").addEventListener("click", () => copyText($("#st-prev-unbound").textContent));
    $("#st-node-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const res = await api("/api/settings", {
          method: "PATCH",
          body: JSON.stringify({
            domain: $("#st-domain").value,
            server_ip: $("#st-ip").value,
            dns_port: Number($("#st-dns-port").value),
            doh_port: Number($("#st-doh-port").value),
            dot_port: Number($("#st-dot-port").value),
            language: $("#st-lang").value,
            doh_enabled: $("#st-doh-en").checked,
            require_doh_secret: $("#st-doh-sec").checked,
            dot_enabled: $("#st-dot-en").checked,
          }),
        });
        applyLang(res.config.panel.language);
        loadViewData("settings");
        toast("Node settings saved");
      } catch (err) {
        toast(err.message);
      }
    });
    $("#st-pass-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        await api("/api/settings", { method: "PATCH", body: JSON.stringify({ new_password: $("#st-new-pass").value }) });
        ev.target.reset();
        toast("Password updated");
      } catch (err) {
        toast(err.message);
      }
    });
    $("#st-validate-btn").addEventListener("click", async () => {
      const res = await api("/api/system/service/validate", { method: "POST" });
      toast(res.validation.ok ? "Configs validated OK" : `Validation error: ${JSON.stringify(res.validation)}`);
    });
    $("#st-install-btn").addEventListener("click", async () => {
      toast("Installing / repairing DNS stack...");
      try {
        await api("/api/system/service/install", { method: "POST" });
        toast("DNS stack installed and running");
        loadViewData("overview");
      } catch (err) {
        toast(err.message);
      }
    });

    window.addEventListener("resize", () => {
      if (state.view === "overview" && state.telemetry) renderOverviewCharts();
      if (state.view === "upstreams" && state.upstreams) renderUpstreamsView();
    });
  }

  async function boot() {
    applyTheme(state.theme);
    bindEvents();
    try {
      const me = await api("/api/auth/me");
      applyLang(me.language || "en");
      if (me.authenticated) {
        showApp();
        startStream();
        switchView("overview");
      } else {
        showLogin();
      }
    } catch {
      showLogin();
    }
  }

  boot();
})();
