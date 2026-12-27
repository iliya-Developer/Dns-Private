/* Dns-Private SVG Charts — dependency-free, tabular-nums, responsive */
(() => {
  const NS = "http://www.w3.org/2000/svg";
  const MINUS = "\u2212";

  const css = (el, name, fb) => getComputedStyle(el).getPropertyValue(name).trim() || fb;
  const svg = (tag, attrs = {}, parent = null) => {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v != null) n.setAttribute(k, String(v));
    }
    if (parent) parent.appendChild(n);
    return n;
  };
  const text = (parent, str, attrs = {}) => {
    const t = svg("text", attrs, parent);
    t.textContent = str;
    return t;
  };
  const esc = (v) =>
    String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const fmt = {
    int: (v) => new Intl.NumberFormat("en", { maximumFractionDigits: 0 }).format(v),
    dec: (d = 1) => (v) => new Intl.NumberFormat("en", { minimumFractionDigits: d, maximumFractionDigits: d }).format(v),
    ms: (v) => `${new Intl.NumberFormat("en", { maximumFractionDigits: 1 }).format(v)} ms`,
    pct: (v) => `${new Intl.NumberFormat("en", { maximumFractionDigits: 1 }).format(v)}%`,
    qps: (v) => `${new Intl.NumberFormat("en", { maximumFractionDigits: v >= 10 || Number.isInteger(v) ? 0 : 1 }).format(v)}/s`,
  };

  function ticks(min, max, count = 4, integerFloor = false) {
    if (integerFloor && max <= count) {
      const out = [];
      for (let i = 0; i <= count; i++) out.push(i);
      return out;
    }
    if (max <= min) max = min + 1;
    const raw = (max - min) / count;
    const mag = 10 ** Math.floor(Math.log10(raw));
    const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw) || 10 * mag;
    const lo = Math.floor(min / step) * step;
    let hi = Math.ceil(max / step) * step;
    if (hi <= max) hi += step;
    const out = [];
    for (let v = lo; v <= hi + step / 2; v += step) out.push(+v.toFixed(6));
    return out;
  }

  function frame(el, h) {
    el.innerHTML = "";
    const w = Math.max(240, el.clientWidth || 560);
    const s = svg(
      "svg",
      {
        viewBox: `0 0 ${w} ${h}`,
        width: "100%",
        height: h,
        role: "img",
        style: "display:block;overflow:visible;font-variant-numeric:tabular-nums",
      },
      el
    );
    return { s, w, h };
  }

  function ensureTooltip(el) {
    let t = el.querySelector(".chart-tip");
    if (!t) {
      t = document.createElement("div");
      t.className = "chart-tip";
      if (getComputedStyle(el).position === "static") el.style.position = "relative";
      el.appendChild(t);
    }
    return t;
  }

  function line(el, { labels, values, format = fmt.dec(1), height = 210, colour = null, fill = true, integerFloor = false }) {
    if (!labels || !labels.length) {
      el.innerHTML = '<div class="empty">Waiting for live telemetry samples.</div>';
      return;
    }
    const draw = () => {
      const { s, w, h } = frame(el, height);
      const cleanVals = values.map((v) => (v == null || Number.isNaN(Number(v)) ? 0 : Number(v)));
      const rawMax = Math.max(0, ...cleanVals);
      const yt = ticks(0, integerFloor ? Math.max(4, rawMax) : Math.max(1, rawMax), 4, integerFloor);
      const padL = w < 420 ? 44 : 52;
      const padT = 10;
      const padB = 24;
      const padR = 8;
      const plotW = Math.max(40, w - padL - padR);
      const plotH = Math.max(40, h - padT - padB);
      const x = (i) => (labels.length <= 1 ? padL + plotW / 2 : padL + (i * plotW) / (labels.length - 1));
      const y = (v) => padT + plotH * (1 - (v - yt[0]) / Math.max(1e-6, yt[yt.length - 1] - yt[0]));

      const gridCol = css(el, "--grid", "#222224");
      const axisInk = css(el, "--muted", "#8a8c92");
      const lineCol = colour || css(el, "--accent", "#4a8ad6");

      const g = svg("g", {}, s);
      for (const v of yt) {
        const yy = y(v);
        svg("line", { x1: padL, x2: w - padR, y1: yy, y2: yy, stroke: gridCol, "stroke-width": 1 }, g);
        text(g, format(v), { x: padL - 8, y: yy + 4, "text-anchor": "end", "font-size": 11, fill: axisInk });
      }

      const maxLabels = Math.max(2, Math.min(6, Math.floor(plotW / 86)));
      if (labels.length === 1) {
        text(g, String(labels[0]), { x: padL + plotW / 2, y: h - 6, "text-anchor": "middle", "font-size": 11, fill: axisInk });
      } else {
        const indices = [];
        const seenText = new Set();
        for (let k = 0; k < maxLabels; k++) {
          const idx = Math.round((k * (labels.length - 1)) / (maxLabels - 1));
          const txt = String(labels[idx]);
          if (!indices.includes(idx) && !seenText.has(txt)) {
            indices.push(idx);
            seenText.add(txt);
          }
        }
        indices.forEach((idx, pos) => {
          const xx = x(idx);
          const anchor = indices.length === 1 ? "middle" : pos === 0 ? "start" : pos === indices.length - 1 ? "end" : "middle";
          text(g, String(labels[idx]), { x: xx, y: h - 6, "text-anchor": anchor, "font-size": 11, fill: axisInk });
        });
      }

      if (cleanVals.length === 1) {
        const cx = x(0);
        const cy = y(cleanVals[0]);
        svg("line", { x1: padL, x2: w - padR, y1: cy, y2: cy, stroke: lineCol, "stroke-width": 2, opacity: 0.45 }, g);
        svg("circle", { cx, cy, r: 4, fill: lineCol }, g);
      } else {
        const pts = cleanVals.map((v, i) => [x(i), y(v)]);
        const d = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join("");
        if (fill) {
          const areaD = `${d}L${pts[pts.length - 1][0].toFixed(1)} ${y(yt[0]).toFixed(1)}L${pts[0][0].toFixed(1)} ${y(yt[0]).toFixed(1)}Z`;
          svg("path", { d: areaD, fill: lineCol, opacity: 0.12 }, g);
        }
        svg("path", { d, fill: "none", stroke: lineCol, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }, g);
      }

      const tip = ensureTooltip(el);
      const rule = svg("line", { y1: padT, y2: h - padB, stroke: axisInk, "stroke-width": 1, opacity: 0 }, g);
      const dot = svg("circle", { r: 3.5, fill: css(el, "--surface", "#131217"), stroke: lineCol, "stroke-width": 2, opacity: 0 }, g);
      const hit = svg("rect", { x: padL, y: padT, width: plotW, height: plotH, fill: "transparent" }, s);

      hit.addEventListener("pointermove", (ev) => {
        const rect = s.getBoundingClientRect();
        const px = ((ev.clientX - rect.left) / Math.max(1, rect.width)) * w;
        const idx = labels.length <= 1 ? 0 : Math.max(0, Math.min(labels.length - 1, Math.round(((px - padL) / plotW) * (labels.length - 1))));
        const cx = x(idx);
        const cy = y(cleanVals[idx]);
        rule.setAttribute("x1", cx);
        rule.setAttribute("x2", cx);
        rule.setAttribute("opacity", "0.45");
        dot.setAttribute("cx", cx);
        dot.setAttribute("cy", cy);
        dot.setAttribute("opacity", "1");
        tip.innerHTML = `<div class="tip-time">${esc(labels[idx])}</div><div class="tip-val">${esc(format(cleanVals[idx]))}</div>`;
        const left = Math.min((cx / w) * rect.width + 10, Math.max(0, rect.width - 110));
        tip.style.left = `${Math.max(0, left)}px`;
        tip.style.top = "4px";
        tip.style.opacity = "1";
      });
      hit.addEventListener("pointerleave", () => {
        tip.style.opacity = "0";
        rule.setAttribute("opacity", "0");
        dot.setAttribute("opacity", "0");
      });
    };
    draw();
  }

  function bars(el, { labels, values, highlight = 0, format = fmt.ms, height = 200 }) {
    if (!labels || !labels.length) {
      el.innerHTML = '<div class="empty">Run a benchmark to compare upstream latency.</div>';
      return;
    }
    const draw = () => {
      const { s, w, h } = frame(el, height);
      const maxVal = Math.max(1, ...values);
      const yt = ticks(0, maxVal, 4);
      const padL = 54;
      const padT = 10;
      const padB = 28;
      const padR = 8;
      const plotW = Math.max(40, w - padL - padR);
      const plotH = Math.max(40, h - padT - padB);
      const band = plotW / values.length;
      const bw = Math.max(8, Math.min(44, band * 0.58));
      const x = (i) => padL + band * i + band / 2;
      const y = (v) => padT + plotH * (1 - v / Math.max(1e-6, yt[yt.length - 1]));

      const gridCol = css(el, "--grid", "#222224");
      const axisInk = css(el, "--muted", "#8a8c92");
      const accent = css(el, "--accent", "#4a8ad6");
      const mutedBar = css(el, "--control", "#3a3a3e");

      const g = svg("g", {}, s);
      for (const v of yt) {
        const yy = y(v);
        svg("line", { x1: padL, x2: w - padR, y1: yy, y2: yy, stroke: gridCol, "stroke-width": 1 }, g);
        text(g, format(v), { x: padL - 8, y: yy + 4, "text-anchor": "end", "font-size": 11, fill: axisInk });
      }

      const maxChars = w < 480 ? 6 : 10;
      values.forEach((v, i) => {
        const barH = Math.max(2, y(0) - y(v));
        const rect = svg(
          "rect",
          {
            x: x(i) - bw / 2,
            y: y(v),
            width: bw,
            height: barH,
            fill: i === highlight ? accent : mutedBar,
          },
          g
        );
        svg("title", {}, rect).textContent = `${labels[i]}: ${format(v)}`;
        const shortLab = String(labels[i]).slice(0, maxChars);
        text(g, shortLab, { x: x(i), y: h - 8, "text-anchor": "middle", "font-size": 11, fill: axisInk });
      });
    };
    draw();
  }

  function ring(el, { value, label, sub, size = 118, stroke = 7 }) {
    el.innerHTML = "";
    const r = (size - stroke) / 2;
    const c = 2 * Math.PI * r;
    const clamped = Math.max(0, Math.min(1, Number(value) || 0));
    const wrap = document.createElement("div");
    wrap.className = "ring-wrap";
    wrap.style.width = `${size}px`;
    wrap.style.height = `${size}px`;

    const s = svg("svg", { viewBox: `0 0 ${size} ${size}`, width: size, height: size, role: "img", "aria-label": `${label} ${sub || ""}` }, wrap);
    svg("circle", { cx: size / 2, cy: size / 2, r, fill: "none", stroke: css(el, "--grid", "#222224"), "stroke-width": stroke }, s);
    svg(
      "circle",
      {
        cx: size / 2,
        cy: size / 2,
        r,
        fill: "none",
        stroke: css(el, "--accent", "#4a8ad6"),
        "stroke-width": stroke,
        "stroke-dasharray": `${c * clamped} ${c}`,
        transform: `rotate(-90 ${size / 2} ${size / 2})`,
      },
      s
    );

    const center = document.createElement("div");
    center.className = "ring-center";
    center.innerHTML = `<div class="ring-val num">${esc(label)}</div>${sub ? `<div class="ring-sub">${esc(sub)}</div>` : ""}`;
    wrap.appendChild(center);
    el.appendChild(wrap);
  }

  function barList(el, rows, { format = fmt.int, emptyText = "No query data recorded yet." } = {}) {
    el.innerHTML = "";
    if (!rows || !rows.length) {
      el.innerHTML = `<div class="empty">${esc(emptyText)}</div>`;
      return;
    }
    const max = Math.max(1, ...rows.map((r) => Number(r.value) || 0));
    const list = document.createElement("ol");
    list.className = "bar-list";
    rows.forEach((r, idx) => {
      const li = document.createElement("li");
      li.className = "bar-list-item";
      const pct = Math.max(2, Math.round(((Number(r.value) || 0) / max) * 100));
      li.innerHTML = `
        <div class="bar-list-head">
          <span class="bar-list-label">${esc(r.label)}</span>
          <span class="bar-list-val num">${esc(format(r.value))}</span>
        </div>
        <div class="bar-list-track">
          <span class="bar-list-fill ${idx === 0 ? "lead" : ""}" style="width:${pct}%"></span>
        </div>
      `;
      list.appendChild(li);
    });
    el.appendChild(list);
  }

  window.Charts = { line, bars, ring, barList, fmt, MINUS };
})();
