// Step 12 dashboard: token-gated charts over /v1/admin/stats/timeseries.
// Zero-build vanilla JS; charts are inline SVG generated from numeric series.

const $ = (id) => document.getElementById(id);
const tokenInput = $("token");
const projectInput = $("project");
const daysSelect = $("days");
const statusEl = $("status");
const totalsEl = $("totals");

tokenInput.value = localStorage.getItem("tb_admin_token") || "";
projectInput.value = localStorage.getItem("tb_project") || "";

function svgChart(kind, values, color, min, max, suffix) {
  const w = 600, h = 220, padL = 44, padR = 12, padT = 14, padB = 28;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const lo = min ?? Math.min(...values, 0);
  const hi = max ?? Math.max(...values, 1);
  const span = hi - lo || 1;
  const x = (i) => padL + (values.length === 1 ? plotW / 2 : (i * plotW) / (values.length - 1));
  const y = (v) => padT + (1 - (v - lo) / span) * plotH;

  let shapes = "";
  if (kind === "bar") {
    const barW = Math.max(2, plotW / Math.max(1, values.length) - 3);
    values.forEach((v, i) => {
      const top = y(v);
      shapes += `<rect x="${(padL + (i * plotW) / values.length).toFixed(1)}" y="${top.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(0, padT + plotH - top).toFixed(1)}" fill="${color}"><title>${v}${suffix}</title></rect>`;
    });
  } else {
    const points = values.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
    shapes = `<polyline points="${points}" fill="none" stroke="${color}" stroke-width="2.5" />`;
    values.forEach((v, i) => {
      shapes += `<circle cx="${x(i).toFixed(1)}" cy="${y(v).toFixed(1)}" r="3" fill="${color}"><title>${v}${suffix}</title></circle>`;
    });
  }

  return (
    `<svg viewBox="0 0 ${w} ${h}" role="img" aria-label="chart">` +
    `<line x1="${padL}" y1="${padT + plotH}" x2="${w - padR}" y2="${padT + plotH}" stroke="#999" />` +
    `<text x="4" y="${padT + 4}" font-size="12">${hi}${suffix}</text>` +
    `<text x="4" y="${padT + plotH}" font-size="12">${lo}${suffix}</text>` +
    shapes +
    `</svg>`
  );
}

function sum(values) {
  return values.reduce((a, b) => a + b, 0);
}

// Red ring markers for anomaly days in the errors/satisfaction charts.
function anomalyMarkers(series, anomalies) {
  const byMetric = {};
  for (const a of anomalies || []) {
    (byMetric[a.metric] = byMetric[a.metric] || []).push(a.day);
  }
  return byMetric;
}

function renderAnomalies(anomalies) {
  const panel = $("anomalies-panel");
  const list = $("anomalies");
  list.replaceChildren();
  if (!anomalies?.length) {
    panel.hidden = true;
    return;
  }
  for (const a of anomalies) {
    const li = document.createElement("li");
    li.textContent = a.message;
    list.appendChild(li);
  }
  panel.hidden = false;
}

async function loadDashboard(event) {
  event.preventDefault();
  const token = tokenInput.value.trim();
  const project = projectInput.value.trim();
  const days = daysSelect.value;
  localStorage.setItem("tb_admin_token", token);
  localStorage.setItem("tb_project", project);
  statusEl.textContent = "Loading…";

  let resp;
  try {
    resp = await fetch(
      `/v1/admin/stats/timeseries?project=${encodeURIComponent(project)}&days=${encodeURIComponent(days)}`,
      { headers: { Authorization: `Bearer ${token}` } },
    );
  } catch (err) {
    statusEl.textContent = `Network error: ${err.message}`;
    return;
  }

  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    statusEl.textContent = `Failed (${resp.status}): ${data.error || "unknown error"}`;
    return;
  }

  $("chart-satisfaction").innerHTML = svgChart("line", data.avg_satisfaction, "#2563eb", 0, 5, "");
  $("chart-feedback").innerHTML = svgChart("bar", data.feedback_counts, "#16a34a", 0, null, "");
  $("chart-errors").innerHTML = svgChart("bar", data.error_counts, "#dc2626", 0, null, "");
  $("chart-passrate").innerHTML = svgChart("line", data.pass_rate_pct, "#9333ea", 0, 100, "%");
  totalsEl.textContent =
    `Feedback: ${sum(data.feedback_counts)} · Errors: ${sum(data.error_counts)} · ` +
    `Tests passed: ${sum(data.test_passed)} · failed/error: ${sum(data.test_failed)}`;
  statusEl.textContent = `Showing ${data.days.length} days for ${data.project_slug}.`;

  // Step 15b: digest panel (optional LLM; falls back to rules server-side).
  try {
    const digResp = await fetch(
      `/v1/admin/insights/digest?project=${encodeURIComponent(project)}&days=${encodeURIComponent(days)}`,
      { headers: { Authorization: `Bearer ${token}` } },
    );
    const digData = await digResp.json().catch(() => ({}));
    const panel = $("digest-panel");
    const el = $("digest");
    if (digResp.ok && digData.digest?.text) {
      el.textContent = digData.digest.text;
      panel.hidden = false;
    } else {
      panel.hidden = true;
    }
  } catch {
    $("digest-panel").hidden = true;
  }

  // Step 15a: anomaly panel (same load; failures here never block charts).
  try {
    const insResp = await fetch(
      `/v1/admin/insights/anomalies?project=${encodeURIComponent(project)}&days=${encodeURIComponent(days)}`,
      { headers: { Authorization: `Bearer ${token}` } },
    );
    const insights = await insResp.json().catch(() => ({}));
    if (insResp.ok) {
      renderAnomalies(insights.anomalies || []);
      // Expose markers for chart overlays/debugging.
      $("anomalies-panel").dataset.count = String(insights.anomaly_count || 0);
      anomalyMarkers(data, insights.anomalies || []);
    } else {
      renderAnomalies([]);
    }
  } catch {
    renderAnomalies([]);
  }
}

$("controls").addEventListener("submit", loadDashboard);
