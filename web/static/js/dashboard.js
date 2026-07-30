// ============================================================
//  dns-exfil-monitor · dashboard.js
//  CyFocus-inspired with KPI cards & scrollable tables
// ============================================================

/* ---------- constants ---------- */
const QUERY_REFRESH_MS = 3000;
const QUERY_LIMIT = 50;
const STATS_HOURS = 24;

/* ---------- helper functions (unchanged) ---------- */
function processLabel(row) {
  return row.process_name + " (pid " + (row.pid === null ? "unknown" : row.pid) + ")";
}

function formatTime(epochSeconds) {
  return new Date(epochSeconds * 1000).toLocaleTimeString();
}

function formatEntropy(value) {
  return value === null || value === undefined ? "" : value.toFixed(2);
}

function addCell(row, value) {
  const cell = document.createElement("td");
  cell.textContent = value;
  row.appendChild(cell);
  return cell;
}

function alertStatus(alert) {
  if (!alert.reviewed) {
    return "unreviewed";
  }
  return alert.false_positive ? "false positive" : "confirmed";
}

function alertStatusBadge(alert) {
  const status = alertStatus(alert);
  const badge = document.createElement("span");
  badge.className = "status-badge " + status.replace(' ', '-');
  badge.textContent = status;
  return badge;
}

/* ---------- review button with micro‑interaction ---------- */
function reviewButton(alert, label, falsePositive) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = label;
  button.className = "cyber-btn " + (falsePositive ? "btn-fp" : "btn-confirm");

  button.addEventListener("click", async function (event) {
    event.stopPropagation();
    anime({
      targets: this,
      scale: [1, 0.92, 1],
      duration: 200,
      easing: 'easeOutQuad'
    });

    await fetch("/api/alerts/" + alert.id + "/review", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({false_positive: falsePositive})
    });
    await loadAlerts();
    await loadStats();
    await updateKPI();
  });
  return button;
}

/* ---------- histogram loader ---------- */
function showHistogram(alert) {
  const image = document.getElementById("histogram-img");
  if (alert.histogram) {
    image.src = "/api/histograms/" + alert.histogram;
    image.alt = "Entropy histogram for " + processLabel(alert);
    image.style.opacity = 0;
    setTimeout(() => { image.style.opacity = 1; }, 50);
  } else {
    image.removeAttribute("src");
    image.alt = "No histogram saved for alert " + alert.id;
    image.style.opacity = 0.5;
  }
}

/* ---------- KPI update ---------- */
async function updateKPI() {
  try {
    const [alertsRes, queriesRes, statsRes] = await Promise.all([
      fetch("/api/alerts?filter=all"),
      fetch("/api/queries?limit=1"),
      fetch("/api/stats?hours=" + STATS_HOURS)
    ]);
    const alerts = await alertsRes.json();
    const queries = await queriesRes.json();
    const stats = await statsRes.json();

    document.getElementById("kpi-alerts").textContent = alerts.length || 0;
    document.getElementById("kpi-queries").textContent = stats.query_count || 0;
    document.getElementById("kpi-high-entropy").textContent = stats.high_entropy_count || 0;
    document.getElementById("kpi-reviewed").textContent = stats.reviewed_count || 0;

    // Hero stats
    document.getElementById("total-queries").textContent = stats.query_count || 0;
    document.getElementById("total-alerts").textContent = stats.alert_count || 0;
    document.getElementById("capture-rate").textContent = Math.floor((stats.query_count || 0) / 60) + '/s';
  } catch (e) {
    console.warn("KPI update failed:", e);
  }
}

/* ---------- loaders (original fetch logic intact) ---------- */
async function loadQueries() {
  const response = await fetch("/api/queries?limit=" + QUERY_LIMIT);
  const queries = await response.json();
  const body = document.getElementById("queries-body");
  body.replaceChildren();
  queries.forEach(function (query) {
    const row = document.createElement("tr");
    if (query.entropy && query.entropy > 5.5) {
      row.classList.add("high-entropy-row");
    }
    addCell(row, formatTime(query.timestamp));
    addCell(row, processLabel(query));
    addCell(row, query.domain);
    const entropyCell = document.createElement("td");
    entropyCell.textContent = formatEntropy(query.entropy);
    if (query.entropy && query.entropy > 5.5) {
      entropyCell.classList.add("entropy-warning");
    }
    row.appendChild(entropyCell);
    body.appendChild(row);
  });
  document.getElementById("query-count").textContent = queries.length;
}

async function loadAlerts() {
  const filter = document.getElementById("alert-filter").value;
  const response = await fetch("/api/alerts?filter=" + encodeURIComponent(filter));
  const alerts = await response.json();
  const body = document.getElementById("alerts-body");
  body.replaceChildren();
  alerts.forEach(function (alert) {
    const row = document.createElement("tr");
    row.classList.add("clickable-alert");
    addCell(row, formatTime(alert.timestamp));
    addCell(row, processLabel(alert));
    addCell(row, alert.reason);
    addCell(row, formatEntropy(alert.entropy));
    addCell(row, alert.unique_domain_count);
    
    const statusCell = document.createElement("td");
    statusCell.appendChild(alertStatusBadge(alert));
    row.appendChild(statusCell);
    
    const actions = document.createElement("td");
    actions.appendChild(reviewButton(alert, "Mark false positive", true));
    actions.appendChild(reviewButton(alert, "Confirm reviewed", false));
    row.appendChild(actions);
    row.addEventListener("click", function () {
      showHistogram(alert);
    });
    body.appendChild(row);
  });
  document.getElementById("alert-count").textContent = alerts.length;
}

async function loadStats() {
  const response = await fetch("/api/stats?hours=" + STATS_HOURS);
  const stats = await response.json();

  const summaryEl = document.getElementById("stats-summary");
  summaryEl.innerHTML = `
    <span class="stat-highlight">${stats.alert_count}</span> alerts ·
    <span class="stat-highlight">${stats.high_entropy_count}</span> high‑entropy
    of ${stats.query_count} queries
    <span class="stat-threshold">(threshold ${stats.entropy_threshold})</span>
  `;

  const processes = document.getElementById("stats-processes");
  processes.replaceChildren();
  stats.top_processes.forEach(function (entry) {
    const item = document.createElement("li");
    item.innerHTML = `<span class="count-badge">${entry.count}</span> ${entry.process}`;
    processes.appendChild(item);
  });

  const domains = document.getElementById("stats-domains");
  domains.replaceChildren();
  stats.top_domains.forEach(function (entry) {
    const item = document.createElement("li");
    item.innerHTML = `
      <span class="entropy-badge">${formatEntropy(entry.entropy)}</span>
      ${entry.domain}
      <span class="process-tag">[${entry.process}]</span>
    `;
    domains.appendChild(item);
  });

  const reviewEl = document.getElementById("stats-review");
  if (stats.reviewed_count === 0) {
    reviewEl.textContent = "Reviewed 0/" + stats.alert_count + " — false‑positive rate unknown";
    reviewEl.className = "review-badge neutral";
  } else {
    const rate = Math.round(stats.false_positive_rate * 100);
    reviewEl.innerHTML = `
      Reviewed ${stats.reviewed_count}/${stats.alert_count} —
      false positives ${stats.false_positive_count}/${stats.reviewed_count}
      <span class="rate-pill ${rate > 30 ? 'high' : 'low'}">${rate}%</span>
    `;
    reviewEl.className = "review-badge";
  }
}

/* ---------- event binding ---------- */
document.getElementById("alert-filter").addEventListener("change", loadAlerts);

/* ---------- initial load + polling ---------- */
loadQueries();
loadAlerts();
loadStats();
updateKPI();
setInterval(loadQueries, QUERY_REFRESH_MS);
setInterval(loadStats, 30000);
setInterval(updateKPI, 10000);

/* ============================================================
   CYBER ENHANCEMENTS – network canvas background
   ============================================================ */
(function initNetworkCanvas() {
  const canvas = document.getElementById('networkCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');

  let w, h;
  const particles = [];
  const PARTICLE_COUNT = 50;
  const CONNECTION_DIST = 130;

  function resize() {
    const rect = canvas.parentElement.getBoundingClientRect();
    w = canvas.width = rect.width || window.innerWidth;
    h = canvas.height = rect.height || 300;
  }
  window.addEventListener('resize', resize);

  class Particle {
    constructor() { this.reset(); }
    reset() {
      this.x = Math.random() * w;
      this.y = Math.random() * h;
      this.vx = (Math.random() - 0.5) * 0.4;
      this.vy = (Math.random() - 0.5) * 0.4;
      this.radius = 1.2 + Math.random() * 2;
    }
    update() {
      this.x += this.vx;
      this.y += this.vy;
      if (this.x < 0 || this.x > w) this.vx *= -1;
      if (this.y < 0 || this.y > h) this.vy *= -1;
    }
    draw() {
      ctx.beginPath();
      ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
      ctx.fillStyle = 'rgba(0, 212, 255, 0.25)';
      ctx.fill();
    }
  }

  function initParticles() {
    particles.length = 0;
    for (let i = 0; i < PARTICLE_COUNT; i++) {
      particles.push(new Particle());
    }
  }

  function drawLines() {
    for (let i = 0; i < particles.length; i++) {
      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < CONNECTION_DIST) {
          const alpha = 0.2 * (1 - dist / CONNECTION_DIST);
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.strokeStyle = `rgba(0, 212, 255, ${alpha})`;
          ctx.lineWidth = 0.6;
          ctx.stroke();
        }
      }
    }
  }

  function animate() {
    ctx.clearRect(0, 0, w, h);
    particles.forEach(p => { p.update(); p.draw(); });
    drawLines();
    requestAnimationFrame(animate);
  }

  resize();
  initParticles();
  animate();

  window.addEventListener('resize', () => {
    resize();
    particles.forEach(p => {
      if (p.x > w) p.x = w * 0.9;
      if (p.y > h) p.y = h * 0.9;
    });
  });
})();

/* ---------- animate KPI counters on load ---------- */
(function animateKPIOnLoad() {
  const observer = new MutationObserver(() => {
    const values = document.querySelectorAll('.kpi-value');
    values.forEach(el => {
      const val = parseInt(el.textContent);
      if (!isNaN(val) && val > 0) {
        anime({
          targets: el,
          scale: [0.8, 1.2, 1],
          duration: 300,
          easing: 'easeOutQuad'
        });
      }
    });
  });
  const kpiGrid = document.querySelector('.kpi-grid');
  if (kpiGrid) {
    observer.observe(kpiGrid, { childList: true, subtree: true });
  }
})();