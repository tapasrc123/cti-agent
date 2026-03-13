/**
 * CTI Agent — Dashboard JS
 * Auto-refresh, IOC search, live feed status
 */

// ── Auto-refresh every 5 min ────────────────────────────────
const AUTO_REFRESH_MS = 5 * 60 * 1000;
setTimeout(() => location.reload(), AUTO_REFRESH_MS);

// ── Live IOC search widget ───────────────────────────────────
function initIOCSearch() {
  const form = document.getElementById('iocSearchForm');
  const input = document.getElementById('iocSearchInput');
  const results = document.getElementById('iocSearchResults');
  if (!form || !input) return;

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const q = input.value.trim();
    if (q.length < 2) return;
    results.innerHTML = '<div class="text-center text-muted py-3"><div class="spinner-border spinner-border-sm"></div> Searching…</div>';

    try {
      const resp = await fetch(`/api/iocs/search?value=${encodeURIComponent(q)}`);
      const data = await resp.json();
      if (!data.results || data.results.length === 0) {
        results.innerHTML = '<p class="text-muted text-center py-3">No IOCs found for this indicator.</p>';
        return;
      }
      results.innerHTML = data.results.map(ioc => `
        <div class="alert alert-dark border border-${levelColor(ioc.threat_level)} mb-2 py-2">
          <div class="d-flex justify-content-between align-items-start">
            <div>
              <span class="badge bg-secondary me-2">${ioc.type.toUpperCase()}</span>
              <code class="text-light">${escapeHtml(ioc.value)}</code>
            </div>
            <span class="badge bg-${levelColor(ioc.threat_level)}">${ioc.threat_level}</span>
          </div>
          <div class="mt-1 small text-muted">
            Source: ${ioc.source} | Confidence: ${ioc.confidence}% |
            Malware: ${ioc.malware_family || 'Unknown'} |
            VT: ${ioc.virustotal?.score || '—'}
            ${ioc.geo?.country ? ' | 🌍 ' + ioc.geo.country : ''}
          </div>
          ${(ioc.mitre_techniques || []).map(t =>
            `<a href="https://attack.mitre.org/techniques/${t.replace('.','/')}" target="_blank"
                class="badge bg-dark border border-info text-info text-decoration-none me-1 mt-1">${t}</a>`
          ).join('')}
        </div>
      `).join('');
    } catch (err) {
      results.innerHTML = `<div class="alert alert-danger">Search failed: ${err.message}</div>`;
    }
  });
}

function levelColor(level) {
  const map = { CRITICAL: 'danger', HIGH: 'warning', MEDIUM: 'info', LOW: 'success' };
  return map[level] || 'secondary';
}

function escapeHtml(s) {
  return (s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// ── Load live stats into cards ───────────────────────────────
async function loadLiveStats() {
  try {
    const [tStats, iStats] = await Promise.all([
      fetch('/api/threats/stats').then(r => r.json()),
      fetch('/api/iocs/stats').then(r => r.json()),
    ]);
    // Optionally update KPI values if they have IDs
    const totalIocsEl = document.getElementById('kpi-total-iocs');
    if (totalIocsEl && iStats.total_iocs !== undefined) {
      totalIocsEl.textContent = iStats.total_iocs.toLocaleString();
    }
  } catch (_) {}
}

// ── Number formatter for Jinja fallback ─────────────────────
// (Jinja filters are server-side; this is for any dynamic DOM updates)
function fmtNum(n) {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + 'M';
  if (n >= 1_000)     return (n / 1_000).toFixed(1) + 'K';
  return n.toString();
}

// ── Copy IOC value to clipboard ──────────────────────────────
document.addEventListener('click', (e) => {
  if (e.target.classList.contains('copy-ioc')) {
    const val = e.target.dataset.value;
    navigator.clipboard.writeText(val).then(() => {
      e.target.textContent = '✓';
      setTimeout(() => { e.target.textContent = '⧉'; }, 1500);
    });
  }
});

// ── Init ─────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  initIOCSearch();
  loadLiveStats();

  // Activate tooltips
  const tooltipEls = document.querySelectorAll('[data-bs-toggle="tooltip"]');
  tooltipEls.forEach(el => new bootstrap.Tooltip(el));
});
