/**
 * Module 3: Report page — date validation, summary & thresholds preview, real PDF/CSV downloads.
 * Strictly uses safe DOM manipulation (no innerHTML).
 */
(function () {
  "use strict";

  function createEl(tag, className, textContent) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (textContent !== undefined && textContent !== null) el.textContent = textContent;
    return el;
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.getElementById("btn-load-summary").addEventListener("click", loadSummary);
    document.getElementById("btn-download-csv").addEventListener("click", downloadCSV);
    document.getElementById("btn-download-pdf").addEventListener("click", downloadPDF);
    document.getElementById("btn-reset-report").addEventListener("click", resetForm);
    checkHelperStatus();
    loadSummary();
  });

  function showError(msg) {
    const el = document.getElementById("report-error-banner");
    if (!el) return;
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
    } else {
      el.textContent = msg;
      el.classList.remove("hidden");
    }
  }

  function getValidatedParams() {
    const from = document.getElementById("report-date-from").value.trim();
    const to = document.getElementById("report-date-to").value.trim();
    if (from && to && from > to) {
      showError("Invalid date range: 'From Date' cannot be after 'To Date'.");
      return null;
    }
    showError("");
    const p = new URLSearchParams();
    if (from) p.set("date_from", from);
    if (to) p.set("date_to", to);
    return p;
  }

  function loadSummary() {
    const p = getValidatedParams();
    if (!p) return;

    fetch("/api/report/summary?" + p.toString())
      .then(function (r) {
        return r.json().then(function (d) {
          return { ok: r.ok, data: d };
        });
      })
      .then(function (res) {
        if (!res.ok) {
          showError(res.data.error || "Failed to load summary.");
          return;
        }
        const d = res.data;
        setText("rpt-total-events", d.total_events);
        setText("rpt-suspicious-events", d.suspicious_events);
        setText("rpt-high-risk-events", d.high_risk_events);
        setText("rpt-total-alerts", d.total_alerts);
        setText("rpt-suspicious-alerts", d.suspicious_alerts);
        setText("rpt-high-risk-alerts", d.high_risk_alerts);
        setText("rpt-ack-alerts", d.acknowledged_alerts);
        document.getElementById("report-summary-section").style.display = "grid";

        const label = document.getElementById("report-period-label");
        label.textContent = "Period: " + (d.date_from || "All time") + " → " + (d.date_to || "Now");
        label.style.display = "block";

        // Render configured thresholds
        const tbody = document.getElementById("report-thresholds-body");
        const tCard = document.getElementById("report-thresholds-card");
        if (tbody && d.thresholds && d.thresholds.length) {
          tbody.textContent = "";
          d.thresholds.forEach(function (item) {
            const tr = createEl("tr");
            tr.appendChild(createEl("td", null, item.name));
            const tdVal = createEl("td", "font-mono", item.value);
            tr.appendChild(tdVal);
            tbody.appendChild(tr);
          });
          tCard.style.display = "block";
        }
      })
      .catch(function (err) {
        showError("Failed to load summary: " + err.message);
      });
  }

  function downloadCSV() {
    const p = getValidatedParams();
    if (!p) return;
    window.location.href = "/api/report/csv?" + p.toString();
  }

  function downloadPDF() {
    const p = getValidatedParams();
    if (!p) return;
    window.location.href = "/api/report/pdf?" + p.toString();
  }

  function resetForm() {
    document.getElementById("report-date-from").value = "";
    document.getElementById("report-date-to").value = "";
    showError("");
    loadSummary();
  }

  function checkHelperStatus() {
    fetch("/api/notifications/status")
      .then(function (r) {
        return r.json();
      })
      .then(function (d) {
        const perm = d.permission_status || "unknown";
        if (d.permission_denied || perm === "denied") {
          setHelperStatus("status-notify", "badge-suspicious", "Denied in System Settings");
        } else if (d.helper_available && perm === "authorized") {
          setHelperStatus("status-notify", "badge-success", "✓ Authorized & Ready");
        } else if (d.helper_available) {
          setHelperStatus("status-notify", "badge-outline", "Built (" + perm + ")");
        } else {
          setHelperStatus("status-notify", "badge-secondary", "Helper Not Built");
        }

        if (d.helper_available && d.touchid_available) {
          setHelperStatus("status-touchid", "badge-success", "✓ Touch ID / Device Auth Ready");
        } else if (d.helper_available) {
          setHelperStatus("status-touchid", "badge-secondary", "Unavailable in Current Session");
        } else {
          setHelperStatus("status-touchid", "badge-secondary", "Helper Not Built");
        }
      })
      .catch(function () {
        setHelperStatus("status-notify", "badge-secondary", "Status Unknown");
        setHelperStatus("status-touchid", "badge-secondary", "Status Unknown");
      });
  }

  function setHelperStatus(id, badgeCls, labelText) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = "";
    el.appendChild(createEl("span", "badge " + badgeCls, labelText));
  }

  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val !== undefined && val !== null ? String(val) : "—";
  }
})();
