/**
 * Module 3: Alerts History Page — Date/Level/Ack filters, Summary, Device info, Touch ID modal.
 * Strictly uses safe DOM creation (document.createElement / textContent) — zero innerHTML.
 */
(function () {
  "use strict";

  let currentPage = 1;
  let totalPages = 1;
  let pendingAckAlertId = null;

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  function createEl(tag, className, textContent) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (textContent !== undefined && textContent !== null) el.textContent = textContent;
    return el;
  }

  document.addEventListener("DOMContentLoaded", function () {
    if (!document.getElementById("m3-alerts-root")) return;

    loadAlerts();
    checkNotificationStatus();

    const filterForm = document.getElementById("alerts-filter-form");
    if (filterForm) {
      filterForm.addEventListener("submit", function (e) {
        e.preventDefault();
        currentPage = 1;
        loadAlerts();
      });
    }

    const resetBtn = document.getElementById("btn-reset-alert-filters");
    if (resetBtn) resetBtn.addEventListener("click", resetFilters);

    const prevBtn = document.getElementById("btn-prev-alert-page");
    if (prevBtn) {
      prevBtn.addEventListener("click", function () {
        if (currentPage > 1) {
          currentPage--;
          loadAlerts();
        }
      });
    }

    const nextBtn = document.getElementById("btn-next-alert-page");
    if (nextBtn) {
      nextBtn.addEventListener("click", function () {
        if (currentPage < totalPages) {
          currentPage++;
          loadAlerts();
        }
      });
    }

    const confirmBtn = document.getElementById("btn-touchid-confirm");
    if (confirmBtn) confirmBtn.addEventListener("click", doTouchIdAuth);

    const manualBtn = document.getElementById("btn-touchid-manual");
    if (manualBtn) {
      manualBtn.addEventListener("click", function () {
        acknowledgeAlert(pendingAckAlertId, "manual");
      });
    }

    const cancelBtn = document.getElementById("btn-touchid-cancel");
    if (cancelBtn) cancelBtn.addEventListener("click", closeModal);

    const testNotifBtn = document.getElementById("btn-test-mac-notif");
    if (testNotifBtn) {
      testNotifBtn.addEventListener("click", function () {
        testNotifBtn.disabled = true;
        fetch("/api/notifications/test", {
          method: "POST",
          headers: { "X-CSRFToken": getCsrfToken() },
        })
          .then(function (r) { return r.json(); })
          .then(function (res) {
            checkNotificationStatus();
            const badge = document.getElementById("notification-status-badge");
            if (badge && !res.sent) {
              badge.title = res.reason || res.status || "Failed";
            }
          })
          .finally(function () {
            testNotifBtn.disabled = false;
          });
      });
    }
  });

  function buildParams() {
    const p = new URLSearchParams();
    p.set("page", String(currentPage));
    p.set("per_page", "20");

    const dateFrom = (document.getElementById("filter-alert-date-from")?.value || "").trim();
    const dateTo = (document.getElementById("filter-alert-date-to")?.value || "").trim();
    const session = (document.getElementById("filter-alert-session")?.value || "").trim();
    const level = (document.getElementById("filter-alert-level")?.value || "").trim();
    const ack = (document.getElementById("filter-alert-ack")?.value || "").trim();

    if (dateFrom) p.set("date_from", dateFrom);
    if (dateTo) p.set("date_to", dateTo);
    if (session) p.set("session_id", session);
    if (level) p.set("level", level);
    if (ack) p.set("acknowledged", ack);
    return p;
  }

  function loadAlerts() {
    const params = buildParams();
    fetch("/api/alerts/history?" + params.toString())
      .then(function (r) {
        return r.json().then(function (data) {
          return { ok: r.ok, data: data };
        });
      })
      .then(function (res) {
        if (!res.ok) {
          setTableMessage(res.data.error || "Failed to load alerts.", 8);
          return;
        }
        const data = res.data;
        renderTable(data.alerts || []);
        totalPages = data.pages || 1;
        document.getElementById("alerts-count-badge").textContent = "Total Alerts: " + (data.total || 0);
        document.getElementById("alert-page-indicator").textContent =
          "Page " + (data.page || currentPage) + " of " + totalPages;
        document.getElementById("btn-prev-alert-page").disabled = currentPage <= 1;
        document.getElementById("btn-next-alert-page").disabled = currentPage >= totalPages;

        const sum = data.summary || {};
        setText("al-sum-total-events", sum.total_events || 0);
        setText("al-sum-suspicious-events", sum.suspicious_events || 0);
        setText("al-sum-high-risk-events", sum.high_risk_events || 0);
        setText("al-sum-alerts", sum.alerts || 0);

        renderPreOpVerifications(data.pre_op_verifications || []);
        checkForUnacknowledgedHighRisk(data.alerts || []);
      })
      .catch(function (err) {
        console.error("Failed to load alerts:", err);
        setTableMessage("Failed to load alerts.", 8);
      });
  }

  function resetFilters() {
    document.getElementById("filter-alert-date-from").value = "";
    document.getElementById("filter-alert-date-to").value = "";
    document.getElementById("filter-alert-session").value = "";
    document.getElementById("filter-alert-level").value = "";
    document.getElementById("filter-alert-ack").value = "";
    currentPage = 1;
    loadAlerts();
  }

  function formatAckBadge(al) {
    const wrap = createEl("div");
    const st = al.ack_status || (al.acknowledged ? "acknowledged" : "unacknowledged");
    const badge = createEl("span", "badge small");

    if (al.acknowledged) {
      badge.className = "badge badge-success small";
      const methodLabel = al.ack_method === "touch_id" ? "Touch ID" : "Manual";
      badge.textContent = "✓ Acknowledged (" + methodLabel + ")";
    } else if (st === "cancelled" || st === "failed" || st === "unavailable" || st === "not_enrolled") {
      badge.className = "badge badge-suspicious small";
      badge.textContent = "Touch ID: " + st;
    } else {
      badge.className = "badge badge-secondary small";
      badge.textContent = "Unacknowledged";
    }
    wrap.appendChild(badge);

    if (al.ack_timestamp) {
      const tsDiv = createEl(
        "div",
        "text-muted small font-mono",
        al.ack_timestamp.slice(0, 19).replace("T", " ") + " UTC"
      );
      tsDiv.style.fontSize = "0.75em";
      tsDiv.style.marginTop = "3px";
      wrap.appendChild(tsDiv);
    }
    if (!al.acknowledged && al.ack_detail) {
      const detDiv = createEl("div", "text-muted small", al.ack_detail);
      detDiv.style.fontSize = "0.75em";
      wrap.appendChild(detDiv);
    }
    return wrap;
  }

  function renderTable(alerts) {
    const tbody = document.getElementById("alerts-table-body");
    tbody.textContent = "";

    if (!alerts.length) {
      setTableMessage("No alerts match the current filters.", 8);
      return;
    }

    alerts.forEach(function (al) {
      const tr = document.createElement("tr");

      tr.appendChild(createEl("td", "font-mono small", String(al.id)));
      tr.appendChild(
        createEl("td", "font-mono small", (al.timestamp || "").slice(0, 19).replace("T", " "))
      );

      // Device / Agent info + Session & Target Folder (redacted)
      const tdDev = createEl("td");
      tdDev.appendChild(createEl("div", "small", al.device_info || "Local Mac Watchdog Agent"));
      const sessText = "Session #" + String(al.session_id) + (al.target_folder ? " · " + al.target_folder : "");
      tdDev.appendChild(createEl("div", "text-muted font-mono small", sessText));
      tr.appendChild(tdDev);

      tr.appendChild(createEl("td", "font-mono", String(al.score) + "/100"));

      const tdLvl = createEl("td");
      const lvlCls = al.level === "High Risk" ? "badge-danger" : "badge-suspicious";
      tdLvl.appendChild(createEl("span", "badge " + lvlCls, al.level));
      tr.appendChild(tdLvl);

      const tdAck = createEl("td");
      tdAck.appendChild(formatAckBadge(al));
      if (al.level === "High Risk") {
        const nSt = al.notification_status || (al.notification_sent ? "sent" : "pending");
        let nText = "🔔 Pending";
        if (al.notification_sent || nSt === "sent") nText = "🔔 Mac Notified";
        else if (nSt === "denied") nText = "🔕 Notif Denied (Settings)";
        else if (nSt === "error" || nSt === "helper_not_built") nText = "⚠️ Notif Failed";
        const nDiv = createEl("div", "text-muted small", nText);
        nDiv.style.fontSize = "0.75em";
        nDiv.style.marginTop = "4px";
        if (al.notification_error) nDiv.title = al.notification_error;
        tdAck.appendChild(nDiv);
      }
      tr.appendChild(tdAck);

      tr.appendChild(createEl("td", "reason-cell", al.reason || ""));

      const tdAction = createEl("td");
      if (!al.acknowledged) {
        const btn = createEl("button", "btn btn-sm btn-outline", "🔐 Verify");
        btn.type = "button";
        btn.addEventListener("click", function () {
          openTouchIdModal(al.id);
        });
        tdAction.appendChild(btn);
      } else {
        tdAction.appendChild(createEl("span", "text-muted small", "Verified"));
      }
      tr.appendChild(tdAction);

      tbody.appendChild(tr);
    });
  }

  function setTableMessage(msg, colspan) {
    const tbody = document.getElementById("alerts-table-body");
    tbody.textContent = "";
    const tr = document.createElement("tr");
    const td = createEl("td", "text-center text-muted", msg);
    td.colSpan = colspan || 8;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  function checkForUnacknowledgedHighRisk(alerts) {
    const banner = document.getElementById("m3-warning-banner");
    const unacked = alerts.filter(function (a) {
      return a.level === "High Risk" && !a.acknowledged;
    });
    if (unacked.length > 0) {
      document.getElementById("m3-warning-text").textContent =
        unacked.length + " unacknowledged High Risk alert" + (unacked.length > 1 ? "s" : "") + " detected.";
      banner.style.display = "flex";
    } else {
      banner.style.display = "none";
    }
  }

  function openTouchIdModal(alertId) {
    pendingAckAlertId = alertId;
    const status = document.getElementById("touchid-status");
    status.textContent = "";
    status.className = "m3-touchid-status";
    document.getElementById("btn-touchid-confirm").disabled = false;
    document.getElementById("touchid-modal").style.display = "flex";
  }

  function closeModal() {
    document.getElementById("touchid-modal").style.display = "none";
    pendingAckAlertId = null;
  }

  function doTouchIdAuth() {
    const statusEl = document.getElementById("touchid-status");
    const confirmBtn = document.getElementById("btn-touchid-confirm");
    confirmBtn.disabled = true;
    statusEl.textContent = "Requesting Touch ID / device-owner authentication…";
    statusEl.className = "m3-touchid-status pending";

    fetch("/api/touch-id/prompt", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRFToken": getCsrfToken(),
      },
      body: JSON.stringify({
        alert_id: pendingAckAlertId,
        reason: "Acknowledge suspicious file activity detected by RD-EWS",
      }),
    })
      .then(function (r) {
        return r.json();
      })
      .then(function (data) {
        if (data.success) {
          statusEl.textContent = "✓ Authenticated. Alert acknowledgement recorded.";
          statusEl.className = "m3-touchid-status success";
          setTimeout(function () {
            closeModal();
            loadAlerts();
          }, 900);
        } else {
          statusEl.textContent =
            "Authentication " + (data.status || "unavailable") + ": " + (data.reason || "Did not succeed.");
          statusEl.className = "m3-touchid-status error";
          confirmBtn.disabled = false;
          loadAlerts();
        }
      })
      .catch(function (err) {
        statusEl.textContent = "Error: " + err.message;
        statusEl.className = "m3-touchid-status error";
        confirmBtn.disabled = false;
      });
  }

  function acknowledgeAlert(alertId, method) {
    if (!alertId) return;
    fetch("/api/alerts/" + alertId + "/acknowledge", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRFToken": getCsrfToken(),
      },
      body: JSON.stringify({ method: method }),
    })
      .then(function (r) {
        return r.json();
      })
      .then(function () {
        closeModal();
        loadAlerts();
      })
      .catch(function (err) {
        console.error("Acknowledge failed:", err);
      });
  }

  function checkNotificationStatus() {
    fetch("/api/notifications/status")
      .then(function (r) {
        return r.json();
      })
      .then(function (d) {
        const badge = document.getElementById("notification-status-badge");
        const permBanner = document.getElementById("m3-alerts-perm-denied");
        if (d.permission_denied || d.permission_status === "denied") {
          badge.textContent = "🔕 Notifications: Denied";
          badge.className = "badge badge-suspicious";
          if (permBanner) permBanner.style.display = "block";
        } else if (d.helper_available && d.permission_status === "authorized") {
          badge.textContent = "🔔 Notifications: Ready";
          badge.className = "badge badge-normal";
          if (permBanner) permBanner.style.display = "none";
        } else if (d.helper_available) {
          badge.textContent = "🔔 Helper Ready (" + (d.permission_status || "not_determined") + ")";
          badge.className = "badge badge-outline";
        } else {
          badge.textContent = "🔔 Helper Not Built";
          badge.className = "badge badge-secondary";
          badge.title = d.build_command || "cd helpers && ./build.sh";
        }
      })
      .catch(function () {
        const badge = document.getElementById("notification-status-badge");
        if (badge) badge.textContent = "🔔 Status unknown";
      });
  }

  function renderPreOpVerifications(items) {
    const tbody = document.getElementById("preop-touchid-body");
    if (!tbody) return;
    tbody.textContent = "";
    if (!items.length) {
      const tr = createEl("tr");
      const td = createEl("td", "text-center text-muted", "No pre-operation Touch ID checks recorded yet.");
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    items.forEach(function (item) {
      const tr = createEl("tr");
      tr.appendChild(createEl("td", "font-mono small", (item.timestamp || "").slice(0, 19).replace("T", " ")));
      tr.appendChild(createEl("td", "font-mono small", item.operation || "bulk_operation"));
      tr.appendChild(createEl("td", "font-mono small", item.target_path || "-"));

      const tdRes = createEl("td");
      const badgeCls = item.success ? "badge-success" : "badge-suspicious";
      const label = item.success ? "✓ Verified" : ("Aborted (" + (item.status || "failed") + ")");
      tdRes.appendChild(createEl("span", "badge small " + badgeCls, label));
      tr.appendChild(tdRes);

      tr.appendChild(createEl("td", "small text-muted", item.detail || ""));
      tbody.appendChild(tr);
    });
  }

  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val !== undefined && val !== null ? String(val) : "0";
  }
})();
