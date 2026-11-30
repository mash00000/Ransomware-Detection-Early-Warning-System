/**
 * Ransomware Detection & Early Warning System - Frontend Telemetry Client
 * Vanilla JavaScript implementation with safe DOM textContent rendering.
 */

(function () {
    "use strict";

    // Global CSRF Token
    function getCsrfToken() {
        const meta = document.querySelector('meta[name="csrf-token"]');
        return meta ? meta.getAttribute("content") : "";
    }

    // Safe helper to create text elements without innerHTML
    function createEl(tag, className, textContent) {
        const el = document.createElement(tag);
        if (className) el.className = className;
        if (textContent !== undefined && textContent !== null) el.textContent = textContent;
        return el;
    }

    // Format ISO UTC timestamp to readable local / UTC string
    function formatTime(isoString) {
        if (!isoString) return "-";
        try {
            const date = new Date(isoString);
            return date.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }) +
                   "." + String(date.getMilliseconds()).padStart(3, '0');
        } catch (e) {
            return isoString;
        }
    }

    // Format full date time
    function formatDateTime(isoString) {
        if (!isoString) return "-";
        try {
            const date = new Date(isoString);
            return date.toISOString().replace("T", " ").replace("Z", " UTC");
        } catch (e) {
            return isoString;
        }
    }

    // Banner notification
    function showBanner(message, type = "success") {
        const banner = document.getElementById("alert-banner");
        if (!banner) return;
        banner.className = `alert-banner ${type}`;
        banner.textContent = message;
        banner.classList.remove("hidden");
        setTimeout(() => {
            banner.classList.add("hidden");
        }, 5000);
    }

    // Level badge helper
    function getLevelBadge(level) {
        const badge = createEl("span", "badge");
        if (level === "High Risk") {
            badge.className = "badge badge-danger";
            badge.textContent = "High Risk";
        } else if (level === "Suspicious") {
            badge.className = "badge badge-suspicious";
            badge.textContent = "Suspicious";
        } else {
            badge.className = "badge badge-normal";
            badge.textContent = "Normal";
        }
        return badge;
    }

    // Readable event type label for non-expert users
    function formatEventKind(kind) {
        const labels = {
            created: "Created",
            modified: "Modified",
            deleted: "Deleted",
            moved: "Renamed / Moved"
        };
        return labels[kind] || kind || "-";
    }

    // ----------------------------------------------------
    // DASHBOARD LIVE MONITORING & POLLING
    // ----------------------------------------------------
    let isPolling = false;
    let pollInterval = null;
    let activeBulkAlertId = null;

    function getDashboardFilterParams() {
        const df = (document.getElementById("dash-filter-date-from")?.value || "").trim();
        const dt = (document.getElementById("dash-filter-date-to")?.value || "").trim();
        const kind = (document.getElementById("dash-filter-kind")?.value || "").trim();
        const level = (document.getElementById("dash-filter-level")?.value || "").trim();

        const evParams = new URLSearchParams({ per_page: "8" });
        const stParams = new URLSearchParams();
        if (df && dt && df > dt) {
            showBanner("From Date cannot be after To Date.", "error");
            return { evParams, stParams };
        }
        if (df) { evParams.append("date_from", df); stParams.append("date_from", df); }
        if (dt) { evParams.append("date_to", dt); stParams.append("date_to", dt); }
        if (kind) evParams.append("kind", kind);
        if (level) evParams.append("level", level);
        return { evParams, stParams };
    }

    async function fetchDashboardData() {
        if (isPolling) return; // Prevent overlapping requests
        isPolling = true;

        try {
            const { evParams, stParams } = getDashboardFilterParams();
            const statsUrl = stParams.toString() ? `/api/stats?${stParams.toString()}` : "/api/stats";
            const [statsRes, eventsRes, alertsRes] = await Promise.all([
                fetch(statsUrl),
                fetch(`/api/events?${evParams.toString()}`),
                fetch("/api/alerts?per_page=5")
            ]);

            if (statsRes.ok) {
                const stats = await statsRes.json();
                updateDashboardStats(stats);
            }

            if (eventsRes.ok) {
                const eventsData = await eventsRes.json();
                updateRecentEventsTable(eventsData.events || []);
            }

            if (alertsRes.ok) {
                const alertsData = await alertsRes.json();
                updateRecentAlertsList(alertsData.alerts || []);
            }

            const updatedEl = document.getElementById("last-updated");
            if (updatedEl) {
                const now = new Date();
                updatedEl.textContent = "Updated: " + now.toLocaleTimeString([], { hour12: false });
            }

        } catch (err) {
            console.error("Telemetry poll failed:", err);
        } finally {
            isPolling = false;
        }
    }

    function updateDashboardStats(data) {
        const monitoring = data.monitoring || {};
        const isActive = monitoring.is_active;
        const currentSid = monitoring.session_id;
        const folder = monitoring.folder;

        // Update Navbar Status Dot & Text
        const statusDot = document.getElementById("status-indicator");
        const statusText = document.getElementById("nav-status-text");
        if (statusDot && statusText) {
            if (isActive) {
                statusDot.className = "status-dot active";
                statusDot.title = "Monitoring Active";
                statusText.textContent = "Active";
                statusText.style.color = "var(--color-normal)";
            } else {
                statusDot.className = "status-dot inactive";
                statusDot.title = "Monitoring Inactive";
                statusText.textContent = "Offline";
                statusText.style.color = "var(--text-muted)";
            }
        }

        // Monitoring Control Card UI
        const btnStart = document.getElementById("btn-start");
        const btnStop = document.getElementById("btn-stop");
        const inputFolder = document.getElementById("folder-path");
        const sessionBadge = document.getElementById("session-badge");
        const folderDisplay = document.getElementById("active-folder-display");
        const currentFolderCode = document.getElementById("current-folder");

        if (btnStart && btnStop) {
            btnStart.disabled = isActive;
            btnStop.disabled = !isActive;
            if (inputFolder) inputFolder.disabled = isActive;
        }

        if (sessionBadge) {
            if (isActive && currentSid) {
                sessionBadge.className = "badge badge-normal";
                sessionBadge.textContent = `Session #${currentSid} Active`;
            } else {
                sessionBadge.className = "badge badge-secondary";
                sessionBadge.textContent = "No Active Session";
            }
        }

        // Monitoring Health & Target Type Badges
        const healthStatus = monitoring.health_status || (isActive ? "Active" : "Stopped");
        const healthBadge = document.getElementById("health-status-badge");
        if (healthBadge) {
            healthBadge.textContent = healthStatus;
            if (healthStatus === "Active") {
                healthBadge.className = "badge badge-normal";
            } else if (healthStatus === "Stopped") {
                healthBadge.className = "badge badge-secondary";
            } else if (healthStatus === "Permission Error") {
                healthBadge.className = "badge badge-danger";
            } else if (healthStatus === "Target Unavailable" || healthStatus === "Degraded") {
                healthBadge.className = "badge badge-suspicious";
            } else {
                healthBadge.className = "badge badge-outline";
            }
        }

        const targetTypeBadge = document.getElementById("target-type-badge");
        if (targetTypeBadge) {
            const tType = monitoring.target_type || "folder";
            targetTypeBadge.textContent = tType === "file" ? "Individual File" : "Folder";
        }

        const healthMsgEl = document.getElementById("health-message");
        if (healthMsgEl) {
            healthMsgEl.textContent = monitoring.health_message || (isActive ? "Active observation" : "Monitoring inactive");
        }

        if (folderDisplay && currentFolderCode) {
            if (isActive && folder) {
                folderDisplay.classList.remove("hidden");
                currentFolderCode.textContent = folder;
            } else {
                folderDisplay.classList.add("hidden");
                currentFolderCode.textContent = "None";
            }
        }

        // Live Risk Score & Meter
        const liveScore = data.live_score !== undefined ? data.live_score : 0;
        const liveLevel = data.live_level || "Normal";

        const scoreEl = document.getElementById("risk-score-value");
        if (scoreEl) scoreEl.textContent = String(liveScore);

        const levelBadgeEl = document.getElementById("risk-level-badge");
        if (levelBadgeEl) {
            levelBadgeEl.className = `badge badge-lg ${liveLevel === "High Risk" ? "badge-danger" : liveLevel === "Suspicious" ? "badge-suspicious" : "badge-normal"}`;
            levelBadgeEl.textContent = liveLevel;
        }

        const progressBar = document.getElementById("risk-progress-bar");
        if (progressBar) {
            progressBar.style.width = `${Math.min(liveScore, 100)}%`;
            progressBar.className = `risk-progress-bar ${liveLevel === "High Risk" ? "bg-danger" : liveLevel === "Suspicious" ? "bg-suspicious" : "bg-normal"}`;
        }

        // Detection Details Panel
        const detectionDetail = data.detection_detail || {};
        const reason = detectionDetail.reason || "";
        const windowSec = detectionDetail.window_seconds || 10;
        const triggeredRules = detectionDetail.triggered_rules || [];
        const modCount = detectionDetail.modified_count || 0;
        const delCount = detectionDetail.deleted_count || 0;
        const renCount = detectionDetail.renamed_count || 0;
        const extCount = detectionDetail.suspicious_ext_count || 0;
        const totalOps = detectionDetail.total_accepted_ops || 0;

        // Coverage Warm-up Indicator
        const coverage = detectionDetail.coverage || {};
        const coverageBadge = document.getElementById("coverage-badge");
        if (coverageBadge) {
            coverageBadge.textContent = coverage.text || "Coverage initializing";
            if (coverage.status === "full") {
                coverageBadge.className = "badge badge-normal small";
            } else if (coverage.status === "warming_up") {
                coverageBadge.className = "badge badge-suspicious small";
            } else {
                coverageBadge.className = "badge badge-outline small";
            }
        }

        // Multi-Window Overview
        const dominantWindow = detectionDetail.dominant_window || "short";
        const dominantEl = document.getElementById("dominant-window-badge");
        if (dominantEl) {
            dominantEl.textContent = "Dominant: " + dominantWindow.toUpperCase();
        }

        const winObj = detectionDetail.windows || {};
        const shortW = winObj.short || {};
        const medW = winObj.medium || {};
        const longW = winObj.long || {};

        const sScoreEl = document.getElementById("window-short-score");
        if (sScoreEl) sScoreEl.textContent = String(shortW.score !== undefined ? shortW.score : (dominantWindow === "short" ? liveScore : 0));
        const sOpsEl = document.getElementById("window-short-ops");
        if (sOpsEl) sOpsEl.textContent = String(shortW.total_accepted_ops || (dominantWindow === "short" ? totalOps : 0));
        const sBadge = document.getElementById("window-short-badge");
        if (sBadge) {
            const lvl = shortW.level || (dominantWindow === "short" ? liveLevel : "Normal");
            sBadge.textContent = lvl;
            sBadge.className = `badge small ${lvl === "High Risk" ? "badge-danger" : lvl === "Suspicious" ? "badge-suspicious" : "badge-normal"}`;
        }

        const mScoreEl = document.getElementById("window-medium-score");
        if (mScoreEl) mScoreEl.textContent = String(medW.score || 0);
        const mOpsEl = document.getElementById("window-medium-ops");
        if (mOpsEl) mOpsEl.textContent = String(medW.total_accepted_ops || 0);
        const mBadge = document.getElementById("window-medium-badge");
        if (mBadge) {
            const lvl = medW.level || "Normal";
            mBadge.textContent = lvl;
            mBadge.className = `badge small ${lvl === "High Risk" ? "badge-danger" : lvl === "Suspicious" ? "badge-suspicious" : "badge-normal"}`;
        }

        const lScoreEl = document.getElementById("window-long-score");
        if (lScoreEl) lScoreEl.textContent = String(longW.score || 0);
        const lOpsEl = document.getElementById("window-long-ops");
        if (lOpsEl) lOpsEl.textContent = String(longW.total_accepted_ops || 0);
        const lBadge = document.getElementById("window-long-badge");
        if (lBadge) {
            const lvl = longW.level || "Normal";
            lBadge.textContent = lvl;
            lBadge.className = `badge small ${lvl === "High Risk" ? "badge-danger" : lvl === "Suspicious" ? "badge-suspicious" : "badge-normal"}`;
        }

        const reasonEl = document.getElementById("detection-reason");
        if (reasonEl) reasonEl.textContent = reason;

        const windowEl = document.getElementById("detection-window");
        if (windowEl) windowEl.textContent = windowSec + "s";

        const modCountEl = document.getElementById("count-modified");
        if (modCountEl) modCountEl.textContent = String(modCount);

        const delCountEl = document.getElementById("count-deleted");
        if (delCountEl) delCountEl.textContent = String(delCount);

        const renCountEl = document.getElementById("count-renamed");
        if (renCountEl) renCountEl.textContent = String(renCount);

        const extCountEl = document.getElementById("count-suspicious-ext");
        if (extCountEl) extCountEl.textContent = String(extCount);

        const totalOpsEl = document.getElementById("count-total-ops");
        if (totalOpsEl) totalOpsEl.textContent = String(totalOps);

        const rulesEl = document.getElementById("triggered-rules-list");
        if (rulesEl) {
            rulesEl.textContent = "";
            if (triggeredRules.length === 0) {
                rulesEl.textContent = "None";
            } else {
                triggeredRules.forEach(function(rule) {
                    const li = document.createElement("li");
                    li.textContent = rule;
                    rulesEl.appendChild(li);
                });
            }
        }

        // Representative Paths
        const repPaths = detectionDetail.representative_paths || [];
        const repListEl = document.getElementById("rep-paths-list");
        if (repListEl) {
            repListEl.textContent = "";
            if (repPaths.length === 0) {
                repListEl.textContent = "None";
            } else {
                repPaths.forEach(function (p) {
                    const li = document.createElement("li");
                    li.textContent = p;
                    repListEl.appendChild(li);
                });
            }
        }

        // Exclusions Summary
        const exSummaryEl = document.getElementById("exclusions-summary");
        if (exSummaryEl) {
            const exclusions = monitoring.exclusions || {};
            const names = (exclusions.names || []).join(", ");
            const exts = (exclusions.extensions || []).join(", ");
            exSummaryEl.textContent = `Ignored directories: [${names}] | Extensions: [${exts}]`;
        }

        // Stats Counters
        const totalEvtEl = document.getElementById("stat-total-events");
        const totalAltEl = document.getElementById("stat-total-alerts");
        const modEvtEl = document.getElementById("stat-modified-events");
        const delMovedEl = document.getElementById("stat-deleted-moved");

        if (totalEvtEl) totalEvtEl.textContent = String(data.event_count || 0);
        if (totalAltEl) totalAltEl.textContent = String(data.alert_count || 0);

        const kinds = data.kind_counts || {};
        if (modEvtEl) modEvtEl.textContent = String(kinds.modified || 0);
        if (delMovedEl) {
            const sum = (kinds.deleted || 0) + (kinds.moved || 0);
            delMovedEl.textContent = String(sum);
        }

        // Module 3: Period Summary Metrics
        const pSum = data.period_summary || {};
        const elTot = document.getElementById("m3-sum-total-events");
        const elSus = document.getElementById("m3-sum-suspicious-events");
        const elHigh = document.getElementById("m3-sum-high-risk-events");
        const elAlt = document.getElementById("m3-sum-total-alerts");
        if (elTot) elTot.textContent = String(pSum.total_events || 0);
        if (elSus) elSus.textContent = String(pSum.suspicious_events || 0);
        if (elHigh) elHigh.textContent = String(pSum.high_risk_events || 0);
        if (elAlt) elAlt.textContent = String(pSum.alerts || 0);

        // Module 3: Visible Threshold Banner, Helper Status & Bulk Touch ID Card
        updateModule3Banners(data);
    }

    function updateModule3Banners(data) {
        const m3 = data.m3_status || {};
        const liveScore = data.live_score !== undefined ? data.live_score : 0;
        const liveLevel = data.live_level || "Normal";
        const detail = data.detection_detail || {};
        const helper = m3.notification_helper || {};
        const permDenied = Boolean(m3.notification_permission_denied);

        // Header Helper Badge
        const helperBadge = document.getElementById("m3-helper-badge");
        if (helperBadge) {
            if (permDenied) {
                helperBadge.textContent = "🔕 Notifications: Denied";
                helperBadge.className = "badge badge-suspicious";
            } else if (helper.helper_running && helper.permission_status === "authorized") {
                helperBadge.textContent = "🔔 Mac Helper: Active";
                helperBadge.className = "badge badge-normal";
            } else if (helper.helper_available) {
                helperBadge.textContent = "🔔 Helper: Built";
                helperBadge.className = "badge badge-outline";
            } else {
                helperBadge.textContent = "🔔 Helper: Not Built";
                helperBadge.className = "badge badge-secondary";
            }
        }

        // Visible Threshold Warning Banner
        const warnBanner = document.getElementById("m3-threshold-warning-banner");
        const warnTitle = document.getElementById("m3-threshold-warning-title");
        const warnDesc = document.getElementById("m3-threshold-warning-desc");
        const deniedInline = document.getElementById("m3-notif-denied-note");
        if (warnBanner) {
            if (m3.threshold_warning_active) {
                warnBanner.style.display = "flex";
                if (liveLevel === "High Risk" || (m3.unacknowledged_high_risk_count || 0) > 0) {
                    warnTitle.textContent = `High Risk Activity Warning (${liveLevel} · Score ${liveScore}/100)`;
                } else {
                    warnTitle.textContent = `Suspicious Activity Threshold Exceeded (${liveLevel} · Score ${liveScore}/100)`;
                }
                const unackedCount = m3.unacknowledged_alerts_count || 0;
                const baseMsg = detail.reason || (m3.latest_unacknowledged_alert ? m3.latest_unacknowledged_alert.reason : "");
                warnDesc.textContent =
                    `${baseMsg} (${unackedCount} unacknowledged alert(s) in history; rule matches indicate suspicious-like behavior, not confirmed ransomware.)`;
                if (deniedInline) {
                    if (permDenied) {
                        deniedInline.style.display = "block";
                        deniedInline.textContent = "macOS notification permission denied — warning remains visible here on the dashboard.";
                    } else {
                        deniedInline.style.display = "none";
                    }
                }
            } else {
                warnBanner.style.display = "none";
            }
        }

        // Standalone Permission Denied notice when threshold banner is hidden
        const permBanner = document.getElementById("m3-notif-permission-banner");
        if (permBanner) {
            permBanner.style.display = (permDenied && !m3.threshold_warning_active) ? "block" : "none";
        }

        // Bulk File Activity Warning + Touch ID Card
        const bulkCard = document.getElementById("m3-bulk-warning-card");
        const bulk = m3.bulk_warning || {};
        if (bulkCard) {
            if (bulk.active && !bulk.acknowledged) {
                bulkCard.style.display = "block";
                activeBulkAlertId = bulk.alert_id || null;
                const badgeEl = document.getElementById("m3-bulk-risk-badge");
                if (badgeEl) {
                    badgeEl.textContent = bulk.risk_level || "Normal";
                    badgeEl.className = `badge ${bulk.risk_level === "High Risk" ? "badge-danger" : bulk.risk_level === "Suspicious" ? "badge-suspicious" : "badge-normal"}`;
                }
                const countEl = document.getElementById("m3-bulk-count");
                const winEl = document.getElementById("m3-bulk-window");
                const lvlEl = document.getElementById("m3-bulk-level");
                const sumText = document.getElementById("m3-bulk-summary-text");
                if (countEl) countEl.textContent = String(bulk.event_count || 0);
                if (winEl) winEl.textContent = String(bulk.time_window_seconds || 10) + "s";
                if (lvlEl) lvlEl.textContent = `${bulk.risk_level || "Normal"} (${bulk.risk_score || 0}/100)`;
                if (sumText) {
                    sumText.textContent = `Detected ${bulk.event_count} file ${bulk.burst_type || "burst"} event(s) within ${bulk.time_window_seconds}s (${bulk.risk_level}). Did you initiate this activity?`;
                }
            } else {
                bulkCard.style.display = "none";
            }
        }
    }

    function updateRecentEventsTable(events) {
        const tbody = document.getElementById("recent-events-body");
        if (!tbody) return;

        tbody.textContent = ""; // Safe clear

        if (events.length === 0) {
            const tr = createEl("tr", "empty-row");
            const td = createEl("td", "text-center text-muted", "No filesystem events recorded matching filters.");
            td.colSpan = 6;
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        events.forEach(evt => {
            const tr = createEl("tr");

            // Time
            const tdTime = createEl("td", "font-mono small", formatTime(evt.timestamp));
            tr.appendChild(tdTime);

            // Kind (readable label)
            const tdKind = createEl("td");
            const kindBadge = createEl("span", "badge-kind", formatEventKind(evt.kind));
            tdKind.appendChild(kindBadge);
            tr.appendChild(tdKind);

            // Path & Destination
            const tdPath = createEl("td");
            const codePath = createEl("code", null, evt.path);
            tdPath.appendChild(codePath);
            if (evt.destination) {
                const arrow = createEl("span", "text-muted", " → ");
                const codeDest = createEl("code", null, evt.destination);
                tdPath.appendChild(arrow);
                tdPath.appendChild(codeDest);
            }
            tr.appendChild(tdPath);

            // Score
            const tdScore = createEl("td", "font-mono", String(evt.score));
            tr.appendChild(tdScore);

            // Level
            const tdLevel = createEl("td");
            tdLevel.appendChild(getLevelBadge(evt.level));
            tr.appendChild(tdLevel);

            // Reason
            const tdReason = createEl("td", "small text-muted", evt.reason || "—");
            tr.appendChild(tdReason);

            tbody.appendChild(tr);
        });
    }

    function updateRecentAlertsList(alerts) {
        const feed = document.getElementById("recent-alerts-list");
        if (!feed) return;

        feed.textContent = ""; // Safe clear

        if (alerts.length === 0) {
            const empty = createEl("div", "empty-state p-4 text-center text-muted");
            const p = createEl("p", null, "No alerts triggered. System operating normally.");
            empty.appendChild(p);
            feed.appendChild(empty);
            return;
        }

        alerts.forEach(alt => {
            const isHigh = alt.level === "High Risk";
            const item = createEl("div", `alert-item ${isHigh ? "alert-item-high" : "alert-item-suspicious"}`);

            const header = createEl("div", "alert-item-header");
            header.appendChild(getLevelBadge(alt.level));

            const timeSpan = createEl("span", "alert-item-time", formatTime(alt.timestamp));
            header.appendChild(timeSpan);
            item.appendChild(header);

            const reasonP = createEl("p", "alert-item-reason", alt.reason);
            item.appendChild(reasonP);

            if (alt.level === "High Risk") {
                const nSt = alt.notification_status || (alt.notification_sent ? "sent" : "pending");
                let nLabel = "⏳ Mac Notification: Pending";
                if (alt.notification_sent || nSt === "sent") nLabel = "🔔 Mac Notification: Delivered";
                else if (nSt === "denied") nLabel = "🔕 Mac Notification: Denied in System Settings";
                else if (nSt === "error" || nSt === "helper_not_built") nLabel = "⚠️ Mac Notification: " + (alt.notification_error || nSt);
                item.appendChild(createEl("div", "text-muted small mt-1", nLabel));
            }

            feed.appendChild(item);
        });
    }

    // Monitoring Form Handlers (Start & Stop)
    function setupMonitoringControls() {
        const form = document.getElementById("monitoring-form");
        const btnStop = document.getElementById("btn-stop");
        const folderInput = document.getElementById("folder-path");

        if (form) {
            form.addEventListener("submit", async function (e) {
                e.preventDefault();
                const folderVal = folderInput.value.trim();
                if (!folderVal) {
                    showBanner("Please specify a directory path to monitor.", "error");
                    return;
                }

                try {
                    const res = await fetch("/api/monitoring/start", {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-CSRFToken": getCsrfToken()
                        },
                        body: JSON.stringify({ folder: folderVal })
                    });
                    const resData = await res.json();
                    if (res.ok) {
                        showBanner(`Observation started for session #${resData.session_id}`, "success");
                        fetchDashboardData();
                    } else {
                        showBanner(resData.error || "Failed to start monitoring", "error");
                    }
                } catch (err) {
                    showBanner("Network or server connection error.", "error");
                }
            });
        }

        if (btnStop) {
            btnStop.addEventListener("click", async function () {
                try {
                    const res = await fetch("/api/monitoring/stop", {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-CSRFToken": getCsrfToken()
                        }
                    });
                    const resData = await res.json();
                    if (res.ok) {
                        showBanner("Observation stopped safely. Telemetry preserved.", "success");
                        fetchDashboardData();
                    } else {
                        showBanner(resData.error || "Failed to stop monitoring", "error");
                    }
                } catch (err) {
                    showBanner("Network or server connection error.", "error");
                }
            });
        }
    }

    // ----------------------------------------------------
    // EVENTS PAGE PAGINATION & FILTERING
    // ----------------------------------------------------
    let currentEventsPage = 1;

    async function loadEventsPage(page = 1) {
        const tbody = document.getElementById("events-table-body");
        if (!tbody) return;

        const dateFrom = (document.getElementById("filter-date-from")?.value || "").trim();
        const dateTo = (document.getElementById("filter-date-to")?.value || "").trim();
        const session = (document.getElementById("filter-session")?.value || "").trim();
        const kind = (document.getElementById("filter-kind")?.value || "").trim();
        const level = (document.getElementById("filter-level")?.value || "").trim();
        const path = (document.getElementById("filter-path")?.value || "").trim();

        const params = new URLSearchParams({
            page: page,
            per_page: 20
        });
        if (dateFrom) params.append("date_from", dateFrom);
        if (dateTo) params.append("date_to", dateTo);
        if (session) params.append("session_id", session);
        if (kind) params.append("kind", kind);
        if (level) params.append("level", level);
        if (path) params.append("path", path);

        try {
            const res = await fetch(`/api/events?${params.toString()}`);
            if (!res.ok) {
                const errData = await res.json();
                tbody.textContent = "";
                const tr = createEl("tr");
                const td = createEl("td", "text-center text-muted", errData.error || "Failed to load events");
                td.colSpan = 9;
                tr.appendChild(td);
                tbody.appendChild(tr);
                return;
            }

            const data = await res.json();
            currentEventsPage = data.page;

            // Update period summary metrics
            const sum = data.summary || {};
            const sTot = document.getElementById("ev-sum-total");
            const sSus = document.getElementById("ev-sum-suspicious");
            const sHigh = document.getElementById("ev-sum-high-risk");
            const sAlt = document.getElementById("ev-sum-alerts");
            if (sTot) sTot.textContent = String(sum.total_events || 0);
            if (sSus) sSus.textContent = String(sum.suspicious_events || 0);
            if (sHigh) sHigh.textContent = String(sum.high_risk_events || 0);
            if (sAlt) sAlt.textContent = String(sum.alerts || 0);

            // Update badge & pagination indicators
            const badge = document.getElementById("events-count-badge");
            if (badge) badge.textContent = `Total Events: ${data.total}`;

            const pageInd = document.getElementById("page-indicator");
            if (pageInd) pageInd.textContent = `Page ${data.page} of ${data.pages || 1}`;

            const prevBtn = document.getElementById("btn-prev-page");
            const nextBtn = document.getElementById("btn-next-page");
            if (prevBtn) prevBtn.disabled = data.page <= 1;
            if (nextBtn) nextBtn.disabled = data.page >= data.pages;

            tbody.textContent = "";

            if (!data.events || data.events.length === 0) {
                const tr = createEl("tr");
                const td = createEl("td", "text-center text-muted", "No matching events found.");
                td.colSpan = 9;
                tr.appendChild(td);
                tbody.appendChild(tr);
                return;
            }

            data.events.forEach(evt => {
                const tr = createEl("tr");
                tr.appendChild(createEl("td", "font-mono small", String(evt.id)));
                tr.appendChild(createEl("td", "font-mono small", formatDateTime(evt.timestamp)));

                const tdKind = createEl("td");
                tdKind.appendChild(createEl("span", "badge-kind", formatEventKind(evt.kind)));
                tr.appendChild(tdKind);

                const tdPath = createEl("td");
                tdPath.appendChild(createEl("code", null, evt.path));
                tr.appendChild(tdPath);

                const tdDest = createEl("td");
                if (evt.destination) {
                    tdDest.appendChild(createEl("code", null, evt.destination));
                } else {
                    tdDest.textContent = "-";
                    tdDest.className = "text-muted";
                }
                tr.appendChild(tdDest);

                tr.appendChild(createEl("td", "font-mono", `#${evt.session_id}`));
                tr.appendChild(createEl("td", "font-mono", String(evt.score)));

                const tdLevel = createEl("td");
                tdLevel.appendChild(getLevelBadge(evt.level));
                tr.appendChild(tdLevel);

                tr.appendChild(createEl("td", "small text-muted", evt.reason || "—"));

                tbody.appendChild(tr);
            });

        } catch (err) {
            console.error("Failed to load events:", err);
        }
    }

    function setupEventsPage() {
        const filterForm = document.getElementById("events-filter-form");
        const resetBtn = document.getElementById("btn-reset-filters");
        const prevBtn = document.getElementById("btn-prev-page");
        const nextBtn = document.getElementById("btn-next-page");

        if (filterForm) {
            filterForm.addEventListener("submit", function (e) {
                e.preventDefault();
                loadEventsPage(1);
            });
        }

        if (resetBtn) {
            resetBtn.addEventListener("click", function () {
                if (filterForm) filterForm.reset();
                loadEventsPage(1);
            });
        }

        if (prevBtn) {
            prevBtn.addEventListener("click", function () {
                if (currentEventsPage > 1) loadEventsPage(currentEventsPage - 1);
            });
        }

        if (nextBtn) {
            nextBtn.addEventListener("click", function () {
                loadEventsPage(currentEventsPage + 1);
            });
        }

        if (document.getElementById("full-events-table")) {
            loadEventsPage(1);
        }
    }

    // ----------------------------------------------------
    // ALERTS PAGE PAGINATION & FILTERING
    // ----------------------------------------------------
    let currentAlertsPage = 1;

    async function loadAlertsPage(page = 1) {
        const tbody = document.getElementById("alerts-table-body");
        if (!tbody) return;

        const session = (document.getElementById("filter-alert-session")?.value || "").trim();
        const level = (document.getElementById("filter-alert-level")?.value || "").trim();

        const params = new URLSearchParams({
            page: page,
            per_page: 20
        });
        if (session) params.append("session_id", session);
        if (level) params.append("level", level);

        try {
            const res = await fetch(`/api/alerts?${params.toString()}`);
            if (!res.ok) return;

            const data = await res.json();
            currentAlertsPage = data.page;

            const badge = document.getElementById("alerts-count-badge");
            if (badge) badge.textContent = `Total Alerts: ${data.total}`;

            const pageInd = document.getElementById("alert-page-indicator");
            if (pageInd) pageInd.textContent = `Page ${data.page} of ${data.pages || 1}`;

            const prevBtn = document.getElementById("btn-prev-alert-page");
            const nextBtn = document.getElementById("btn-next-alert-page");
            if (prevBtn) prevBtn.disabled = data.page <= 1;
            if (nextBtn) nextBtn.disabled = data.page >= data.pages;

            tbody.textContent = "";

            if (!data.alerts || data.alerts.length === 0) {
                const tr = createEl("tr");
                const td = createEl("td", "text-center text-muted", "No security alerts on record.");
                td.colSpan = 6;
                tr.appendChild(td);
                tbody.appendChild(tr);
                return;
            }

            data.alerts.forEach(alt => {
                const tr = createEl("tr");
                tr.appendChild(createEl("td", "font-mono small", String(alt.id)));
                tr.appendChild(createEl("td", "font-mono small", formatDateTime(alt.timestamp)));
                tr.appendChild(createEl("td", "font-mono", `#${alt.session_id}`));
                tr.appendChild(createEl("td", "font-mono", String(alt.score)));

                const tdLevel = createEl("td");
                tdLevel.appendChild(getLevelBadge(alt.level));
                tr.appendChild(tdLevel);

                tr.appendChild(createEl("td", null, alt.reason));

                tbody.appendChild(tr);
            });

        } catch (err) {
            console.error("Failed to load alerts:", err);
        }
    }

    function setupAlertsPage() {
        // Module 3 dedicated alerts_module3.js handles #m3-alerts-root cleanly
        if (document.getElementById("m3-alerts-root")) return;

        const form = document.getElementById("alerts-filter-form");
        const resetBtn = document.getElementById("btn-reset-alert-filters");
        const prevBtn = document.getElementById("btn-prev-alert-page");
        const nextBtn = document.getElementById("btn-next-alert-page");

        if (form) {
            form.addEventListener("submit", function (e) {
                e.preventDefault();
                loadAlertsPage(1);
            });
        }

        if (resetBtn) {
            resetBtn.addEventListener("click", function () {
                if (form) form.reset();
                loadAlertsPage(1);
            });
        }

        if (prevBtn) {
            prevBtn.addEventListener("click", function () {
                if (currentAlertsPage > 1) loadAlertsPage(currentAlertsPage - 1);
            });
        }

        if (nextBtn) {
            nextBtn.addEventListener("click", function () {
                loadAlertsPage(currentAlertsPage + 1);
            });
        }

        if (document.getElementById("full-alerts-table")) {
            loadAlertsPage(1);
        }
    }

    // ----------------------------------------------------
    // SESSIONS PAGE
    // ----------------------------------------------------
    let currentSessionsPage = 1;

    async function loadSessionsPage(page = 1) {
        const tbody = document.getElementById("sessions-table-body");
        if (!tbody) return;

        try {
            const res = await fetch(`/api/sessions?page=${page}&per_page=20`);
            if (!res.ok) return;

            const data = await res.json();
            currentSessionsPage = data.page;

            const badge = document.getElementById("sessions-count-badge");
            if (badge) badge.textContent = `Total Sessions: ${data.total}`;

            const pageInd = document.getElementById("session-page-indicator");
            if (pageInd) pageInd.textContent = `Page ${data.page} of ${data.pages || 1}`;

            const prevBtn = document.getElementById("btn-prev-session-page");
            const nextBtn = document.getElementById("btn-next-session-page");
            if (prevBtn) prevBtn.disabled = data.page <= 1;
            if (nextBtn) nextBtn.disabled = data.page >= data.pages;

            tbody.textContent = "";

            if (!data.sessions || data.sessions.length === 0) {
                const tr = createEl("tr");
                const td = createEl("td", "text-center text-muted", "No historical sessions recorded yet.");
                td.colSpan = 6;
                tr.appendChild(td);
                tbody.appendChild(tr);
                return;
            }

            data.sessions.forEach(sess => {
                const tr = createEl("tr");
                tr.appendChild(createEl("td", "font-mono font-bold", `#${sess.session_id}`));

                const tdStatus = createEl("td");
                if (sess.is_active) {
                    tdStatus.appendChild(createEl("span", "badge badge-normal", "Active"));
                } else {
                    tdStatus.appendChild(createEl("span", "badge badge-secondary", "Closed"));
                }
                tr.appendChild(tdStatus);

                const tdFolder = createEl("td");
                tdFolder.appendChild(createEl("code", null, sess.folder));
                tr.appendChild(tdFolder);

                tr.appendChild(createEl("td", "font-mono", String(sess.event_count)));
                tr.appendChild(createEl("td", "font-mono", String(sess.alert_count)));
                tr.appendChild(createEl("td", "font-mono", String(sess.max_score)));

                tbody.appendChild(tr);
            });

        } catch (err) {
            console.error("Failed to load sessions:", err);
        }
    }

    function setupSessionsPage() {
        const prevBtn = document.getElementById("btn-prev-session-page");
        const nextBtn = document.getElementById("btn-next-session-page");

        if (prevBtn) {
            prevBtn.addEventListener("click", function () {
                if (currentSessionsPage > 1) loadSessionsPage(currentSessionsPage - 1);
            });
        }

        if (nextBtn) {
            nextBtn.addEventListener("click", function () {
                loadSessionsPage(currentSessionsPage + 1);
            });
        }

        if (document.getElementById("sessions-table")) {
            loadSessionsPage(1);
        }
    }

    function setupModule3DashboardControls() {
        const pForm = document.getElementById("dash-period-filter-form");
        const pReset = document.getElementById("btn-dash-reset-filter");
        if (pForm) {
            pForm.addEventListener("submit", function (e) {
                e.preventDefault();
                fetchDashboardData();
            });
        }
        if (pReset) {
            pReset.addEventListener("click", function () {
                if (pForm) pForm.reset();
                fetchDashboardData();
            });
        }

        const btnTid = document.getElementById("btn-dash-touchid");
        const btnManual = document.getElementById("btn-dash-manual-ack");
        const tidResEl = document.getElementById("m3-dash-touchid-result");

        if (btnTid) {
            btnTid.addEventListener("click", async function () {
                btnTid.disabled = true;
                if (tidResEl) tidResEl.textContent = "Requesting Touch ID authentication…";
                try {
                    const res = await fetch("/api/touch-id/prompt", {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-CSRFToken": getCsrfToken()
                        },
                        body: JSON.stringify({
                            alert_id: activeBulkAlertId,
                            reason: "Acknowledge bulk file modification/deletion activity detected by RD-EWS"
                        })
                    });
                    const d = await res.json();
                    if (d.success) {
                        if (tidResEl) tidResEl.textContent = "✓ Touch ID confirmed & recorded.";
                        fetchDashboardData();
                    } else {
                        if (tidResEl) tidResEl.textContent = `Touch ID ${d.status || "unavailable"}: ${d.reason || "Did not succeed."}`;
                    }
                } catch (err) {
                    if (tidResEl) tidResEl.textContent = "Touch ID request error: " + err.message;
                } finally {
                    btnTid.disabled = false;
                }
            });
        }

        if (btnManual) {
            btnManual.addEventListener("click", async function () {
                try {
                    const res = await fetch("/api/bulk/acknowledge", {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-CSRFToken": getCsrfToken()
                        },
                        body: JSON.stringify({
                            alert_id: activeBulkAlertId,
                            detail: "User manually acknowledged bulk burst from dashboard"
                        })
                    });
                    if (res.ok) {
                        if (tidResEl) tidResEl.textContent = "✓ Manually acknowledged.";
                        fetchDashboardData();
                    }
                } catch (err) {
                    if (tidResEl) tidResEl.textContent = "Manual acknowledge error: " + err.message;
                }
            });
        }
    }

    // ----------------------------------------------------
    // INITIALIZATION
    // ----------------------------------------------------
    document.addEventListener("DOMContentLoaded", function () {
        // Setup page specific handlers
        setupMonitoringControls();
        setupModule3DashboardControls();
        setupEventsPage();
        setupAlertsPage();
        setupSessionsPage();

        // If on Dashboard, start 2s polling
        if (document.getElementById("folder-path") || document.getElementById("recent-events-table")) {
            fetchDashboardData();
            pollInterval = setInterval(fetchDashboardData, 2000);
        } else {
            // Light status polling on other pages to keep navbar indicator live
            setInterval(async () => {
                try {
                    const res = await fetch("/api/status");
                    if (res.ok) {
                        const data = await res.json();
                        const isAct = data.monitoring && data.monitoring.is_active;
                        const statusDot = document.getElementById("status-indicator");
                        const statusText = document.getElementById("nav-status-text");
                        if (statusDot && statusText) {
                            if (isAct) {
                                statusDot.className = "status-dot active";
                                statusText.textContent = "Active";
                                statusText.style.color = "var(--color-normal)";
                            } else {
                                statusDot.className = "status-dot inactive";
                                statusText.textContent = "Offline";
                                statusText.style.color = "var(--text-muted)";
                            }
                        }
                    }
                } catch (e) {}
            }, 5000);
        }
    });

})();
