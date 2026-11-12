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

    // ----------------------------------------------------
    // DASHBOARD LIVE MONITORING & POLLING
    // ----------------------------------------------------
    let isPolling = false;
    let pollInterval = null;

    async function fetchDashboardData() {
        if (isPolling) return; // Prevent overlapping requests
        isPolling = true;

        try {
            // Fetch stats and status concurrently
            const [statsRes, eventsRes, alertsRes] = await Promise.all([
                fetch("/api/stats"),
                fetch("/api/events?per_page=8"),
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
    }

    function updateRecentEventsTable(events) {
        const tbody = document.getElementById("recent-events-body");
        if (!tbody) return;

        tbody.textContent = ""; // Safe clear

        if (events.length === 0) {
            const tr = createEl("tr", "empty-row");
            const td = createEl("td", "text-center text-muted", "No filesystem events recorded yet.");
            td.colSpan = 5;
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        events.forEach(evt => {
            const tr = createEl("tr");

            // Time
            const tdTime = createEl("td", "font-mono small", formatTime(evt.timestamp));
            tr.appendChild(tdTime);

            // Kind
            const tdKind = createEl("td");
            const kindBadge = createEl("span", "badge-kind", evt.kind);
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

        const session = (document.getElementById("filter-session")?.value || "").trim();
        const kind = (document.getElementById("filter-kind")?.value || "").trim();
        const level = (document.getElementById("filter-level")?.value || "").trim();
        const path = (document.getElementById("filter-path")?.value || "").trim();

        const params = new URLSearchParams({
            page: page,
            per_page: 20
        });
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
                td.colSpan = 8;
                tr.appendChild(td);
                tbody.appendChild(tr);
                return;
            }

            const data = await res.json();
            currentEventsPage = data.page;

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
                td.colSpan = 8;
                tr.appendChild(td);
                tbody.appendChild(tr);
                return;
            }

            data.events.forEach(evt => {
                const tr = createEl("tr");
                tr.appendChild(createEl("td", "font-mono small", String(evt.id)));
                tr.appendChild(createEl("td", "font-mono small", formatDateTime(evt.timestamp)));

                const tdKind = createEl("td");
                tdKind.appendChild(createEl("span", "badge-kind", evt.kind));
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

    // ----------------------------------------------------
    // INITIALIZATION
    // ----------------------------------------------------
    document.addEventListener("DOMContentLoaded", function () {
        // Setup page specific handlers
        setupMonitoringControls();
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
