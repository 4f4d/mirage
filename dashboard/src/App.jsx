// dashboard/src/App.jsx
// Author: 4f4d
//
// MIRAGE SOC Dashboard — Professional 2-column layout.
// Left: Live event feed. Right: Session intelligence + threat assessment.
// Top bar: System stats, export controls, map toggle.

import { useState, useEffect, useCallback } from "react";
import { useWebSocket } from "./hooks/useWebSocket.js";
import EventFeed     from "./components/EventFeed.jsx";
import SessionView   from "./components/SessionView.jsx";
import AttackMap     from "./components/AttackMap.jsx";

const BACKEND = import.meta.env.VITE_BACKEND_URL || "http://localhost:8000";
const WS_URL  = BACKEND.replace(/^http/, "ws") + "/ws";

const STATUS_COLOR = { connected: "#639922", connecting: "#EF9F27", disconnected: "#E24B4A" };

const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

function StatCard({ label, value, color, icon }) {
  return (
    <div style={{
      background: "#111111", border: "1px solid #1e1e1e", borderRadius: "6px",
      padding: "10px 16px", minWidth: "90px", textAlign: "center",
    }}>
      <div style={{ color: "#5F5E5A", fontSize: "9px", textTransform: "uppercase", letterSpacing: "0.12em", fontWeight: 600 }}>
        {icon && <span style={{ marginRight: "4px" }}>{icon}</span>}{label}
      </div>
      <div style={{ color: color || "#e0ddd5", fontSize: "22px", fontWeight: 600, marginTop: "2px", fontVariantNumeric: "tabular-nums" }}>
        {value}
      </div>
    </div>
  );
}

function ExportMenu({ onExport }) {
  const [open, setOpen] = useState(false);
  return (
    <div style={{ position: "relative" }}>
      <button
        onClick={() => setOpen(!open)}
        style={{
          background: "#111111", color: "#888780", border: "1px solid #2a2a2a",
          padding: "8px 14px", borderRadius: "6px", cursor: "pointer", fontSize: "11px",
          fontFamily: "'Inter', monospace", transition: "all 0.2s",
        }}
        onMouseEnter={(e) => { e.target.style.borderColor = "#00d4ff44"; e.target.style.color = "#00d4ff"; }}
        onMouseLeave={(e) => { e.target.style.borderColor = "#2a2a2a"; e.target.style.color = "#888780"; }}
      >
        ⬇ Export
      </button>
      {open && (
        <div style={{
          position: "absolute", top: "100%", right: 0, marginTop: "4px", background: "#141414",
          border: "1px solid #2a2a2a", borderRadius: "6px", overflow: "hidden", zIndex: 100,
          minWidth: "180px", boxShadow: "0 8px 32px rgba(0,0,0,0.5)",
        }}>
          {[
            { label: "📋 Events (JSON)", action: "json" },
            { label: "📊 Events (CSV)", action: "csv" },
          ].map((item) => (
            <div
              key={item.action}
              onClick={() => { onExport(item.action); setOpen(false); }}
              style={{
                padding: "10px 14px", cursor: "pointer", fontSize: "12px", color: "#b4b2a9",
                borderBottom: "1px solid #1a1a1a", transition: "background 0.15s",
              }}
              onMouseEnter={(e) => { e.target.style.background = "#1a1a1a"; }}
              onMouseLeave={(e) => { e.target.style.background = "transparent"; }}
            >
              {item.label}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default function App() {
  const { events, connectionStatus, clearEvents } = useWebSocket(WS_URL);
  const [selectedSession, setSelectedSession] = useState(null);
  const [historyLoaded, setHistoryLoaded]     = useState(false);
  const [allEvents, setAllEvents]             = useState([]);
  const [showMap, setShowMap]                  = useState(false);
  const [severityFilter, setSeverityFilter]   = useState(null);

  // Load historical events on mount
  useEffect(() => {
    fetch(`${BACKEND}/events?limit=500`)
      .then((r) => r.json())
      .then((data) => { if (Array.isArray(data)) setAllEvents(data); setHistoryLoaded(true); })
      .catch(() => setHistoryLoaded(true));
  }, []);

  // Merge live + history, dedup
  const merged = (() => {
    const seen = new Set();
    const result = [];
    for (const e of [...events, ...allEvents]) {
      if (!seen.has(e.event_id)) { seen.add(e.event_id); result.push(e); }
    }
    return result.slice(0, 500);
  })();

  // Filtered events
  const filtered = severityFilter ? merged.filter(e => e.severity === severityFilter) : merged;

  // Derived stats
  const uniqueIPs      = new Set(merged.map(e => e.src_ip).filter(Boolean)).size;
  const loginSuccesses = merged.filter(e => e.event_type === "login.success").length;
  const criticalCount  = merged.filter(e => e.severity === "critical").length;
  const highCount      = merged.filter(e => e.severity === "high").length;
  const activeSessions = new Set(merged.filter(e => e.active_protocol === "dormammu").map(e => e.session_id)).size;
  const sessionCount   = new Set(merged.map(e => e.session_id).filter(Boolean)).size;

  // Severity distribution for mini chart
  const sevCounts = { critical: criticalCount, high: highCount, medium: merged.filter(e => e.severity === "medium").length, low: merged.filter(e => e.severity === "low").length };

  const handleExport = useCallback((type) => {
    if (type === "json") window.open(`${BACKEND}/export/events`, "_blank");
    if (type === "csv")  window.open(`${BACKEND}/export/events/csv`, "_blank");
  }, []);

  const handleClear = useCallback(() => {
    clearEvents();
    setAllEvents([]);
    setSelectedSession(null);
  }, [clearEvents]);

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100vh", fontFamily: "'Inter', 'SF Mono', 'Fira Code', monospace", background: "#0a0a0a", color: "#e0ddd5" }}>

      {/* ── Top navigation bar ── */}
      <div style={{
        display: "flex", alignItems: "center", justifyContent: "space-between",
        padding: "10px 20px", background: "#0d0d0d", borderBottom: "1px solid #161616",
        flexShrink: 0,
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: "14px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <div style={{
              width: "28px", height: "28px", borderRadius: "6px",
              background: "linear-gradient(135deg, #EF9F27, #E24B4A)",
              display: "flex", alignItems: "center", justifyContent: "center",
              fontSize: "14px", fontWeight: 700, color: "#0d0d0d",
            }}>M</div>
            <span style={{ color: "#EF9F27", fontSize: "15px", fontWeight: 600, letterSpacing: "0.12em" }}>MIRAGE</span>
          </div>
          <span style={{ color: "#3a3a3a", fontSize: "11px" }}>|</span>
          <span style={{ color: "#5F5E5A", fontSize: "11px" }}>SOC Dashboard</span>
          <span style={{
            fontSize: "10px", padding: "3px 10px", borderRadius: "12px",
            background: STATUS_COLOR[connectionStatus] + "15",
            color: STATUS_COLOR[connectionStatus],
            border: `1px solid ${STATUS_COLOR[connectionStatus]}33`,
            fontWeight: 500,
          }}>
            ● {connectionStatus}
          </span>
        </div>

        <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
          <StatCard icon="📡" label="Events" value={merged.length} />
          <StatCard icon="🌐" label="IPs" value={uniqueIPs} />
          <StatCard icon="🔑" label="Logins" value={loginSuccesses} color="#EF9F27" />
          <StatCard icon="🔴" label="Critical" value={criticalCount} color="#E24B4A" />
          <StatCard icon="🪤" label="Sessions" value={sessionCount} color="#9FE1CB" />

          <div style={{ width: "1px", height: "36px", background: "#1e1e1e", margin: "0 4px" }} />

          <button
            onClick={() => setShowMap(v => !v)}
            style={{
              background: showMap ? "#0d1a2e" : "#111111",
              color: showMap ? "#00d4ff" : "#5F5E5A",
              border: `1px solid ${showMap ? "#00d4ff33" : "#2a2a2a"}`,
              padding: "8px 14px", borderRadius: "6px", cursor: "pointer",
              fontSize: "11px", fontFamily: "'Inter', monospace", transition: "all 0.2s",
            }}
          >
            🗺 Map
          </button>
          <ExportMenu onExport={handleExport} />
        </div>
      </div>

      {/* ── Severity filter bar ── */}
      <div style={{
        display: "flex", alignItems: "center", gap: "6px",
        padding: "6px 20px", background: "#0d0d0d", borderBottom: "1px solid #161616",
        flexShrink: 0,
      }}>
        <span style={{ color: "#3a3a3a", fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.1em", marginRight: "6px" }}>Filter:</span>
        <button
          onClick={() => setSeverityFilter(null)}
          style={{
            background: !severityFilter ? "#1a1a1a" : "transparent",
            color: !severityFilter ? "#e0ddd5" : "#5F5E5A",
            border: `1px solid ${!severityFilter ? "#2a2a2a" : "#1a1a1a"}`,
            padding: "3px 12px", borderRadius: "12px", cursor: "pointer", fontSize: "10px",
            fontFamily: "inherit", transition: "all 0.15s",
          }}
        >ALL ({merged.length})</button>
        {SEVERITY_ORDER.map(sev => {
          const count = sevCounts[sev] || 0;
          const colors = { critical: "#E24B4A", high: "#EF9F27", medium: "#378ADD", low: "#5F5E5A" };
          const active = severityFilter === sev;
          return (
            <button
              key={sev}
              onClick={() => setSeverityFilter(active ? null : sev)}
              style={{
                background: active ? colors[sev] + "22" : "transparent",
                color: active ? colors[sev] : "#5F5E5A",
                border: `1px solid ${active ? colors[sev] + "44" : "#1a1a1a"}`,
                padding: "3px 12px", borderRadius: "12px", cursor: "pointer", fontSize: "10px",
                fontFamily: "inherit", transition: "all 0.15s", textTransform: "uppercase",
              }}
            >{sev} ({count})</button>
          );
        })}
        <div style={{ flex: 1 }} />
        <button
          onClick={handleClear}
          style={{ color: "#5F5E5A", background: "none", border: "none", cursor: "pointer", fontSize: "10px", fontFamily: "inherit" }}
        >✕ clear feed</button>
      </div>

      {/* ── Attack map (collapsible) ── */}
      {showMap && (
        <div style={{ borderBottom: "1px solid #161616", flexShrink: 0 }}>
          <AttackMap events={merged} />
        </div>
      )}

      {/* ── Main 2-column body ── */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 500px", flex: 1, overflow: "hidden" }}>

        {/* Left: Event Feed */}
        <div style={{ borderRight: "1px solid #161616", overflow: "hidden", display: "flex", flexDirection: "column" }}>
          <div style={{
            padding: "8px 16px", borderBottom: "1px solid #161616",
            display: "flex", justifyContent: "space-between", alignItems: "center",
          }}>
            <span style={{ color: "#5F5E5A", fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.12em", fontWeight: 600 }}>
              ◉ Live Event Feed
            </span>
            <span style={{ color: "#3a3a3a", fontSize: "10px" }}>
              {filtered.length} events
            </span>
          </div>
          <EventFeed events={filtered} onSelectSession={(sid) => setSelectedSession(sid)} />
        </div>

        {/* Right: Session Intelligence */}
        <div style={{ overflow: "hidden", display: "flex", flexDirection: "column" }}>
          <div style={{
            padding: "8px 16px", borderBottom: "1px solid #161616",
            display: "flex", justifyContent: "space-between", alignItems: "center",
          }}>
            <span style={{ color: "#5F5E5A", fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.12em", fontWeight: 600 }}>
              ◉ SESSION INTELLIGENCE
            </span>
            {selectedSession && (
              <span style={{ color: "#EF9F27", fontSize: "11px", fontFamily: "monospace" }}>{selectedSession}</span>
            )}
          </div>
          <div style={{ overflowY: "auto", flex: 1, scrollbarWidth: "thin", scrollbarColor: "#2a2a2a #111111" }}>
            <SessionView sessionId={selectedSession} backend={BACKEND} />
          </div>
        </div>

      </div>
    </div>
  );
}
