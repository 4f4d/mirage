// dashboard/src/components/SessionView.jsx
// Author: 4f4d
//
// Comprehensive session intelligence panel for SOC analysts.
// Sections: Metadata | Action Buttons | Command Timeline | Threat Assessment | IOCs | Defenses

import { useEffect, useState } from "react";

const SEVERITY_COLORS = {
  critical: "#E24B4A", high: "#EF9F27", medium: "#378ADD", low: "#5F5E5A",
};

const SKILL_COLORS = {
  script_kiddie: "#378ADD", intermediate: "#EF9F27", advanced: "#E24B4A",
  apt: "#D4537E", unknown: "#5F5E5A",
};

const TOOL_ICONS = {
  wget_download: "⬇", curl_download: "⬇", persistence_cron: "🔁",
  make_executable: "⚡", reverse_shell: "🐚", nmap: "🔍", cryptominer: "⛏",
  suid_search: "🔓", archive_exfil: "📦", scp_exfil: "📤", rsync_exfil: "📤",
  sudo_escalation: "🔓", hydra_bruteforce: "🔨", base64_decode: "🔐",
};

const PROTOCOL_DEFS = [
  { id: "mirage_svc", label: "MIRAGE", icon: "🪤", color: "#9FE1CB", desc: "Trap & Capture" },
  { id: "dormammu",   label: "DORMAMMU", icon: "⏳", color: "#EF9F27", desc: "Time Dilation" },
  { id: "hydra",      label: "HYDRA",    icon: "🕸", color: "#00d4ff", desc: "Ghost Network" },
  { id: "canary",     label: "CANARY",   icon: "🚨", color: "#E24B4A", desc: "Token Tracking" },
];

function fmt_ts(ts) {
  try { return new Date(ts).toLocaleTimeString("en-IN", { hour12: false }); }
  catch { return "—"; }
}

function fmt_duration(seconds) {
  if (!seconds || seconds < 0) return "0s";
  if (seconds < 60) return `${seconds}s`;
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}m ${s}s`;
}

// ── Sub-components ──────────────────────────────────────────────────────────

function SectionHeader({ title, icon, count }) {
  return (
    <div style={{
      display: "flex", alignItems: "center", gap: "8px",
      padding: "10px 0 6px", marginTop: "8px",
      borderBottom: "1px solid #1a1a1a",
    }}>
      {icon && <span style={{ fontSize: "12px" }}>{icon}</span>}
      <span style={{ color: "#5F5E5A", fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.12em", fontWeight: 600 }}>
        {title}
      </span>
      {count !== undefined && (
        <span style={{ color: "#3a3a3a", fontSize: "10px" }}>({count})</span>
      )}
    </div>
  );
}

function MetadataRow({ label, value, color }) {
  return (
    <div style={{ display: "flex", justifyContent: "space-between", padding: "5px 0", borderBottom: "1px solid #111111" }}>
      <span style={{ color: "#5F5E5A", fontSize: "11px" }}>{label}</span>
      <span style={{ color: color || "#c9c7c0", fontSize: "11px", fontFamily: "monospace" }}>{value || "—"}</span>
    </div>
  );
}

function ActionButton({ label, icon, color, onClick, loading, variant }) {
  const isPrimary = variant === "primary";
  return (
    <button
      onClick={onClick}
      disabled={loading}
      style={{
        background: isPrimary ? color + "22" : "#111111",
        color: loading ? "#5F5E5A" : (isPrimary ? color : "#b4b2a9"),
        border: `1px solid ${isPrimary ? color + "44" : "#2a2a2a"}`,
        padding: "8px 14px", borderRadius: "6px", cursor: loading ? "wait" : "pointer",
        fontSize: "11px", fontFamily: "'Inter', monospace",
        transition: "all 0.2s", display: "flex", alignItems: "center", gap: "6px",
        flex: 1, justifyContent: "center", fontWeight: 500,
      }}
    >
      <span>{icon}</span>
      {loading ? "Loading..." : label}
    </button>
  );
}

function ScoreBar({ score }) {
  const pct = Math.min((score / 10) * 100, 100);
  const color = score >= 8 ? "#E24B4A" : score >= 5 ? "#EF9F27" : score >= 3 ? "#378ADD" : "#639922";
  return (
    <div style={{ marginTop: "8px" }}>
      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "6px" }}>
        <span style={{ color: "#888780", fontSize: "11px" }}>Threat Score</span>
        <span style={{ color, fontSize: "18px", fontWeight: 600 }}>
          {score?.toFixed(1) ?? "—"}
          <span style={{ fontSize: "11px", color: "#5F5E5A" }}>/10</span>
        </span>
      </div>
      <div style={{ background: "#1a1a1a", borderRadius: "4px", height: "8px", overflow: "hidden" }}>
        <div style={{
          width: `${pct}%`, height: "100%", borderRadius: "4px",
          background: `linear-gradient(90deg, ${color}88, ${color})`,
          transition: "width 0.6s ease",
        }} />
      </div>
    </div>
  );
}

function Badge({ label, color }) {
  return (
    <span style={{
      background: color + "18", color, border: `1px solid ${color}33`,
      padding: "3px 10px", borderRadius: "12px", fontSize: "10px",
      fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.05em",
    }}>
      {label}
    </span>
  );
}

// ── Main SessionView ────────────────────────────────────────────────────────

export default function SessionView({ sessionId, backend }) {
  const BACKEND = backend || "http://localhost:8000";
  const [events, setEvents]       = useState([]);
  const [loading, setLoading]     = useState(false);
  const [report, setReport]       = useState(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportType, setReportType]       = useState(null);

  useEffect(() => {
    if (!sessionId) return;
    setLoading(true);
    setReport(null);
    setReportType(null);

    fetch(`${BACKEND}/events?session_id=${encodeURIComponent(sessionId)}&limit=500`)
      .then(r => r.json())
      .then(data => { setEvents(Array.isArray(data) ? data.reverse() : []); setLoading(false); })
      .catch(() => setLoading(false));
  }, [sessionId, BACKEND]);

  const generateReport = (type) => {
    setReportLoading(true);
    setReportType(type);
    fetch(`${BACKEND}/report/${encodeURIComponent(sessionId)}`)
      .then(r => r.json())
      .then(data => { setReport(data); setReportLoading(false); })
      .catch(() => setReportLoading(false));
  };

  const downloadPDF = () => {
    window.open(`${BACKEND}/report/${encodeURIComponent(sessionId)}/pdf`, "_blank");
  };

  const exportSessionJSON = () => {
    window.open(`${BACKEND}/export/events?session_id=${encodeURIComponent(sessionId)}`, "_blank");
  };

  // ── Empty state ──
  if (!sessionId) {
    return (
      <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", height: "100%", gap: "12px", padding: "40px" }}>
        <div style={{ fontSize: "32px", opacity: 0.3 }}>🎯</div>
        <div style={{ color: "#5F5E5A", fontSize: "12px", textAlign: "center", lineHeight: "1.6" }}>
          Select an event from the live feed to inspect the full session intelligence.
        </div>
        <div style={{ color: "#3a3a3a", fontSize: "10px" }}>
          Click any row → timeline, report & threat assessment
        </div>
      </div>
    );
  }

  // ── Compute session metadata ──
  const firstEvent = events[0];
  const lastEvent  = events[events.length - 1];
  const srcIP      = firstEvent?.src_ip || "unknown";
  const protocol   = firstEvent?.active_protocol || firstEvent?.protocol || "ssh";
  const commandEvents  = events.filter(e => e.command);
  const loginEvents    = events.filter(e => e.event_type === "login.success");
  const durationSec    = firstEvent && lastEvent
    ? Math.round((new Date(lastEvent.timestamp) - new Date(firstEvent.timestamp)) / 1000)
    : 0;

  return (
    <div style={{ padding: "14px 16px", fontSize: "12px" }}>

      {/* ── SESSION METADATA ── */}
      <div style={{
        background: "#111111", border: "1px solid #1e1e1e", borderRadius: "8px",
        padding: "14px", marginBottom: "12px",
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "10px" }}>
          <div style={{
            width: "8px", height: "8px", borderRadius: "50%",
            background: durationSec > 0 ? "#639922" : "#5F5E5A",
            boxShadow: durationSec > 0 ? "0 0 8px #63992266" : "none",
          }} />
          <span style={{ color: "#c9c7c0", fontFamily: "monospace", fontSize: "13px", fontWeight: 600 }}>
            {sessionId}
          </span>
        </div>
        <MetadataRow label="Source IP" value={srcIP} color="#EF9F27" />
        <MetadataRow label="Protocol" value={protocol.toUpperCase()} color="#00d4ff" />
        <MetadataRow label="Duration" value={fmt_duration(durationSec)} />
        <MetadataRow label="Total Events" value={events.length} />
        <MetadataRow label="Commands" value={commandEvents.length} />
        <MetadataRow label="Started" value={firstEvent ? fmt_ts(firstEvent.timestamp) : "—"} />
        <MetadataRow label="Last Activity" value={lastEvent ? fmt_ts(lastEvent.timestamp) : "—"} />
      </div>

      {/* ── PROTOCOL ROUTING PIPELINE ── */}
      {(() => {
        const activeProtos = new Set(events.map(e => e.active_protocol).filter(Boolean));
        // Determine the "current" (last) protocol
        const lastProto = events.length > 0 ? events[events.length - 1]?.active_protocol : null;
        return (
          <div style={{
            background: "#111111", border: "1px solid #1e1e1e", borderRadius: "8px",
            padding: "12px", marginBottom: "12px",
          }}>
            <div style={{ color: "#5F5E5A", fontSize: "9px", textTransform: "uppercase", letterSpacing: "0.12em", fontWeight: 600, marginBottom: "10px" }}>
              ◉ Deception Protocol Route
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: "2px" }}>
              {PROTOCOL_DEFS.map((proto, idx) => {
                const isActive  = activeProtos.has(proto.id);
                const isCurrent = proto.id === lastProto;
                return (
                  <div key={proto.id} style={{ display: "flex", alignItems: "center", flex: 1, gap: "2px" }}>
                    <div style={{
                      flex: 1, padding: "8px 6px", borderRadius: "6px", textAlign: "center",
                      background: isCurrent ? proto.color + "22" : isActive ? proto.color + "0d" : "#0a0a0a",
                      border: `1px solid ${isCurrent ? proto.color + "66" : isActive ? proto.color + "33" : "#1a1a1a"}`,
                      opacity: isActive ? 1 : 0.4,
                      transition: "all 0.3s",
                      boxShadow: isCurrent ? `0 0 12px ${proto.color}22` : "none",
                    }}>
                      <div style={{ fontSize: "14px", marginBottom: "2px" }}>{proto.icon}</div>
                      <div style={{
                        color: isActive ? proto.color : "#3a3a3a",
                        fontSize: "8px", fontWeight: 700, letterSpacing: "0.1em",
                      }}>
                        {proto.label}
                      </div>
                      <div style={{ color: isActive ? "#5F5E5A" : "#2a2a2a", fontSize: "7px", marginTop: "2px" }}>
                        {proto.desc}
                      </div>
                      {isCurrent && (
                        <div style={{
                          width: "4px", height: "4px", borderRadius: "50%",
                          background: proto.color, margin: "4px auto 0",
                          boxShadow: `0 0 6px ${proto.color}`,
                          animation: "pulse 1.5s infinite",
                        }} />
                      )}
                    </div>
                    {idx < PROTOCOL_DEFS.length - 1 && (
                      <div style={{
                        color: isActive ? proto.color : "#2a2a2a",
                        fontSize: "10px", flexShrink: 0, padding: "0 1px",
                      }}>→</div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        );
      })()}

      {/* ── ACTION BUTTONS ── */}
      <div style={{ display: "flex", gap: "6px", marginBottom: "12px", flexWrap: "wrap" }}>
        <ActionButton
          label="Generate Report" icon="🤖" color="#00d4ff"
          onClick={() => generateReport("ai")} loading={reportLoading}
          variant="primary"
        />
        <ActionButton
          label="PDF" icon="📄" color="#EF9F27"
          onClick={downloadPDF}
        />
        <ActionButton
          label="Export" icon="💾" color="#9FE1CB"
          onClick={exportSessionJSON}
        />
      </div>

      {/* ── COMMAND TIMELINE ── */}
      <SectionHeader title="Command Timeline" icon="⏱" count={events.length} />
      <div style={{ maxHeight: "260px", overflowY: "auto", marginTop: "6px", scrollbarWidth: "thin", scrollbarColor: "#2a2a2a #0a0a0a" }}>
        {loading ? (
          <div style={{ color: "#5F5E5A", padding: "12px 0" }}>Loading session data...</div>
        ) : events.length === 0 ? (
          <div style={{ color: "#5F5E5A", padding: "12px 0" }}>No events in this session.</div>
        ) : events.map((e, i) => {
          const sevColor = SEVERITY_COLORS[e.severity] || "#5F5E5A";
          const tool = e.tool;
          return (
            <div key={i} style={{
              display: "flex", gap: "10px", padding: "5px 0", borderBottom: "1px solid #111111",
              alignItems: "center",
            }}>
              <span style={{
                width: "3px", height: "16px", borderRadius: "2px",
                background: sevColor, flexShrink: 0,
              }} />
              <span style={{ color: "#5F5E5A", minWidth: "58px", fontSize: "11px", fontVariantNumeric: "tabular-nums" }}>
                {fmt_ts(e.timestamp)}
              </span>
              {e.command ? (
                <span style={{ color: "#9FE1CB", flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  <span style={{ color: "#5F5E5A" }}>$ </span>{e.command}
                  {tool && (
                    <span style={{
                      marginLeft: "8px", fontSize: "9px", padding: "1px 6px", borderRadius: "8px",
                      background: "#EF9F2722", color: "#EF9F27", border: "1px solid #EF9F2733",
                    }}>
                      {TOOL_ICONS[tool] || "⚠"} {tool.replace(/_/g, " ")}
                    </span>
                  )}
                </span>
              ) : (
                <span style={{
                  color: e.event_type === "login.success" ? "#639922"
                       : e.event_type?.includes("failed") ? "#E24B4A"
                       : "#5F5E5A",
                  fontStyle: "italic", flex: 1,
                }}>
                  {e.event_type}
                  {e.username && <span style={{ color: "#5F5E5A" }}> ({e.username})</span>}
                </span>
              )}
            </div>
          );
        })}
      </div>

      {/* ── THREAT ASSESSMENT (shown after report generation) ── */}
      {report && (
        <>
          <SectionHeader title="Threat Assessment" icon="🛡" />
          <div style={{
            background: "#0d1210", border: "1px solid #19281e", borderRadius: "8px",
            padding: "14px", marginTop: "8px",
          }}>
            <ScoreBar score={report.risk_score ?? 0} />

            <div style={{ display: "flex", gap: "6px", marginTop: "12px", flexWrap: "wrap" }}>
              {report.attacker_profile?.skill_level && (
                <Badge
                  label={report.attacker_profile.skill_level.replace(/_/g, " ")}
                  color={SKILL_COLORS[report.attacker_profile.skill_level] || "#5F5E5A"}
                />
              )}
              {report.attacker_profile?.goal && report.attacker_profile.goal !== "unknown" && (
                <Badge label={report.attacker_profile.goal.replace(/_/g, " ")} color="#639922" />
              )}
            </div>

            {report.summary && (
              <p style={{
                color: "#888780", fontSize: "11px", lineHeight: "1.7", marginTop: "12px",
                borderLeft: "2px solid #639922", paddingLeft: "10px",
              }}>
                {report.summary}
              </p>
            )}
          </div>

          {/* IP Intelligence (from AbuseIPDB) */}
          {report.ip_intel && (
            <>
              <SectionHeader title="IP Intelligence" icon="🌐" />
              <div style={{
                background: "#0d1015", border: "1px solid #1a1e28", borderRadius: "8px",
                padding: "10px", marginTop: "6px",
              }}>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "6px" }}>
                  <MetadataRow label="Abuse Score" value={`${report.ip_intel.abuse_score}/100`}
                    color={report.ip_intel.abuse_score > 50 ? "#E24B4A" : report.ip_intel.abuse_score > 20 ? "#EF9F27" : "#639922"} />
                  <MetadataRow label="Country" value={report.ip_intel.country} color="#00d4ff" />
                  <MetadataRow label="ISP" value={report.ip_intel.isp} />
                  <MetadataRow label="Reports" value={report.ip_intel.total_reports} />
                  {report.ip_intel.is_tor && (
                    <MetadataRow label="Tor Node" value="YES" color="#E24B4A" />
                  )}
                  {report.ip_intel.usage_type && (
                    <MetadataRow label="Type" value={report.ip_intel.usage_type} />
                  )}
                </div>
              </div>
            </>
          )}

          {/* Tools detected */}
          {report.attacker_profile?.tools?.length > 0 && (
            <>
              <SectionHeader title="Tools Detected" icon="🔧" count={report.attacker_profile.tools.length} />
              <div style={{ display: "flex", flexWrap: "wrap", gap: "6px", marginTop: "8px" }}>
                {report.attacker_profile.tools.map((tool, i) => (
                  <span key={i} style={{
                    background: "#EF9F2715", color: "#FAC775",
                    border: "1px solid #EF9F2725", padding: "4px 10px",
                    borderRadius: "12px", fontSize: "10px", fontWeight: 500,
                  }}>
                    {TOOL_ICONS[tool] || "⚡"} {tool.replace(/_/g, " ")}
                  </span>
                ))}
              </div>
            </>
          )}

          {/* IOCs */}
          {report.iocs?.length > 0 && (
            <>
              <SectionHeader title="Indicators of Compromise" icon="🚨" count={report.iocs.length} />
              <div style={{ marginTop: "6px" }}>
                {report.iocs.slice(0, 8).map((ioc, i) => (
                  <div key={i} style={{
                    display: "flex", alignItems: "flex-start", gap: "8px",
                    padding: "5px 0", borderBottom: "1px solid #111111",
                  }}>
                    <span style={{ color: "#E24B4A", fontSize: "10px", marginTop: "2px" }}>●</span>
                    <span style={{ color: "#F09595", fontSize: "11px", lineHeight: "1.5" }}>{ioc}</span>
                  </div>
                ))}
              </div>
            </>
          )}

          {/* Protocol routing analysis */}
          {report.protocol_routing?.length > 0 && (
            <>
              <SectionHeader title="Protocol Routing Analysis" icon="🔀" count={report.protocol_routing.length} />
              <div style={{ marginTop: "6px" }}>
                {report.protocol_routing.map((pr, i) => {
                  const protoDef = PROTOCOL_DEFS.find(p => p.id === pr.protocol);
                  const color = protoDef?.color || "#5F5E5A";
                  return (
                    <div key={i} style={{
                      background: color + "08", border: `1px solid ${color}22`,
                      borderRadius: "6px", padding: "10px", marginBottom: "6px",
                    }}>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "4px" }}>
                        <span style={{ fontSize: "12px" }}>{protoDef?.icon || "⚙"}</span>
                        <span style={{ color, fontSize: "11px", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.05em" }}>
                          {pr.name || pr.protocol}
                        </span>
                        <span style={{ color: "#5F5E5A", fontSize: "10px" }}>
                          — {pr.purpose}
                        </span>
                        <span style={{ color: "#3a3a3a", fontSize: "10px", marginLeft: "auto" }}>
                          {pr.event_count} events
                        </span>
                      </div>
                      <div style={{ color: "#888780", fontSize: "10px", lineHeight: "1.5" }}>
                        {pr.description}
                      </div>
                      {pr.commands?.length > 0 && (
                        <div style={{ marginTop: "6px" }}>
                          {pr.commands.slice(0, 4).map((cmd, j) => (
                            <div key={j} style={{ color: "#5F5E5A", fontSize: "10px", padding: "2px 0", fontFamily: "'JetBrains Mono', monospace" }}>
                              <span style={{ color: "#3a3a3a" }}>$ </span>{cmd.length > 50 ? cmd.substring(0, 50) + "…" : cmd}
                            </div>
                          ))}
                          {pr.commands.length > 4 && (
                            <span style={{ color: "#3a3a3a", fontSize: "9px" }}>+{pr.commands.length - 4} more</span>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </>
          )}

          {/* Recommended actions */}
          {report.recommended_actions?.length > 0 && (
            <>
              <SectionHeader title="Recommended Actions" icon="✅" count={report.recommended_actions.length} />
              <div style={{ marginTop: "6px" }}>
                {report.recommended_actions.map((action, i) => (
                  <div key={i} style={{
                    display: "flex", alignItems: "flex-start", gap: "8px",
                    padding: "6px 0", borderBottom: "1px solid #111111",
                  }}>
                    <span style={{
                      background: "#63992222", color: "#9FE1CB",
                      minWidth: "18px", height: "18px", borderRadius: "50%",
                      display: "flex", alignItems: "center", justifyContent: "center",
                      fontSize: "9px", fontWeight: 700, flexShrink: 0,
                    }}>
                      {i + 1}
                    </span>
                    <span style={{ color: "#9FE1CB", fontSize: "11px", lineHeight: "1.5" }}>{action}</span>
                  </div>
                ))}
              </div>
            </>
          )}

          {/* Generated timestamp */}
          {report.generated_at && (
            <div style={{ color: "#3a3a3a", fontSize: "9px", marginTop: "14px", textAlign: "right" }}>
              Report generated: {new Date(report.generated_at).toLocaleString()}
            </div>
          )}
        </>
      )}

      <div style={{ height: "40px" }} />
    </div>
  );
}
