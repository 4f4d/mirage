// dashboard/src/components/EventFeed.jsx
// Author: 4f4d
//
// Streaming live event list with session grouping. Color-coded by severity.
// Each row is clickable — fires onSelectSession with the session_id.

import { memo } from "react";

const SEVERITY_COLORS = {
  critical: { bar: "#E24B4A", text: "#F09595", bg: "#1a0f0f" },
  high:     { bar: "#EF9F27", text: "#FAC775", bg: "#1a1200" },
  medium:   { bar: "#378ADD", text: "#85B7EB", bg: "#0a1220" },
  low:      { bar: "#5F5E5A", text: "#B4B2A9", bg: "#111111" },
};

const PROTOCOL_COLORS = {
  mirage_svc: "#9FE1CB",
  dormammu:   "#EF9F27",
  hydra:      "#00d4ff",
  canary:     "#E24B4A",
  ssh:        "#888780",
};

const PROTOCOL_LABELS = {
  ssh:        "SSH",
  telnet:     "TEL",
  http:       "HTTP",
  mysql:      "SQL",
  redis:      "RDS",
  ftp:        "FTP",
  tcp:        "TCP",
  canary:     "🪤",
};

function fmt_time(ts) {
  try {
    return new Date(ts).toLocaleTimeString("en-IN", { hour12: false });
  } catch {
    return "--:--:--";
  }
}

function SessionDivider({ sessionId, eventCount, protocol }) {
  const protoColor = PROTOCOL_COLORS[protocol] || "#5F5E5A";
  return (
    <div style={{
      display: "flex", alignItems: "center", gap: "8px",
      padding: "6px 12px", background: "#0d0d0d",
      borderTop: "2px solid #1e1e1e", marginTop: "4px",
    }}>
      <div style={{
        width: "6px", height: "6px", borderRadius: "50%",
        background: protoColor, boxShadow: `0 0 6px ${protoColor}66`,
      }} />
      <span style={{
        color: "#5F5E5A", fontSize: "10px", textTransform: "uppercase",
        letterSpacing: "0.1em", fontWeight: 600,
      }}>
        Session
      </span>
      <span style={{ color: "#888780", fontSize: "11px", fontFamily: "'JetBrains Mono', monospace" }}>
        {sessionId}
      </span>
      {protocol && (
        <span style={{
          color: protoColor, fontSize: "9px", padding: "1px 6px",
          borderRadius: "8px", background: protoColor + "15",
          border: `1px solid ${protoColor}25`, fontWeight: 500,
          textTransform: "uppercase",
        }}>
          {protocol}
        </span>
      )}
      <span style={{ color: "#3a3a3a", fontSize: "10px", marginLeft: "auto" }}>
        {eventCount} events
      </span>
    </div>
  );
}

function EventRow({ event, onSelect }) {
  const sev    = event.severity || "low";
  const colors = SEVERITY_COLORS[sev] || SEVERITY_COLORS.low;
  const proto  = PROTOCOL_LABELS[event.protocol] || event.protocol?.toUpperCase() || "??";
  const activeProto = event.active_protocol;
  const protoColor  = PROTOCOL_COLORS[activeProto] || "#5F5E5A";

  return (
    <div
      onClick={() => onSelect && onSelect(event.session_id)}
      style={{
        display:       "grid",
        gridTemplateColumns: "72px 46px 46px 115px 1fr",
        gap:           "6px",
        alignItems:    "center",
        background:    colors.bg,
        borderLeft:    `3px solid ${colors.bar}`,
        padding:       "6px 10px",
        borderRadius:  "2px",
        cursor:        "pointer",
        marginBottom:  "1px",
        fontSize:      "11px",
        transition:    "background 0.1s",
      }}
    >
      {/* Time */}
      <span style={{ color: "#5F5E5A", fontVariantNumeric: "tabular-nums", fontFamily: "'JetBrains Mono', monospace", fontSize: "10px" }}>
        {fmt_time(event.timestamp)}
      </span>

      {/* Network Protocol badge */}
      <span style={{
        color:        colors.text,
        background:   colors.bar + "22",
        padding:      "2px 5px",
        borderRadius: "3px",
        textAlign:    "center",
        fontWeight:   600,
        fontSize:     "9px",
      }}>
        {proto}
      </span>

      {/* Active MIRAGE protocol */}
      {activeProto && activeProto !== event.protocol ? (
        <span style={{
          color:        protoColor,
          background:   protoColor + "15",
          padding:      "2px 5px",
          borderRadius: "3px",
          textAlign:    "center",
          fontWeight:   600,
          fontSize:     "8px",
          textTransform: "uppercase",
          letterSpacing: "0.03em",
        }}>
          {activeProto === "mirage_svc" ? "MRG" : activeProto.substring(0, 3).toUpperCase()}
        </span>
      ) : <span />}

      {/* IP */}
      <span style={{ color: "#888780", fontVariantNumeric: "tabular-nums", fontFamily: "'JetBrains Mono', monospace", fontSize: "10px" }}>
        {event.src_ip || "—"}
      </span>

      {/* Detail */}
      <span style={{ color: colors.text, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
        {event.command
          ? <><span style={{ color: "#5F5E5A" }}>$ </span>{event.command}</>
          : event.event_type === "canary.triggered"
            ? <span style={{ color: "#E24B4A" }}>🚨 {event.event_type}</span>
            : <span style={{ color: "#5F5E5A", fontStyle: "italic" }}>{event.event_type}</span>
        }
      </span>
    </div>
  );
}

const EventFeed = memo(function EventFeed({ events, onSelectSession }) {
  if (!events || events.length === 0) {
    return (
      <div style={{ color: "#5F5E5A", padding: "24px", textAlign: "center", fontSize: "12px" }}>
        No events yet — waiting for attackers...
      </div>
    );
  }

  // Group events and insert session dividers
  const elements = [];
  let lastSession = null;

  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    if (e.session_id && e.session_id !== lastSession) {
      // Count events in this session
      const sessionEvents = events.filter(ev => ev.session_id === e.session_id);
      const lastProto = sessionEvents.find(ev => ev.active_protocol)?.active_protocol;
      elements.push(
        <SessionDivider
          key={`div-${e.session_id}`}
          sessionId={e.session_id}
          eventCount={sessionEvents.length}
          protocol={lastProto}
        />
      );
      lastSession = e.session_id;
    }
    elements.push(
      <EventRow key={e.event_id} event={e} onSelect={onSelectSession} />
    );
  }

  return (
    <div style={{ overflowY: "auto", flex: 1, scrollbarWidth: "thin", scrollbarColor: "#2a2a2a #0a0a0a" }}>
      {elements}
    </div>
  );
});

export default EventFeed;
