// dashboard/src/components/ThreatScore.jsx
// Author: 4f4d
//
// Displays the AI-generated attacker profile for a selected session.
// Shows: threat score gauge, skill level badge, detected tools, IOCs, defenses.

const SKILL_COLORS = {
  script_kiddie: "#378ADD",
  intermediate:  "#EF9F27",
  advanced:      "#E24B4A",
  apt:           "#D4537E",
  unknown:       "#5F5E5A",
};

function ScoreBar({ score }) {
  const pct   = Math.min((score / 10) * 100, 100);
  const color = score >= 8 ? "#E24B4A" : score >= 5 ? "#EF9F27" : "#378ADD";
  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "6px" }}>
        <span style={{ color: "#888780", fontSize: "12px" }}>Threat score</span>
        <span style={{ color, fontSize: "20px", fontWeight: 500 }}>{score?.toFixed(1) ?? "—"}<span style={{ fontSize: "12px", color: "#5F5E5A" }}>/10</span></span>
      </div>
      <div style={{ background: "#2a2a2a", borderRadius: "3px", height: "6px", overflow: "hidden" }}>
        <div style={{ width: `${pct}%`, height: "100%", background: color, transition: "width 0.4s ease", borderRadius: "3px" }} />
      </div>
    </div>
  );
}

function Badge({ label, color }) {
  return (
    <span style={{
      background:   color + "22",
      color,
      border:       `1px solid ${color}44`,
      padding:      "3px 10px",
      borderRadius: "4px",
      fontSize:     "11px",
      fontWeight:   500,
      textTransform:"uppercase",
      letterSpacing:"0.05em",
    }}>
      {label}
    </span>
  );
}

function Section({ title, items, color }) {
  if (!items || items.length === 0) return null;
  return (
    <div style={{ marginTop: "16px" }}>
      <div style={{ color: "#5F5E5A", fontSize: "11px", textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: "6px" }}>{title}</div>
      {items.map((item, i) => (
        <div key={i} style={{ color: color || "#B4B2A9", fontSize: "12px", padding: "3px 0", borderBottom: "1px solid #1a1a1a" }}>
          {item}
        </div>
      ))}
    </div>
  );
}

export default function ThreatScore({ report }) {
  if (!report) {
    return <div style={{ color: "#5F5E5A", padding: "16px", fontSize: "12px" }}>Select a session to view the threat profile.</div>;
  }

  const profile    = report.attacker_profile;
  const score      = report.risk_score ?? 0;
  const skill      = profile?.skill_level ?? "unknown";
  const skillColor = SKILL_COLORS[skill] || SKILL_COLORS.unknown;

  return (
    <div style={{ padding: "16px", fontSize: "13px" }}>
      {/* Score */}
      <ScoreBar score={score} />

      {/* Skill + goal */}
      <div style={{ display: "flex", gap: "8px", marginTop: "16px", flexWrap: "wrap", alignItems: "center" }}>
        <Badge label={skill.replace("_", " ")} color={skillColor} />
        {profile?.goal && profile.goal !== "unknown" && (
          <Badge label={profile.goal.replace("_", " ")} color="#639922" />
        )}
      </div>

      {/* Summary */}
      {report.summary && (
        <p style={{ color: "#888780", fontSize: "12px", lineHeight: "1.6", marginTop: "14px", borderLeft: "2px solid #2a2a2a", paddingLeft: "10px" }}>
          {report.summary}
        </p>
      )}

      {/* Tools */}
      {profile?.tools?.length > 0 && (
        <Section title="Detected tool patterns" items={profile.tools} color="#FAC775" />
      )}

      {/* IOCs */}
      <Section title="Indicators of compromise" items={report.iocs?.slice(0, 5)} color="#F09595" />

      {/* Defenses */}
      <Section title="Recommended actions" items={report.recommended_actions?.slice(0, 4)} color="#9FE1CB" />
    </div>
  );
}
