// dashboard/src/components/AttackMap.jsx
// Author: 4f4d
//
// Geolocation attack map using Leaflet with CartoDB Dark Matter tiles.
// Shows attacker origin markers with pulsing animations and attack lines to honeypot.
// Uses Leaflet via CDN (window.L) — no npm package needed.

import { useEffect, useRef, useMemo } from "react";

// Approximate IP → geo mapping for known demo IPs
// In production this would use an IP geolocation API
const IP_GEO = {
  "194.26.29.103":    { lat: 55.75, lng: 37.62, city: "Moscow", country: "RU" },
  "45.155.205.78":    { lat: 59.93, lng: 30.32, city: "St. Petersburg", country: "RU" },
  "185.220.101.34":   { lat: 55.75, lng: 37.62, city: "Moscow", country: "RU" },
  "103.224.80.50":    { lat: 31.23, lng: 121.47, city: "Shanghai", country: "CN" },
  "61.177.172.91":    { lat: 32.06, lng: 118.78, city: "Nanjing", country: "CN" },
  "222.186.30.112":   { lat: 32.06, lng: 118.78, city: "Nanjing", country: "CN" },
  "45.33.32.156":     { lat: 37.77, lng: -122.42, city: "San Francisco", country: "US" },
  "198.51.100.23":    { lat: 40.71, lng: -74.01, city: "New York", country: "US" },
  "23.129.64.100":    { lat: 47.61, lng: -122.33, city: "Seattle", country: "US" },
  "91.240.118.172":   { lat: 51.30, lng: 9.49, city: "Kassel", country: "DE" },
  "185.130.44.108":   { lat: 52.52, lng: 13.41, city: "Berlin", country: "DE" },
  "46.166.139.111":   { lat: 50.12, lng: 8.68, city: "Frankfurt", country: "DE" },
  "189.112.45.67":    { lat: -23.55, lng: -46.63, city: "São Paulo", country: "BR" },
  "200.98.134.22":    { lat: -22.91, lng: -43.17, city: "Rio de Janeiro", country: "BR" },
  "170.84.21.156":    { lat: -15.79, lng: -47.88, city: "Brasília", country: "BR" },
  "122.176.45.89":    { lat: 28.61, lng: 77.21, city: "Delhi", country: "IN" },
  "103.17.108.91":    { lat: 19.08, lng: 72.88, city: "Mumbai", country: "IN" },
  "49.36.178.200":    { lat: 12.97, lng: 77.59, city: "Bangalore", country: "IN" },
  "77.247.181.162":   { lat: 52.37, lng: 4.90, city: "Amsterdam (Tor)", country: "NL" },
  "185.220.100.252":  { lat: 52.37, lng: 4.90, city: "Amsterdam (Tor)", country: "NL" },
  "171.25.193.20":    { lat: 59.33, lng: 18.07, city: "Stockholm (Tor)", country: "SE" },
  "203.0.113.42":     { lat: 1.35, lng: 103.82, city: "Singapore", country: "SG" },
};

// Honeypot location (your location - set to India for demo)
const HONEYPOT_LOCATION = { lat: 28.61, lng: 77.21 };

const SEVERITY_COLORS = {
  critical: "#E24B4A",
  high: "#EF9F27",
  medium: "#378ADD",
  low: "#5F5E5A",
};

export default function AttackMap({ events }) {
  const mapRef = useRef(null);
  const mapInstance = useRef(null);
  const markersRef = useRef([]);

  // Collect unique attacking IPs with their severity
  const attackerIPs = useMemo(() => {
    const ipMap = {};
    for (const e of events) {
      if (e.src_ip && IP_GEO[e.src_ip]) {
        if (!ipMap[e.src_ip]) {
          ipMap[e.src_ip] = {
            ip: e.src_ip,
            geo: IP_GEO[e.src_ip],
            eventCount: 0,
            maxSeverity: "low",
            sessions: new Set(),
          };
        }
        ipMap[e.src_ip].eventCount++;
        ipMap[e.src_ip].sessions.add(e.session_id);
        // Track max severity
        const sevOrder = ["low", "medium", "high", "critical"];
        const current = sevOrder.indexOf(ipMap[e.src_ip].maxSeverity);
        const incoming = sevOrder.indexOf(e.severity || "low");
        if (incoming > current) ipMap[e.src_ip].maxSeverity = e.severity;
      }
    }
    return Object.values(ipMap);
  }, [events]);

  // Initialize map
  useEffect(() => {
    const L = window.L;
    if (!L || !mapRef.current || mapInstance.current) return;

    const map = L.map(mapRef.current, {
      center: [20, 30],
      zoom: 2,
      minZoom: 2,
      maxZoom: 8,
      zoomControl: false,
      attributionControl: false,
    });

    // CartoDB Dark Matter tiles — perfect for SOC dashboards
    L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png", {
      subdomains: "abcd",
    }).addTo(map);

    // Add zoom control on the right
    L.control.zoom({ position: "topright" }).addTo(map);

    // Add honeypot marker
    const honeypotIcon = L.divIcon({
      className: "",
      html: `<div style="
        width: 16px; height: 16px; border-radius: 50%;
        background: #639922; border: 2px solid #9FE1CB;
        box-shadow: 0 0 16px #63992266, 0 0 32px #63992233;
        animation: pulse-green 2s infinite;
      "></div>`,
      iconSize: [16, 16],
      iconAnchor: [8, 8],
    });

    L.marker([HONEYPOT_LOCATION.lat, HONEYPOT_LOCATION.lng], { icon: honeypotIcon })
      .addTo(map)
      .bindPopup(`<div style="font-family: Inter, sans-serif; font-size: 12px; color: #333;">
        <strong>🪤 MIRAGE Honeypot</strong><br/>
        Location: Delhi, India<br/>
        Status: Active
      </div>`);

    mapInstance.current = map;

    // Add CSS animation
    const style = document.createElement("style");
    style.textContent = `
      @keyframes pulse-green {
        0%, 100% { box-shadow: 0 0 8px #63992266; }
        50% { box-shadow: 0 0 24px #63992266, 0 0 48px #63992233; }
      }
      @keyframes pulse-attack {
        0%, 100% { transform: scale(1); opacity: 0.9; }
        50% { transform: scale(1.3); opacity: 1; }
      }
    `;
    document.head.appendChild(style);

    return () => {
      if (mapInstance.current) {
        mapInstance.current.remove();
        mapInstance.current = null;
      }
    };
  }, []);

  // Update markers when attackerIPs change
  useEffect(() => {
    const L = window.L;
    const map = mapInstance.current;
    if (!L || !map) return;

    // Clear old markers
    for (const marker of markersRef.current) {
      map.removeLayer(marker);
    }
    markersRef.current = [];

    // Add new markers
    for (const attacker of attackerIPs) {
      const { geo, ip, eventCount, maxSeverity, sessions } = attacker;
      const color = SEVERITY_COLORS[maxSeverity] || "#5F5E5A";

      // Attacker marker
      const attackIcon = L.divIcon({
        className: "",
        html: `<div style="
          width: 12px; height: 12px; border-radius: 50%;
          background: ${color}; border: 2px solid ${color}aa;
          box-shadow: 0 0 12px ${color}66;
          animation: pulse-attack 1.5s infinite;
        "></div>`,
        iconSize: [12, 12],
        iconAnchor: [6, 6],
      });

      const marker = L.marker([geo.lat, geo.lng], { icon: attackIcon })
        .addTo(map)
        .bindPopup(`<div style="font-family: Inter, sans-serif; font-size: 12px; color: #333; min-width: 160px;">
          <strong style="color: ${color};">⚠ ${ip}</strong><br/>
          <span style="color: #666;">📍 ${geo.city}, ${geo.country}</span><br/>
          <span style="color: #666;">📡 ${eventCount} events</span><br/>
          <span style="color: #666;">🔑 ${sessions.size} session(s)</span><br/>
          <span style="color: ${color}; text-transform: uppercase; font-weight: 600;">${maxSeverity}</span>
        </div>`);

      markersRef.current.push(marker);

      // Attack line from attacker to honeypot
      const line = L.polyline(
        [[geo.lat, geo.lng], [HONEYPOT_LOCATION.lat, HONEYPOT_LOCATION.lng]],
        {
          color: color,
          weight: 1.5,
          opacity: 0.4,
          dashArray: "6, 8",
        }
      ).addTo(map);

      markersRef.current.push(line);
    }
  }, [attackerIPs]);

  return (
    <div style={{ position: "relative" }}>
      <div style={{
        display: "flex", justifyContent: "space-between", alignItems: "center",
        padding: "6px 16px", background: "#0a0a0a", borderBottom: "1px solid #161616",
      }}>
        <span style={{ color: "#5F5E5A", fontSize: "10px", textTransform: "uppercase", letterSpacing: "0.1em", fontWeight: 600 }}>
          Attack Origins
        </span>
        <span style={{ color: "#3a3a3a", fontSize: "10px" }}>
          {attackerIPs.length} source{attackerIPs.length !== 1 ? "s" : ""}
        </span>
      </div>
      <div
        ref={mapRef}
        style={{ height: "360px", background: "#0a0a0a" }}
      />
    </div>
  );
}
