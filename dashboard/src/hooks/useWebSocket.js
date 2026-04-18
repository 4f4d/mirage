// dashboard/src/hooks/useWebSocket.js
// Author: 4f4d
//
// Custom hook for the MIRAGE live event WebSocket connection.
// Auto-reconnects with exponential backoff on disconnect.
// Returns: { events, connectionStatus, lastEvent, clearEvents }

import { useState, useEffect, useRef, useCallback } from "react";

const MAX_EVENTS   = 500;
const BASE_DELAY   = 1000;   // ms — first reconnect delay
const MAX_DELAY    = 30000;  // ms — cap for exponential backoff

export function useWebSocket(url) {
  const [events, setEvents]             = useState([]);
  const [connectionStatus, setStatus]   = useState("connecting");
  const [lastEvent, setLastEvent]       = useState(null);
  const wsRef                           = useRef(null);
  const reconnectDelay                  = useRef(BASE_DELAY);
  const mountedRef                      = useRef(true);

  const connect = useCallback(() => {
    if (!mountedRef.current) return;

    setStatus("connecting");
    const ws = new WebSocket(url);
    wsRef.current = ws;

    ws.onopen = () => {
      if (!mountedRef.current) return;
      setStatus("connected");
      reconnectDelay.current = BASE_DELAY;
    };

    ws.onmessage = (msg) => {
      if (!mountedRef.current) return;
      try {
        const event = JSON.parse(msg.data);
        if (event.type === "ping") return;   // heartbeat — ignore
        setLastEvent(event);
        setEvents((prev) => [event, ...prev].slice(0, MAX_EVENTS));
      } catch {
        // ignore malformed messages
      }
    };

    ws.onclose = () => {
      if (!mountedRef.current) return;
      setStatus("disconnected");
      // Exponential backoff reconnect
      setTimeout(() => {
        if (mountedRef.current) {
          reconnectDelay.current = Math.min(reconnectDelay.current * 2, MAX_DELAY);
          connect();
        }
      }, reconnectDelay.current);
    };

    ws.onerror = () => {
      ws.close();
    };
  }, [url]);

  useEffect(() => {
    mountedRef.current = true;
    connect();
    return () => {
      mountedRef.current = false;
      wsRef.current?.close();
    };
  }, [connect]);

  const clearEvents = useCallback(() => setEvents([]), []);

  return { events, connectionStatus, lastEvent, clearEvents };
}
