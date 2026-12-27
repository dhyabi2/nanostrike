// Live event stream client (GET /api/events) with auto-reconnect. Browser-only.
// Polling remains the fallback in main.js when the stream is down.
"use strict";

export function connectEvents(onEvent, onStatus, token) {
  let es = null;
  let closed = false;
  let backoff = 1000;

  function open() {
    if (closed) return;
    const url = '/api/events' + (token ? ('?token=' + encodeURIComponent(token)) : '');
    try { es = new EventSource(url); }
    catch (_) { schedule(); return; }

    es.onopen = () => { backoff = 1000; if (onStatus) onStatus('open'); };
    es.onmessage = (ev) => {
      let data;
      try { data = JSON.parse(ev.data); } catch (_) { return; }
      if (data && data.type) onEvent(data.type, data);
    };
    es.onerror = () => {
      if (onStatus) onStatus('error');
      // EventSource auto-reconnects, but if the connection is hard-closed we
      // re-open with backoff so a bounced server is picked up.
      if (es && es.readyState === 2) { try { es.close(); } catch (_) {} schedule(); }
    };
  }

  function schedule() {
    if (closed) return;
    setTimeout(open, backoff);
    backoff = Math.min(backoff * 2, 15000);
  }

  open();
  return {
    close() { closed = true; if (es) { try { es.close(); } catch (_) {} } },
    get state() { return es ? es.readyState : -1; },
  };
}
