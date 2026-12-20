// YouTube fast start (m.youtube.com). Injected first in <head> by the HTTPS filter.
//
// When the ad data of a video is removed, a video opened inside the page (in-app navigation)
// makes the player's streaming session (googlevideo.com ... sabr=1) answer with a server
// "backoff" of the ad's length (protobuf field 4, often 4-17 s) before it sends any media,
// so the player shows a spinner for that long. A full page load of the same /watch URL gets
// no backoff and plays in about a second.
//
// 1. A tap on a link to a video is turned into a full page load.
// 2. If a backoff still shows up before playback starts (autoplay, the next button, other
//    in-page paths), the page is reloaded once for that video.
// Media data passes through untouched; only small control replies (< 1000 bytes) are read.
(function () {
  try {
    if (window.__ihaYtFast) return;
    window.__ihaYtFast = 1;
    var host = location.hostname;
    if (host !== 'm.youtube.com') return;

    var KEY = 'ihaYtFastReload';
    function videoId(u) {
      try { return new URL(u, location.href).searchParams.get('v') || ''; } catch (e) { return ''; }
    }

    // 1) Video links -> full page load.
    document.addEventListener('click', function (e) {
      try {
        if (e.defaultPrevented || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
        var a = e.target && e.target.closest ? e.target.closest('a[href*="/watch?"]') : null;
        if (!a || (a.target && a.target !== '_self')) return;
        var u = new URL(a.getAttribute('href'), location.href);
        if (u.hostname !== host || u.pathname !== '/watch' || !u.searchParams.get('v')) return;
        e.preventDefault();
        e.stopImmediatePropagation();
        location.assign(u.href);
      } catch (err) {}
    }, true);

    // 2) Backoff before playback -> reload once per video.
    function readBackoff(bytes) {
      for (var i = 0; i < bytes.length - 2; i++) {
        if (bytes[i] !== 0x20) continue;
        var v = 0, shift = 0, end = i + 1;
        while (end < bytes.length && shift < 35) {
          v += (bytes[end] & 0x7f) * Math.pow(2, shift);
          if (!(bytes[end] & 0x80)) break;
          shift += 7;
          end++;
        }
        if (v > 500 && v < 100000) return v;
      }
      return 0;
    }
    function onControlReply(bytes) {
      if (!readBackoff(bytes)) return;
      var vid = videoId(location.href);
      if (!vid) return;
      var video = document.querySelector('video');
      if (video && video.currentTime > 1) return;
      try {
        if (sessionStorage.getItem(KEY) === vid) return;
        sessionStorage.setItem(KEY, vid);
      } catch (e) { return; }
      location.reload();
    }
    var realFetch = window.fetch;
    if (typeof realFetch !== 'function') return;
    window.fetch = function (res) {
      var p = realFetch.apply(this, arguments);
      try {
        var url = typeof res === 'string' ? res : (res && res.url) || '';
        if (url.indexOf('googlevideo.com') < 0 || url.indexOf('sabr=1') < 0) return p;
        return p.then(function (r) {
          try {
            if (!r || !r.ok || !r.body || typeof r.body.tee !== 'function') return r;
            var parts = r.body.tee();
            var reader = parts[1].getReader(), size = 0, chunks = [];
            (function pump() {
              reader.read().then(function (s) {
                if (s.done) {
                  var all = new Uint8Array(size), off = 0;
                  for (var i = 0; i < chunks.length; i++) { all.set(chunks[i], off); off += chunks[i].length; }
                  onControlReply(all);
                  return;
                }
                size += s.value.length;
                if (size >= 1000) { try { reader.cancel(); } catch (e) {} return; }
                chunks.push(s.value);
                pump();
              }, function () {});
            })();
            return new Response(parts[0], { status: r.status, statusText: r.statusText, headers: r.headers });
          } catch (e) { return r; }
        });
      } catch (e) { return p; }
    };
  } catch (e) {}
})();
