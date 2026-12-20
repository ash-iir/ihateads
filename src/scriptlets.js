/* IHateAds: scriptlet library.
   Filter lists can attach small page-side fixes to a site (`example.com##+js(name, args...)` or
   `example.com#%#//scriptlet('name', 'args'...)`). src/filter.rs + src/scriptlets.rs parse those rules
   and src/https.rs injects this file once per HTML page, followed by the calls for that host:
   one inline script holding `(function(calls){...})([["set-constant","a.b","true"],...]);`.
   Names arrive already normalised (see `canonical_name` in src/scriptlets.rs). Unknown names are
   ignored, every call is isolated in try/catch and nothing is logged.
   Tests: tests/js/scriptlets.test.js. */
(function (calls) {
  'use strict';
  try {
    var W = window, D = document;
    if (!calls || !calls.length) return;
    var noop = function () {};
    var nSetTimeout = W.setTimeout;
    var nAddEL = W.EventTarget && W.EventTarget.prototype.addEventListener;
    var fnToString = Function.prototype.toString;
    var isObj = function (v) { return v !== null && (typeof v === 'object' || typeof v === 'function'); };
    var str = function (v) { return v === undefined || v === null ? '' : String(v); };

    // '' / '*' = match anything (null), `/re/flags` = regular expression, else a literal substring.
    function toRe(s) {
      s = str(s);
      if (s === '' || s === '*') return null;
      var m = /^\/(.+)\/([imsu]*)$/.exec(s);
      if (m) {
        try { return new RegExp(m[1], m[2]); } catch (e) { return /(?!)/; }
      }
      return new RegExp(s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    }
    function test(re, s) { return re === null || re.test(str(s)); }
    function fnText(f) {
      try {
        if (typeof f === 'function') return fnToString.call(f);
        if (isObj(f) && typeof f.handleEvent === 'function') return fnToString.call(f.handleEvent);
      } catch (e) {}
      return str(f);
    }
    var ABORT = 'ihateads-' + Math.random().toString(36).slice(2);
    function abort() { throw new ReferenceError(ABORT); }

    // Walks `a.b.c` from `root`; waits (through a setter) for missing intermediate objects and calls
    // `leaf(owner, prop)` once the owner of the last segment exists.
    function trap(root, chain, leaf) {
      var dot = chain.indexOf('.');
      if (dot === -1) { leaf(root, chain); return; }
      var head = chain.slice(0, dot), rest = chain.slice(dot + 1);
      if (!head || !rest) return;
      var v;
      try { v = root[head]; } catch (e) { return; }
      if (isObj(v)) { trap(v, rest, leaf); return; }
      var d = Object.getOwnPropertyDescriptor(root, head);
      if (d && d.configurable === false) return;
      // An earlier call may already wait on the same object: keep its setter in the chain.
      var prevSet = d && d.set, cur = v;
      try {
        Object.defineProperty(root, head, {
          configurable: true,
          enumerable: true,
          get: function () { return cur; },
          set: function (nv) {
            cur = nv;
            if (prevSet) { try { prevSet.call(this, nv); } catch (e) {} }
            if (isObj(nv)) { try { trap(nv, rest, leaf); } catch (e) {} }
          }
        });
      } catch (e) {}
    }
    function canDefine(owner, prop) {
      var d = Object.getOwnPropertyDescriptor(owner, prop);
      return !d || d.configurable !== false;
    }

    function abortOnRead(chain) {
      chain = str(chain);
      if (!chain) return;
      trap(W, chain, function (owner, prop) {
        if (!canDefine(owner, prop)) return;
        Object.defineProperty(owner, prop, { configurable: true, get: abort, set: noop });
      });
    }

    function abortOnWrite(chain) {
      chain = str(chain);
      if (!chain) return;
      trap(W, chain, function (owner, prop) {
        if (!canDefine(owner, prop)) return;
        var val = owner[prop];
        Object.defineProperty(owner, prop, { configurable: true, get: function () { return val; }, set: abort });
      });
    }

    // Throws when a script that matches `needle` touches `chain`; `inlineOnly` limits it to inline scripts.
    function abortCurrentScript(inlineOnly) {
      return function (chain, needle) {
        chain = str(chain);
        if (!chain) return;
        var re = toRe(needle);
        var me = D.currentScript;
        var check = function () {
          var s = D.currentScript;
          if (!s || s === me || !(s instanceof W.HTMLScriptElement)) return;
          var src = s.src || '';
          if (src && inlineOnly) return;
          if (test(re, src ? src : s.textContent)) abort();
        };
        trap(W, chain, function (owner, prop) {
          var d = Object.getOwnPropertyDescriptor(owner, prop);
          if (d && d.configurable === false) return;
          var getter = d && d.get, setter = d && d.set, val = d && !d.get ? d.value : undefined;
          Object.defineProperty(owner, prop, {
            configurable: true,
            get: function () { check(); return getter ? getter.call(this) : val; },
            set: function (v) { check(); if (setter) setter.call(this, v); else val = v; }
          });
        });
      };
    }

    var NO_VALUE = {};
    function constValue(v) {
      v = str(v);
      switch (v) {
        case 'undefined': return undefined;
        case 'false': return false;
        case 'true': return true;
        case 'null': return null;
        case 'noopFunc': return function () {};
        case 'trueFunc': return function () { return true; };
        case 'falseFunc': return function () { return false; };
        case 'emptyArr': return [];
        case 'emptyObj': return {};
        case "''": case 'emptyStr': case '': return '';
        case 'noopPromiseResolve': return function () { return Promise.resolve(); };
        case 'yes': return 'yes';
        case 'no': return 'no';
      }
      if (/^-?\d{1,5}$/.test(v)) {
        var n = parseInt(v, 10);
        if (Math.abs(n) <= 32767) return n;
      }
      return NO_VALUE;
    }

    function setConstant(chain, value) {
      chain = str(chain);
      if (!chain || value === undefined) return;
      var c = constValue(value);
      if (c === NO_VALUE) return;
      trap(W, chain, function (owner, prop) {
        if (!canDefine(owner, prop)) return;
        Object.defineProperty(owner, prop, { configurable: true, enumerable: true, get: function () { return c; }, set: noop });
      });
    }

    // `a.b.c`, with `[]` / `*` matching every element / key on that level.
    function walk(obj, parts, i, onLast) {
      if (!isObj(obj)) return false;
      var k = parts[i], last = i === parts.length - 1, hit = false;
      var keys = k === '[]' || k === '*' ? Object.keys(obj) : (Object.prototype.hasOwnProperty.call(obj, k) ? [k] : []);
      for (var j = 0; j < keys.length; j++) {
        if (last) { onLast(obj, keys[j]); hit = true; } else if (walk(obj[keys[j]], parts, i + 1, onLast)) { hit = true; }
      }
      return hit;
    }
    function jsonPrune(rm, required) {
      var rmList = str(rm).split(/\s+/).filter(Boolean);
      if (!rmList.length) return;
      var reqList = str(required).split(/\s+/).filter(Boolean);
      var prune = function (o) {
        try {
          if (!isObj(o)) return o;
          for (var i = 0; i < reqList.length; i++) {
            if (!walk(o, reqList[i].split('.'), 0, noop)) return o;
          }
          for (var j = 0; j < rmList.length; j++) {
            walk(o, rmList[j].split('.'), 0, function (owner, key) {
              if (Array.isArray(owner)) owner[key] = undefined; else delete owner[key];
            });
          }
        } catch (e) {}
        return o;
      };
      var nParse = JSON.parse;
      JSON.parse = function () { return prune(nParse.apply(this, arguments)); };
      var R = W.Response;
      if (R && R.prototype && typeof R.prototype.json === 'function') {
        var nJson = R.prototype.json;
        R.prototype.json = function () { return nJson.apply(this, arguments).then(prune); };
      }
    }

    // setTimeout / setInterval: callbacks whose text matches `needle` (`!` = does not match) and whose
    // delay matches `delay` (`!` = differs) get a no-op instead.
    function timerDefuser(name) {
      return function (needle, delay) {
        var orig = W[name];
        if (typeof orig !== 'function') return;
        needle = str(needle);
        delay = str(delay);
        var not = needle.charAt(0) === '!';
        if (not) needle = needle.slice(1);
        var dNot = delay.charAt(0) === '!';
        if (dNot) delay = delay.slice(1);
        var dVal = delay === '' ? null : parseInt(delay, 10);
        if (dVal !== null && isNaN(dVal)) dVal = null;
        if (needle === '' && dVal === null) return;
        var re = toRe(needle);
        W[name] = function (fn, ms) {
          var a = Array.prototype.slice.call(arguments);
          try {
            var nm = re === null ? true : re.test(fnText(fn)) !== not;
            var dm = dVal === null ? true : ((Number(ms) || 0) === dVal) !== dNot;
            if (nm && dm) a[0] = noop;
          } catch (e) {}
          return orig.apply(W, a);
        };
      };
    }

    function addEventListenerDefuser(type, needle) {
      var ET = W.EventTarget;
      if (!ET || !nAddEL) return;
      var reT = toRe(type), reH = toRe(needle);
      if (reT === null && reH === null) return;
      var orig = ET.prototype.addEventListener;
      ET.prototype.addEventListener = function (t, h) {
        try { if (test(reT, t) && test(reH, fnText(h))) return; } catch (e) {}
        return orig.apply(this, arguments);
      };
    }

    // `url:/ads/ method:POST`, a bare value means `url:`; '*' = every request.
    function parseProps(s) {
      s = str(s).trim();
      if (s === '') return null;
      if (s === '*') return [];
      var out = [];
      var toks = s.split(/\s+/);
      for (var i = 0; i < toks.length; i++) {
        var t = toks[i], c = t.indexOf(':');
        if (c > 0 && /^[a-zA-Z]+$/.test(t.slice(0, c))) out.push([t.slice(0, c), toRe(t.slice(c + 1))]);
        else out.push(['url', toRe(t)]);
      }
      return out;
    }
    function propsMatch(list, d) {
      for (var i = 0; i < list.length; i++) {
        var v = d[list[i][0]];
        if (v === undefined || !test(list[i][1], v)) return false;
      }
      return true;
    }
    function bodyText(b) {
      switch (str(b)) {
        case 'emptyObj': case '{}': return '{}';
        case 'emptyArr': case '[]': return '[]';
        default: return '';
      }
    }

    function preventFetch(props, body) {
      if (typeof W.fetch !== 'function' || typeof W.Response !== 'function') return;
      var list = parseProps(props);
      if (list === null) return;
      var text = bodyText(body);
      var orig = W.fetch;
      W.fetch = function (input, init) {
        try {
          var d = { url: '', method: 'GET' };
          if (isObj(input) && 'url' in input) {
            d.url = str(input.url);
            if (input.method) d.method = str(input.method);
          } else {
            d.url = str(input);
          }
          if (isObj(init)) {
            for (var k in init) {
              if (typeof init[k] === 'string') d[k] = init[k];
            }
          }
          if (propsMatch(list, d)) {
            var r = new W.Response(text, { status: 200, statusText: 'OK' });
            try { Object.defineProperty(r, 'url', { value: d.url }); } catch (e) {}
            return Promise.resolve(r);
          }
        } catch (e) {}
        return orig.apply(this, arguments);
      };
    }

    function preventXhr(props, body) {
      var X = W.XMLHttpRequest;
      if (typeof X !== 'function') return;
      var list = parseProps(props);
      if (list === null) return;
      var text = bodyText(body);
      var P = X.prototype, oOpen = P.open, oSend = P.send;
      var hits = new WeakMap();
      P.open = function (method, url) {
        try {
          if (propsMatch(list, { method: str(method).toUpperCase(), url: str(url) })) hits.set(this, str(url));
          else hits.delete(this);
        } catch (e) {}
        return oOpen.apply(this, arguments);
      };
      P.send = function () {
        if (!hits.has(this)) return oSend.apply(this, arguments);
        var x = this, url = hits.get(this);
        var fake = function (k, v) { try { Object.defineProperty(x, k, { configurable: true, get: function () { return v; } }); } catch (e) {} };
        var resp = text;
        if (x.responseType === 'json') { try { resp = text ? JSON.parse(text) : null; } catch (e) { resp = null; } }
        fake('readyState', 4); fake('status', 200); fake('statusText', 'OK');
        fake('responseText', text); fake('response', resp); fake('responseURL', url);
        nSetTimeout.call(W, function () {
          ['readystatechange', 'load', 'loadend'].forEach(function (t) {
            try { x.dispatchEvent(new W.Event(t)); } catch (e) {}
          });
        }, 1);
      };
    }

    // DOM fixes run now, at DOMContentLoaded and again (throttled) whenever the page changes.
    var domTasks = [], watchAttrs = [];
    function domTask(fn, attrs) {
      domTasks.push(fn);
      for (var i = 0; i < attrs.length; i++) if (watchAttrs.indexOf(attrs[i]) === -1) watchAttrs.push(attrs[i]);
    }
    function splitList(s) { return str(s).split('|').map(function (x) { return x.trim(); }).filter(Boolean); }
    function removeAttr(attrs, sel) {
      var list = splitList(attrs).filter(function (a) { return /^[a-zA-Z_:][\w:.-]*$/.test(a); });
      if (!list.length) return;
      var selector = str(sel).trim() || list.map(function (a) { return '[' + a + ']'; }).join(',');
      domTask(function () {
        var els = D.querySelectorAll(selector);
        for (var i = 0; i < els.length; i++) {
          for (var j = 0; j < list.length; j++) if (els[i].hasAttribute(list[j])) els[i].removeAttribute(list[j]);
        }
      }, list);
    }
    function removeClass(classes, sel) {
      var list = splitList(classes).filter(function (c) { return /^-?[_a-zA-Z][\w-]*$/.test(c); });
      if (!list.length) return;
      var selector = str(sel).trim() || list.map(function (c) { return '.' + c; }).join(',');
      domTask(function () {
        var els = D.querySelectorAll(selector);
        for (var i = 0; i < els.length; i++) {
          for (var j = 0; j < list.length; j++) if (els[i].classList.contains(list[j])) els[i].classList.remove(list[j]);
        }
      }, ['class']);
    }
    function startDomTasks() {
      if (!domTasks.length) return;
      var tm = 0;
      var run = function () {
        tm = 0;
        for (var i = 0; i < domTasks.length; i++) { try { domTasks[i](); } catch (e) {} }
      };
      var sched = function () { if (!tm) tm = nSetTimeout.call(W, run, 50); };
      run();
      if (nAddEL) nAddEL.call(D, 'DOMContentLoaded', run);
      try {
        new W.MutationObserver(sched).observe(D.documentElement || D, {
          childList: true, subtree: true, attributes: true, attributeFilter: watchAttrs
        });
      } catch (e) {}
    }

    var F = {
      'abort-on-property-read': abortOnRead,
      'abort-on-property-write': abortOnWrite,
      'abort-current-inline-script': abortCurrentScript(true),
      'abort-current-script': abortCurrentScript(false),
      'set-constant': setConstant,
      'json-prune': jsonPrune,
      'prevent-setTimeout': timerDefuser('setTimeout'),
      'prevent-setInterval': timerDefuser('setInterval'),
      'prevent-addEventListener': addEventListenerDefuser,
      'prevent-fetch': preventFetch,
      'prevent-xhr': preventXhr,
      'remove-attr': removeAttr,
      'remove-class': removeClass
    };
    for (var i = 0; i < calls.length; i++) {
      var c = calls[i];
      if (!Array.isArray(c) || !Object.prototype.hasOwnProperty.call(F, c[0])) continue;
      try { F[c[0]].apply(null, c.slice(1)); } catch (e) {}
    }
    startDomTasks();
  } catch (e) {}
})
