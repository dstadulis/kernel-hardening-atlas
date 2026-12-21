// SPDX-License-Identifier: Apache-2.0
/* Kernel Hardening Atlas — Synchronous Zero-Flash Theme Boot Script
 *
 * Loaded synchronously in <head> before stylesheets paint so strict CSP
 * (`script-src 'self'`, zero 'unsafe-inline') works without theme flicker.
 */

(function () {
  var theme = 'dark';
  try {
    var hash = (window.location.hash || '').replace(/^#/, '');
    var fromHash = hash ? new URLSearchParams(hash).get('theme') : null;
    if (fromHash === 'light' || fromHash === 'dark') {
      theme = fromHash;
    } else {
      var saved = window.localStorage.getItem('kha-atlas-theme');
      if (saved === 'light' || saved === 'dark') {
        theme = saved;
      }
    }
  } catch (_err) {
    theme = 'dark';
  }

  document.documentElement.dataset.theme = theme;

  var bg = theme === 'light' ? '#F6F3EC' : '#161513';
  var cheri = theme === 'light' ? '#4A2CC4' : '#9A86FA';
  var meta = document.getElementById('meta-theme-color');
  if (meta) {
    meta.setAttribute('content', bg);
  }
  var favicon = document.getElementById('atlas-favicon');
  if (favicon && theme === 'light') {
    favicon.setAttribute(
      'href',
      "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Crect width='24' height='24' fill='" +
        encodeURIComponent(bg) +
        "'/%3E%3Cpolygon points='11,3 19,12 11,21 3,12' fill='none' stroke='" +
        encodeURIComponent(cheri) +
        "' stroke-width='2'/%3E%3Cpolygon points='11,7 15,12 11,17 7,12' fill='" +
        encodeURIComponent(cheri) +
        "'/%3E%3Crect x='17' y='3' width='4' height='4' fill='" +
        encodeURIComponent(cheri) +
        "'/%3E%3C/svg%3E"
    );
  }
})();
