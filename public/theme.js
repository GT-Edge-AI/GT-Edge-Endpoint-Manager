// GT Edge Endpoint Manager theme (0.6.4): Light (default), Dark or System, remembered in this browser (localStorage).
// Loaded in <head> before the stylesheet so the right colors are there on first paint (no flash).
(function () {
  'use strict';
  var KEY = 'gtem-theme';
  var CHOICES = ['light', 'dark', 'system'];
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  function saved() { try { var v = localStorage.getItem(KEY); return CHOICES.indexOf(v) >= 0 ? v : 'light'; } catch (_) { return 'light'; } }
  function resolve(choice) { return choice === 'system' ? (mq && mq.matches ? 'dark' : 'light') : choice; }
  function apply(choice) {
    document.documentElement.setAttribute('data-theme', resolve(choice));
    document.documentElement.setAttribute('data-theme-choice', choice);
    var bs = document.querySelectorAll('.theme-toggle button');
    for (var i = 0; i < bs.length; i++) bs[i].setAttribute('aria-pressed', String(bs[i].getAttribute('data-theme-set') === choice));
  }
  function set(choice) { if (CHOICES.indexOf(choice) < 0) choice = 'light'; try { localStorage.setItem(KEY, choice); } catch (_) {} apply(choice); }
  apply(saved());
  if (mq && mq.addEventListener) mq.addEventListener('change', function () { if (saved() === 'system') apply('system'); });
  function build() {
    var els = document.querySelectorAll('.theme-toggle');
    for (var i = 0; i < els.length; i++) {
      if (els[i].childElementCount) continue;
      els[i].setAttribute('role', 'group'); els[i].setAttribute('aria-label', 'Color theme');
      [['light', 'Light'], ['dark', 'Dark'], ['system', 'System']].forEach(function (o) {
        var b = document.createElement('button'); b.type = 'button'; b.textContent = o[1]; b.setAttribute('data-theme-set', o[0]);
        b.addEventListener('click', function () { set(o[0]); }); els[i].appendChild(b);
      });
    }
    apply(saved());
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', build); else build();
  window.gtTheme = { set: set, get: saved };
})();
