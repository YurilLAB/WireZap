var api = {
  get: function (u, p, h) { return fetch(u + (p ? '?' + new URLSearchParams(p) : ''), {credentials: 'same-origin', headers: h || {}}).then(function (r) { return r.text(); }); },
  json: function (u, b) { return fetch(u, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(b)}).then(function (r) { return r.text(); }); },
  send: function (u, t, b) { return fetch(u, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': t}, body: b}).then(function (r) { return r.text(); }); },
  token: function () { return fetch('/api/session-token').then(function (r) { return r.json(); }).then(function (j) { return j.token; }); }
};
var BUILD = "1a2b3c4d";
var routes = {"v01": {title: "A", kind: "query", url: "/console/views/v01"}};
function load(n) { var s = document.createElement('script'); s.src = '/static/js/chunk.' + n + '.' + BUILD + '.js'; document.head.appendChild(s); }
for (var i = 1; i <= 3; i++) load(i);
function show() { var k = (location.hash.match(/^#\/views\/(\w+)/) || [])[1]; var r = routes[k]; if (!r) return;
  fetch(r.url, {credentials: 'same-origin'}); }
function bind(v) { Array.prototype.forEach.call(v.querySelectorAll('button[data-post]'), function (b) { b.addEventListener('click', function () { api.json(b.dataset.post, JSON.parse(b.dataset.body)); }); }); }
