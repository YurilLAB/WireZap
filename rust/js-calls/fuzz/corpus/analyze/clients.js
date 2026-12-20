const http = axios.create({baseURL: '/api'}); http.post('/x', {a: 1}, {params: {b: 2}});
$.ajax({url: '/y', type: 'POST', data: {c: [1, 2]}}); var x = new XMLHttpRequest(); x.open('GET', `/z/${1+1}`);
import('/m.js'); new Worker('/w.js'); navigator.sendBeacon('/b', JSON.stringify({d: null}));
