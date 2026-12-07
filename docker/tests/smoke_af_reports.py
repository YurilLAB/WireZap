"""Render all four traditional reports with the checkout wrapper and a loopback-only site."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
from threading import Thread
from xml.etree import ElementTree

import yaml


class StaticPage(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/':
            content = b'<!doctype html><title>WireZap AF report fixture</title>'
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
        else:
            content = b''
            self.send_response(404)
        self.send_header('Content-Length', str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, *args):
        pass


def main():
    work = Path('/zap/wrk')
    reports = work / 'reports'
    reports.mkdir()
    stable = reports / 'findings.json'
    stable.write_text('previous report', encoding='utf-8')
    names = ['reports/{{yyyy-MM-dd}}-[[site]]', 'reports/notes.md', 'reports/result', 'reports/findings.json']
    wrapper = Path(__file__).resolve().parents[1] / 'zap-baseline.py'
    with ThreadingHTTPServer(('127.0.0.1', 0), StaticPage) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        origin = f'http://127.0.0.1:{server.server_port}'
        try:
            subprocess.run([sys.executable, str(wrapper), '-t', origin, '-z', '-silent', '-I',
                            '-r', names[0], '-w', names[1], '-x', names[2], '-J', names[3]],
                           check=True, timeout=230)
        finally:
            server.shutdown()
            thread.join()
    html, = reports.glob('????-??-??-127.0.0.1.html')
    assert 'ZAP Scanning Report' in html.read_text(encoding='utf-8')
    assert (reports / 'notes.md').read_text(encoding='utf-8').startswith('# ZAP Scanning Report')
    xml = ElementTree.parse(reports / 'result.xml').getroot()
    assert xml.tag == 'OWASPZAPReport' and origin in [site.get('name') for site in xml.findall('site')]
    assert origin in [site['@name'] for site in json.loads(stable.read_bytes())['site']]
    assert len(list(reports.iterdir())) == 4
    plan = yaml.safe_load((work / 'zap.yaml').read_bytes())
    jobs = [job['parameters'] for job in plan['jobs'] if job['type'] == 'report']
    assert [job['reportFile'] for job in jobs] == names
    assert all(job['reportDir'] == '/zap/wrk/' for job in jobs)
    print('Verified real HTML, Markdown, XML and JSON reports and the reusable plan.')


if __name__ == '__main__':
    main()
