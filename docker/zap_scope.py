"""Bound OUTOFSCOPE evaluation without changing Python re matching semantics."""

import json
import logging
import multiprocessing
import os
import re
import signal
import socket
import time


MAX_PATTERN_CHARS = 512
MAX_RULE_REFERENCES = 256
_MAX_URL_CHARS = 16_384
_MATCH_SECONDS = 0.05
_START_SECONDS = 3
_UNAVAILABLE = ('OUTOFSCOPE evaluation did not finish. The current and remaining findings are '
                'retained. Simplify the exclusions or review the available worker resources.')


def _message(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':')).encode('ascii') + b'\n'


def _scope_worker(channel):
    # Only the parent owns the other end. Its normal exit also wakes an idle reader.
    with channel, channel.makefile('rb') as reader:
        try:
            if hasattr(signal, 'setitimer'):
                signal.signal(signal.SIGALRM, signal.SIG_DFL)
                if hasattr(signal, 'pthread_sigmask'):
                    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
            rules = {key: [re.compile(source, flags) for source, flags in entries]
                     for key, entries in json.loads(reader.readline()).items()}
            channel.sendall(b'R')
            for message in reader:
                key, url = json.loads(message)
                # A second limit also ends an active POSIX worker if its parent is killed.
                if hasattr(signal, 'setitimer'):
                    signal.setitimer(signal.ITIMER_REAL, _START_SECONDS)
                excluded = any(rule.match(url) for group in ('*', key) for rule in rules.get(group, ()))
                if hasattr(signal, 'setitimer'):
                    signal.setitimer(signal.ITIMER_REAL, 0)
                channel.sendall(b'X' if excluded else b'I')
        except (OSError, ValueError, EOFError, RecursionError, re.error):
            return


class ScopeMatcher:
    """One lazily started worker for an alert collection. Only definitive matches exclude."""

    def __init__(self, rules):
        self.rules = rules
        self.channel = None
        self.process = None
        self.close_job = None
        self.unavailable = False
        self.warned_about_length = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        if self.channel is not None:
            self.channel.close()
            self.channel = None
        if self.process is not None:
            if self.close_job is not None:
                self.close_job()
                self.close_job = None
                self.process.join(1)
            if self.process.pid is not None and self.process.is_alive():
                self.process.kill()
                self.process.join(1)
            if not self.process.is_alive():
                self.process.close()
            self.process = None

    def _request(self, value, seconds):
        payload = _message(value)
        deadline = time.monotonic() + seconds
        self.channel.settimeout(seconds)
        self.channel.sendall(payload)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        self.channel.settimeout(remaining)
        reply = self.channel.recv(1)
        if time.monotonic() >= deadline:
            raise TimeoutError
        return reply

    def _start(self):
        self.channel, child = socket.socketpair()
        with child:
            self.process = multiprocessing.get_context('spawn').Process(
                target=_scope_worker, args=(child,), daemon=True)
            self.process.start()
            if os.name == 'nt':
                from zap_scope_job import guard_scope_worker
                self.close_job = guard_scope_worker(self.process)
        config = {key: [(entry.pattern, int(entry.flags)) for entry in entries]
                  for key, entries in self.rules.items()}
        if self._request(config, _START_SECONDS) != b'R':
            raise OSError('Scope worker unavailable')

    def in_scope(self, plugin_id, url):
        if self.unavailable or not (self.rules.get('*') or self.rules.get(plugin_id)):
            return True
        if not isinstance(url, str) or len(url) > _MAX_URL_CHARS:
            if not self.warned_about_length:
                logging.warning('OUTOFSCOPE evaluation skipped an unsupported or oversized URL. '
                                'Affected findings are retained.')
                self.warned_about_length = True
            return True
        try:
            if self.process is None:
                self._start()
            # Unknown IDs have no additional rules. Avoid sending arbitrary alert metadata.
            key = plugin_id if plugin_id in self.rules and plugin_id != '*' else None
            reply = self._request((key, url), _MATCH_SECONDS)
            if reply not in (b'X', b'I'):
                raise OSError('Scope worker unavailable')
            return reply == b'I'
        except (OSError, RuntimeError, ValueError, AssertionError):
            self.unavailable = True
            self.close()
            logging.warning(_UNAVAILABLE)
            return True


def af_scope_pattern_supported(source):
    """Full-match Java expressions with fixed-width atoms and at most one .*."""
    if len(source) > MAX_PATTERN_CHARS or '${' in source:
        return False
    pos = int(source.startswith('^'))
    wildcard_seen = False
    while pos < len(source):
        char = source[pos]
        pos += 1
        if char == '\\':
            if pos == len(source) or source[pos] not in r'.^$*+?{}[]\|()/-':
                return False
            pos += 1
        elif char == '.' and source[pos:pos + 1] == '*':
            if wildcard_seen:
                return False
            wildcard_seen = True
            pos += 1
        elif char == '$' and pos == len(source):
            return True
        elif not (char.isascii() and (char.isalnum() or char in './:%&=_~#@,;!-')):
            return False
    return True
