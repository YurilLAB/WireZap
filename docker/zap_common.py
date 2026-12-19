#!/usr/bin/env python
# Zed Attack Proxy (ZAP) and its related class files.
#
# ZAP is an HTTP/HTTPS proxy for assessing web application security.
#
# Copyright 2017 ZAP Development Team
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# This script provides a set of common functions for other scripts

import csv
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import shlex
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import tarfile
import tempfile
import threading
import traceback
import errno
import zapv2
import zap_errors
from zap_control_profile import protect_profile_config
from zap_errors import (BrowserError, EngineError, EngineValueError, OutputError, StartError, TargetError,
                        TimeLimitError)
from zap_scope import MAX_PATTERN_CHARS, MAX_RULE_REFERENCES, ScopeMatcher, af_scope_pattern_supported
from zap_report_scope import in_report_subtree as _in_report_subtree
from contextlib import ExitStack, contextmanager, nullcontext
from contextvars import ContextVar
from pathlib import Path
from types import ModuleType
from http.client import HTTPException
from importlib.machinery import SourceFileLoader
from random import randint
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener
from six.moves.urllib.request import urlopen
from six import binary_type


class ScanNotStartedException(zap_errors.Categorised, Exception):
    category = zap_errors.TARGET

class UserInputException(zap_errors.Categorised, Exception):
    category = zap_errors.CONFIG

class ReportScopeError(UserInputException):
    category = zap_errors.OUTPUT

OLD_ZAP_CLIENT_WARNING = '''A newer version of zaproxy is available.
 Please run \'pip install -U zaproxy\' to update to
 the latest version.'''.replace('\n', '')

# Upstream 20261203-weekly OCI index (linux/amd64 and linux/arm64).
STANDALONE_ZAP_IMAGE = 'ghcr.io/zaproxy/zaproxy@sha256:291e3fde81b6f4d6ee840e1d01d92bbe28eb153a263183c34b2caa6981651e3d'
STANDALONE_CONTEXT_PATH = '/zap/wrk/wirezap-selected.context'
_MAX_CONTEXT_BYTES = 64 * 1024 * 1024

zap_conf_lvls = ["PASS", "IGNORE", "INFO", "WARN", "FAIL"]
zap_hooks = None
context_id = None
context_name = None
context_users = None
scan_user = None
# Whether this scan ran the Client Spider, so its Client Map holds pages for PTK's active rule to revisit.
client_map_crawled = False

def load_custom_hooks(hooks_file=None):
    """ Loads a custom python module which modifies zap scripts behaviour
    hooks_file - a python file which defines custom hooks
    """

    provided_hooks = True if hooks_file or os.environ.get('ZAP_HOOKS') else False

    global zap_hooks
    hooks_file = hooks_file if hooks_file else os.environ.get('ZAP_HOOKS', '~/.zap_hooks.py')
    hooks_file = os.path.expanduser(hooks_file)

    if not os.path.exists(hooks_file):
        # Check to see if its in the wrk directory
        hooks_file2 = os.path.expanduser('wrk/' + hooks_file)
        if os.path.exists(hooks_file2):
            hooks_file = hooks_file2
        
    if not os.path.exists(hooks_file):
        if provided_hooks:
            logging.warning('Could not find custom hooks file at %s ' % os.path.abspath(hooks_file))
        return

    loader = SourceFileLoader("zap_hooks", hooks_file)
    hooks_module = ModuleType(loader.name)
    loader.exec_module(hooks_module)
    zap_hooks = hooks_module


def hook(hook_name=None, **kwargs):
    """
    Decorator method for calling hook before/after method.
    Always adds a hook that runs before intercepting args and if wrap=True will create
    another hook to intercept the return.
    hook_name - name of hook for interactions, if None will use the name of the method it wrapped
    """
    after_hook = kwargs.get('wrap', False)
    def _decorator(func):
        name = func.__name__
        _hook_name = hook_name if hook_name else name
        def _wrap(*args, **kwargs):
            hook_args = list(args)
            hook_kwargs = dict(kwargs)
            args = trigger_hook(_hook_name, *hook_args, **hook_kwargs)
            args_list = list(args)
            return_data = func(*args_list, **kwargs)

            if after_hook:
                return trigger_hook('%s_wrap' % _hook_name, return_data, **hook_kwargs)
            return return_data
        return _wrap
    return _decorator


def trigger_hook(name, *args, **kwargs):
    """ Trigger execution of custom hook method if found """
    global zap_hooks
    arg_length = len(args)
    args_list = list(args)
    args = args[0] if arg_length == 1 else args

    logging.debug('Trigger hook: %s, args: %s' %  (name, arg_length))

    if not zap_hooks:
        return args
    elif not hasattr(zap_hooks, name):
        return args

    hook_fn = getattr(zap_hooks, name)
    if not callable(hook_fn):
        return args

    response = hook_fn(*args_list, **kwargs)

    # The number of args returned should match arguments passed
    if not response:
        return args
    elif arg_length == 1:
      return args
    elif (isinstance(response, list) or isinstance(response, tuple)) and len(response) != arg_length:
        return args
    return response


_CONFIG_MAX_BYTES = 1024 * 1024
_CONFIG_TIMEOUT_SECONDS = 30
_CONFIG_TIMEOUT_MESSAGE = 'The remote rule configuration download timed out.'


class RuleConfigError(zap_errors.Categorised, ValueError):
    """A rule configuration error safe to show to the operator."""
    category = zap_errors.CONFIG


class _ConfigRedirectHandler(HTTPRedirectHandler):
    # Return the redirect without following it or reading its response body.
    def http_error_302(self, req, fp, code, msg, headers):
        return fp

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _remote_config_lines(url):
    if any(ord(ch) <= 32 or ord(ch) == 127 or ch == '\\' for ch in url):
        raise RuleConfigError('Invalid remote rule configuration URL.')
    parts = urlsplit(url)
    if parts.scheme != 'https' or not parts.hostname or parts.username is not None or parts.port == 0:
        raise RuleConfigError('Use an HTTPS configuration URL without embedded user information, or a local file with -c.')

    deadline = time.monotonic() + _CONFIG_TIMEOUT_SECONDS

    def time_left():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuleConfigError(_CONFIG_TIMEOUT_MESSAGE)
        return remaining

    opener = build_opener(_ConfigRedirectHandler())
    with _spider_control_timeout(_CONFIG_TIMEOUT_SECONDS, _CONFIG_TIMEOUT_MESSAGE):
        with opener.open(url, timeout=time_left()) as response:
            if 300 <= response.status < 400:
                raise RuleConfigError('The remote rule configuration redirected. Supply the final URL directly.')
            if response.status != 200:
                raise RuleConfigError('The remote rule configuration did not return HTTP 200.')
            length = response.headers.get('Content-Length')
            if length is not None:
                if not re.fullmatch(r'[0-9]+', length):
                    raise RuleConfigError('Invalid remote rule configuration length.')
                length = int(length)
                if length > _CONFIG_MAX_BYTES:
                    raise RuleConfigError('The remote rule configuration exceeds the size limit.')
            body = bytearray()
            while True:
                time_left()
                chunk = response.read1(min(65536, _CONFIG_MAX_BYTES + 1 - len(body)))
                time_left()
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > _CONFIG_MAX_BYTES:
                    raise RuleConfigError('The remote rule configuration exceeds the size limit.')
            if length is not None and len(body) != length:
                raise RuleConfigError('The remote rule configuration download is incomplete.')
            return body.decode('utf-8').splitlines()


def load_remote_config(url, config_dict, config_msg, out_of_scope_dict):
    try:
        lines = _remote_config_lines(url)
        load_config(lines, config_dict, config_msg, out_of_scope_dict)
    except RuleConfigError:
        raise
    except HTTPError as error:
        error.close()
        raise RuleConfigError('The remote rule configuration returned an HTTP error.') from None
    except TimeoutError:
        raise RuleConfigError(_CONFIG_TIMEOUT_MESSAGE) from None
    except Exception:
        # Network, decoder and hook errors can contain the URL or configuration text.
        raise RuleConfigError('Could not read the remote rule configuration.') from None


@hook()
def load_config(config, config_dict, config_msg, out_of_scope_dict):
    """ Loads the config file specified into:
    config_dict - a dictionary which maps plugin_ids to levels (IGNORE, INFO, WARN, FAIL)
    config_msg - a dictionary which maps plugin_ids to optional user specified descriptions
    out_of_scope_dict - a dictionary which maps plugin_ids to out of scope regexes
    """
    scope_references = None
    for number, line in enumerate(config, 1):
        if number == 1:
            # Editors such as Windows Notepad can save one. It used to become part of the first rule ID.
            line = line.removeprefix('\ufeff')
        if line.startswith('#') or not line.strip():
            continue
        fields = line.rstrip().split('\t', 2)
        if len(fields) != 3:
            raise RuleConfigError(f'Expected three tab-separated fields on configuration line {number}.')
        key, val, optional = fields
        if val == 'OUTOFSCOPE':
            if scope_references is None:
                scope_references = sum(len(rules) for rules in out_of_scope_dict.values())
            scope_references += key.count(',') + 1
            if len(optional) > MAX_PATTERN_CHARS or scope_references > MAX_RULE_REFERENCES or len(key) > 4096:
                raise RuleConfigError(f'Scope expression or rule list exceeds the limit on configuration line {number}.')
            try:
                pattern = re.compile(optional)
            except (re.error, RecursionError, OverflowError):
                raise RuleConfigError(f'Invalid scope expression on configuration line {number}.') from None
            for plugin_id in key.split(','):
                out_of_scope_dict.setdefault(plugin_id, []).append(pattern)
        elif val not in zap_conf_lvls:
            raise RuleConfigError(f'Unsupported rule level on configuration line {number}.')
        elif not re.fullmatch(r'[0-9]{1,10}', key):
            # "10010,10011" or a name matched no rule and was ignored; the summary then failed on it.
            raise RuleConfigError(f'A rule ID must be one whole number on configuration line {number}.')
        else:
            parts = optional.split('\t')
            if len(parts) > 2:
                raise RuleConfigError(f'Too many fields on configuration line {number}.')
            config_dict[key] = val
            config_msg[key] = parts[1] if len(parts) == 2 else ''
    logging.debug('Loaded %d rule overrides', len(config_dict))


def load_config_file(path, config_dict, config_msg, out_of_scope_dict):
    """Load a -c rule file. Like remote rule files it is UTF-8 on every platform."""
    with open(path, encoding='utf-8') as f:
        load_config(f, config_dict, config_msg, out_of_scope_dict)


def is_in_scope(plugin_id, url, out_of_scope_dict):
    """ Returns True if the url is in scope for the specified plugin_id """
    with ScopeMatcher(out_of_scope_dict) as matcher:
        return matcher.in_scope(plugin_id, url)


def validate_af_scope_rules(out_of_scope_dict):
    for rules in out_of_scope_dict.values():
        for rule in rules:
            if not af_scope_pattern_supported(rule.pattern):
                raise RuleConfigError('Unsupported Automation Framework OUTOFSCOPE expression. '
                                      'Use literal URL text, escaped punctuation, anchors, single dots '
                                      'or at most one .* wildcard.')


def print_rule(zap, action, alert_list, detailed_output, user_msg, in_progress_issues):
    id = alert_list[0].get('pluginId')
    if id in in_progress_issues:
        print (action + '-IN_PROGRESS: ' + alert_list[0].get('alert') + ' [' + id + '] x ' + str(len(alert_list)) + ' ' + user_msg)
        if in_progress_issues[id].get("link"):
            print ('\tProgress link: ' + in_progress_issues[id]["link"])
    else:
        print (action + '-NEW: ' + alert_list[0].get('alert') + ' [' + id + '] x ' + str(len(alert_list)) + ' ' + user_msg)
    if detailed_output:
        # Show (up to) first 5 urls, along with the response code (which we have to perform another request for)
        for alert in alert_list[0:5]:
            msg = zap.core.message(alert.get('messageId'))
            respHeader = msg['responseHeader']
            code = respHeader[respHeader.index(' ') + 1 : respHeader.index('\r\n')]
            print ('\t' + alert.get('url') + ' (' + code + ')')


def print_rules(zap, alert_dict, level, config_dict, config_msg, min_level, inc_rule, inc_extra, detailed_output, in_progress_issues):
    count = 0
    inprog_count = 0
    for key, alert_list in sorted(alert_dict.items()):
        if inc_rule(config_dict, key, inc_extra):
            user_msg = ''
            if key in config_msg:
                user_msg = config_msg[key]
            if min_level <= zap_conf_lvls.index(level):
                print_rule(zap, level, alert_list, detailed_output, user_msg, in_progress_issues)
            if key in in_progress_issues:
                inprog_count += 1
            else:
                count += 1
    return trigger_hook('print_rules_wrap', count, inprog_count)


def inc_ignore_rules(config_dict, key, inc_extra):
    return (key in config_dict) and config_dict[key] == 'IGNORE'


def inc_info_rules(config_dict, key, inc_extra):
    return ((key in config_dict) and config_dict[key] == 'INFO') or ((key not in config_dict) and inc_extra)


def inc_warn_rules(config_dict, key, inc_extra):
    return ((key in config_dict) and config_dict[key] == 'WARN') or ((key not in config_dict) and inc_extra)


def inc_fail_rules(config_dict, key, inc_extra):
    return (key in config_dict) and config_dict[key] == 'FAIL'


@contextmanager
def _output_location(path):
    """Hold ordinary parent directories in place while selecting a local output file."""
    if os.path.basename(path) in ('', '.', '..'):
        raise IsADirectoryError('Expected an output filename.')
    path = Path(path)
    with ExitStack() as handles:
        if os.name == 'nt':
            # Windows has no openat. Keep ancestor handles that deny renames and
            # reparse-point changes while opening the final file by absolute name.
            import _winapi
            path = Path(os.path.abspath(path))
            reserved = getattr(os.path, 'isreserved', None)
            if path.drive.startswith(('\\\\?\\', '\\\\.\\')) or any(
                    ':' in part or (reserved(part) if reserved else Path(part).is_reserved())
                    for part in path.parts[1:]):
                raise OSError('Expected an ordinary Windows output path.')
            for parent in reversed(path.parents):
                if parent == Path(path.anchor):
                    continue  # A volume or share root is not a replaceable directory entry.
                # FILE_SHARE_READ and FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
                handle = _winapi.CreateFile(str(parent), 0, 1, _winapi.NULL, _winapi.OPEN_EXISTING,
                                            0x02200000, _winapi.NULL)
                handles.callback(_winapi.CloseHandle, handle)
                if parent.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    raise OSError('Output directories cannot be reparse points.')
            yield path, None
        else:
            flags = getattr(os, 'O_PATH', os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW
            directory = os.open(path.anchor or '.', flags)
            handles.callback(os.close, directory)
            parents = path.parent.parts[1:] if path.anchor else path.parent.parts
            for component in parents:
                directory = os.open(component, flags, dir_fd=directory)
                handles.callback(os.close, directory)
            yield path.name, directory


def _check_output_file(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise OSError('Expected a regular, singly linked wrapper output.')


def _existing_output(name, directory):
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None
    _check_output_file(info)
    return info


@contextmanager
def _checked_output_stream(name, directory, expected, mode):
    writing = mode != 'r'
    flags = (os.O_WRONLY if writing else os.O_RDONLY) | getattr(os, 'O_NOFOLLOW', 0)
    flags |= getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    if expected is None:
        if not writing:
            raise FileNotFoundError('No packaged daemon log.')
        flags |= os.O_CREAT | os.O_EXCL
    # Opening without O_TRUNC lets us verify the exact descriptor first. A
    # swapped entry cannot cause an unrelated file to be truncated or dumped.
    fd = os.open(name, flags, 0o600, dir_fd=directory)
    with os.fdopen(fd, mode) as stream:
        actual = os.fstat(fd)
        _check_output_file(actual)
        if expected is not None and not os.path.samestat(expected, actual):
            raise OSError('Wrapper output changed while opening it.')
        yield stream


@contextmanager
def _wrapper_file(path, mode):
    with _output_location(path) as (name, directory):
        expected = _existing_output(name, directory)
        with _checked_output_stream(name, directory, expected, mode) as stream:
            if mode != 'r':
                fd = stream.fileno()
                if os.name == 'posix':
                    info = os.fstat(fd)
                    if info.st_uid != os.geteuid():
                        raise OSError('The packaged daemon log must belong to the current user.')
                    if stat.S_IMODE(info.st_mode) != 0o600:
                        os.fchmod(fd, 0o600)
                os.ftruncate(fd, 0)
            yield stream


def open_wrapper_output(path, mode='wb'):
    """Create or overwrite a regular file selected for a packaged wrapper output."""
    if mode not in ('w', 'wb'):
        raise ValueError('Expected a text or binary output mode.')
    return _wrapper_file(path, mode)


def report_mode():
    """The mode reports are published with: readable by their owner only (0600) unless
    ZAP_REPORT_MODE shares them (0640 or 0644: read bits for the group and others only)."""
    value = os.environ.get('ZAP_REPORT_MODE', '').strip()
    if not value:
        return 0o600
    if not re.fullmatch(r'0?[0-7]{3}', value):
        raise PackagedJobInterrupted('ZAP_REPORT_MODE must be an octal file mode such as 0600, 0640 or 0644.',
                                     zap_errors.USAGE)
    mode = int(value, 8)
    if mode & ~0o644 or mode & 0o600 != 0o600:
        raise PackagedJobInterrupted('ZAP_REPORT_MODE may add only read access for the group or others to 0600 '
                                     '(0600, 0640, 0604 or 0644).', zap_errors.USAGE)
    return mode


def _shared_mode():
    """The mode a shared output (a report) is published with: see report_mode()."""
    try:
        return report_mode()
    except PackagedJobInterrupted:
        # Checked when the job starts; a value changed since keeps the report private.
        return 0o600


@contextmanager
def publish_wrapper_output(path, mode='wb', shared=False):
    """Publish a complete report or configuration in its selected directory.

    The output is staged readable by its owner only. A shared output (a report) is
    then published with the mode ZAP_REPORT_MODE asks for (readable by its owner only
    unless it says otherwise); a plan or configuration stays readable by its owner only.
    """
    if mode not in ('w', 'wb'):
        raise ValueError('Expected a text or binary output mode.')
    with _output_location(path) as (name, directory):
        previous = _existing_output(name, directory)
        if previous is not None:
            # Replacing a directory entry alone can bypass a file's write permissions.
            with _checked_output_stream(name, directory, previous, 'wb'):
                pass
        temporary = Path(name).with_name('.wirezap-output-' + secrets.token_hex(16))
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
        fd = os.open(temporary, flags, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, mode) as stream:
                created = os.fstat(fd)
                yield stream
                if shared and os.name == 'posix':
                    stream.flush()
                    os.fchmod(fd, _shared_mode())
            staged = _existing_output(temporary, directory)
            current = _existing_output(name, directory)
            if (staged is None or not os.path.samestat(staged, created) or
                    (current is None) != (previous is None) or
                    (current is not None and not os.path.samestat(current, previous))):
                raise OSError('Wrapper output changed before publication.')
            os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            try:
                os.unlink(temporary, dir_fd=directory)
            except FileNotFoundError:
                pass
            raise


_started_daemon_log = ContextVar('started_daemon_log', default=None)


def dump_log_file(cid):
    traceback.print_exc()
    # Unexpected issue - dump the zap.log file
    if running_in_docker():
        started = _started_daemon_log.get()
        if started is None:
            return
        log_path, identity = started
        try:
            with _wrapper_file(log_path, 'r') as zlog:
                if os.path.samestat(identity, os.fstat(zlog.fileno())):
                    for line in zlog:
                        sys.stderr.write(line)
        except (OSError, UnicodeError):
            logging.debug('Could not read the packaged daemon log.')
    else:
        logging.debug('Dumping docker logs')
        subprocess.call(["docker", "logs", cid], stdout=sys.stderr)


def cp_to_docker(cid, file, dir):
    logging.debug ('Copy ' + file)
    params = ['docker', 'cp', file, cid + ':' + dir + file]
    logging.debug (subprocess.check_output(params))


def running_in_docker():
    return os.path.exists('/.dockerenv') or os.path.exists('/run/.containerenv') or os.environ.get("IS_CONTAINERIZED") == "true"


def split_zap_options(zap_options):
    """Split the -z options as a shell would. An unbalanced quote is the user's mistake, not a fault."""
    try:
        return shlex.split(zap_options) if zap_options else []
    except ValueError:
        zap_errors.fail(zap_errors.USAGE, 'Option -z has a quote that is not closed.')


def add_zap_options(params, zap_options):
    params.extend(split_zap_options(zap_options))


def require_target_host(target):
    """Fail unless the target URL names a host: "http:///x" has the scheme and no host."""
    try:
        host = urlsplit(target).hostname
    except ValueError:
        host = None
    if not host:
        zap_errors.fail(zap_errors.USAGE, "Target must name a host after 'http://' or 'https://'.")


_packaged_api = ContextVar('packaged_api', default=None)


@contextmanager
def packaged_api_session(resources=None):
    """Give one CLI invocation its own credential, outside argv and the work mount."""
    with ExitStack() as own_resources:
        cleanup = resources if resources is not None else own_resources
        directory = cleanup.enter_context(tempfile.TemporaryDirectory(prefix='wirezap-control-'))
        key = secrets.token_hex(32)
        keyfile = Path(directory, 'control.properties')
        with os.fdopen(
                os.open(keyfile, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'w') as stream:
            stream.write('api.key=' + key + '\n')
        token = _packaged_api.set((keyfile, resources))
        log_token = _started_daemon_log.set(None)
        try:
            yield key
        finally:
            _started_daemon_log.reset(log_token)
            _packaged_api.reset(token)


def create_start_options(mode, port, extra_params, *, docker_gateway=None, keyfile=None):
    host = '0.0.0.0' if docker_gateway else '127.0.0.1'
    params = ['/zap/zap-x.sh', mode, '-port', str(port), '-config', 'database.recoverylog=false']
    params.extend(extra_params)
    params.extend(['-host', host, '-config', 'api.disablekey=false',
                   '-config', 'api.nokeyforsafeops=false', '-config', 'api.autofillkey=false'])
    if docker_gateway:
        # The API checks both the socket peer and the virtual API host.
        for index, address in enumerate((docker_gateway, 'zap', '127.0.0.1', 'localhost')):
            field = 'api.addrs.addr(' + str(index) + ')'
            params.extend(['-config', field + '.name=' + address,
                           '-config', field + '.regex=false', '-config', field + '.enabled=true'])
    if mode == '-daemon':
        session = _packaged_api.get()
        keyfile = keyfile or (session[0] if session is not None else None)
        if keyfile:
            if not docker_gateway:
                protect_profile_config(extra_params)
            # Stock releases log configuration values at INFO and rejected keys at WARN.
            params.extend(['-configfile', str(keyfile), '-loglevel', 'ERROR'])
    return params


def _launch_zap(port, extra_zap_params, new_session):
    logging.debug('Starting ZAP')
    _started_daemon_log.set(None)
    log_path = Path.cwd() / 'zap.out'
    with open_wrapper_output(log_path) as outfile:
        log_identity = os.fstat(outfile.fileno())
        process = subprocess.Popen(
            _owned_job_prefix() + create_start_options('-daemon', port, extra_zap_params),
            stdout=outfile, stderr=subprocess.DEVNULL, start_new_session=new_session, umask=0o077)
        _started_daemon_log.set((log_path, log_identity))
        return process


@hook()
def start_zap(port, extra_zap_params):
    _launch_zap(port, extra_zap_params, False)


@hook('start_zap')
def start_zap_in_own_session(port, extra_zap_params):
    return _launch_zap(port, extra_zap_params, True)


def stop_zap_process_group(process):
    # The CLI holds the unreaped launcher until all signals have been sent, so its
    # PID cannot be recycled as another process group ID during cleanup.
    if process.returncode is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            if hasattr(os, 'pidfd_open'):
                try:
                    pidfd = os.pidfd_open(process.pid)
                except OSError:
                    time.sleep(5)
                else:
                    try:
                        ready = select.poll()
                        ready.register(pidfd, select.POLLIN)
                        ready.poll(5000)
                    finally:
                        os.close(pidfd)
            else:
                time.sleep(5)
        finally:
            os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as error:
        logging.warning('Could not stop the packaged ZAP process group: %s', error)
    finally:
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            logging.warning('The packaged ZAP launcher did not exit after cancellation')


class PackagedJobInterrupted(BaseException):
    """Abort the CLI without entering a provider's diagnostic or retry loop."""

    def __init__(self, message='', category=zap_errors.TIME_LIMIT):
        super().__init__(message)
        self.category = category


# Windows uses unsigned millisecond waits. Reserve the cleanup allowance and
# keep the sum strictly below the special infinite wait value.
_JOB_CLEANUP_ALLOWANCE = 25
_MAX_JOB_SECONDS = (2**32 - 2) // 1000 - _JOB_CLEANUP_ALLOWANCE


def packaged_job_seconds():
    value = os.environ.get('ZAP_JOB_TIMEOUT_SECONDS', '3600')
    if not re.fullmatch(r'[0-9]{1,10}', value) or not 1 <= int(value) <= _MAX_JOB_SECONDS:
        raise PackagedJobInterrupted(f'ZAP_JOB_TIMEOUT_SECONDS must be a whole number from 1 to {_MAX_JOB_SECONDS}.',
                                     zap_errors.USAGE)
    return int(value)


def _job_signal_available():
    return (hasattr(signal, 'pthread_kill') and threading.current_thread() is threading.main_thread()
            and signal.getsignal(signal.SIGUSR1) == signal.SIG_DFL
            and signal.SIGUSR1 not in signal.pthread_sigmask(signal.SIG_BLOCK, []))


_worker_cleanup = ContextVar('worker_cleanup', default=None)
_owned_job_expires = ContextVar('owned_job_expires', default=None)


def run_packaged_cli(script, argv, run, *, standalone):
    # A separate interpreter lets a watchdog stop a blocked worker on hosts
    # without POSIX signals and leaves an embedding caller's handlers intact.
    worker_marker = '_WIREZAP_STANDALONE_DEADLINE_WORKER'
    worker = standalone and os.environ.pop(worker_marker, None) == '1'
    try:
        if not worker and not _job_signal_available():
            environment = dict(os.environ, **{worker_marker: '1'})
            try:
                result = subprocess.run([sys.executable, script, *argv], env=environment,
                                        timeout=packaged_job_seconds() + _JOB_CLEANUP_ALLOWANCE)
            except subprocess.TimeoutExpired as error:
                raise PackagedJobInterrupted('The packaged worker did not exit after its cleanup allowance.') from error
            if result.returncode < 0:
                zap_errors.fail(zap_errors.CRASH, 'The packaged worker stopped with signal %d.', -result.returncode)
            sys.exit(result.returncode)
        with ExitStack() as resources, ExitStack() as deadlines:
            token = _worker_cleanup.set(resources.close if worker else None)
            try:
                run(argv, resources, deadlines)
            finally:
                _worker_cleanup.reset(token)
    except PackagedJobInterrupted as error:
        zap_errors.fail(error.category, str(error))


def _owned_job_prefix(*, standalone=False):
    # The daemon retains its own deadline if the controlling CLI disappears.
    expires = _owned_job_expires.get()
    if expires is None:
        return []
    remaining = expires - time.monotonic()
    if remaining <= 0:
        raise PackagedJobInterrupted('The packaged ZAP job expired before its daemon started.')
    guard = '/tmp/wirezap-job-guard.py' if standalone else str(Path(__file__).with_name('zap_job_guard.py').resolve())
    return ['python3' if standalone else sys.executable, guard, '{:.6f}'.format(max(.000001, remaining))]


@contextmanager
def packaged_job_deadline(seconds):
    # SIGALRM belongs to the shorter, nested control API timers. A distinct
    # signal interrupts a blocked provider read without disabling those timers.
    deadline = time.monotonic() + seconds
    message = 'The packaged ZAP job exceeded its {}-second lifetime.'.format(seconds)
    active = True

    def interrupt(signum, _frame):
        if active:
            if cleanup is None and signum == signal.SIGUSR1:
                raise PackagedJobInterrupted(message)
            raise PackagedJobInterrupted('The packaged ZAP job was cancelled.', zap_errors.INTERRUPTED)

    cleanup = _worker_cleanup.get()
    handlers = {}
    if cleanup is None:
        timer = threading.Timer(seconds, signal.pthread_kill, args=(threading.get_ident(), signal.SIGUSR1))
    else:
        def stop_worker():
            try:
                zap_errors.log_error(zap_errors.TIME_LIMIT, message)
                cleanup()
            except (PackagedJobInterrupted, Exception):
                logging.warning('Could not confirm complete cleanup of the expired packaged job.')
            finally:
                # This interpreter belongs solely to the packaged CLI.
                os._exit(zap_errors.exit_status(zap_errors.TIME_LIMIT))
        timer = threading.Timer(seconds, stop_worker)
    timer.daemon = True
    token = _owned_job_expires.set(deadline)
    try:
        signals = (signal.SIGTERM, signal.SIGINT) if cleanup else (signal.SIGUSR1, signal.SIGTERM, signal.SIGINT)
        for signum in signals:
            handlers[signum] = signal.signal(signum, interrupt)
        timer.start()
        yield
    finally:
        active = False
        _owned_job_expires.reset(token)
        timer.cancel()
        if timer.ident is not None:
            timer.join()
        for signum, previous in handlers.items():
            signal.signal(signum, previous)
        if time.monotonic() >= deadline:
            raise PackagedJobInterrupted(message)


def run_zap_inline(port, extra_zap_params, *, allowed_exit_codes=None):
    logging.debug('Starting ZAP')
    command = _owned_job_prefix() + create_start_options('-cmd', port, extra_zap_params)
    session = _packaged_api.get()
    with ExitStack() as local_cleanup:
        # The signal-free worker's timer also needs access to the callback while
        # communicate is blocked. The guard independently owns the Java process tree.
        resources = session[1] if session is not None and session[1] is not None else local_cleanup
        process = subprocess.Popen(command, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, start_new_session=True, umask=0o077)
        resources.callback(stop_zap_process_group, process)
        with process.stdout:
            expires = _owned_job_expires.get()
            remaining = None if expires is None else max(0, expires - time.monotonic())
            try:
                output, _ = process.communicate(timeout=remaining)
            except subprocess.TimeoutExpired:
                raise PackagedJobInterrupted('The inline ZAP job exceeded its remaining lifetime.') from None
        if allowed_exit_codes is not None and process.returncode not in allowed_exit_codes:
            raise subprocess.CalledProcessError(process.returncode, process.args, output=output)
        return output


def wait_for_zap_start(zap, timeout_in_secs = 600):
    version = None
    if not timeout_in_secs:
        # if ZAP doesn't start in 10 mins then its probably not going to start
        timeout_in_secs = 600

    for x in range(0, timeout_in_secs):
        try:
            version = zap.core.version
            logging.debug('ZAP Version ' + version)
            logging.debug('Took ' + str(x) + ' seconds')
            break
        except IOError:
            time.sleep(1)

    if not version:
        raise StartError(
          errno.EIO,
          'Failed to connect to ZAP after {0} seconds'.format(timeout_in_secs))


@contextmanager
def staged_docker_context(context_file):
    """Keep a private, read-only snapshot of the selected file for the container's lifetime."""
    if not context_file:
        yield ''
        return

    def open_nonblocking(path, flags):
        return os.open(path, flags | getattr(os, 'O_NONBLOCK', 0))

    with tempfile.TemporaryDirectory(prefix='wirezap-context-') as directory:
        snapshot = os.path.join(directory, 'selected.context')
        with open(context_file, 'rb', opener=open_nonblocking) as source:
            attrs = os.fstat(source.fileno())
            if not stat.S_ISREG(attrs.st_mode):
                raise OSError(errno.EINVAL, 'Select a regular file for the Docker context.')
            if attrs.st_size > _MAX_CONTEXT_BYTES:
                raise OSError(errno.EFBIG, 'Docker context exceeds 64 MiB.')
            with open(snapshot, 'xb') as output:
                remaining = _MAX_CONTEXT_BYTES
                while chunk := source.read(min(65536, remaining + 1)):
                    if len(chunk) > remaining:
                        raise OSError(errno.EFBIG, 'Docker context exceeds 64 MiB.')
                    output.write(chunk)
                    remaining -= len(chunk)
        # The host directory is owner-only. The non-root container user sees just this file.
        os.chmod(snapshot, 0o444)
        yield snapshot


@hook(wrap=True)
def start_docker_zap(docker_image, port, extra_zap_params, context_file):
    if context_file and not os.path.isfile(context_file):
        raise OSError(errno.EINVAL, 'Expected a staged Docker context file.')
    try:
        logging.debug('Pulling ZAP Docker image: ' + docker_image)
        ls_output = subprocess.check_output(['docker', 'pull', docker_image])
    except OSError as err:
        logging.warning('Failed to run docker - is it on your path?')
        raise err

    logging.debug('Starting ZAP')
    gateway = subprocess.check_output(
        ['docker', 'network', 'inspect', 'bridge', '--format', '{{(index .IPAM.Config 0).Gateway}}'],
        text=True).strip()
    gateway = str(ipaddress.ip_address(gateway))
    params = ['docker', 'create']

    if context_file:
        # Docker parses --mount as CSV, including on hosts with commas in the temp path.
        mount = io.StringIO()
        csv.writer(mount).writerow(
            ('type=bind', 'source=' + os.path.abspath(context_file), 'target=' + STANDALONE_CONTEXT_PATH, 'readonly'))
        params.extend(['--mount', mount.getvalue().removesuffix('\r\n')])

    session = _packaged_api.get()
    keyfile, resources = session if session is not None else (None, None)
    container_keyfile = '/tmp/wirezap-control.properties' if keyfile else None
    params.extend(['-u', 'zap', '-p', '127.0.0.1:' + str(port) + ':' + str(port), docker_image])
    job_guard = _owned_job_prefix(standalone=True)
    params.extend(job_guard)
    params.extend(['sh', '-c', 'umask 077; exec "$@"', 'zap-launch'])
    if keyfile:
        params.extend(['python3', '/tmp/wirezap-control-profile.py'])
    params.extend(create_start_options('-daemon', port, extra_zap_params,
                                       docker_gateway=gateway, keyfile=container_keyfile))
    cid = subprocess.check_output(params).rstrip().decode('utf-8')
    # Own the container before copying credentials or starting the service.
    if resources is not None:
        resources.callback(stop_docker, cid, owned_job=True)
    try:
        files = []
        if keyfile:
            files.extend([('wirezap-control.properties', keyfile),
                          ('wirezap-control-profile.py', Path(__file__).with_name('zap_control_profile.py'))])
        if job_guard:
            files.append(('wirezap-job-guard.py', Path(__file__).with_name('zap_job_guard.py')))
        if files:
            # docker cp reads an in-memory archive. Numeric ownership lets the
            # non-root image user read its private files regardless of the host UID.
            archive = io.BytesIO()
            with tarfile.open(fileobj=archive, mode='w') as tar:
                for name, source in files:
                    data = source.read_bytes()
                    entry = tarfile.TarInfo(name)
                    entry.size = len(data)
                    entry.uid = entry.gid = 1000
                    entry.mode = 0o600
                    tar.addfile(entry, io.BytesIO(data))
            subprocess.run(['docker', 'cp', '-a', '-', cid + ':/tmp/'],
                           input=archive.getvalue(), check=True)
        subprocess.check_output(['docker', 'start', cid])
    except BaseException:
        if resources is None:
            stop_docker(cid, owned_job=True)
        raise
    logging.debug('Docker CID: ' + cid)
    return cid


def get_free_port():
    while True:
        port = randint(32768, 61000)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if not (sock.connect_ex(('127.0.0.1', port)) == 0):
            return port


def ipaddress_for_cid(cid):
    insp_output = subprocess.check_output(['docker', 'inspect', cid]).strip().decode('utf-8')
    #logging.debug('Docker Inspect: ' + insp_output)
    insp_json = json.loads(insp_output)
    return str(insp_json[0]['NetworkSettings']['IPAddress'])


def stop_docker(cid, *, owned_job=False):
    if owned_job:
        try:
            subprocess.run(['docker', 'stop', '--time=5', cid], check=True, timeout=10,
                           stdout=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            logging.warning('Graceful stop of the owned container was not confirmed.')
        try:
            subprocess.run(['docker', 'rm', '--force', cid], check=True, timeout=10,
                           stdout=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as error:
            raise PackagedJobInterrupted('Could not confirm removal of the owned ZAP container.',
                                         zap_errors.ENVIRONMENT) from error
        return

    # Close container - ignore failures
    try:
        logging.debug('Stopping Docker container')
        subprocess.check_output(['docker', 'stop', cid])
        logging.debug('Docker container stopped')
    except OSError:
        logging.warning('Docker stop failed')

    # Remove container - ignore failures
    try:
        logging.debug('Removing Docker container')
        subprocess.check_output(['docker', 'rm', cid])
        logging.debug('Docker container removed')
    except OSError:
        logging.warning('Docker rm failed')


@hook()
def zap_access_target(zap, target):
    res = zap.urlopen(target)
    if res.startswith("ZAP Error"):
        raise TargetError(errno.EIO, 'ZAP failed to access: {0}'.format(target))


def zap_tune(zap):
    logging.debug('Tune')
    logging.debug('Disable all tags')
    zap.pscan.disable_all_tags()
    logging.debug('Set max pscan alerts')
    zap.pscan.set_max_alerts_per_rule(10)


def raise_scan_not_started():
    raise ScanNotStartedException('Failed to start the scan, check the log/output for more details.')


# The packaged Linux scripts run on the main thread. The Python ZAP client
# supplies no HTTP read timeout, including when asking a stalled daemon to stop.
_SPIDER_CONTROL_SECONDS = 30
# Allow the last local status request at the configured deadline to finish.
_SPIDER_FINAL_STATUS_SECONDS = 1


@contextmanager
def _spider_control_timeout(seconds, message='Timed out waiting for the spider control API.', error=TimeoutError):
    if (not hasattr(signal, 'setitimer') or threading.current_thread() is not threading.main_thread()
            or signal.getsignal(signal.SIGALRM) != signal.SIG_DFL
            or signal.getitimer(signal.ITIMER_REAL) != (0, 0)):
        # An embedding application may own its timer and cancellation policy.
        yield
        return

    def timed_out(_signum, _frame):
        raise error(message)

    previous = signal.signal(signal.SIGALRM, timed_out)
    try:
        signal.setitimer(signal.ITIMER_REAL, seconds)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@contextmanager
def _spider_start_acknowledgement(label):
    try:
        with _spider_control_timeout(_SPIDER_CONTROL_SECONDS):
            yield
    except (OSError, KeyboardInterrupt):
        logging.warning('No run ID was received for the %s start request', label)
        raise


def _spider_status_timeout(deadline, label):
    if deadline is None:
        return _SPIDER_CONTROL_SECONDS
    remaining = deadline + _SPIDER_FINAL_STATUS_SECONDS - time.monotonic()
    if remaining <= 0:
        raise TimeLimitError(label + ' did not finish within its configured duration.')
    return min(_SPIDER_CONTROL_SECONDS, remaining)


def _stop_spider_run(spider, scan_id, label):
    try:
        with _spider_control_timeout(min(5, _SPIDER_CONTROL_SECONDS)):
            if spider.stop(scan_id) != 'OK':
                logging.warning('%s did not confirm the stop request', label)
    except Exception:
        logging.warning('Could not confirm that %s stopped', label)


def _poll_delays(first=0.5, most=5):
    """The seconds to wait before each look at a run's progress: little at first, then up to the usual five.

    A run that ends within a second or two (a small site's crawl, a scan of a few pages, an empty passive scan
    queue) is then seen at once and not waited on for five seconds. Only for runs that report their end
    reliably from the moment they start: the Traditional Spider and the active scan never report 100% before
    they end, and the passive scan queue's count is always current.
    """
    delay = first
    while True:
        yield delay
        delay = min(most, delay * 2)


def _wait_for_spider(spider, scan_id, label, max_minutes=None, delays=None):
    """Wait for one run and return True when its time budget ended it.

    Both add-ons report a percentage for one scan ID. Poll it once per sample.
    The add-ons time their own limits from their own start, and the traditional
    Spider counts whole minutes, so a run still in progress at the budget is
    stopped here and reported as a time limit, not as a failure.

    ``delays`` gives the seconds to wait before each sample (five each time by default).
    """
    started = time.monotonic()
    deadline = None
    duration_known = False
    if delays is None:
        delays = iter(lambda: 5, None)
    delay = next(delays)
    try:
        while True:
            time.sleep(delay)
            with _spider_control_timeout(_spider_status_timeout(deadline, label)):
                raw = str(spider.status(scan_id))
            if not re.fullmatch(r'[0-9]{1,3}', raw) or int(raw) > 100:
                raise EngineValueError(label + ' returned an invalid progress value.')
            progress = int(raw)
            if progress == 100:
                # Check elapsed time even when an embedding application owns the timer.
                _spider_status_timeout(deadline, label)
                logging.debug('%s reported its terminal status', label)
                return False
            logging.debug('%s progress: %s%%', label, progress)
            if not duration_known:
                with _spider_control_timeout(_SPIDER_CONTROL_SECONDS):
                    minutes = spider.option_max_duration if max_minutes is None else max_minutes
                if not re.fullmatch(r'[0-9]+', str(minutes)):
                    raise EngineValueError(label + ' returned an invalid time budget.')
                if int(minutes) > 0:
                    deadline = started + 60 * int(minutes)
                duration_known = True
            delay = next(delays)
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeLimitError(label + ' did not finish within its configured duration.')
                delay = min(delay, remaining)
    except TimeoutError:
        _stop_spider_run(spider, scan_id, label)
        if deadline is None or time.monotonic() < deadline:
            # The control API stalled before the budget ran out.
            raise
        return True
    except (Exception, KeyboardInterrupt, SystemExit):
        _stop_spider_run(spider, scan_id, label)
        raise


# WireZap core counts the pages the Traditional Spider left behind a sign-in partway through its crawl. The
# Spider add-on fetches each page once, so pages that asked for a sign-in before then are not crawled signed in.
SPIDER_SIGNIN_UNREVISITED = 'stats.wirezap.spider.signin.unrevisited'
SPIDER_SIGNIN_TEST = 'Spider revisited the pages it found before signing in'
SPIDER_SIGNIN_ADVICE = ('The Spider signed in through a form partway through its crawl. It does not fetch a page twice, '
                        'so %s page(s) that asked for a sign-in before then were not crawled signed in. To crawl '
                        'signed-in pages, pass a context file with a user (-n and -U).')


def _spider_signin_unrevisited(zap):
    """Read the count of pages the Spider left behind a sign-in, or None if it cannot be read."""
    try:
        with _spider_control_timeout(_CLIENT_SPIDER_STATS_SECONDS):
            raw = zap.stats.stats(keyprefix=SPIDER_SIGNIN_UNREVISITED)
    except Exception as err:
        logging.debug('Could not read the Spider sign-in statistic: %s', err)
        return None
    if isinstance(raw, dict) and list(raw) == ['stats'] and isinstance(raw['stats'], dict):
        raw = raw['stats']
    if not isinstance(raw, dict):
        return None
    value = str(raw.get(SPIDER_SIGNIN_UNREVISITED, 0))
    return int(value) if re.fullmatch(r'[0-9]{1,18}', value) else None


def _report_spider_signin(before, after):
    if before is not None and after is not None and after > before:
        logging.warning('WARNING ' + SPIDER_SIGNIN_ADVICE, after - before)


@hook(wrap=True)
def zap_spider(zap, target):
    # A Spider that crawls as a user is signed in by ZAP, so only a crawl without one is checked.
    unrevisited = None if scan_user else _spider_signin_unrevisited(zap)
    with _spider_start_acknowledgement('Spider'):
        if scan_user:
            logging.debug('Spider %s as user %s', target, scan_user['name'])
            spider_scan_id = zap.spider.scan_as_user(context_id, scan_user['id'], url=target)
        else:
            logging.debug('Spider %s', target)
            spider_scan_id = zap.spider.scan(target, contextname=context_name)

    if not str(spider_scan_id).isdigit():
        raise_scan_not_started()
    if _wait_for_spider(zap.spider, spider_scan_id, 'Spider', delays=_poll_delays()):
        _incomplete(zap_errors.TIME_LIMIT, 'the Spider stopped at its time limit',
                    'Spider stopped at its time limit before finishing. Crawl coverage is incomplete.')
    if unrevisited is not None:
        _report_spider_signin(unrevisited, _spider_signin_unrevisited(zap))


@hook(wrap=True)
def zap_ajax_spider(zap, target, max_time):
    return _zap_ajax_spider(zap, target, max_time, report_result_count=True)


@hook('zap_ajax_spider', wrap=True)
def zap_baseline_ajax_spider(zap, target, max_time):
    return _zap_ajax_spider(zap, target, max_time, report_result_count=False)


def _zap_ajax_spider(zap, target, max_time, *, report_result_count):
    # Without the AJAX Spider add-on, the Client Spider runs this scan, so its counters show
    # whether a browser started. A separately installed AJAX Spider leaves them unchanged.
    before = _client_spider_counters(zap)
    deadline = None
    if max_time:
        if not re.fullmatch(r'[0-9]+', str(max_time)):
            raise ValueError('Ajax Spider requires a nonnegative time budget.')
        with _spider_control_timeout(_SPIDER_CONTROL_SECONDS):
            result = zap.ajaxSpider.set_option_max_duration(str(max_time))
        if result != 'OK':
            raise EngineError('Ajax Spider did not accept its requested time budget.')
        if int(max_time) > 0:
            deadline = time.monotonic() + 60 * int(max_time)

    with _spider_control_timeout(_spider_status_timeout(deadline, 'Ajax Spider')):
        if scan_user:
            logging.debug('AjaxSpider %s as user %s', target, scan_user['name'])
            result = zap.ajaxSpider.scan_as_user(context_name, scan_user['name'], target)
        else:
            logging.debug('AjaxSpider %s', target)
            result = zap.ajaxSpider.scan(target, contextname=context_name)
    if result != 'OK':
        raise_scan_not_started()

    # The native add-on has a single global stop action and supplies no run ID.
    # A shared client cannot safely cancel a particular run on error.
    while True:
        delay = 5 if deadline is None else min(5, max(0, deadline - time.monotonic()))
        time.sleep(delay)
        with _spider_control_timeout(_spider_status_timeout(deadline, 'Ajax Spider')):
            status = zap.ajaxSpider.status
            if status == 'running':
                if report_result_count:
                    logging.debug('Ajax Spider running, found urls: %s', zap.ajaxSpider.number_of_results)
                else:
                    logging.debug('Ajax Spider running')
        _spider_status_timeout(deadline, 'Ajax Spider')
        if status == 'stopped':
            logging.debug('Ajax Spider stopped')
            # Return nothing, as before, because zap_ajax_spider_wrap hooks receive the return value.
            _report_ajax_spider_outcome(before, _client_spider_counters(zap))
            return
        if status != 'running':
            raise EngineError('Ajax Spider returned an invalid status. Completion was not confirmed.')
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeLimitError('Ajax Spider did not finish within its configured duration.')


# Client Spider 0.35.0 reports progress 100 for a normal end, its own time limit
# and a stop request alike. Its global counters tell those outcomes apart.
CLIENT_SPIDER_BROWSER_TEST = 'Client Spider browser completed a task'
_CLIENT_SPIDER_COUNTERS = {
    'started': 'stats.client.spider.started',
    'finished': 'stats.client.spider.task.finished',
    'time_limit': 'stats.client.spider.event.max.time',
}
# A local statistics read is brief. Keep it close to the run budget like a stop request.
_CLIENT_SPIDER_STATS_SECONDS = 5

# Plan tests for the Ajax Spider job. Unlike the Client Spider job's tests, these only warn, because a
# separately installed AJAX Spider add-on does not update the Client Spider counters. The baseline
# script reads the results from the plan output: the stand-in started but no browser task finished.
AJAX_SPIDER_STAND_IN_TEST = 'Ajax Spider ran on the Client Spider'
AJAX_SPIDER_BROWSER_TEST = 'Ajax Spider browser completed a task'
AJAX_SPIDER_BROWSER_FAILURE = 'Ajax Spider did not complete a browser task. Check that its browser can start.'


def _client_spider_counters(zap):
    try:
        with _spider_control_timeout(_CLIENT_SPIDER_STATS_SECONDS):
            raw = zap.stats.stats(keyprefix='stats.client.spider')
    except Exception as err:
        logging.debug('Could not read the Client Spider statistics: %s', err)
        return None
    if isinstance(raw, dict) and list(raw) == ['stats'] and isinstance(raw['stats'], dict):
        raw = raw['stats']
    if not isinstance(raw, dict):
        return None
    counters = {}
    for name, key in _CLIENT_SPIDER_COUNTERS.items():
        value = str(raw.get(key, 0))
        if not re.fullmatch(r'[0-9]{1,18}', value):
            return None
        counters[name] = int(value)
    return counters


def _client_spider_outcome(before, after):
    if before is None or after is None:
        return 'unknown'
    delta = {name: after[name] - before[name] for name in _CLIENT_SPIDER_COUNTERS}
    if delta['started'] < 1:
        return 'unknown'
    if delta['finished'] < 1:
        return 'browser_failed'
    if delta['time_limit'] > 0:
        return 'time_limit'
    return 'completed'


def _report_ajax_spider_outcome(before, after):
    outcome = _client_spider_outcome(before, after)
    if outcome in ('completed', 'time_limit'):
        # The stand-in ran the Client Spider, which filled the Client Map. The AJAX Spider add-on does not.
        global client_map_crawled
        client_map_crawled = True
    if outcome == 'browser_failed':
        raise BrowserError(AJAX_SPIDER_BROWSER_FAILURE)
    if outcome == 'time_limit':
        _incomplete(zap_errors.TIME_LIMIT, 'the Ajax Spider stopped at its time limit',
                    'Ajax Spider stopped at its time limit before finishing. Browser coverage is incomplete.')
    if outcome == 'unknown':
        # Expected with the AJAX Spider add-on, which does not update the Client Spider counters.
        logging.debug('Ajax Spider run health is unknown because the Client Spider counters did not change.')


@hook(wrap=True)
def zap_client_spider(zap, target, max_time):
    before = _client_spider_counters(zap)
    if max_time:
        with _spider_control_timeout(_SPIDER_CONTROL_SECONDS):
            result = zap.clientSpider.set_option_max_duration(str(max_time))
        if result != 'OK':
            raise EngineError('Client Spider did not accept its requested time budget.')
    with _spider_start_acknowledgement('Client Spider'):
        if scan_user:
            logging.debug('Client Spider %s as user %s', target, scan_user['name'])
            spider_scan_id = zap.clientSpider.scan(url=target, contextname=context_name, username=scan_user['name'])
        else:
            logging.debug('Client Spider %s', target)
            spider_scan_id = zap.clientSpider.scan(url=target, contextname=context_name)
    if not str(spider_scan_id).isdigit():
        raise_scan_not_started()
    at_budget = _wait_for_spider(zap.clientSpider, spider_scan_id, 'Client Spider', max_time or None)
    outcome = _client_spider_outcome(before, _client_spider_counters(zap))
    if outcome == 'browser_failed':
        raise BrowserError('Client Spider did not complete a browser task. Check that its browser can start.')
    if at_budget and outcome == 'completed':
        outcome = 'time_limit'
    if outcome == 'time_limit' or at_budget:
        _incomplete(zap_errors.TIME_LIMIT, 'the Client Spider stopped at its time limit',
                    'Client Spider stopped at its time limit before finishing. Browser coverage is incomplete.')
    if outcome == 'unknown':
        zap_errors.log_warning(zap_errors.BROWSER,
                               'Client Spider run health is unknown because its statistics are unavailable.')
    global client_map_crawled
    client_map_crawled = True
    return outcome


# PTK's active scan rule revisits, in a browser, the pages the Client Spider loaded into the Client Map. It
# runs an existing-only Client Spider with the browser that ptk.activescan.browserId names, Firefox unless
# set. Without those pages, or without a browser that starts, it ends at once and reports nothing.
PTK_ACTIVE_RULE = '230000'
PTK_BROWSER_OPTION = 'ptk.activescan.browserId'
PTK_DEFAULT_BROWSER = 'firefox-headless'
# The browsers PTK can use, in order of preference, and the programs and options that provide them.
_PTK_BROWSERS = ('firefox-headless', 'chrome-headless')
_BROWSER_PROGRAMS = {'firefox': ('firefox', 'firefox-esr'),
                     'chrome': ('google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser')}
_BROWSER_BINARY_OPTIONS = {'firefox': 'selenium.firefoxBinary', 'chrome': 'selenium.chromeBinary'}
# Selenium counts browser launches by requester. 2 is the active scanner, which PTK's crawl reports as; the
# DOM XSS rule launches browsers as it too.
_ACTIVE_SCAN_LAUNCHES = 'stats.selenium.launch.2.'
_CLIENT_SPIDER_STATS = 'stats.client.spider.'
# PTK's browser for this scan: its Selenium ID, whether it is installed (None where this script cannot see),
# and the scan script's option that runs the Client Spider, if it has one.
ptk_browser = {'id': PTK_DEFAULT_BROWSER, 'installed': None, 'client_spider_option': None}

# What the scan could not fully assess, for the verdict the packaged scans print at their end: the reasons,
# and the active scan rules whose requests the site gave no real answer (rule ID -> requests).
assessment_gaps = []
unanswered_rules = {}


def reset_assessment():
    """Forget the gaps of an earlier scan in this process."""
    assessment_gaps.clear()
    unanswered_rules.clear()


def _incomplete(category, gap, message, *args):
    """Warn that part of the assessment is incomplete, and keep the gap for the scan's verdict."""
    zap_errors.log_warning(category, message, *args)
    if gap not in assessment_gaps:
        assessment_gaps.append(gap)


def take_incomplete_rules(pass_dict):
    """Move the active scan rules the site gave no real answer to some requests of out of the passing rules.

    Such a rule did not pass: it is printed as INCOMPLETE instead. Returns how many rules moved.
    """
    moved = sorted(key for key in unanswered_rules if key in pass_dict)
    for key in moved:
        print('INCOMPLETE: %s [%s] x %d unanswered request(s)' % (pass_dict.pop(key), key, unanswered_rules[key]))
    return len(moved)


def print_assessment():
    """Print the scan's verdict when part of the assessment is incomplete."""
    if assessment_gaps:
        print('ASSESSMENT: INCOMPLETE - ' + '; '.join(assessment_gaps) + '.')


def _zap_config_values(zap_options):
    """The ``-config key=value`` settings in ZAP command line options."""
    try:
        words = shlex.split(zap_options or '')
    except ValueError:
        return {}
    return dict(setting.partition('=')[::2] for flag, setting in zip(words, words[1:])
                if flag == '-config' and '=' in setting)


def browser_installed(browser_id, config=None):
    """Whether this machine has the browser for a Selenium browser ID: True, False, or None if unknown."""
    family = browser_id.split('-', 1)[0]
    if family not in _BROWSER_PROGRAMS:
        return None
    binary = (config or {}).get(_BROWSER_BINARY_OPTIONS[family])
    if binary:
        return os.path.isfile(binary) and os.access(binary, os.X_OK)
    return any(shutil.which(name) for name in _BROWSER_PROGRAMS[family])


def ptk_browser_params(zap_options, local=True, client_spider_option=None):
    """Choose PTK's browser before ZAP starts, and return the ZAP options that choice needs.

    For ZAP in this container, a browser the options name is kept and checked, and otherwise the first one
    installed is used. Nothing here can see the browsers of ZAP in a separate container.
    ``client_spider_option`` is the scan script's option that runs the Client Spider, for its advice.
    """
    ptk_browser['client_spider_option'] = client_spider_option
    config = _zap_config_values(zap_options)
    named = config.get(PTK_BROWSER_OPTION)
    if named or not local:
        browser_id = named or PTK_DEFAULT_BROWSER
        ptk_browser.update(id=browser_id, installed=browser_installed(browser_id, config) if local else None)
        return []
    browser_id = next((browser for browser in _PTK_BROWSERS if browser_installed(browser, config)), None)
    ptk_browser.update(id=browser_id or PTK_DEFAULT_BROWSER, installed=browser_id is not None)
    if browser_id in (None, PTK_DEFAULT_BROWSER):
        return []
    return ['-config', PTK_BROWSER_OPTION + '=' + browser_id]


def _ptk_rule_enabled(zap, policy):
    """Whether the scan policy runs PTK's active rule. False if PTK is absent or the policy cannot be read."""
    try:
        with _spider_control_timeout(_SPIDER_CONTROL_SECONDS):
            scanners = zap.ascan.scanners(scanpolicyname=policy)
    except Exception as err:
        logging.debug('Could not read the scan policy %s: %s', policy, err)
        return False
    for scanner in scanners if isinstance(scanners, list) else ():
        if isinstance(scanner, dict) and str(scanner.get('id')) == PTK_ACTIVE_RULE:
            return (str(scanner.get('enabled')).lower() == 'true'
                    and str(scanner.get('alertThreshold')).upper() != 'OFF')
    return False


def _stat_counters(zap, prefix):
    """The global statistics under a prefix as integers, or None if they cannot be read."""
    try:
        with _spider_control_timeout(_CLIENT_SPIDER_STATS_SECONDS):
            raw = zap.stats.stats(keyprefix=prefix)
    except Exception as err:
        logging.debug('Could not read the statistics under %s: %s', prefix, err)
        return None
    if isinstance(raw, dict) and list(raw) == ['stats'] and isinstance(raw['stats'], dict):
        raw = raw['stats']
    if not isinstance(raw, dict) or not all(re.fullmatch(r'[0-9]{1,18}', str(value)) for value in raw.values()):
        return None
    return {str(key): int(value) for key, value in raw.items()}


_BACKOFF_STATS = 'stats.ascan.backoff.'
_UNANSWERED_STATS = _BACKOFF_STATS + 'unanswered.'


def _report_throttling(before, after):
    """Report how the site throttled the active scan, from the back-off statistics before and after it.

    Requests the site gave no real answer to, and hosts whose scan stopped because the site asked for a longer
    wait than allowed, make the assessment incomplete; the rules of those requests do not pass.
    """
    if before is None or after is None:
        return

    def grew(name):
        return after.get(_BACKOFF_STATS + name, 0) - before.get(_BACKOFF_STATS + name, 0)
    rules = {}
    for key, value in after.items():
        rule = key[len(_UNANSWERED_STATS):] if key.startswith(_UNANSWERED_STATS) else ''
        count = value - before.get(key, 0)
        if re.fullmatch(r'[0-9]{1,9}', rule) and count > 0:
            rules[rule] = count
    throttled, stopped, unanswered = grew('throttled'), grew('hostsStopped'), sum(rules.values())
    waited = grew('waitMillis') / 1000
    for rule, count in rules.items():
        unanswered_rules[rule] = unanswered_rules.get(rule, 0) + count
    if stopped > 0:
        _incomplete(zap_errors.TARGET,
                    'the site asked for a longer wait than allowed, so the active scan of %d host(s) stopped'
                    % stopped,
                    'The site asked the active scan to wait longer than -config wirezap.ascan.backoff.maxSeconds '
                    'allows, so the scan of %d host(s) stopped rather than send before the site allowed. Its '
                    'unfinished rules are reported as skipped. Raise the limit, or scan when the site allows more.',
                    stopped)
    if unanswered > 0:
        _incomplete(zap_errors.TARGET,
                    'the site gave no real answer to %d active scan request(s) of %d rule(s)'
                    % (unanswered, len(rules)),
                    'The site throttled the active scan %d time(s) (HTTP 429, or 503 with Retry-After). WireZap '
                    'waited %.0f seconds in all, but %d request(s) of %d rule(s) got no real answer: %d refused '
                    'again, %d not sent again because their method may change data, %d held back while the site '
                    'limited their route. Those rules are reported as INCOMPLETE, not PASS. Scan more gently: '
                    'fewer threads, for example -z "-config scanner.threadPerHost=2", or a network rate limit '
                    'rule.', throttled, waited, unanswered, len(rules), grew('refused'), grew('notResent'),
                    grew('heldBack'))
    elif throttled > 0 and stopped <= 0:
        logging.info('The site throttled the active scan %d time(s). WireZap waited %.0f seconds in all and every '
                     'request got a real answer.', throttled, waited)


def _ptk_counters(zap):
    return {'client': _stat_counters(zap, _CLIENT_SPIDER_STATS), 'launch': _stat_counters(zap, _ACTIVE_SCAN_LAUNCHES)}


def _ptk_outcome(before, after):
    """How PTK's browser analysis went during one active scan, from the statistics before and after it."""
    if before['client'] is None or after['client'] is None:
        return 'unknown', {}

    def grew(group, key):
        return after[group].get(key, 0) - before[group].get(key, 0)
    details = {'tasks': grew('client', _CLIENT_SPIDER_STATS + 'task.finished'),
               'failed_tasks': grew('client', _CLIENT_SPIDER_STATS + 'task.failed'),
               'failed_launches': 0}
    if before['launch'] is not None and after['launch'] is not None:
        details['failed_launches'] = sum(grew('launch', key) for key in after['launch'] if key.endswith('.failure'))
    if grew('client', _CLIENT_SPIDER_STATS + 'started') < 1:
        return 'not_run', details
    if details['tasks'] < 1:
        return ('browser_failed' if details['failed_launches'] else 'no_pages'), details
    if details['failed_tasks'] or grew('client', _CLIENT_SPIDER_STATS + 'event.max.time'):
        return 'partial', details
    return 'completed', details


def _ptk_skip_reason(progress):
    """The reason the active scan gives for skipping PTK's rule, or None."""
    try:
        for host in progress if isinstance(progress, list) else ():
            for entry in host.get('HostProcess', ()) if isinstance(host, dict) else ():
                plugin = entry.get('Plugin') if isinstance(entry, dict) else None
                if isinstance(plugin, list) and len(plugin) > 3 and str(plugin[1]) == PTK_ACTIVE_RULE:
                    status = str(plugin[3])
                    return status if status.lower().startswith('skipped') else None
    except (AttributeError, TypeError):
        pass
    return None


def _report_ptk_outcome(outcome, details, skip_reason=None, browser_reported=False):
    browser = ptk_browser['id']
    if outcome == 'unknown':
        zap_errors.log_warning(zap_errors.BROWSER, 'PTK browser analysis health is unknown because the Client '
                               'Spider statistics are unavailable.')
    elif outcome == 'not_run':
        zap_errors.log_warning(zap_errors.BROWSER, 'PTK browser analysis did not run: its active scan rule '
                               'started no browser crawl%s.', ' (%s)' % skip_reason if skip_reason else '')
    elif outcome == 'browser_failed' and not browser_reported:
        zap_errors.log_warning(zap_errors.BROWSER, 'PTK browser analysis did not run: its browser %s did not '
                               'start (%d failed launches). Install it, or name an installed browser with '
                               '-z "-config %s=..."', browser, details['failed_launches'], PTK_BROWSER_OPTION)
    elif outcome == 'no_pages' and not client_map_crawled:
        logging.warning('WARNING PTK browser analysis had no pages to visit: its active scan rule revisits the '
                        'pages the Client Spider loaded, and this scan did not run the Client Spider.%s',
                        ' Add %s to run it first.' % ptk_browser['client_spider_option']
                        if ptk_browser['client_spider_option'] else '')
    elif outcome == 'no_pages':
        logging.warning('WARNING PTK browser analysis visited no page: the Client Spider loaded no page in scope '
                        'for it to revisit.')
    elif outcome == 'partial':
        _incomplete(zap_errors.BROWSER, 'PTK browser analysis was partial',
                    'PTK browser analysis is incomplete: %d of its %d browser tasks failed or it stopped at its '
                    'time limit.', details['failed_tasks'], details['tasks'] + details['failed_tasks'])
    else:
        logging.debug('PTK browser analysis completed %d browser tasks.', details.get('tasks', 0))


@hook(wrap=True)
def zap_active_scan(zap, target, policy):
    ptk_before = None
    browser_reported = False
    if _ptk_rule_enabled(zap, policy):
        if ptk_browser['installed'] is False:
            browser_reported = True
            zap_errors.log_warning(zap_errors.BROWSER, 'PTK browser analysis cannot run: no browser for %s is '
                                   'installed. Install one, or name an installed browser with -z "-config %s=..."',
                                   ptk_browser['id'], PTK_BROWSER_OPTION)
        ptk_before = _ptk_counters(zap)
    backoff_before = _stat_counters(zap, _BACKOFF_STATS)
    if scan_user:
        logging.debug('Active Scan %s with policy %s as user %s', target, policy, scan_user['name'])
        ascan_scan_id = zap.ascan.scan_as_user(target, recurse=True, scanpolicyname=policy, contextid=context_id, userid=scan_user['id'])
    else:
        logging.debug('Active Scan %s with policy %s', target, policy)
        ascan_scan_id = zap.ascan.scan(target, recurse=True, scanpolicyname=policy, contextid=context_id)
    if not str(ascan_scan_id).isdigit():
        raise_scan_not_started()
    delays = _poll_delays()
    time.sleep(next(delays))

    while(int(zap.ascan.status(ascan_scan_id)) < 100):
        logging.debug('Active Scan progress %: ' + zap.ascan.status(ascan_scan_id))
        time.sleep(next(delays))
    logging.debug('Active Scan complete')
    progress = zap.ascan.scan_progress(ascan_scan_id)
    logging.debug(progress)
    _report_throttling(backoff_before, _stat_counters(zap, _BACKOFF_STATS))
    if ptk_before is not None:
        outcome, details = _ptk_outcome(ptk_before, _ptk_counters(zap))
        _report_ptk_outcome(outcome, details, _ptk_skip_reason(progress), browser_reported)


def zap_wait_for_passive_scan(zap, timeout_in_secs=0):
    deadline = time.monotonic() + timeout_in_secs if timeout_in_secs else None
    timeout_message = 'Timed out waiting for the passive scan queue to drain.'

    def time_left():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeLimitError(timeout_message)
        return remaining

    delays = _poll_delays(first=0.25, most=2)
    while True:
        timer = nullcontext() if deadline is None else _spider_control_timeout(time_left(), timeout_message, TimeLimitError)
        with timer:
            records = str(zap.pscan.records_to_scan)
        delay = next(delays)
        if deadline is not None:
            delay = min(delay, time_left())
        if not re.fullmatch(r'[0-9]+', records):
            raise EngineError('Invalid passive scan queue count.')
        if not records.lstrip('0'):
            logging.debug('Passive scanning complete')
            return
        logging.debug('Records to passive scan: %s', records)
        time.sleep(delay)


def zap_target_url_count(zap, baseurl):
    return sum(1 for url in zap.core.urls(baseurl=baseurl) if _in_report_subtree(url, baseurl))


@hook(wrap=True)
def zap_get_alerts(zap, baseurl, ignore_scan_rules, out_of_scope_dict):
    with ScopeMatcher(out_of_scope_dict) as matcher:
        return _read_scoped_alerts(zap, baseurl, ignore_scan_rules, matcher)


def _read_scoped_alerts(zap, baseurl, ignore_scan_rules, matcher):
    # Retrieve the alerts using paging in case there are lots of them
    st = 0
    pg = 5000
    alert_dict = {}
    alert_count = 0
    while True:
        alerts = zap.core.alerts(baseurl=baseurl, start=st, count=pg)
        if not alerts:
            break
        logging.debug('Reading ' + str(pg) + ' alerts from ' + str(st))
        for alert in alerts:
            url = alert.get('url')
            membership = _in_report_subtree(url, baseurl)
            if membership is False:
                continue
            alert_count += 1
            plugin_id = alert.get('pluginId')
            if plugin_id in ignore_scan_rules or alert.get('risk') == 'Informational':
                continue
            if not matcher.in_scope(plugin_id, url):
                continue
            if membership is None:
                raise ReportScopeError('Target report incomplete. The scope of a recorded alert URL '
                                       'could not be determined. Review the saved alert in ZAP.')
            if (plugin_id not in alert_dict):
                alert_dict[plugin_id] = []
            alert_dict[plugin_id].append(alert)
        st += pg
    logging.debug('Total number of alerts: ' + str(alert_count))
    return alert_dict


_CLIENT_VERSION_SECONDS = 10
_CLIENT_VERSION_MAX_BYTES = 4 * 1024 * 1024


def get_latest_zap_client_version():
    deadline = time.monotonic() + _CLIENT_VERSION_SECONDS
    data = bytearray()
    try:
        with _spider_control_timeout(_CLIENT_VERSION_SECONDS, 'Client version lookup timed out.'):
            with urlopen('https://pypi.org/pypi/zaproxy/json', timeout=_CLIENT_VERSION_SECONDS) as response:
                # read1 returns after one buffered or socket read, including on signal-free platforms.
                while time.monotonic() < deadline:
                    chunk = response.read1(min(65536, _CLIENT_VERSION_MAX_BYTES + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > _CLIENT_VERSION_MAX_BYTES:
                        logging.warning('ZAP Python API client version response exceeded the size limit.')
                        return None
                if time.monotonic() >= deadline:
                    raise TimeoutError
        metadata = json.loads(data)
    except (OSError, HTTPException, ValueError, RecursionError):
        logging.warning('Could not read the latest ZAP Python API client version.')
        return None

    info = metadata.get('info') if isinstance(metadata, dict) else None
    version = info.get('version') if isinstance(info, dict) else None
    if not isinstance(version, str) or not version:
        logging.warning('No version found for latest ZAP Python API client.')
        return None
    return version


def check_zap_client_version():
    if running_in_docker():
        return

    current_version = getattr(zapv2, '__version__', None)
    if current_version is None:
        # Clients older than 0.0.9 did not expose their version.
        logging.warning(OLD_ZAP_CLIENT_WARNING)
        return

    try:
        from packaging.version import Version
    except ImportError:
        logging.warning('Install packaging to check the ZAP Python API client version.')
        return

    latest_version = get_latest_zap_client_version()
    if latest_version is None:
        return
    try:
        needs_update = Version(current_version) < Version(latest_version)
    except (TypeError, ValueError):
        # InvalidVersion is a ValueError, as are excessively long numeric segments.
        logging.warning('Could not compare the ZAP Python API client versions.')
        return
    if needs_update:
        logging.warning(OLD_ZAP_CLIENT_WARNING)


# A time option longer than the longest owned job lifetime could never take effect.
MAX_OPTION_SECONDS = _MAX_JOB_SECONDS
MAX_OPTION_MINUTES = _MAX_JOB_SECONDS // 60
MAX_PORT = 65535


def int_option(option, value, maximum):
    if not re.fullmatch(r'[0-9]{1,10}', value) or int(value) > maximum:
        zap_errors.fail(zap_errors.USAGE, 'Option %s needs a whole number from 0 to %d, not %r.', option, maximum, value)
    return int(value)


def load_progress_file(path, in_progress_issues):
    """Read the -p progress file into in_progress_issues, keyed by rule ID."""
    try:
        with open(path, encoding='utf-8-sig') as f:
            progress = json.load(f)
        for issue in progress["issues"]:
            if issue["state"] == "inprogress":
                rule = issue["id"]
                # Rule IDs are strings, as ZAP reports them. A whole number used to be kept as a
                # number and never matched, and an issue without a link failed after the scan.
                if type(rule) is int and rule >= 0:
                    rule = str(rule)
                link = issue.get("link") or ''
                if not isinstance(rule, str) or not isinstance(link, str):
                    raise ValueError('An in-progress issue needs a rule ID and, optionally, a link as text.')
                in_progress_issues[rule] = dict(issue, id=rule, link=link)
    except (OSError, ValueError, KeyError, TypeError) as error:
        zap_errors.fail(zap_errors.CONFIG, 'Failed to load progress file %s: %s', path, error)


def write_report(file_path, report):
    if not isinstance(report, binary_type):
        report = report.encode('utf-8')
    try:
        with publish_wrapper_output(file_path, shared=True) as f:
            f.write(report)
    except OutputError:
        raise
    except OSError as error:
        raise OutputError(error.errno, 'Could not write the report {0}: {1}'.format(
            file_path, error.strerror or error)) from error

@hook(wrap=True)
def zap_import_context(zap, context_file):
    global context_id, context_name, context_users, scan_user
    context_id = context_name = context_users = scan_user = None
    imported = zap.context.import_context(context_file)
    if not re.fullmatch(r'[0-9]+', str(imported)):
        logging.error('Failed to import the requested context.')
        return None

    # Some providers take a name while others take the ID. The newest context
    # in a shared session can belong to another caller.
    matches = []
    for name in zap.context.context_list:
        details = zap.context.context(name)
        if isinstance(details, dict) and details.get('name') == name and details.get('id') == str(imported):
            matches.append(name)
    if len(matches) != 1:
        logging.error('Could not identify the imported context in the current session.')
        return None
    context_users = zap.users.users_list(imported)
    context_id, context_name = imported, matches[0]
    return context_id


@hook(wrap=True)
def zap_set_scan_user(zap, username):
    global scan_user
    for usr in context_users:
        if usr['name'] == username:
            logging.debug('Found user ' + username)
            scan_user = usr
            return
    raise UserInputException('ZAP failed to find user: {0}'.format(username))

def get_af_env(targets, out_of_scope_dict, debug):
    exclude = []
    # '*' rules apply to all scan rules so can just be added to the context exclusions
    if '*' in out_of_scope_dict:
        for rule in out_of_scope_dict['*']:
            exclude.append(rule.pattern)
    
    return {
            'env': {
                'contexts': [{
                    'name': 'baseline',
                    'urls': targets,
                    'excludePaths': exclude
                    }],
                'parameters': {
                    'failOnError': True,
                    'progressToStdout': debug}
                }
        }

def get_af_pscan_config(max_alerts=10):
    return {
        'type': 'passiveScan-config',
        'parameters': {
            'enableTags': False,
            'maxAlertsPerRule': max_alerts}
        }

def get_af_pscan_wait(mins):
    return {
        'type': 'passiveScan-wait',
        'parameters': {
            'maxDuration': mins}
        }

def get_af_delay(time_value):
    return {
        'type': 'delay',
        'parameters': {
            'time': str(time_value)}
        }

def get_af_spider(target, mins):
    # The check reads a statistic of WireZap's core. A fresh plan starts it at zero.
    return {
        'type': 'spider',
        'parameters': {
            'url': target,
            'maxDuration': mins},
        'tests': [
            {'name': SPIDER_SIGNIN_TEST, 'type': 'stats',
             'statistic': SPIDER_SIGNIN_UNREVISITED, 'operator': '==', 'value': 0, 'onFail': 'warn'}]
        }


_AF_SPIDER_TIME = re.compile(r'^\s*Job spider finished, time taken: (\d{1,6}):(\d\d):(\d\d)\s*$')


def af_spider_ran_to_time_limit(output, mins):
    """Whether the plan's Spider job ran for its whole time limit (so it was stopped by it)."""
    if not mins or mins <= 0:
        return False
    for line in (output or '').splitlines():
        match = _AF_SPIDER_TIME.match(line)
        if match:
            hours, minutes, seconds = (int(part) for part in match.groups())
            return hours * 3600 + minutes * 60 + seconds >= mins * 60
    return False


def report_af_spider_time_limit(output, mins):
    """Warn, as the legacy path does, when the plan's Spider stopped at its time limit."""
    if af_spider_ran_to_time_limit(output, mins):
        _incomplete(zap_errors.TIME_LIMIT, 'the Spider stopped at its time limit',
                    'Spider stopped at its time limit before finishing. Crawl coverage is incomplete.')
        print_assessment()


def af_spider_signin_advice(output):
    """Advise on a sign-in the plan's Spider made partway through its crawl, or return None."""
    for line in (output or '').splitlines():
        if _af_test_failed(line, SPIDER_SIGNIN_TEST):
            count = re.search(r'\[([0-9]{1,18})\b', line.split('failed: ' + SPIDER_SIGNIN_TEST, 1)[1])
            return SPIDER_SIGNIN_ADVICE % (count.group(1) if count else 'some')
    return None

def get_af_spiderAjax(target, mins):
    # These checks read ZAP's default in-memory statistics. A fresh plan starts them at zero.
    return {
        'type': 'spiderAjax',
        'parameters': {
            'url': target,
            'maxDuration': mins},
        'tests': [
            {'name': AJAX_SPIDER_STAND_IN_TEST, 'type': 'stats',
             'statistic': _CLIENT_SPIDER_COUNTERS['started'], 'operator': '>=', 'value': 1, 'onFail': 'warn'},
            {'name': AJAX_SPIDER_BROWSER_TEST, 'type': 'stats',
             'statistic': _CLIENT_SPIDER_COUNTERS['finished'], 'operator': '>=', 'value': 1, 'onFail': 'warn'},
            {'name': 'Ajax Spider finished before its time limit', 'type': 'stats',
             'statistic': _CLIENT_SPIDER_COUNTERS['time_limit'], 'operator': '==', 'value': 0, 'onFail': 'warn'}]
        }


def _af_test_failed(line, name):
    # ZAP reports a failed plan test as "Job <job> test of type <type> failed: <name> [<detail>]".
    return 'failed: ' + name + ' [' in line


def af_ajax_spider_browser_failed(output):
    """Whether the plan's Ajax Spider stand-in started but its browser completed no task."""
    lines = (output or '').splitlines()
    return (any(_af_test_failed(line, AJAX_SPIDER_BROWSER_TEST) for line in lines)
            and not any(_af_test_failed(line, AJAX_SPIDER_STAND_IN_TEST) for line in lines))


def hide_af_ajax_spider_probes(output):
    """Remove the Ajax Spider probe results, which the baseline script reports itself."""
    probes = (AJAX_SPIDER_STAND_IN_TEST, AJAX_SPIDER_BROWSER_TEST)
    lines = [line for line in (output or '').splitlines()
             if not any(_af_test_failed(line, name) for name in probes)]
    # Drop a warnings heading that no longer has any entries below it.
    return '\n'.join(line for index, line in enumerate(lines)
                     if not (line.strip() == 'Automation plan warnings:'
                             and not (index + 1 < len(lines) and lines[index + 1].startswith('\t'))))

def get_af_spiderClient(target, mins):
    # These checks read ZAP's default in-memory statistics. A fresh plan starts them at zero.
    return {
        'type': 'spiderClient',
        'parameters': {
            'url': target,
            'maxDuration': mins},
        'tests': [
            {'name': CLIENT_SPIDER_BROWSER_TEST, 'type': 'stats',
             'statistic': _CLIENT_SPIDER_COUNTERS['finished'], 'operator': '>=', 'value': 1, 'onFail': 'error'},
            {'name': 'Client Spider finished before its time limit', 'type': 'stats',
             'statistic': _CLIENT_SPIDER_COUNTERS['time_limit'], 'operator': '==', 'value': 0, 'onFail': 'warn'}]
        }

def get_af_report(template, dir, file, title, description):
    return {
        'type': 'report',
        'parameters': {
            'template': template,
            'reportDir': dir,
            'reportFile': file,
            'reportTitle': title,
            'reportDescription': description}
        }

def get_af_output_summary(format, summaryFile, config_dict, config_msg):
    obj = {
        'type': 'outputSummary',
        'parameters': {
            'format': format,
            'summaryFile': summaryFile}
        }
    rules = []
    for id, action in config_dict.items():
        if id in config_msg:
            rules.append({'id': int(id), 'action': action, 'customMessage': config_msg[id]})
        else:
            rules.append({'id': int(id), 'action': action})
    obj['rules'] = rules
    return obj

def get_af_alertFilter(alertFilters):
    return {
        'type': 'alertFilter',
        'alertFilters': alertFilters
    }
