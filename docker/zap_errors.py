"""Categorised failures for the packaged scan scripts.

Every failure belongs to one category with a stable code such as WZ-CRASH.
The scripts keep the exit statuses of ZAP's packaged scans by default: 0 for a
pass, 1 for a failing alert, 2 for a warning and 3 for every error. Set
WIREZAP_EXIT_CODES=detailed to exit with the category's own status instead.
docs/error-codes.md describes each category.
"""

from collections import namedtuple
import http.client
import logging
import os
import subprocess
import sys

Category = namedtuple('Category', 'code exit_status summary')

USAGE = Category('WZ-USAGE', 10, 'An option, argument or environment setting is invalid.')
CONFIG = Category('WZ-CONFIG', 11, 'A rule, progress, context, user or API definition input could not be used.')
ENVIRONMENT = Category('WZ-ENVIRONMENT', 12, 'The work directory, file system, container or Docker setup is not usable.')
START = Category('WZ-START', 13, 'ZAP did not start or did not answer within its startup time.')
CRASH = Category('WZ-CRASH', 14, 'ZAP stopped, stopped answering, or returned an invalid response.')
TARGET = Category('WZ-TARGET', 15, 'The target could not be reached, a scan did not start, or nothing was checked.')
BROWSER = Category('WZ-BROWSER', 16, 'The crawl browser did not complete a task.')
TIME_LIMIT = Category('WZ-TIME-LIMIT', 17, 'The job or a required wait reached its time limit.')
PLAN = Category('WZ-PLAN', 18, 'The Automation Framework plan reported an error.')
OUTPUT = Category('WZ-OUTPUT', 19, 'A report, plan or summary could not be written or read back.')
INTERRUPTED = Category('WZ-INTERRUPTED', 20, 'The job was cancelled.')
INTERNAL = Category('WZ-INTERNAL', 21, 'The scan script failed unexpectedly.')

CATEGORIES = (USAGE, CONFIG, ENVIRONMENT, START, CRASH, TARGET, BROWSER, TIME_LIMIT, PLAN, OUTPUT,
              INTERRUPTED, INTERNAL)

COMPATIBLE_ERROR_STATUS = 3
EXIT_CODES_VARIABLE = 'WIREZAP_EXIT_CODES'
_invalid_mode_reported = False


class Categorised:
    """Give an exception a failure category without changing its base type."""
    category = INTERNAL


class StartError(Categorised, IOError):
    category = START


class EngineError(Categorised, IOError):
    category = CRASH


class EngineValueError(Categorised, ValueError):
    category = CRASH


class TargetError(Categorised, IOError):
    category = TARGET


class BrowserError(Categorised, IOError):
    category = BROWSER


class TimeLimitError(Categorised, TimeoutError):
    category = TIME_LIMIT


class OutputError(Categorised, OSError):
    category = OUTPUT


def detailed_exit_codes():
    global _invalid_mode_reported
    value = os.environ.get(EXIT_CODES_VARIABLE, '')
    if value == 'detailed':
        return True
    if value not in ('', 'compatible') and not _invalid_mode_reported:
        _invalid_mode_reported = True
        log_warning(USAGE, '%s must be "compatible" or "detailed". Using compatible exit codes.',
                    EXIT_CODES_VARIABLE)
    return False


def exit_status(category):
    return category.exit_status if detailed_exit_codes() else COMPATIBLE_ERROR_STATUS


def _text(message, args):
    # A message can contain a URL with percent signs, so only format with arguments.
    return message % args if args else message


def log_error(category, message, *args):
    logging.error('ERROR [%s] %s', category.code, _text(message, args))


def log_warning(category, message, *args):
    logging.warning('WARNING [%s] %s', category.code, _text(message, args))


def fail(category, message=None, *args):
    """Report a categorised error, if not already reported, and exit."""
    if message is not None:
        log_error(category, message, *args)
    sys.exit(exit_status(category))


def category_of(error):
    category = getattr(error, 'category', None)
    if isinstance(category, Category):
        return category
    if isinstance(error, KeyboardInterrupt):
        return INTERRUPTED
    if _is_request_error(error) or isinstance(error, (ConnectionError, http.client.HTTPException)):
        return CRASH
    if isinstance(error, TimeoutError):
        # Uncategorised timeouts come from a control API call that stopped answering.
        return CRASH
    if isinstance(error, subprocess.CalledProcessError):
        return CRASH
    if isinstance(error, OSError):
        return ENVIRONMENT
    return INTERNAL


def _is_request_error(error):
    requests = sys.modules.get('requests')
    return requests is not None and isinstance(error, requests.exceptions.RequestException)


def describe(error):
    if isinstance(error, KeyboardInterrupt):
        return 'The scan was interrupted.'
    if isinstance(error, Categorised) and isinstance(error, OSError) and error.strerror:
        # The category already explains the failure, so the errno prefix adds nothing.
        return error.strerror
    text = str(error).strip()
    if isinstance(error, SystemExit) or category_of(error) is INTERNAL or not text:
        return '{}: {}'.format(type(error).__name__, text) if text else type(error).__name__
    return text


def report_failure(error):
    """Log a categorised error for an exception and return its category."""
    category = category_of(error)
    if category is INTERNAL:
        logging.error('ERROR [%s] %s', category.code, describe(error), exc_info=error)
    else:
        log_error(category, describe(error))
    return category
