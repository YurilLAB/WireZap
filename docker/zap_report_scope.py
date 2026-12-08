"""Decide whether a recorded URL belongs to the target subtree of a packaged scan report.

ZAP's API selects history and alerts by plain string prefix, which also matches lookalike hosts,
sibling paths and paths that resolve outside the target. A recorded path counts as inside the
target only if it stays inside under every reading a server might apply: as recorded, after
percent-decoding, and with ;parameters removed from each segment. Backslashes and encoded slashes
make a path ambiguous, so it is left out.
"""

import posixpath
import re
from urllib.parse import unquote_to_bytes, urlsplit


def path_in_subtree(path, base_path):
    # Percent escapes represent octets. Only the ASCII routing delimiters matter
    # here, even when a recorded path has no corresponding UTF-8 text.
    path = path.encode('utf-8')
    base_path = base_path.encode('utf-8')
    malformed_escape = any(re.search(br'%(?![0-9a-fA-F]{2})', value) for value in (path, base_path))

    # Require containment at each interpretation until the paths stabilize.
    # A percent produced by decoding %25 can itself be ordinary path data.
    for _ in range(4):
        for value in (path, base_path):
            if re.search(br'\\|%(?:2f|5c)', value, re.IGNORECASE):
                return False
            if b'//' in value and b'..' in value.split(b'/'):
                return False
        # Servlet containers such as Tomcat and Jetty drop ;parameters from each
        # segment before resolving dot segments, so /base/..;x/other reaches /other.
        for candidate, root in ((path, base_path),
                                (without_path_parameters(path), without_path_parameters(base_path))):
            normalized = posixpath.normpath(candidate)
            subtree = posixpath.normpath(root)
            if normalized != subtree and not normalized.startswith(subtree.rstrip(b'/') + b'/'):
                return False
        decoded = unquote_to_bytes(path)
        decoded_base = unquote_to_bytes(base_path)
        if (decoded, decoded_base) == (path, base_path):
            return None if malformed_escape else True
        path, base_path = decoded, decoded_base
    return False


def without_path_parameters(path):
    return b'/'.join(segment.split(b';', 1)[0] for segment in path.split(b'/'))


def in_report_subtree(url, baseurl):
    """Classify a recorded URL. None means that its target membership is unknown."""
    if not isinstance(url, str):
        return None
    # The Core API matches plain string prefixes, including lookalike hosts and sibling paths.
    if not baseurl or not url.startswith(baseurl):
        return False
    if url != baseurl and not baseurl.endswith('/') and url[len(baseurl)] not in '/?#':
        return False
    try:
        base = urlsplit(baseurl)
        candidate = urlsplit(url)
        if base.scheme not in ('http', 'https') or not base.hostname or candidate.netloc != base.netloc:
            return False
        if base.path in ('', '/'):
            return True
        # urlsplit silently strips these characters before returning its components.
        if re.search(r'[\r\n\t]', url.partition('#')[0].partition('?')[0]):
            return None
        return path_in_subtree(candidate.path, base.path)
    except ValueError:
        return None
