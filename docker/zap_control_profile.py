"""Protect the profile file in which a packaged daemon can persist its API key."""

import os
from pathlib import Path
import re
import stat
import sys
from zipfile import ZipFile

try:
    import pwd
except ImportError:
    # Windows, where the wrappers start a container: the profile is only checked inside it.
    pwd = None


def java_user_home():
    """The home directory Java gives ZAP: the account's own, whatever HOME says.

    The images set HOME=/home/zap/ for every user, so as root (docker run --user root) HOME names the
    zap user's home while ZAP keeps its profile under /root.
    """
    home = ''
    if pwd is not None:
        try:
            home = pwd.getpwuid(os.geteuid()).pw_dir
        except KeyError:
            home = ''
    return Path(home) if home and home != '/' else Path.home()


def protect_profile_config(args, install=Path('/zap')):
    directories = [args[i + 1] for i, value in enumerate(args[:-1]) if value.lower() == '-dir']
    if directories:
        profile = install / directories[-1]
    else:
        home = java_user_home()
        # Match Constant.getDefaultHomeDirectory(true) for packaged Linux ZAP.
        daily = '-dev' in args
        if not daily:
            jars = list(install.glob('zap-*.jar'))
            if len(jars) != 1:
                if any((home / name).exists() for name in ('.ZAP', '.ZAP_D')):
                    raise OSError('Cannot identify the packaged ZAP profile. Supply -dir explicitly.')
                return
            with ZipFile(jars[0]) as archive:
                manifest = archive.read('META-INF/MANIFEST.MF').decode('utf-8')
            version = re.search(r'(?mi)^Implementation-Version: ([^\r\n]+)', manifest)
            if version is None:
                raise OSError('Cannot identify the packaged ZAP version. Supply -dir explicitly.')
            daily = version[1].startswith('D-') or version[1] == 'Dev Build'
        profile = home / ('.ZAP_D' if daily else '.ZAP')

    # Java can overwrite an existing config in place. A umask only protects new files.
    profile.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = os.open(profile, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        owner = os.geteuid()
        info = os.fstat(directory)
        # Root may use a profile the image created for another account: it can change it anyway.
        if (owner != 0 and info.st_uid != owner) or info.st_mode & 0o022:
            raise OSError('The ZAP profile must be owned by this user and writable only by its owner.')
        try:
            descriptor = os.open('config.xml', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            return
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or (owner != 0 and info.st_uid != owner) or info.st_nlink != 1:
                raise OSError('The ZAP profile config must be an owned, regular, singly linked file.')
            if info.st_mode & 0o077:
                os.fchmod(descriptor, stat.S_IMODE(info.st_mode) & ~0o077)
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)


if __name__ == '__main__':
    protect_profile_config(sys.argv[1:])
    os.execvp(sys.argv[1], sys.argv[1:])
