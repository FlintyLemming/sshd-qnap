#!/bin/sh
ROOT=$(/sbin/getcfg UserSSHD Install_Path -f /etc/config/qpkg.conf)
exec "$ROOT/bin/usersshd" cgi --root "$ROOT"
