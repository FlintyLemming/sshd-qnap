#!/bin/sh
# QTS service script for UserSSHD (linked as /etc/init.d/UserSSHD.sh).
CONF=/etc/config/qpkg.conf
QPKG_NAME="UserSSHD"
QPKG_ROOT=$(/sbin/getcfg $QPKG_NAME Install_Path -f $CONF)
BIN="$QPKG_ROOT/bin/usersshd"
DATA="$QPKG_ROOT/data"
PIDFILE="$DATA/run/usersshd.pid"
CGI_LINK="/home/httpd/cgi-bin/qpkg/$QPKG_NAME"
export QNAP_QPKG=$QPKG_NAME

# Prints the daemon PID if it is running.
daemon_pid() {
	[ -f "$PIDFILE" ] || return 1
	pid=$(cat "$PIDFILE" 2>/dev/null)
	[ -n "$pid" ] && [ -d "/proc/$pid" ] || return 1
	grep -q usersshd "/proc/$pid/cmdline" 2>/dev/null || return 1
	echo "$pid"
}

prepare() {
	/bin/mkdir -p "$DATA/run" "$DATA/logs" "$DATA/hostkeys" /home/httpd/cgi-bin/qpkg
	/bin/chmod 700 "$DATA" "$DATA/hostkeys"
	/bin/chmod 755 "$BIN" "$QPKG_ROOT/web/api.cgi" 2>/dev/null
	/bin/rm -rf "$CGI_LINK"
	/bin/ln -sf "$QPKG_ROOT/web" "$CGI_LINK"
}

start_daemon() {
	if daemon_pid >/dev/null; then
		echo "$QPKG_NAME is already running."
		return 0
	fi
	rm -f "$PIDFILE"
	if [ -x /bin/setsid ]; then
		/bin/setsid "$BIN" serve --root "$QPKG_ROOT" </dev/null >>"$DATA/logs/stderr.log" 2>&1 &
	else
		"$BIN" serve --root "$QPKG_ROOT" </dev/null >>"$DATA/logs/stderr.log" 2>&1 &
	fi
	# First start generates host keys (RSA takes a moment on slow CPUs).
	i=0
	while [ $i -lt 20 ]; do
		daemon_pid >/dev/null && return 0
		sleep 1
		i=$((i + 1))
	done
	echo "$QPKG_NAME failed to start; see $DATA/logs/" >&2
	return 1
}

stop_daemon() {
	pid=$(daemon_pid) || return 0
	kill "$pid" 2>/dev/null
	i=0
	while [ $i -lt 10 ] && [ -d "/proc/$pid" ]; do
		sleep 1
		i=$((i + 1))
	done
	[ -d "/proc/$pid" ] && kill -9 "$pid" 2>/dev/null
	rm -f "$PIDFILE"
	return 0
}

case "$1" in
	start)
		ENABLED=$(/sbin/getcfg $QPKG_NAME Enable -u -d FALSE -f $CONF)
		if [ "$ENABLED" != "TRUE" ]; then
			echo "$QPKG_NAME is disabled."
			exit 1
		fi
		prepare
		start_daemon || exit 1
		;;
	stop)
		stop_daemon
		/bin/rm -rf "$CGI_LINK"
		;;
	restart)
		stop_daemon
		prepare
		start_daemon || exit 1
		;;
	status)
		if pid=$(daemon_pid); then
			echo "$QPKG_NAME is running (pid $pid)."
			exit 0
		fi
		echo "$QPKG_NAME is not running."
		exit 1
		;;
	remove)
		stop_daemon
		/bin/rm -rf "$CGI_LINK"
		;;
	*)
		echo "Usage: $0 {start|stop|restart|status|remove}"
		exit 1
		;;
esac

exit 0
