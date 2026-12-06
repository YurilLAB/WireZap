#!/bin/sh
#
# Startup script for the Webswing
#
# Customised for ZAP running in Docker - just call with no parameters for webswing to start and leave
# the docker container running
#
# Set environment.
export HOME=/zap/webswing
export JAVA_OPTS="-Xmx128M"
export LOG=$HOME/webswing.out
export PID_PATH_NAME=$HOME/webswing.pid

if [ -z `command -v $0` ]; then
    CURRENTDIR=`pwd`
    cd `dirname $0` > /dev/null
    SCRIPTPATH=`pwd`/
    cd $CURRENTDIR
else
    SCRIPTPATH=""
fi

if [ ! -f $HOME/webswing-server.war ]; then
    echo "Webswing executable not found in $HOME folder"
    exit 1
fi

if [ ! -f $HOME/server/webswing-jetty-launcher.jar ]; then
    echo "Webswing jetty launcher not found in $HOME/server folder"
    exit 1
fi

if [ ! -f $JAVA_HOME/bin/java ]; then
    echo "Java installation not found in $JAVA_HOME folder"
    exit 1
fi
if [ -z `command -v xvfb-run` ]; then
    echo "Unable to locate xvfb-run command. Please install Xvfb before starting Webswing."
    exit 1
fi
if [ ! -z `command -v ldconfig` ]; then
    if [ `ldconfig -p | grep -i libXext | wc -l` -lt 1 ]; then
        echo "Missing dependent library libXext."
        exit 1
    fi
    if [ `ldconfig -p | grep -i libxi | wc -l` -lt 1 ]; then
        echo "Missing dependent library libXi."
        exit 1
    fi
    if [ `ldconfig -p | grep -i libxtst | wc -l` -lt 1 ]; then
        echo "Missing dependent library libXtst"
        exit 1
    fi
    if [ `ldconfig -p | grep -i libxrender | wc -l` -lt 1 ]; then
        echo "Missing dependent library libXrender."
        exit 1
    fi
fi

# See how we were called - customised for ZAP running in Docker
case "$1" in
    run)
        # Run Webswing server- expects X Server to be running
        # dont put into the background otherwise docker will exit
        cd $HOME
        
        bind_address=${ZAP_WEBSWING_BIND_ADDRESS:-127.0.0.1}
        desktop_auth=$(jq -er '.["/zap"].security.module | strings | select(length > 0)' webswing.config) || exit 1
        case "$desktop_auth" in
            NONE)
                echo "Configure authentication for /zap in webswing.config before starting Webswing." >&2
                exit 1
                ;;
        esac
        if [ ! -r webswing.properties ]; then
            echo "Unable to read the Webswing signing configuration." >&2
            exit 1
        fi
        # An older image shipped a fixed token signing key; mounted copies need migration.
        if grep -Eq '^[[:space:]]*webswing\.connection\.secret[[:space:]]*[:=][[:space:]]*(01)+[[:space:]]*$' webswing.properties; then
            echo "Replace the old packaged Webswing signing key in webswing.properties." >&2
            exit 1
        fi
        case "$bind_address" in
            127.0.0.1|::1) ;;
            0.0.0.0)
                # Docker bridge forwarding reaches the container through its network interface.
                # Only expose the packaged password-backed desktop with operator-provided accounts.
                if [ -z "${ZAP_WEBSWING_USERS_FILE:-}" ] || ! jq -e '
                    keys == ["/", "/zap"]
                    and .["/"].path == "/" and .["/zap"].path == "/zap"
                    and (.["/"].allowedCorsOrigins // []) == []
                    and (.["/zap"].allowedCorsOrigins // []) == []
                    and .["/"].security == {module: "EMBEDED", config: {users: []}, classPath: []}
                    and .["/zap"].security == {module: "PROPERTIES", config: {file: "${ZAP_WEBSWING_USERS_FILE}"}}
                ' webswing.config >/dev/null; then
                    echo "Bridge mode requires a mounted user file and the packaged Webswing security configuration." >&2
                    exit 1
                fi
                signing_config=$(sed '/^[[:space:]]*[#!]/d; /^[[:space:]]*$/d' webswing.properties) || exit 1
                if [ "$signing_config" != 'webswing.connection.secret.random=true' ]; then
                    echo "Use the packaged standalone signing configuration before enabling bridge mode." >&2
                    exit 1
                fi
                ;;
            *)
                echo "Use 127.0.0.1, ::1 or 0.0.0.0 for ZAP_WEBSWING_BIND_ADDRESS." >&2
                exit 1
                ;;
        esac

        if [ -n "${ZAP_WEBSWING_USERS_FILE:-}" ]; then
            case "$ZAP_WEBSWING_USERS_FILE" in
                /*) ;;
                *) echo "ZAP_WEBSWING_USERS_FILE must be an absolute path." >&2; exit 1 ;;
            esac
            if [ ! -f "$ZAP_WEBSWING_USERS_FILE" ] || [ ! -r "$ZAP_WEBSWING_USERS_FILE" ]; then
                echo "Unable to read the configured Webswing user file." >&2
                exit 1
            fi
        elif [ "$desktop_auth" = PROPERTIES ]; then
            auth_dir=$(mktemp -d) || exit 1
            export ZAP_WEBSWING_USERS_FILE="$auth_dir/users.properties"
            trap 'rm -f "$auth_dir/users.properties"; rmdir "$auth_dir"' 0
            (umask 077; python3 -c 'import secrets; print("user.operator=" + secrets.token_urlsafe(32))' > "$ZAP_WEBSWING_USERS_FILE") || exit 1
            echo "Webswing user operator: read the generated login from $ZAP_WEBSWING_USERS_FILE inside this container."
        fi

        # Set up the ZAP runtime options
        ZAP_OPTS="-host 0.0.0.0 -port 8090 -config stats.pkg.webswing=1"
        ZAP_PUBLIC="/zap/wrk/zap_root_ca.cer"
        ZAP_PRIVATE="/zap/wrk/zap_root_ca.key"

        if [ ! -z "${ZAP_WEBSWING_OPTS}" ]; then
          # Replace them with those set in the env var
          ZAP_OPTS="${ZAP_WEBSWING_OPTS}"
        elif [ -f ${ZAP_PRIVATE} ]; then
          # Private cert is available, use that
          ZAP_OPTS="${ZAP_OPTS} -certload ${ZAP_PRIVATE}"
        elif [ -w /zap/wrk ]; then
          # wrk directory is writable, output public and private certs
          ZAP_OPTS="${ZAP_OPTS} -certpubdump  ${ZAP_PUBLIC} -certfulldump  ${ZAP_PRIVATE}"
        fi
        
        export WEBSWING_LAUNCH_ARGS="$ZAP_OPTS"
        # Upgrade the placeholder in older mounted configurations without writing option values.
        if grep -Fq 'ZAP_OPTS' webswing.config; then
            sed -i 's;ZAP_OPTS;${WEBSWING_LAUNCH_ARGS};g' webswing.config || exit 1
        fi
        
        "$JAVA_HOME/bin/java" $JAVA_OPTS -jar "$HOME/server/webswing-jetty-launcher.jar" -w webswing-server.war \
            -h "$bind_address" -j "$HOME/jetty.properties" -c "$HOME/webswing.config" >> "$LOG" 2>&1
        exit $?
        ;;
    *)
        exec xvfb-run "$SCRIPTPATH$0" run
esac

exit 0
