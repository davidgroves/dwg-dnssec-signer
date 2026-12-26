# Lab tools shell environment. Sourced from /etc/profile.d and /home/dwg/.bashrc.
# Safe to source more than once.

if [ -z "${LAB_ENV_LOADED:-}" ]; then
    LAB_ENV_LOADED=1

    if [ -f /secrets/xfer.b64 ]; then
        _lab_tsig_secret="$(tr -d '\n' </secrets/xfer.b64)"
        LAB_TSIG="hmac-sha512:xfer.lab.:${_lab_tsig_secret}"
        export LAB_TSIG
        unset _lab_tsig_secret
    fi

    export DWG_CONTROL_TOKEN_FILE="${DWG_CONTROL_TOKEN_FILE:-/secrets/control.token}"
    export DWG_CONTROL_URL="${DWG_CONTROL_URL:-http://signer:9101}"
    export DWG_CONTROL_TOKEN_FILE_DUAL0="${DWG_CONTROL_TOKEN_FILE_DUAL0:-/secrets/control.token}"
    export DWG_CONTROL_TOKEN_FILE_DUAL1="${DWG_CONTROL_TOKEN_FILE_DUAL1:-/secrets/control.token}"

    if [ -n "${LAB_TSIG:-}" ]; then
        export LAB_DIG_TSIG="$LAB_TSIG"
    fi
fi

case "$-" in
    *i*)
        if [ -z "${LAB_MOTD_SHOWN:-}" ]; then
            LAB_MOTD_SHOWN=1
            echo "Lab tools shell. Run: lab_help"
        fi
        ;;
esac
