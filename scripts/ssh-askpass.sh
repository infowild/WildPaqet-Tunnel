#!/bin/sh
# OpenSSH receives the credential from the installer's anonymous memory.
exec /bin/cat -- "${WILDCONTROL_SECRET_FD:?}"
