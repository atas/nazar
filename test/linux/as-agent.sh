#!/bin/sh
# nazar-test-as-agent: runs a program as the nazar system user with
# CAP_SYS_PTRACE and no other capability, which is what the unit
# nazar-agent@.service does (design 15.1). The test image has no systemd.
# The test user runs it through sudo (the image's sudoers line), so it is
# root's file and takes no path from the environment.
#
#   nazar-test-as-agent [--no-cap] [VAR=value ...] /path/to/program [args ...]
#
# The program starts with exactly the variables given: env -i clears the
# rest. --no-cap gives it no capability at all, for the test that the agent
# refuses to start that way.
set -eu
if [ "${1:-}" = --no-cap ]; then
    shift
    exec /usr/bin/setpriv --reuid nazar --regid nazar --clear-groups \
        --inh-caps=-all --bounding-set=-all --no-new-privs \
        /usr/bin/env -i "$@"
fi
exec /usr/bin/setpriv --reuid nazar --regid nazar --clear-groups \
    --inh-caps=+sys_ptrace --ambient-caps=+sys_ptrace --bounding-set=-all,+sys_ptrace --no-new-privs \
    /usr/bin/env -i "$@"
