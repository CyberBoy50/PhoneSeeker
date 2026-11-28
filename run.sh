#!/bin/sh
# Run PhoneSeeker: ./run.sh <command> [options]
exec python3 "$(dirname "$0")/phoneseeker.py" "$@"
