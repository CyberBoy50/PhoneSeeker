#!/usr/bin/env python3
"""Run PhoneSeeker: python3 run.py <command> [options]"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import phoneseeker

if __name__ == "__main__":
    sys.exit(phoneseeker.main())
