#!/bin/bash
# This pipeline script will run our honeypot set up script, our MITM set up script
# begin data collection of our containers, then recycle the containers after 24 hours, and begin the process again
# 
# Courtesy of Stockton Nuclear


set -euo pipefail
cd -- "$(dirname "$0")"
exec /usr/bin/python3 ./lifecycle.py run
