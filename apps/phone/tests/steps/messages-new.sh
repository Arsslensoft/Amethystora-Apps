# shellcheck shell=bash
atspi wait 10 "Grace Hopper" >/dev/null
atspi click "New conversation" button
sleep 1
xdotool type --delay 60 "555 01"
sleep 1
