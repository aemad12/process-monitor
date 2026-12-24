# Process Monitor with Suspicious Activity Detection

CET212 - Operating Systems - Fall 2026. Python 3, standard library only, Linux.

## Files
- `monitor.py`      the program (about 400 lines)
- `demo_attack.py`  safe demo: runs a program from /tmp and deletes its file

## Run
    python3 monitor.py          # live screen
    sudo python3 monitor.py     # also inspect other users' processes

Use a real terminal (not VS Code's Run button). Desktop notifications need
`notify-send` (Ubuntu: `sudo apt install libnotify-bin`).

## Keys
| Key | Action |
|---|---|
| c / m / p / s | sort by CPU, memory, PID, risk score |
| a | show only flagged processes |
| / | filter by name or PID (Enter apply, Esc clear) |
| Up / Down | select a process |
| k | send SIGTERM to the selected process (asks y/n) |
| Esc | clear filter |
| q | quit |

## Detection scoring
| Indicator | Points |
|---|---|
| Executable file deleted (outside system folders) | +5 |
| Runs from /tmp, /dev/shm or /var/tmp | +4 |
| Shell started by a web or database service | +4 |
| Name imitates a kernel thread | +3 |
| CPU above 80% for 10 seconds | +2 |

Score 0-2 normal, 3-5 suspicious (yellow), 6 or more high alert (red).
Alerts are written to `alerts.log`; high alerts also show a desktop notification.

## Demo
1. Terminal A: `python3 monitor.py`
2. Terminal B: `python3 demo_attack.py`
3. In A press `a`: the process `updater` appears red (score 9, later 11).
4. Check `cat alerts.log`. Press Enter in B to stop and clean up.

## Limits
Rule-based: it shows indicators, not proof of compromise. Programs run from /tmp
(for example AppImages) can cause false alarms. Processes shorter than one
refresh can be missed.

## Disclaimer
`demo_attack.py` is for educational use on my own machine or VM only. The tool reports indicators of suspicious behavior, not proof of compromise.

## Team
Ali Khaled, Rana Mohamed, Adham Emad.
