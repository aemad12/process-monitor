#!/usr/bin/env python3
"""
Safe demo for the process monitor (run it on your own machine or VM only).

It imitates a simple attack pattern:
  1. copies a harmless program (`yes`) into /tmp under an innocent name,
  2. starts it (it burns some CPU, at low priority),
  3. deletes the file while the process keeps running.

The monitor should flag it: runs from /tmp (+4), executable deleted (+5),
and later sustained CPU (+2).  Press Enter (or Ctrl+C) to stop and clean up.
"""
import os
import shutil
import subprocess
import sys

NAME = sys.argv[1] if len(sys.argv) > 1 else "updater"
SRC = shutil.which("yes")
if not SRC:
    sys.exit("The 'yes' program was not found (it is part of coreutils).")

dst = f"/tmp/{NAME}"
shutil.copy2(SRC, dst)
proc = subprocess.Popen([dst], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        preexec_fn=lambda: os.nice(10))
os.remove(dst)  # the program keeps running, but its file is gone

print(f"Started '{NAME}' with PID {proc.pid} from /tmp, then deleted the file.")
print("Look for it in the monitor (press 'a' to show alerts only).")
try:
    input("Press Enter to stop the demo process... ")
except (KeyboardInterrupt, EOFError):
    pass
finally:
    proc.terminate()
    proc.wait()
    print("Demo process stopped.")
