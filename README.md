# C920 LED firmware tool

## Overview

For one original C920 HD (`046D:082D`, `bcdDevice 0011`, firmware `7.5.1023`).
`build.ps1` builds four firmware profiles from `c920_unified.cpp` and
`c920_embedded_sectors.hpp`: `c920_led_blink.exe`, `c920_led_on.exe`,
`c920_led_off.exe`, and `c920_led_auto.exe`. Each profile installs the LED
control guard; Auto keeps the stock startup LED setting. The tool backs up
and verifies the affected sectors by default. Flashing does not require
Administrator rights; unplug and reconnect the camera afterward to load the
new firmware behavior.

## Commands

Run `c920_led_<profile>.exe <command>` from this directory, for example
`.\c920_led_off.exe apply`.

| Command | Function |
| --- | --- |
| `status` | Read and identify the two affected firmware sectors. |
| `apply` | Back up the sectors, install the chosen profile and guard, and verify the writes. |
| `restore` | Restore the reviewed stock sectors. |
| `recover` | Restore stock after an incomplete transaction, while the camera still responds. |
| `self-test` | Verify embedded hashes without accessing the camera. |

`apply --i-dont-care-about-a-brick` skips new backup files but keeps the
transaction journal. `--state-dir PATH` selects a different journal directory.

## LED blink guard check

After applying **Off** and replugging, run the separate runtime LED tool:

```powershell
& c920_led_control.exe off
```

The off request should fail its readback check, and `status` should still
show Off (`before=0100011403 mode=0 rate=20`). This tool sends only LED
control requests; it does not flash firmware. `c920_led_off.exe` is the
Off *firmware profile*, not this guard check. A LED off request cannot verify
the guard on a camera already running the Off profile.
