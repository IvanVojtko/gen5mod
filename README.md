# gen5mod

Builds a USB recovery package for the Hyundai i30 N head unit that runs **newer firmware with SSH and ADB enabled**, while keeping the
older bootloader that still accepts unsigned USB flashing.

> [!CAUTION]
> **For educational and research purposes only. This can permanently brick your car's head unit.**
>
> - Flashing erases the whole unit and replaces its bootloader. If it goes wrong, the unit may never start again, and repair can mean
>   buying a new one.
> - The head unit is part of the car: the reversing camera, climate display, steering wheel buttons and warnings may stop working.
>   Never do this while driving or on a car you depend on.
> - It opens the unit to **anyone on the same Wi-Fi network** (see [Security](#security)).
> - It may void your warranty and may not be legal where you live. Only use it on a car you own.
> - There is **no warranty and no support**. You do this entirely at your own risk, and the authors accept no liability for any damage.
>
> This project is not affiliated with or endorsed by Hyundai, Kia or Hyundai Mobis. It contains no firmware; you must supply your own.

## What it supports

| | |
|---|---|
| Unit | European i30 N, `DAUDIOPLUS_M`, `PDEN.EUR` |
| Old firmware | V126 only (its bootloader is checked by hash) |
| New firmware | Confirmed on one car with V140. Other versions may build but are untested. |

Other cars and other old versions are refused on purpose: a wrong bootloader bricks the unit.

## What the package contains

- system, boot and recovery from the **new** firmware
- the bootloader from the **old** firmware
- an SSH server (root, key login only) and network ADB, both always on, with the ADB menu unhidden and the firewall opened for ports 22 and 5555
- a separate rescue package with the unmodified old firmware

## Build

You need Linux, Python 3.9 or newer, `e2fsprogs`, `unzip`, `openssh`, 6 GB of free disk space, and internet access on the first run.

```sh
git clone https://github.com/IvanVojtko/gen5mod.git
cd gen5mod
./build.sh /path/to/old_firmware /path/to/new_firmware --ssh-key ~/.ssh/id_ed25519.pub --out ~/my_package
```

Both firmware arguments are complete, unmodified firmware folders (the ones with the `.ver` file in them). They are only read, never changed.

| Option | Meaning |
|---|---|
| `--ssh-key FILE.pub` | public key that may log in (required) |
| `--out DIR` | folder to create, default `recovery_out` |
| `--host-key FILE` | reuse the SSH host key of an earlier build |
| `--no-rescue` | skip the rescue package |

Copy **everything inside** `~/my_package/usb` to the top level of an empty FAT32 USB drive, then eject it properly.

## Flash

Read all steps before you start.

1. Switch the unit off and take out the SD card. It holds the maps, and the unit might pick up an update from it.
2. Install the complete, unmodified **old** firmware from another USB drive through the engineering update menu. Normal update doesn't allow downgrades. This brings back the old bootloader.
3. Check it: with **no** USB drive inserted, hold **POWER+MAP** and press with a pin small restart button on front of the unit (POWER+HOME on some units). Keep in mind that power button turns off screen so what I usually do is I just turn off the screen with power button and then POWER + MAP + restart button and that also turns on screen so I can see what is happening.
   - `RSA signature failed` means the new bootloader is still there. **Stop here.**
   - A "file not found" type of error means the old bootloader is back. Continue.
4. Insert the drive with the package and start again holding POWER+MAP+reset. It erases and writes **without asking**.
   Keep the power stable until it shows `SUCCESS`, then remove the drive. It may take 15 minutes. At the end it will ask you to remove USB drive. Be patient, it takes really long time.
5. Let it start; one or two extra restarts are normal. Unit will start but after few seconds reboot to Quick boot menu. This will take 10-15 minutes. Be patient, don't interrupt, wait for your car screen to fully load. Join your Wi-Fi.
6. Check the camera, radio and steering wheel buttons. The downgrade in step 2 may also downgrade the unit's controller (MICOM), which this package does not update.
7. Switch off, put the SD card back and start again. **Decline any update it offers:** a normal update removes SSH and ADB, and a newer
   bootloader closes this route again.

If it does not start properly, replace `security_force` on the drive with the one from the `RESCUE_stock_...` folder and repeat step 4.
This only works while the bootloader is intact.

## Connect

```sh
ssh -i ~/.ssh/id_ed25519 root@<ip>
adb connect <ip>:5555      # then run "amossu" for a root shell
```

The ADB menu is in engineering mode: Module Info, third page, tap the bottom right corner five times.

## Security

- **ADB has no password.** Anyone on the same network gets root on the unit. Do not connect it to networks you do not trust.
- **Do not share a built package.** It contains the unit's private SSH host key and copyrighted firmware. Share this repository instead.

## How it checks itself

The build stops, and leaves nothing behind, if a firmware file is damaged, the folders are swapped or belong to another car, the old
bootloader is not the known one, the two versions do not fit together, or the new firewall looks unfamiliar.

After editing the system image it compares every file with the original. It then runs the old bootloader's own updater code on an
emulated CPU, flashes each package to a simulated eMMC and compares the result with the source images.

That proves the data is written correctly. It does **not** prove that a given unit will start with it.

## Files

| | |
|---|---|
| `build.sh` | sets up a Python environment and starts the tool |
| `build_recovery.py` | the tool |
| `assets/` | scripts and SSH server added to the system, partition table, third-party licences |
| `sshd-src/` | source of the SSH server |

`assets/sshd` can be reproduced byte for byte with Go 1.23.12 (newer Go versions need a newer kernel than the unit has):

```sh
cd sshd-src
GOTOOLCHAIN=go1.23.12 CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="-s -w" -o ../assets/sshd .
```

## Credits

The partition table, package format and update password method come from [gen5fw](https://github.com/rgerganov/gen5fw) by Radoslav Gerganov
(MIT). Licences of bundled third-party code are in `assets/LICENSE.gen5fw` and `assets/LICENSE.sshd-deps`.
