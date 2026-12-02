# gx-t2122a-toolkit

Cross-platform Python toolkit (Windows/Linux/macOS) for backing up, inspecting, and installing OpenWrt on the **GX Group (Genexis) Titanium-2122A** (`EcoNet EN7528`, `HW: C40-210`).

## Credits & References
- **Upstream OpenWrt port, firmware images, and bootloader/Samba research:** [`itsundef/unlocked-GX-Titatnium-2122A`](https://github.com/itsundef/unlocked-GX-Titatnium-2122A)
  - Provided the `free bootbase` (`bldr>`) default login (`telecomadmin` / `nE7jA%5m`), Samba `magic script` root technique, `HDR2` layout, `reservearea + 0x200000` boot-flag behavior, `openwrt-titanium-slave-le.trx`, `flagsec.bin`, and `rootfs_data.ubifs`.
- **Web UI Bridge Mode / DOM notes:** [`saurabh-git-dev/GX-Titatnium-2122A`](https://github.com/saurabh-git-dev/GX-Titatnium-2122A)

## Install
```sh
pip install -r requirements.txt
```

## UART (`JP2`) Pinout & Wiring (3.3 V TTL, `115200` 8N1)
- Use a **3.3 V** USB-to-TTL serial adapter (`115200` baud, `8N1`, no flow control).
- **Do NOT connect `VCC`** (leave it disconnected; never apply 5 V).
- Connect `TX` / `RX` crossed:
  - Router `JP2` **`GND`** → Adapter **`GND`**
  - Router `JP2` **`TX`** → Adapter **`RX`**
  - Router `JP2` **`RX`** → Adapter **`TX`**

## Quick Start (Guided Interactive Menu)
**Both** the guided interactive menu and the direct CLI subcommands below work.

Run without arguments for the beginner-friendly guided menu (auto-detects serial ports, prompts when to power-cycle, and can auto-download/verify OpenWrt files):
```sh
python gx_t2122a.py
```
Options:
1. **Auto Guided Flow** (`[Step 1/5]` `bldr set-main` → `[Step 2/5]` `smb-backup` → `[Step 3/5]` `decode-romfile` → `[Step 4/5]` `flash-openwrt` → `[Step 5/5]` `provision-ubifs`)
2. **Manual Step-by-Step** (`a` Capture Boot Log, `b` Bootloader Info, `c` Switch to Stock Main `0x30`, `d` Samba Flash Backup, `e` Decode Romfile & `HDR2`, `f` Flash OpenWrt, `g` Provision UBIFS Overlay)
3. **Backup Only** (`smb-backup` + `decode-romfile`)
4. **Flash OpenWrt Only** (`flash-openwrt` + `provision-ubifs`)
5. **Restore Stock** (`bldr set-main` `0x31 -> 0x30`)
6. **Exit**

## How to Enable Samba on Stock Firmware (Before `smb-backup` / `flash-openwrt`)
1. Log into the stock router Web UI at `http://192.168.1.1/` (`admin` + password from the bottom label, often the MAC without colons).
2. Open **APP → Samba** (if hidden from the menu, visit `http://192.168.1.1/cgi-bin/app-samba.asp` directly).
3. Set **Samba** to **Activated** (Enable), note/set your **Username**, **Password**, and **Work Group**, and click **Apply / Save**.
4. After you finish backing up/flashing, set **Samba** back to **Deactivated**.

## CLI Commands (Advanced / Scripted — Also Works)

### 1. Capture & Clean UART Boot Log (`115200` 8N1, 3.3V TTL)
```sh
python gx_t2122a.py bootlog --port COM4 --out-dir ./logs
```

### 2. Back Up Stock MTD Partitions via SMB1 (`pysmb`, no `smbclient` needed)
Enable Samba in the stock Web UI (**APP → Samba**, or `http://192.168.1.1/cgi-bin/app-samba.asp` if hidden from the sidebar), then:
```sh
python gx_t2122a.py smb-backup --host 192.168.1.1 --smb-user admin --smb-pass 1234 --out-dir ./backup
```
Pulls `/proc/mtd`, `/etc/passwd`, `/lib/libcfg_clisvc.so` (accepted `T2122...` model strings), and dumps `mtd0`, `mtd1`, `mtd11`, `mtd4`, `mtd7` with SHA-256 verification. Always restores `/etc/samba/smb.conf` immediately.

### 3. Decode `romfile.bin` & Inspect `HDR2` Firmware Headers
```sh
python gx_t2122a.py decode-romfile ./backup/flash_backup/mtd1_romfile.bin --hdr2 ./backup/flash_backup/mtd4_tclinux.bin
```
Decompresses the gzipped `romfile` XML and prints `<TelnetEntry>`, `<ConsoleEntry>`, `<Samba>`, and `<Account>` entries.

### 4. Switch to `main` Bank (`0x30`) in `bldr>` (Required Before Flashing `tclinux_slave`)
> **Why:** `bldr>`'s `flash` command does not erase NAND, so it can only clear `0x31 -> 0x30` (slave -> main), not `0x30 -> 0x31`. Always boot into `main` (`0x30`) before flashing `tclinux_slave`.
```sh
python gx_t2122a.py bldr set-main --port COM4
```

### 5. Flash OpenWrt onto `tclinux_slave` (`mtd7`)
Download `openwrt-titanium-slave-le.trx` and `flagsec.bin` from `itsundef/unlocked-GX-Titatnium-2122A`, then:
```sh
python gx_t2122a.py flash-openwrt --trx openwrt-titanium-slave-le.trx --flagsec flagsec.bin --smb-user admin --smb-pass 1234
```
Refuses to flash unless currently booted from `main` (`0x30`), verifies `HDR2` (`HDRCMP=0`) and boot flag `0x31` (`FLAGCMP=0`).

### 6. Provision OpenWrt `/overlay` UBIFS Over Serial (No Network Needed)
If OpenWrt boots with an unformatted `opt0` (`ubi0_0`), stream `rootfs_data.ubifs` over UART using POSIX octal `printf` + `gunzip`:
```sh
python gx_t2122a.py provision-ubifs --ubifs rootfs_data.ubifs --port COM4 --reboot
```

## Safety & Privacy
- **Never** publish `flash_backup/`, `romfile_decoded.xml`, MAC addresses, serial numbers, or PPPoE credentials.
- Use only on hardware you own.
