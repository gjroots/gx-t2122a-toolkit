#!/usr/bin/env python3
"""Cross-platform CLI & interactive toolkit for GX Group (Genexis) Titanium-2122A (EN7528).

Supports:
  - bootlog         : Passive 115200 8N1 UART boot capture & log cleaner
  - bldr            : free bootbase (bldr>) info, set-main (0x31 -> 0x30), and boot
  - smb-backup      : Pure-Python SMB1 (pysmb) MTD flash backup + read-only sysinfo
  - decode-romfile  : Gzip romfile.bin decoder, credential extractor & HDR2 inspector
  - flash-openwrt   : Safe tclinux_slave OpenWrt flasher + boot-flag writer via SMB1
  - provision-ubifs : Serial octal-printf UBIFS /overlay provisioner for OpenWrt
"""

import argparse
import gzip
import hashlib
import io
import os
import re
import struct
import sys
import time
import urllib.request
import zlib

DEFAULT_BAUD = 115200
DEFAULT_HOST = "192.168.1.1"
DEFAULT_BLDR_USER = "telecomadmin"
DEFAULT_BLDR_PASS = "nE7jA%5m"

KNOWN_SHA256 = {
    "openwrt-titanium-slave-le.trx": "40464cce077f5cfbaf8683cbacf3ae0f3c8c7d89ca1d40b1dc0e7e219e765c30",
    "flagsec.bin": "cc1d960c0c8319968c97f3033607212ac7a4bed678a2e8082b46e8314054c396",
    "rootfs_data.ubifs": "4ebb606d57975061121e413c81c806fffc7b8d2560eda85d7ac4a3c4e0dc98bd",
}


def sha256_file(path: str) -> str:
    """Return hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def clean_serial_bytes(raw: bytes) -> str:
    """Strip null bytes and control characters from UART capture bytes."""
    text = raw.replace(b"\x00", b"").replace(b"\r\n", b"\n").replace(b"\r", b"\n").decode("utf-8", errors="replace")
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", text)


def open_serial(port: str, baud: int = DEFAULT_BAUD, timeout: float = 0.1):
    """Open a 3.3V UART serial port with flow control disabled."""
    try:
        import serial
    except ImportError as exc:
        raise RuntimeError("Missing 'pyserial'. Install with: pip install -r requirements.txt") from exc
    return serial.Serial(
        port=port,
        baudrate=baud,
        bytesize=serial.EIGHTBITS,
        parity=serial.PARITY_NONE,
        stopbits=serial.STOPBITS_ONE,
        timeout=timeout,
        rtscts=False,
        dsrdtr=False,
    )


def serial_read_until(ser, tokens, timeout: float = 10.0) -> bytes:
    """Read from serial until any lowercase token matches or timeout expires."""
    buf = b""
    end = time.time() + timeout
    while time.time() < end:
        chunk = ser.read(4096)
        if chunk:
            buf += chunk
            low = buf.lower()
            if any(t.lower() in low for t in tokens):
                return buf
        else:
            time.sleep(0.03)
    return buf


def serial_send_paced(ser, text: str, chunk_size: int = 48, delay: float = 0.015):
    """Write text in small chunks to avoid ttyS0 input buffer overruns."""
    data = text.encode("ascii")
    for i in range(0, len(data), chunk_size):
        ser.write(data[i:i + chunk_size])
        ser.flush()
        time.sleep(delay)


def serial_run_sh(ser, cmd: str, timeout: float = 30.0) -> str:
    """Execute a shell command on an already-logged-in OpenWrt serial prompt."""
    ser.reset_input_buffer()
    serial_send_paced(ser, cmd + "; printf '\\n__OK_%d__\\n' $?\r\n")
    out = serial_read_until(ser, [b"\n__ok_"], timeout=timeout)
    time.sleep(0.15)
    out += ser.read(2048)
    return out.replace(b"\r\n", b"\n").decode("utf-8", errors="replace")


def connect_smb(host: str, user: str, password: str, workgroup: str = "WORKGROUP", nb_name: str = "1"):
    """Connect to the router's SMB1 (NT1) server via pysmb."""
    try:
        from smb.SMBConnection import SMBConnection
    except ImportError as exc:
        raise RuntimeError("Missing 'pysmb'. Install with: pip install -r requirements.txt") from exc
    conn = SMBConnection(user, password, "PC", nb_name, domain=workgroup, use_ntlm_v2=False, is_direct_tcp=True)
    if not conn.connect(host, 445, timeout=15):
        raise RuntimeError(f"Failed to connect to SMB {host}:445 (check credentials, Ethernet link, and Samba enabled)")
    return conn


def run_smb_magic_script(host: str, user: str, password: str, share: str, script_name: str,
                         script_body: bytes, log_remote: str, done_marker: str = "ALL_DONE",
                         poll_timeout: float = 90.0, workgroup: str = "WORKGROUP") -> str:
    """Temporarily add Samba magic script, trigger it, restore smb.conf immediately, and poll log."""
    conn = connect_smb(host, user, password, workgroup=workgroup)
    orig_conf = None
    try:
        bio = io.BytesIO()
        conn.retrieveFile(share, "/etc/samba/smb.conf", bio)
        orig_conf = bio.getvalue().decode("utf-8", errors="replace")

        needle = f"[{share}]\npath = /\n"
        if needle not in orig_conf:
            raise RuntimeError(f"Expected '{needle.strip()}' in /etc/samba/smb.conf")

        patched = orig_conf.replace(needle, needle + f"magic script = {script_name}\n", 1)
        conn.storeFile(share, "/etc/samba/smb.conf", io.BytesIO(patched.encode("utf-8")))
        conn.close()

        conn = connect_smb(host, user, password, workgroup=workgroup)
        conn.storeFile(share, f"/tmp/{script_name}", io.BytesIO(script_body))
        # Always restore smb.conf immediately after trigger upload
        conn.storeFile(share, "/etc/samba/smb.conf", io.BytesIO(orig_conf.encode("utf-8")))
        orig_conf = None

        text = ""
        end = time.time() + poll_timeout
        while time.time() < end:
            time.sleep(1.5)
            try:
                lb = io.BytesIO()
                conn.retrieveFile(share, log_remote, lb)
                text = lb.getvalue().decode("utf-8", errors="replace")
                if done_marker in text:
                    return text
            except Exception:
                pass
        return text
    finally:
        if orig_conf is not None:
            try:
                conn.storeFile(share, "/etc/samba/smb.conf", io.BytesIO(orig_conf.encode("utf-8")))
            except Exception:
                pass
        try:
            conn.close()
        except Exception:
            pass


def cmd_bootlog(args):
    """Passively capture UART boot log and write both raw and cleaned files."""
    os.makedirs(args.out_dir, exist_ok=True)
    raw_path = os.path.join(args.out_dir, "boot_log.txt")
    clean_path = os.path.join(args.out_dir, "boot_log_clean.txt")

    ser = open_serial(args.port, args.baud, timeout=0.5)
    print(f"READY: Listening on {args.port} at {args.baud} 8N1 (read-only). Power ON router now...", flush=True)
    start = time.time()
    last_rx = None
    total = 0
    try:
        with open(raw_path, "wb") as f:
            while time.time() - start < args.max_sec:
                if last_rx is not None and total >= 1000 and (time.time() - last_rx) >= args.idle_sec:
                    break
                data = ser.read(4096)
                if data:
                    f.write(data)
                    f.flush()
                    total += len(data)
                    last_rx = time.time()
    finally:
        ser.close()

    with open(raw_path, "rb") as f:
        cleaned = clean_serial_bytes(f.read())
    with open(clean_path, "w", encoding="utf-8") as f:
        f.write(cleaned)

    print(f"Saved raw ({total} B) -> {raw_path}")
    print(f"Saved clean ({len(cleaned.splitlines())} lines) -> {clean_path}")


def cmd_bldr(args):
    """Interact with free bootbase (bldr>) on power-cycle."""
    ser = open_serial(args.port, args.baud, timeout=0.05)
    print(f"READY: Listening on {args.port}. Power-cycle router (OFF -> wait 2s -> ON) NOW...", flush=True)
    log = b""
    try:
        ser.reset_input_buffer()
        out = serial_read_until(ser, [b"enter boot command mode"], timeout=args.wait_sec)
        log += out
        if b"enter boot command mode" not in out.lower():
            raise TimeoutError("Did not see 'enter boot command mode'")

        time.sleep(0.05)
        ser.write(b"\r")
        ser.flush()
        out = serial_read_until(ser, [b"username:", b"bldr>"], timeout=3.0)
        log += out
        if b"username:" in out.lower():
            ser.write((args.user + "\r").encode())
            ser.flush()
            log += serial_read_until(ser, [b"password:"], timeout=2.0)
            ser.write((args.password + "\r").encode())
            ser.flush()
            out = serial_read_until(ser, [b"bldr>"], timeout=3.0)
            log += out
        if b"bldr>" not in log.lower():
            raise RuntimeError("Failed to enter bldr> prompt (check credentials)")

        if args.action == "info":
            cmds = ["help", "imginfo", "bdshow", "mtd"]
        elif args.action == "set-main":
            # Little-endian 0xffffff30 places 0x30 at byte 0; bldr flash clears bits without erasing
            cmds = ["memwl 80001000 ffffff30", "flash dfc0000 80001000 4 0", "go"]
        else:
            cmds = ["go"]

        for c in cmds:
            ser.write((c + "\r").encode())
            ser.flush()
            if c == "go":
                log += serial_read_until(ser, [b"uncompressing", b"boot flag"], timeout=8.0)
                time.sleep(1.5)
                log += ser.read(4096)
            else:
                log += serial_read_until(ser, [b"bldr>"], timeout=5.0)
    finally:
        ser.close()

    print(clean_serial_bytes(log))


def cmd_smb_backup(args):
    """Back up read-only sysinfo and MTD partitions via Samba_Share + magic script."""
    info_dir = os.path.join(args.out_dir, "samba_read")
    bak_dir = os.path.join(args.out_dir, "flash_backup")
    os.makedirs(info_dir, exist_ok=True)
    os.makedirs(bak_dir, exist_ok=True)

    conn = connect_smb(args.host, args.smb_user, args.smb_pass, workgroup=args.workgroup)
    try:
        for rpath in ["/proc/mtd", "/proc/cpuinfo", "/proc/version", "/etc/passwd", "/usr/etc/passwd", "/lib/libcfg_clisvc.so"]:
            lpath = os.path.join(info_dir, rpath.lstrip("/").replace("/", "_"))
            try:
                with open(lpath, "wb") as f:
                    conn.retrieveFile(args.share, rpath, f)
                print(f"Fetched {rpath} -> {lpath} ({os.path.getsize(lpath)} B)")
            except Exception as ex:
                print(f"Skip {rpath}: {ex}")
    finally:
        conn.close()

    lib_p = os.path.join(info_dir, "lib_libcfg_clisvc.so")
    if os.path.exists(lib_p):
        models = sorted(set(re.findall(rb"T2122[A-Za-z0-9_.\-]{0,16}", open(lib_p, "rb").read())))
        print("Validator T2122 strings:", [m.decode("ascii", errors="replace") for m in models])

    partitions = [
        ("mtd0", "mtd0_bootloader.bin"),
        ("mtd1", "mtd1_romfile.bin"),
        ("mtd11", "mtd11_reservearea.bin"),
        ("mtd4", "mtd4_tclinux.bin"),
        ("mtd7", "mtd7_tclinux_slave.bin"),
    ]
    for mtd_dev, fname in partitions:
        script = (
            f"#!/bin/sh\n"
            f"rm -f /tmp/bak_done.txt /tmp/{fname}\n"
            f"cat /dev/{mtd_dev} > /tmp/{fname}\n"
            f"ls -la /tmp/{fname} > /tmp/bak_done.txt 2>&1\n"
            f"echo ALL_DONE >> /tmp/bak_done.txt\n"
        ).encode("utf-8")
        log = run_smb_magic_script(
            args.host, args.smb_user, args.smb_pass, args.share,
            "dump_mtd.sh", script, "/tmp/bak_done.txt", poll_timeout=60.0, workgroup=args.workgroup
        )
        if "ALL_DONE" not in log:
            raise RuntimeError(f"Timeout dumping {mtd_dev}:\n{log}")

        conn = connect_smb(args.host, args.smb_user, args.smb_pass, workgroup=args.workgroup)
        lpath = os.path.join(bak_dir, fname)
        try:
            with open(lpath, "wb") as f:
                conn.retrieveFile(args.share, f"/tmp/{fname}", f)
            for tmpf in [f"/tmp/{fname}", "/tmp/bak_done.txt", "/tmp/dump_mtd.sh"]:
                try:
                    conn.deleteFiles(args.share, tmpf)
                except Exception:
                    pass
        finally:
            conn.close()
        print(f"Backed up {mtd_dev} -> {lpath} ({os.path.getsize(lpath)} B, sha256={sha256_file(lpath)})")


def cmd_decode_romfile(args):
    """Decompress gzipped mtd1_romfile.bin, extract credentials, and inspect HDR2 headers."""
    if not os.path.isfile(args.romfile):
        raise FileNotFoundError(f"Romfile not found: {args.romfile}")
    raw = open(args.romfile, "rb").read()
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        xml_bytes = dec.decompress(raw) + dec.flush()
    except zlib.error as exc:
        raise RuntimeError(f"Failed to gzip-decompress {args.romfile}: {exc}") from exc
    xml_text = xml_bytes.decode("utf-8", errors="replace")

    out_xml = args.out or os.path.join(os.path.dirname(os.path.abspath(args.romfile)), "romfile_decoded.xml")
    with open(out_xml, "w", encoding="utf-8") as f:
        f.write(xml_text)
    print(f"Decoded {len(xml_bytes)} B -> {out_xml}")

    acct = re.search(r"<Account>.*?</Account>", xml_text, re.S)
    samba = re.search(r"<Samba>.*?</Samba>", xml_text, re.S)
    search_scope = (acct.group(0) if acct else "") + "\n" + (samba.group(0) if samba else "")
    if not search_scope.strip():
        search_scope = xml_text
    for tag in ["TelnetEntry", "ConsoleEntry", "FtpCommon", "Samba", "Entry0", "Entry1", "Entry2"]:
        for m in re.findall(rf"<{tag}\b[^>]*>", search_scope):
            print(" ", m)

    for hdr_path in args.hdr2 or []:
        if not os.path.isfile(hdr_path):
            raise FileNotFoundError(f"HDR2 file not found: {hdr_path}")
        with open(hdr_path, "rb") as f:
            hdr = f.read(256)
        if len(hdr) < 256 or hdr[0:4] != b"HDR2":
            raise RuntimeError(f"{hdr_path} is not a valid HDR2 image (magic={hdr[0:4]!r})")
        magic = hdr[0:4]
        total_len = struct.unpack_from("<I", hdr, 0x08)[0]
        jamcrc = struct.unpack_from("<I", hdr, 0x0c)[0]
        version = hdr[0x10:0x30].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
        gate = struct.unpack_from("<I", hdr, 0x80)[0]
        model = hdr[0x88:0x98].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
        print(f"HDR2 {os.path.basename(hdr_path)}: magic={magic!r} len={total_len} jamcrc=0x{jamcrc:08x} ver={version!r} gate={gate} model={model!r}")


def cmd_flash_openwrt(args):
    """Flash OpenWrt .trx to tclinux_slave and 0x31 boot flag to reservearea via SMB1."""
    for p in (args.trx, args.flagsec):
        if not os.path.isfile(p):
            raise FileNotFoundError(f"Required file not found: {p}")
    trx_size = os.path.getsize(args.trx)
    flag_size = os.path.getsize(args.flagsec)
    if not args.skip_hash_check:
        if sha256_file(args.trx) != KNOWN_SHA256["openwrt-titanium-slave-le.trx"]:
            raise RuntimeError("TRX SHA-256 mismatch! (Pass --skip-hash-check for custom builds.)")
        if sha256_file(args.flagsec) != KNOWN_SHA256["flagsec.bin"]:
            raise RuntimeError("flagsec.bin SHA-256 mismatch!")
    if flag_size != 131072:
        raise RuntimeError(f"Expected 131072-byte flagsec.bin, got {flag_size}")

    conn = connect_smb(args.host, args.smb_user, args.smb_pass, workgroup=args.workgroup)
    try:
        with open(args.trx, "rb") as f:
            conn.storeFile(args.share, "/tmp/openwrt-slave-le.trx", f)
        with open(args.flagsec, "rb") as f:
            conn.storeFile(args.share, "/tmp/flagsec.bin", f)
    finally:
        conn.close()

    # Safety check: refuse if boot flag 4-byte word contains '1' (0x31 = slave)
    script = (
        f"#!/bin/sh\n"
        f"exec > /tmp/owrt_flash.log 2>&1\n"
        f"/userfs/bin/mtd readflash /tmp/bf.bin 4 2097152 reservearea\n"
        f"if busybox grep -q 1 /tmp/bf.bin; then echo MAIN_CHK=1; echo ERR_NOT_ON_MAIN; echo ALL_DONE; exit 1; fi\n"
        f"echo MAIN_CHK=0\n"
        f"/userfs/bin/mtd -f write /tmp/openwrt-slave-le.trx {trx_size} 0 tclinux_slave; echo FW=$?\n"
        f"sync\n"
        f"/userfs/bin/mtd readflash /tmp/hdrchk.bin 4 0 tclinux_slave; echo RD=$?\n"
        f"echo HDR2 > /tmp/hdrref.txt; dd if=/tmp/hdrref.txt of=/tmp/hdrref.bin bs=1 count=4 2>/dev/null\n"
        f"dd if=/tmp/hdrchk.bin of=/tmp/hdrgot.bin bs=1 count=4 2>/dev/null\n"
        f"busybox cmp /tmp/hdrref.bin /tmp/hdrgot.bin; echo HDRCMP=$?\n"
        f"/userfs/bin/mtd erasesector 2097152 reservearea; echo ER=$?\n"
        f"/userfs/bin/mtd writeflash /tmp/flagsec.bin {flag_size} 2097152 reservearea; echo WF=$?\n"
        f"sync\n"
        f"/userfs/bin/mtd readflash /tmp/flagchk.bin 8 2097152 reservearea; echo RD2=$?\n"
        f"echo 1 > /tmp/one.txt; dd if=/tmp/one.txt of=/tmp/one.bin bs=1 count=1 2>/dev/null\n"
        f"dd if=/tmp/flagchk.bin of=/tmp/f0.bin bs=1 count=1 2>/dev/null\n"
        f"busybox cmp /tmp/one.bin /tmp/f0.bin; echo FLAGCMP=$?\n"
        f"echo ALL_DONE\n"
    ).encode("utf-8")

    log = run_smb_magic_script(
        args.host, args.smb_user, args.smb_pass, args.share,
        "flash_owrt.sh", script, "/tmp/owrt_flash.log", poll_timeout=180.0, workgroup=args.workgroup
    )
    print(log)
    for token in ["MAIN_CHK=0", "FW=0", "HDRCMP=0", "ER=0", "WF=0", "FLAGCMP=0"]:
        if token not in log:
            raise RuntimeError(f"Flash verification failed (missing '{token}'). Do NOT reboot; inspect log above.")
    print("SUCCESS: OpenWrt flashed & verified. Reboot router to boot OpenWrt.")


def cmd_provision_ubifs(args):
    """Stream gzipped rootfs_data.ubifs over serial via POSIX octal printf and update ubi0_0."""
    if not os.path.isfile(args.ubifs):
        raise FileNotFoundError(f"UBIFS image not found: {args.ubifs}")
    raw = open(args.ubifs, "rb").read()
    expected = hashlib.sha256(raw).hexdigest()
    if not args.skip_hash_check and expected != KNOWN_SHA256["rootfs_data.ubifs"]:
        raise RuntimeError("rootfs_data.ubifs SHA-256 mismatch! (Pass --skip-hash-check for custom images.)")
    gz = gzip.compress(raw, 9)
    print(f"Streaming {len(gz)} B gzipped ({len(raw)} B raw) over {args.port}...")

    ser = open_serial(args.port, args.baud, timeout=0.1)
    try:
        ser.reset_input_buffer()
        ser.write(b"\x03\r\n")
        ser.flush()
        time.sleep(0.4)
        ser.read(4096)

        chk = serial_run_sh(ser, "mount | grep -q 'on /overlay '", timeout=10.0)
        if "__OK_0__" in chk:
            print("Overlay (/dev/ubi0_0) is already mounted & provisioned; skipping ubiupdatevol.")
            if args.reboot:
                ser.write(b"reboot\r\n")
                ser.flush()
                print("Reboot sent.")
            return

        serial_run_sh(ser, "rm -f /tmp/r.gz /tmp/rootfs_data.ubifs", timeout=5.0)
        for off in range(0, len(gz), 64):
            oct_str = "".join(f"\\{b:03o}" for b in gz[off:off + 64])
            res = serial_run_sh(ser, f"printf '{oct_str}' >> /tmp/r.gz", timeout=10.0)
            if "__OK_0__" not in res:
                raise RuntimeError(f"Serial transfer chunk failed at offset {off}:\n{res}")

        dec = serial_run_sh(ser, "gunzip -c /tmp/r.gz > /tmp/rootfs_data.ubifs && sha256sum /tmp/rootfs_data.ubifs", timeout=15.0)
        if expected not in dec:
            raise RuntimeError(f"SHA-256 mismatch on router:\n{dec}")

        upd = serial_run_sh(ser, "ubiupdatevol /dev/ubi0_0 /tmp/rootfs_data.ubifs", timeout=60.0)
        if "__OK_0__" not in upd:
            raise RuntimeError(f"ubiupdatevol failed:\n{upd}")

        mnt = serial_run_sh(ser, "mkdir -p /tmp/t && mount -t ubifs /dev/ubi0_0 /tmp/t && ls -la /tmp/t && umount /tmp/t", timeout=20.0)
        if "__OK_0__" not in mnt:
            raise RuntimeError(f"UBIFS test mount failed:\n{mnt}")
        print("UBIFS provisioned & verified!")
        if args.reboot:
            ser.write(b"reboot\r\n")
            ser.flush()
            print("Reboot sent.")
    finally:
        ser.close()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="GX Titanium-2122A (EN7528) OpenWrt & Backup Toolkit")
    sub = p.add_subparsers(dest="cmd")

    b = sub.add_parser("bootlog", help="Capture and clean UART boot log")
    b.add_argument("--port", default="COM4")
    b.add_argument("--baud", type=int, default=DEFAULT_BAUD)
    b.add_argument("--out-dir", default=".")
    b.add_argument("--max-sec", type=float, default=120.0)
    b.add_argument("--idle-sec", type=float, default=25.0)
    b.set_defaults(func=cmd_bootlog)

    bl = sub.add_parser("bldr", help="Automate free bootbase (bldr>) commands")
    bl.add_argument("action", choices=["info", "set-main", "go"])
    bl.add_argument("--port", default="COM4")
    bl.add_argument("--baud", type=int, default=DEFAULT_BAUD)
    bl.add_argument("--user", default=DEFAULT_BLDR_USER)
    bl.add_argument("--password", default=DEFAULT_BLDR_PASS)
    bl.add_argument("--wait-sec", type=float, default=120.0)
    bl.set_defaults(func=cmd_bldr)

    sb = sub.add_parser("smb-backup", help="Back up sysinfo & MTD partitions via Samba_Share")
    sb.add_argument("--host", default=DEFAULT_HOST)
    sb.add_argument("--smb-user", default="admin")
    sb.add_argument("--smb-pass", default="1234")
    sb.add_argument("--share", default="Samba_Share")
    sb.add_argument("--workgroup", default="WORKGROUP")
    sb.add_argument("--out-dir", default=".")
    sb.set_defaults(func=cmd_smb_backup)

    dr = sub.add_parser("decode-romfile", help="Decode mtd1_romfile.bin & inspect HDR2 dumps")
    dr.add_argument("romfile")
    dr.add_argument("--out", help="Output XML path")
    dr.add_argument("--hdr2", nargs="*", help="Optional mtd4/mtd7 files to inspect HDR2 header")
    dr.set_defaults(func=cmd_decode_romfile)

    fo = sub.add_parser("flash-openwrt", help="Flash OpenWrt to tclinux_slave via Samba_Share")
    fo.add_argument("--trx", required=True)
    fo.add_argument("--flagsec", required=True)
    fo.add_argument("--host", default=DEFAULT_HOST)
    fo.add_argument("--smb-user", default="admin")
    fo.add_argument("--smb-pass", default="1234")
    fo.add_argument("--share", default="Samba_Share")
    fo.add_argument("--workgroup", default="WORKGROUP")
    fo.add_argument("--skip-hash-check", action="store_true")
    fo.set_defaults(func=cmd_flash_openwrt)

    pu = sub.add_parser("provision-ubifs", help="Provision OpenWrt /overlay UBIFS over serial")
    pu.add_argument("--ubifs", required=True)
    pu.add_argument("--port", default="COM4")
    pu.add_argument("--baud", type=int, default=DEFAULT_BAUD)
    pu.add_argument("--reboot", action="store_true")
    pu.add_argument("--skip-hash-check", action="store_true")
    pu.set_defaults(func=cmd_provision_ubifs)

    return p


def list_serial_ports():
    """Return available serial port names if pyserial is installed."""
    try:
        from serial.tools import list_ports
        return [f"{p.device} ({p.description})" for p in list_ports.comports()]
    except Exception:
        return []


def prompt_str(label: str, default: str = "") -> str:
    """Prompt user for a string with an optional default."""
    suffix = f" [{default}]" if default else ""
    val = input(f"{label}{suffix}: ").strip()
    return val if val else default


def ensure_openwrt_assets(asset_dir: str):
    """Download and SHA-256 verify OpenWrt TRX, flagsec.bin, and rootfs_data.ubifs if missing."""
    os.makedirs(asset_dir, exist_ok=True)
    base_url = "https://raw.githubusercontent.com/itsundef/unlocked-GX-Titatnium-2122A/main"
    files = {
        "openwrt-titanium-slave-le.trx": f"{base_url}/firmware/openwrt-titanium-slave-le.trx",
        "flagsec.bin": f"{base_url}/firmware/flagsec.bin",
        "rootfs_data.ubifs": f"{base_url}/tools/rootfs_data.ubifs",
    }
    paths = {}
    for fname, url in files.items():
        dest = os.path.join(asset_dir, fname)
        if not os.path.isfile(dest):
            print(f"Downloading {fname} from GitHub...")
            urllib.request.urlretrieve(url, dest)
        got = sha256_file(dest)
        if got != KNOWN_SHA256[fname]:
            raise RuntimeError(f"SHA-256 mismatch for {dest} (got {got})")
        paths[fname] = dest
    return paths


def run_interactive_menu():
    """Guided console menu for beginners and manual single-step users."""
    ports = list_serial_ports()
    print("\n=== GX Titanium-2122A Toolkit ===")
    if ports:
        print("Detected serial ports:", ", ".join(ports))
    print(
        "  1. Auto Guided Flow (Switch to main -> Backup -> Decode -> Flash OpenWrt -> Provision UBIFS)\n"
        "  2. Manual Step-by-Step (Pick individual command)\n"
        "  3. Backup Only (Samba MTD backup + decode romfile)\n"
        "  4. Flash OpenWrt Only (Download/verify + flash tclinux_slave + provision UBIFS)\n"
        "  5. Restore Stock (Switch boot flag 0x31 -> 0x30 via bldr>)\n"
        "  6. Exit"
    )
    choice = input("Select option [1-6]: ").strip()
    if choice in ("", "6"):
        return

    if choice == "1":
        port = prompt_str("Serial port (for bldr & UBIFS)", "COM4")
        host = prompt_str("Router IP", DEFAULT_HOST)
        smb_user = prompt_str("Samba username", "admin")
        smb_pass = prompt_str("Samba password", "1234")
        wg = prompt_str("Samba workgroup", "WORKGROUP")
        out_dir = prompt_str("Backup/work folder", "./gx_work")

        if prompt_str("[Step 1/5] Switch boot flag to stock main (0x30) via UART first? (y/n)", "y").lower().startswith("y"):
            cmd_bldr(argparse.Namespace(port=port, baud=DEFAULT_BAUD, user=DEFAULT_BLDR_USER,
                                        password=DEFAULT_BLDR_PASS, wait_sec=120.0, action="set-main"))
            input("\nWait ~40s for stock Linux to boot, open http://192.168.1.1 -> APP -> Samba -> Activate, then press Enter...")
        else:
            input("\nEnsure router is booted on stock main (0x30) with APP -> Samba activated, then press Enter...")

        print("\n[Step 2/5] Backing up MTD flash partitions via Samba...")
        cmd_smb_backup(argparse.Namespace(host=host, smb_user=smb_user, smb_pass=smb_pass,
                                          share="Samba_Share", workgroup=wg, out_dir=out_dir))
        print("\n[Step 3/5] Decoding romfile & checking HDR2 headers...")
        rom = os.path.join(out_dir, "flash_backup", "mtd1_romfile.bin")
        tclinux = os.path.join(out_dir, "flash_backup", "mtd4_tclinux.bin")
        cmd_decode_romfile(argparse.Namespace(romfile=rom, out=None, hdr2=[tclinux]))

        if prompt_str("\n[Step 4/5] Flash OpenWrt onto tclinux_slave? (y/n)", "y").lower().startswith("y"):
            assets = ensure_openwrt_assets(os.path.join(out_dir, "openwrt"))
            cmd_flash_openwrt(argparse.Namespace(
                trx=assets["openwrt-titanium-slave-le.trx"], flagsec=assets["flagsec.bin"],
                host=host, smb_user=smb_user, smb_pass=smb_pass, share="Samba_Share",
                workgroup=wg, skip_hash_check=False,
            ))
            input("\n[Step 5/5] Power-cycle router into OpenWrt (~30s until root@ prompt on UART), then press Enter...")
            cmd_provision_ubifs(argparse.Namespace(
                ubifs=assets["rootfs_data.ubifs"], port=port, baud=DEFAULT_BAUD,
                reboot=True, skip_hash_check=False,
            ))
    elif choice == "2":
        print(
            "  a) Capture Boot Log (UART)\n"
            "  b) Bootloader Info (bldr> imginfo & mtd)\n"
            "  c) Switch to Stock Main (0x31 -> 0x30)\n"
            "  d) Samba Flash Backup (mtd0/1/4/7/11)\n"
            "  e) Decode Romfile & HDR2\n"
            "  f) Flash OpenWrt (tclinux_slave)\n"
            "  g) Provision OpenWrt Overlay (UBIFS over UART)"
        )
        sub = input("Pick [a-g]: ").strip().lower()
        if sub == "a":
            cmd_bootlog(argparse.Namespace(port=prompt_str("Serial port", "COM4"), baud=DEFAULT_BAUD,
                                           out_dir=prompt_str("Output dir", "."), max_sec=120.0, idle_sec=25.0))
        elif sub in ("b", "c"):
            cmd_bldr(argparse.Namespace(port=prompt_str("Serial port", "COM4"), baud=DEFAULT_BAUD,
                                        user=DEFAULT_BLDR_USER, password=DEFAULT_BLDR_PASS,
                                        wait_sec=120.0, action="info" if sub == "b" else "set-main"))
        elif sub == "d":
            cmd_smb_backup(argparse.Namespace(
                host=prompt_str("Router IP", DEFAULT_HOST), smb_user=prompt_str("Samba user", "admin"),
                smb_pass=prompt_str("Samba pass", "1234"), share="Samba_Share",
                workgroup=prompt_str("Workgroup", "WORKGROUP"), out_dir=prompt_str("Output dir", "./gx_work"),
            ))
        elif sub == "e":
            cmd_decode_romfile(argparse.Namespace(romfile=prompt_str("Path to mtd1_romfile.bin"), out=None, hdr2=[]))
        elif sub == "f":
            assets = ensure_openwrt_assets(prompt_str("OpenWrt files folder", "./gx_work/openwrt"))
            cmd_flash_openwrt(argparse.Namespace(
                trx=assets["openwrt-titanium-slave-le.trx"], flagsec=assets["flagsec.bin"],
                host=prompt_str("Router IP", DEFAULT_HOST), smb_user=prompt_str("Samba user", "admin"),
                smb_pass=prompt_str("Samba pass", "1234"), share="Samba_Share",
                workgroup=prompt_str("Workgroup", "WORKGROUP"), skip_hash_check=False,
            ))
        elif sub == "g":
            assets = ensure_openwrt_assets(prompt_str("OpenWrt files folder", "./gx_work/openwrt"))
            cmd_provision_ubifs(argparse.Namespace(
                ubifs=assets["rootfs_data.ubifs"], port=prompt_str("Serial port", "COM4"),
                baud=DEFAULT_BAUD, reboot=True, skip_hash_check=False,
            ))
    elif choice == "3":
        out_dir = prompt_str("Backup folder", "./gx_work")
        cmd_smb_backup(argparse.Namespace(
            host=prompt_str("Router IP", DEFAULT_HOST), smb_user=prompt_str("Samba user", "admin"),
            smb_pass=prompt_str("Samba pass", "1234"), share="Samba_Share",
            workgroup=prompt_str("Workgroup", "WORKGROUP"), out_dir=out_dir,
        ))
        cmd_decode_romfile(argparse.Namespace(
            romfile=os.path.join(out_dir, "flash_backup", "mtd1_romfile.bin"),
            out=None, hdr2=[os.path.join(out_dir, "flash_backup", "mtd4_tclinux.bin")],
        ))
    elif choice == "4":
        port = prompt_str("Serial port (for UBIFS after reboot)", "COM4")
        assets = ensure_openwrt_assets(prompt_str("OpenWrt files folder", "./gx_work/openwrt"))
        cmd_flash_openwrt(argparse.Namespace(
            trx=assets["openwrt-titanium-slave-le.trx"], flagsec=assets["flagsec.bin"],
            host=prompt_str("Router IP", DEFAULT_HOST), smb_user=prompt_str("Samba user", "admin"),
            smb_pass=prompt_str("Samba pass", "1234"), share="Samba_Share",
            workgroup=prompt_str("Workgroup", "WORKGROUP"), skip_hash_check=False,
        ))
        input("Power-cycle router into OpenWrt (~30s until root@(none):~# on UART), then press Enter...")
        cmd_provision_ubifs(argparse.Namespace(
            ubifs=assets["rootfs_data.ubifs"], port=port, baud=DEFAULT_BAUD, reboot=True, skip_hash_check=False,
        ))
    elif choice == "5":
        cmd_bldr(argparse.Namespace(
            port=prompt_str("Serial port", "COM4"), baud=DEFAULT_BAUD,
            user=DEFAULT_BLDR_USER, password=DEFAULT_BLDR_PASS, wait_sec=120.0, action="set-main",
        ))


def main():
    parser = build_parser()
    try:
        if len(sys.argv) == 1:
            run_interactive_menu()
            return
        args = parser.parse_args()
        args.func(args)
    except KeyboardInterrupt:
        print("\nInterrupted by user.", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
