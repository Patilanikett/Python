#!/usr/bin/env python3
"""
forensic_recover.py

Educational forensic utility to:
 - parse MBR and GPT partition info from a disk image
 - perform simple signature-based file carving (JPEG, PNG, PDF, ZIP)

Usage:
    python forensic_recover.py image.dd output_folder
"""

import os
import sys
import struct
import argparse
from datetime import datetime

# ---------- Configuration / Signatures ----------
# Each signature entry: name: { 'header': b'...', 'footer': b'...' or None, 'max_size': int or None }
# footers may be None if none reliable; then carving uses heuristics (e.g., stop at next header or max_size)
SIGNATURES = {
    'jpeg': {
        'header': b'\xff\xd8\xff',        # start of image
        'footer': b'\xff\xd9',            # end of image
        'max_size': 10 * 1024 * 1024      # 10 MB (avoid runaway)
    },
    'png': {
        'header': b'\x89PNG\r\n\x1a\n',   # PNG header
        # PNG ends with IEND chunk: 00 00 00 00 49 45 4E 44 AE 42 60 82
        'footer': b'IEND\xaeB`\x82',      # search for 'IEND' + trailer
        'max_size': 20 * 1024 * 1024      # 20 MB
    },
    'pdf': {
        'header': b'%PDF-',               # PDF header
        'footer': b'%%EOF',               # footer marker (may appear multiple times)
        'max_size': 50 * 1024 * 1024      # 50 MB
    },
    'zip': {
        'header': b'PK\x03\x04',          # local file header signature
        # No simple single footer; search for EOCD signature PK\x05\x06 (end of central dir)
        'footer': b'PK\x05\x06',
        'max_size': 200 * 1024 * 1024     # 200 MB
    }
}

READ_BLOCK = 1024 * 1024  # read in 1 MB blocks for scanning (tuneable)


# ---------- Helper functions ----------
def human_size(n):
    for unit in ('B','KB','MB','GB','TB'):
        if n < 1024.0:
            return f"{n:.2f}{unit}"
        n /= 1024.0
    return f"{n:.2f}PB"

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path)


# ---------- Partition parsing (MBR & GPT) ----------
def parse_mbr(image_path):
    """Read first 512 bytes and parse MBR partition table entries."""
    with open(image_path, 'rb') as f:
        mbr = f.read(512)
    if len(mbr) < 512:
        print("[MBR] Image too small to contain MBR.")
        return []

    # Check boot signature 0x55AA at offset 510
    boot_sig = struct.unpack_from('<H', mbr, 510)[0]
    boot_sig_hex = hex(boot_sig)
    print(f"[MBR] Boot signature: {boot_sig_hex} (expected 0xAA55 -> 0x55AA if little-endian)")

    partitions = []
    # Partition table entries start at offset 446, each 16 bytes
    for i in range(4):
        off = 446 + i * 16
        entry = mbr[off:off+16]
        if len(entry) < 16:
            continue
        boot_flag = entry[0]
        part_type = entry[4]
        # little-endian values
        lba_start = struct.unpack_from('<I', entry, 8)[0]
        num_sectors = struct.unpack_from('<I', entry, 12)[0]
        partitions.append({
            'index': i+1,
            'boot_flag': boot_flag,
            'type': part_type,
            'lba_start': lba_start,
            'num_sectors': num_sectors
        })
    print("[MBR] Partition entries:")
    for p in partitions:
        print(f"  Part {p['index']}: type=0x{p['type']:02x}, boot_flag=0x{p['boot_flag']:02x}, "
              f"lba_start={p['lba_start']}, sectors={p['num_sectors']}")
    return partitions


def parse_gpt(image_path, sector_size=512):
    """
    Parse GPT primary header at LBA 1 (offset sector_size).
    This is a best-effort read; if GPT not present, returns None.
    """
    with open(image_path, 'rb') as f:
        f.seek(sector_size)  # LBA 1
        header = f.read(sector_size)
    if len(header) < 92:
        return None
    signature = header[0:8]
    if signature != b'EFI PART':
        print("[GPT] No GPT signature found at LBA1.")
        return None

    # Unpack header fields (little-endian)
    # Structure reference: GPT Header (see UEFI spec)
    (revision, header_size, header_crc, reserved,
     current_lba, backup_lba, first_usable_lba, last_usable_lba,
     disk_guid_raw, part_entry_lba, num_part_entries, part_entry_size, part_array_crc) = struct.unpack_from('<I I I I Q Q Q Q 16s Q I I I', header, 8)

    disk_guid = guid_bytes_to_str(disk_guid_raw)
    print("[GPT] Found GPT header")
    print(f"  current_lba={current_lba}, backup_lba={backup_lba}")
    print(f"  first_usable_lba={first_usable_lba}, last_usable_lba={last_usable_lba}")
    print(f"  partition_entry_lba={part_entry_lba}, num_entries={num_part_entries}, entry_size={part_entry_size}")
    print(f"  disk GUID = {disk_guid}")

    # Read partition entries
    partitions = []
    with open(image_path, 'rb') as f:
        f.seek(part_entry_lba * sector_size)
        for i in range(num_part_entries):
            entry = f.read(part_entry_size)
            if len(entry) < part_entry_size:
                break
            # Partition entry structure: partition type GUID (16), unique GUID (16),
            # first LBA (8), last LBA (8), attributes (8), name (72 UTF-16)
            part_type_guid = entry[0:16]
            unique_guid = entry[16:32]
            first_lba = struct.unpack_from('<Q', entry, 32)[0]
            last_lba = struct.unpack_from('<Q', entry, 40)[0]
            attrs = struct.unpack_from('<Q', entry, 48)[0]
            name_bytes = entry[56:56+72]
            try:
                name = name_bytes.decode('utf-16le').rstrip('\x00')
            except Exception:
                name = ''
            if any(part_type_guid):  # non-zero GUID indicates an entry
                partitions.append({
                    'index': i+1,
                    'type_guid': guid_bytes_to_str(part_type_guid),
                    'unique_guid': guid_bytes_to_str(unique_guid),
                    'first_lba': first_lba,
                    'last_lba': last_lba,
                    'attributes': attrs,
                    'name': name
                })
    print(f"[GPT] {len(partitions)} partition entries with non-zero type GUID")
    for p in partitions:
        print(f"  Part {p['index']}: {p['name']} type={p['type_guid']} first={p['first_lba']} last={p['last_lba']}")
    return partitions


def guid_bytes_to_str(b):
    """Return GUID string in standard form from 16 raw bytes (little-endian fields per UEFI)"""
    if len(b) != 16:
        return ''
    # GUID layout: data1(4,LE), data2(2,LE), data3(2,LE), data4(8,BE)
    d1 = struct.unpack_from('<I', b, 0)[0]
    d2 = struct.unpack_from('<H', b, 4)[0]
    d3 = struct.unpack_from('<H', b, 6)[0]
    d4 = b[8:16]
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4[0]:02x}{d4[1]:02x}-{d4[2]:02x}{d4[3]:02x}{d4[4]:02x}{d4[5]:02x}{d4[6]:02x}{d4[7]:02x}"


# ---------- File carving ----------
def carve_files(image_path, out_dir, signatures=SIGNATURES, max_results=10000):
    """
    Signature-based file carving:
    - Read the image in chunks.
    - For each signature header, attempt to find a footer (if provided).
    - Save carved files under out_dir/<filetype>_NN.ext
    This is a simple, linear scan. Not optimized for overlap or heavy fragmentation.
    """
    ensure_dir(out_dir)
    # Keep track of found results to avoid infinite loops
    found = {k: 0 for k in signatures.keys()}

    image_size = os.path.getsize(image_path)
    print(f"[CARVE] Image size: {human_size(image_size)}")
    chunk_size = READ_BLOCK

    with open(image_path, 'rb') as f:
        pos = 0
        window = b''
        # We will read in sliding-chunk fashion to handle signatures spanning block boundaries
        while True:
            data = f.read(chunk_size)
            if not data:
                break
            buffer = window + data
            # For each signature, look for occurrences
            for fmt, meta in signatures.items():
                h = meta['header']
                start = 0
                while True:
                    idx = buffer.find(h, start)
                    if idx == -1:
                        break
                    file_offset = pos - len(window) + idx  # absolute offset in image
                    # Avoid duplicate work: if already processed a header inside this buffer, move on
                    # Attempt to extract file
                    if found[fmt] >= max_results:
                        break
                    print(f"[CARVE] Found header for {fmt} at offset {file_offset} ({human_size(file_offset)})")
                    # Try to find footer
                    footer = meta.get('footer')
                    max_size = meta.get('max_size', None)
                    # We'll open a new file descriptor to read starting at file_offset
                    with open(image_path, 'rb') as rf:
                        rf.seek(file_offset)
                        collected = b''
                        total_read = 0
                        success = False
                        # Read in small blocks until footer found or max_size reached
                        while True:
                            block = rf.read(1024 * 64)  # 64KB blocks
                            if not block:
                                break
                            collected += block
                            total_read += len(block)
                            # If there's a footer, search for it
                            if footer:
                                idx_footer = collected.find(footer)
                                if idx_footer != -1:
                                    # For some formats (PNG), footer bytes are a small tag; we should attempt to include trailer bytes too
                                    end_offset = idx_footer + len(footer)
                                    # For PNG we might want to search for the full IEND+trailer; we searched for 'IEND..', which may appear earlier;
                                    data_to_write = collected[:end_offset]
                                    success = True
                                    break
                            # Heuristic: stop if we encounter next known header (likely fragmented)
                            found_next_header = False
                            for other_h in (m['header'] for k,m in signatures.items()):
                                if other_h != h and other_h in collected[1:]:  # if another header appears inside
                                    # stop carving here - a new file begins
                                    idx_other = min([collected.find(other_h,1)] or [-1])
                                    if idx_other > 0:
                                        data_to_write = collected[:idx_other]
                                        success = True
                                        found_next_header = True
                                        break
                            if found_next_header:
                                break
                            if max_size and total_read >= max_size:
                                data_to_write = collected[:max_size]
                                success = True
                                print(f"[CARVE] Reached max_size for {fmt} at offset {file_offset}")
                                break
                        # After reading
                        if success:
                            # Save file
                            found[fmt] += 1
                            ext = fmt
                            filename = f"{fmt}_{found[fmt]:06d}.{ext}"
                            outpath = os.path.join(out_dir, filename)
                            with open(outpath, 'wb') as wf:
                                wf.write(data_to_write)
                            print(f"[CARVE] Wrote {outpath} size={human_size(len(data_to_write))}")
                        else:
                            print(f"[CARVE] Footer not found for {fmt} at offset {file_offset}; skipped.")
                    # Move start to avoid finding same header at same location again
                    start = idx + 1
            # keep a suffix of the buffer as window (max header length)
            max_header_len = max(len(m['header']) for m in signatures.values())
            window = buffer[-(max_header_len - 1):] if len(buffer) >= (max_header_len - 1) else buffer
            pos += len(data)
    print("[CARVE] Done carving. Summary:")
    for k,v in found.items():
        print(f"  {k}: {v} file(s) recovered")
    return found


# ---------- CLI ----------
def main():
    parser = argparse.ArgumentParser(description="Educational forensic tool: parse MBR/GPT and carve files from disk image.")
    parser.add_argument('image', help='Path to disk image (.dd/.img)')
    parser.add_argument('out', help='Output directory for recovered files and report')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('--no-carve', action='store_true', help='Only parse partition tables, do not carve files')
    parser.add_argument('--mbr-only', action='store_true', help='Only parse MBR')
    parser.add_argument('--gpt-only', action='store_true', help='Only parse GPT')
    parser.add_argument('--max-results', type=int, default=1000, help='Max recovered files per type (safety limit)')
    args = parser.parse_args()

    image_path = args.image
    out_dir = args.out
    ensure_dir(out_dir)

    print(f"=== Forensic Recover Utility ===")
    print(f"Image: {image_path}")
    print(f"Output: {out_dir}")
    print(f"Timestamp: {datetime.utcnow().isoformat()}Z")
    print("Note: This is an educational tool. Do not use on systems without authorization.\n")

    # Partition parsing
    if not args.gpt_only:
        print("\n-- MBR Parsing --")
        try:
            mbr_parts = parse_mbr(image_path)
            # Write a small report
            with open(os.path.join(out_dir, "mbr_report.txt"), 'w') as rpt:
                rpt.write("MBR Report\n")
                rpt.write(f"Image: {image_path}\n\n")
                for p in mbr_parts:
                    rpt.write(f"Part {p['index']}: type=0x{p['type']:02x}, boot_flag=0x{p['boot_flag']:02x}, lba_start={p['lba_start']}, sectors={p['num_sectors']}\n")
        except Exception as e:
            print(f"[MBR] Error parsing MBR: {e}")

    if not args.mbr_only:
        print("\n-- GPT Parsing --")
        try:
            gpt_parts = parse_gpt(image_path)
            if gpt_parts is not None:
                with open(os.path.join(out_dir, "gpt_report.txt"), 'w', encoding='utf-8') as rpt:
                    rpt.write("GPT Report\n")
                    rpt.write(f"Image: {image_path}\n\n")
                    for p in gpt_parts:
                        rpt.write(f"Part {p['index']}: name={p['name']}, type={p['type_guid']}, first_lba={p['first_lba']}, last_lba={p['last_lba']}\n")
        except Exception as e:
            print(f"[GPT] Error parsing GPT: {e}")

    # Carving
    if not args.no_carve:
        print("\n-- File Carving --")
        try:
            carve_out = os.path.join(out_dir, "carved_files")
            ensure_dir(carve_out)
            carve_files(image_path, carve_out, max_results=args.max_results)
        except Exception as e:
            print(f"[CARVE] Error during carving: {e}")

    print("\n=== Finished ===")
    print("Remember: Use secure chain-of-custody & proper tools for production forensic work (SleuthKit, Autopsy, EnCase).")

if __name__ == '__main__':
    main()
