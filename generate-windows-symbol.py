#!/usr/bin/env python3
"""
Volatility 3 Automatic Symbol (ISF) Creator

Extracts kernel PDB GUID from a Windows memory dump, downloads the matching
PDB from Microsoft Symbol Server, converts it to ISF JSON, and installs it
into vol3's symbol directory.

Usage:
    python vol3_auto_symbol.py <memory_dump>
    python vol3_auto_symbol.py <memory_dump> --output-dir ./symbols
    python vol3_auto_symbol.py <memory_dump> --no-install
"""

import argparse
import json
import lzma
import os
import struct
import sys
import urllib.request
import urllib.error
import shutil
import tempfile


def find_pdb_guid(dump_path, pdb_name=b"ntkrnlmp.pdb"):
    """Extract PDB GUID and age from a memory dump by searching for RSDS headers."""
    print(f"[*] Scanning {dump_path} for RSDS+{pdb_name.decode()} signatures...")

    chunk_size = 64 * 1024 * 1024  # 64MB chunks
    overlap = 256
    marker = b"RSDS"
    results = []

    with open(dump_path, "rb") as f:
        offset = 0
        while True:
            f.seek(offset)
            data = f.read(chunk_size + overlap)
            if not data:
                break

            search_start = 0
            while True:
                idx = data.find(marker, search_start)
                if idx == -1 or idx + 100 > len(data):
                    break
                chunk = data[idx:idx + 100]
                if pdb_name in chunk:
                    guid_parts = struct.unpack_from('<IHH', chunk, 4)
                    rest = chunk[12:20]
                    age = struct.unpack_from('<I', chunk, 20)[0]

                    d1 = f"{guid_parts[0]:08X}"
                    d2 = f"{guid_parts[1]:04X}"
                    d3 = f"{guid_parts[2]:04X}"
                    d4 = rest.hex().upper()
                    guid_raw = f"{d1}{d2}{d3}{d4}"
                    guid_dashed = f"{d1}-{d2}-{d3}-{d4}"

                    abs_offset = offset + idx
                    results.append({
                        "offset": abs_offset,
                        "guid_raw": guid_raw,
                        "guid_dashed": guid_dashed,
                        "age": age,
                        "pdb_name": pdb_name.decode().replace(".pdb", ""),
                    })
                search_start = idx + 1

            offset += chunk_size

    if not results:
        print("[!] No RSDS signatures found for the specified PDB.")
        return None

    # Deduplicate by GUID
    seen = set()
    unique = []
    for r in results:
        key = r["guid_raw"]
        if key not in seen:
            seen.add(key)
            unique.append(r)

    if len(unique) > 1:
        print(f"[*] Found {len(unique)} unique PDB GUIDs:")
        for i, r in enumerate(unique):
            print(f"    [{i}] GUID={r['guid_dashed']} Age={r['age']} (offset 0x{r['offset']:X})")
        print("[*] Using the first match.")

    result = unique[0]
    print(f"[+] PDB: {result['pdb_name']}.pdb")
    print(f"[+] GUID: {result['guid_dashed']}")
    print(f"[+] Age: {result['age']}")
    return result


def download_pdb(pdb_info, output_dir):
    """Download PDB from Microsoft Symbol Server."""
    pdb_filename = f"{pdb_info['pdb_name']}.pdb"
    url = f"https://msdl.microsoft.com/download/symbols/{pdb_filename}/{pdb_info['guid_raw']}{pdb_info['age']}/{pdb_filename}"

    output_path = os.path.join(output_dir, pdb_filename)
    print(f"[*] Downloading from: {url}")

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Microsoft-Symbol-Server/10.0"})
        with urllib.request.urlopen(req) as resp:
            with open(output_path, "wb") as f:
                shutil.copyfileobj(resp, f)
        size_mb = os.path.getsize(output_path) / (1024 * 1024)
        print(f"[+] Downloaded {pdb_filename} ({size_mb:.1f} MB)")
        return output_path
    except urllib.error.HTTPError as e:
        if e.code == 404:
            # Try compressed _. variant (some symbols are stored compressed)
            compressed_name = pdb_filename[:-1] + "_"
            url2 = f"https://msdl.microsoft.com/download/symbols/{pdb_filename}/{pdb_info['guid_raw']}{pdb_info['age']}/{compressed_name}"
            print(f"[*] PDB not found, trying compressed variant: {url2}")
            try:
                req2 = urllib.request.Request(url2, headers={"User-Agent": "Microsoft-Symbol-Server/10.0"})
                with urllib.request.urlopen(req2) as resp2:
                    compressed_path = os.path.join(output_dir, compressed_name)
                    with open(compressed_path, "wb") as f:
                        shutil.copyfileobj(resp2, f)
                print(f"[+] Downloaded compressed PDB. Decompress with `expand {compressed_name} {pdb_filename}`")
                return compressed_path
            except urllib.error.HTTPError:
                pass
        print(f"[!] Failed to download PDB: {e}")
        return None


def convert_pdb_to_isf(pdb_path, pdb_info, output_dir):
    """Convert PDB to ISF JSON using vol3's PdbReader."""
    print("[*] Converting PDB to ISF JSON (this may take a minute)...")

    try:
        from volatility3.framework import contexts
        from volatility3.framework.symbols.windows.pdbconv import PdbReader
    except ImportError:
        print("[!] volatility3 not installed. Install with: pip install volatility3")
        print("[!] Skipping ISF conversion. You can convert manually later.")
        return None

    abs_pdb = os.path.abspath(pdb_path)
    location = f"file:///{abs_pdb.replace(os.sep, '/')}"

    ctx = contexts.Context()
    reader = PdbReader(ctx, location)
    json_data = reader.get_json()

    isf_name = f"{pdb_info['pdb_name']}-{pdb_info['guid_dashed']}-{pdb_info['age']}.json.xz"
    isf_path = os.path.join(output_dir, isf_name)

    with lzma.open(isf_path, "wt", encoding="utf-8") as f:
        json.dump(json_data, f, indent=2)

    size_kb = os.path.getsize(isf_path) / 1024
    print(f"[+] Created ISF: {isf_name} ({size_kb:.0f} KB)")
    return isf_path


def install_isf(isf_path):
    """Install ISF file into vol3's symbol directory."""
    try:
        import volatility3
        vol3_dir = os.path.dirname(volatility3.__file__)
        symbols_dir = os.path.join(vol3_dir, "symbols", "windows")
        os.makedirs(symbols_dir, exist_ok=True)

        dest = os.path.join(symbols_dir, os.path.basename(isf_path))
        shutil.copy2(isf_path, dest)
        print(f"[+] Installed to: {dest}")
        return True
    except Exception as e:
        print(f"[!] Could not auto-install: {e}")
        print(f"[*] Manually copy {isf_path} to your vol3 symbols/windows/ directory.")
        return False


def main():
    parser = argparse.ArgumentParser(
        description="Automatically create Volatility 3 ISF symbols from a Windows memory dump"
    )
    parser.add_argument("dump", help="Path to the memory dump file")
    parser.add_argument("--output-dir", "-o", default=".", help="Directory for output files (default: current dir)")
    parser.add_argument("--no-install", action="store_true", help="Don't auto-install the ISF into vol3")
    parser.add_argument("--pdb-name", default="ntkrnlmp.pdb", help="PDB name to search for (default: ntkrnlmp.pdb)")
    parser.add_argument("--skip-download", action="store_true", help="Skip PDB download (use existing PDB in output dir)")
    args = parser.parse_args()

    if not os.path.isfile(args.dump):
        print(f"[!] Dump file not found: {args.dump}")
        sys.exit(1)

    os.makedirs(args.output_dir, exist_ok=True)

    # Step 1: Find PDB GUID
    pdb_info = find_pdb_guid(args.dump, args.pdb_name.encode())
    if not pdb_info:
        sys.exit(1)

    # Step 2: Download PDB
    if args.skip_download:
        pdb_path = os.path.join(args.output_dir, f"{pdb_info['pdb_name']}.pdb")
        if not os.path.isfile(pdb_path):
            print(f"[!] PDB not found at {pdb_path}")
            sys.exit(1)
        print(f"[*] Using existing PDB: {pdb_path}")
    else:
        pdb_path = download_pdb(pdb_info, args.output_dir)
        if not pdb_path:
            sys.exit(1)

    # Step 3: Convert to ISF
    isf_path = convert_pdb_to_isf(pdb_path, pdb_info, args.output_dir)
    if not isf_path:
        sys.exit(1)

    # Step 4: Install
    if not args.no_install:
        install_isf(isf_path)

    print("\n[+] Done! You can now run:")
    print(f"    vol -f \"{args.dump}\" windows.info")


if __name__ == "__main__":
    main()
