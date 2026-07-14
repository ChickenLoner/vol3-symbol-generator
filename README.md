# vol3-symbol-generator

![vol3-symbol-generator banner](banner.png)

Generate [Volatility 3](https://github.com/volatilityfoundation/volatility3) ISF symbol files for memory dumps when pre-built symbols aren't available.

Supports **Windows** (PDB → ISF) and **Linux** (DWARF → ISF via Docker).

## The Problem

Volatility 3 needs ISF (Intermediate Symbol Format) symbol files to parse memory dumps. These files describe the exact layout of kernel structures (`_EPROCESS`, `_KTHREAD`, etc.) for a specific OS build. Without the right symbol file, vol3 can't analyze the dump:

```
Unsatisfied requirement plugins.Info.kernel:
  ...no valid ISFs found for kernel GUID 5F0CF5D532F385333A9B4ABA25CA65961
```

Vol3 ships with symbols for common builds, but not every patch level — especially for older kernels, niche builds, or custom-compiled Linux kernels.

## Quick Start

### Windows Symbols

Requires Python 3.8+ with `volatility3` installed.

```bash
# One command: extracts PDB GUID from dump, downloads PDB, converts to ISF, installs
python generate-windows-symbol.py memory.dmp

# Options
python generate-windows-symbol.py memory.dmp --output-dir ./symbols
python generate-windows-symbol.py memory.dmp --no-install  # don't auto-install
python generate-windows-symbol.py memory.dmp --skip-download  # use existing PDB
```

**What it does:**
1. Scans the dump for `RSDS` debug headers to extract the kernel PDB GUID
2. Downloads the matching PDB from Microsoft's public Symbol Server
3. Converts the PDB to ISF JSON using vol3's `PdbReader`
4. Installs the ISF into vol3's `symbols/windows/` directory

### Linux Symbols

Requires Docker.

```bash
# Ubuntu kernel
./generate-linux-symbol.sh --distro ubuntu --kernel 5.15.0-91-generic

# CentOS/RHEL kernel
./generate-linux-symbol.sh --distro centos --kernel 4.18.0-513.5.1.el8_9.x86_64

# Debian kernel with specific release version
./generate-linux-symbol.sh --distro debian --kernel 6.1.0-18-amd64 --distro-version 12

# Fedora
./generate-linux-symbol.sh --distro fedora --kernel 6.7.4-200.fc39.x86_64

# Amazon Linux
./generate-linux-symbol.sh --distro amazon-linux --kernel 5.10.205-195.807.amzn2.x86_64

# Dry run (show what would happen)
./generate-linux-symbol.sh --distro ubuntu --kernel 5.15.0-91-generic --dry-run
```

**What it does:**
1. Builds `dwarf2json` from source in a Docker container (Go, one-time)
2. Spins up a container matching the target distro
3. Installs the kernel debug symbols package
4. Runs `dwarf2json` against the debug `vmlinux` to produce ISF JSON
5. Compresses with LZMA and outputs the `.json.xz` file

## Finding the Kernel Version

### From a running system
```bash
uname -r
# → 5.15.0-91-generic
```

### From a memory dump
```bash
# ASCII string search
strings dump.raw | grep -oP 'Linux version \K[^ ]+' | head -1

# Or use vol3 banners plugin (if you have partial symbols)
vol -f dump.raw banners
```

### From a Windows dump
The Windows script extracts the GUID automatically. If you want to check manually:
```python
# Search for RSDS + ntkrnlmp.pdb in the dump
python -c "
import struct
data = open('memory.dmp','rb').read()
idx = data.find(b'RSDS')
while idx != -1:
    if b'ntkrnlmp.pdb' in data[idx:idx+100]:
        d1,d2,d3 = struct.unpack_from('<IHH', data, idx+4)
        d4 = data[idx+12:idx+20].hex().upper()
        age = struct.unpack_from('<I', data, idx+20)[0]
        print(f'{d1:08X}{d2:04X}{d3:04X}{d4}{age}')
        break
    idx = data.find(b'RSDS', idx+1)
"
```

## Supported Distributions

| Distro | `--distro` value | Debug package source | Notes |
|--------|-----------------|---------------------|-------|
| Ubuntu | `ubuntu` | ddebs.ubuntu.com | Most common in CTF/cloud |
| Debian | `debian` | debug.mirrors.debian.org | Use `--distro-version` for release |
| CentOS | `centos` | debuginfo.centos.org | Versions 7, 8, Stream |
| RHEL | `rhel` | Uses Rocky as compatible base | |
| Rocky Linux | `rocky` | Rocky debuginfo repo | RHEL-compatible |
| AlmaLinux | `alma` | Alma debuginfo repo | RHEL-compatible |
| Fedora | `fedora` | Fedora debuginfo repo | |
| Amazon Linux | `amazon-linux` | AL debuginfo repo | Versions 2, 2023 |

## Installing the Generated Symbol

```bash
# Find your vol3 symbols directory
python -c "import volatility3; import os; print(os.path.join(os.path.dirname(volatility3.__file__), 'symbols'))"

# Copy the ISF file
# Windows dumps → symbols/windows/
# Linux dumps → symbols/linux/
cp output/linux-ubuntu-5.15.0-91-generic.json.xz /path/to/volatility3/symbols/linux/

# Verify
vol -f dump.raw linux.pslist
```

## How It Works

### Windows: PDB → ISF

Windows kernel binaries embed an **RSDS debug header** linking them to a PDB (Program Database) file. The PDB contains all type information — struct layouts, field offsets, enums, and global symbols. Microsoft publishes PDBs on their public Symbol Server.

```
Memory Dump → scan for RSDS header → extract GUID + age
    → download PDB from msdl.microsoft.com
    → parse with vol3's PdbReader
    → output ISF JSON
```

### Linux: DWARF → ISF

Linux kernels compiled with `CONFIG_DEBUG_INFO=y` embed **DWARF** debug sections in the `vmlinux` binary. Distribution vendors publish these as separate debug packages (`-dbgsym` / `-debuginfo`).

```
Identify kernel version → spin up matching distro container
    → install kernel debug package
    → extract vmlinux with DWARF
    → convert with dwarf2json
    → output ISF JSON
```

Docker makes this practical: you don't need the target system or a matching VM — just pull the right distro image and install the debug package.

## Troubleshooting

### "No valid ISFs found" after installing

Check that:
- The ISF is in the correct subdirectory (`symbols/windows/` vs `symbols/linux/`)
- For Windows: the filename follows `ntkrnlmp-{GUID}-{AGE}.json.xz` convention
- Try clearing vol3's cache: `vol --clear-cache -f dump windows.info`

### PDB download returns 404

Some older PDBs are stored compressed. The script tries the `ntkrnlmp.pd_` variant automatically. If both fail, the PDB may have been removed from the Symbol Server — check if a nearby build version is available.

### Linux debug package not found

- Verify the exact kernel version string (every character matters)
- Try specifying `--distro-version` explicitly
- The kernel may be from a custom build with no published debug symbols — you'd need the original build tree

### Docker permission errors

On Linux, you may need to run with `sudo` or add your user to the `docker` group:
```bash
sudo usermod -aG docker $USER
```

## Project Structure

```
vol3-symbol-generator/
├── generate-windows-symbol.py  # Windows PDB → ISF
├── generate-linux-symbol.sh    # Linux DWARF → ISF (Docker)
├── Dockerfile                  # Builds dwarf2json from source
├── README.md
├── LICENSE
├── .gitignore
└── output/                     # Generated ISF files land here
```

## References

- [Volatility 3](https://github.com/volatilityfoundation/volatility3)
- [dwarf2json](https://github.com/volatilityfoundation/dwarf2json)
- [Microsoft Symbol Server](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/microsoft-public-symbols)
- [ISF Format Specification](https://volatility3.readthedocs.io/en/latest/symbol-tables.html)

## License

MIT
