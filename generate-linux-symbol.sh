#!/usr/bin/env bash
set -euo pipefail

# ─────────────────────────────────────────────────────────────────────────────
# vol3-symbol-generator: Generate Volatility 3 ISF symbols for Linux kernels
# Uses Docker to pull the right distro, install debug packages, and run
# dwarf2json — no VM or target system access needed.
# ─────────────────────────────────────────────────────────────────────────────

VERSION="1.0.0"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DWARF2JSON_IMAGE="vol3-dwarf2json"
OUTPUT_DIR="${SCRIPT_DIR}/output"

# ── Colors ──
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

usage() {
    cat <<'EOF'
Usage: generate-linux-symbol.sh [OPTIONS] --distro <DISTRO> --kernel <VERSION>

Generate Volatility 3 ISF symbol files for Linux memory dump analysis.

Required:
  --distro <DISTRO>       Target distribution: ubuntu, debian, centos, fedora,
                          amazon-linux, oracle-linux
  --kernel <VERSION>      Full kernel version string
                          e.g., "5.15.0-91-generic" (Ubuntu/Debian)
                               "4.18.0-513.5.1.el8_9.x86_64" (CentOS/RHEL)

Options:
  --output <DIR>          Output directory (default: ./output)
  --distro-version <VER>  Distro release version (e.g., "22.04" for Ubuntu,
                          "8" for CentOS). Auto-detected from kernel when possible.
  --system-map <FILE>     Path to System.map file (optional, improves symbol quality)
  --rebuild-tool          Force rebuild of dwarf2json Docker image
  --keep-container        Don't remove the container after generation
  --dry-run               Show what would be done without executing
  -h, --help              Show this help
  -v, --version           Show version

Examples:
  # Ubuntu 22.04 kernel
  ./generate-linux-symbol.sh --distro ubuntu --kernel 5.15.0-91-generic

  # CentOS 8 kernel
  ./generate-linux-symbol.sh --distro centos --kernel 4.18.0-513.5.1.el8_9.x86_64

  # Debian with specific release
  ./generate-linux-symbol.sh --distro debian --kernel 6.1.0-18-amd64 --distro-version 12

  # From a memory dump (extract kernel version first)
  strings dump.raw | grep -oP 'Linux version \K[^ ]+' | head -1
EOF
    exit 0
}

log()   { echo -e "${GREEN}[+]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
err()   { echo -e "${RED}[!]${NC} $*" >&2; }
info()  { echo -e "${CYAN}[*]${NC} $*"; }

# ── Parse arguments ──
DISTRO=""
KERNEL=""
DISTRO_VERSION=""
SYSTEM_MAP=""
REBUILD_TOOL=false
KEEP_CONTAINER=false
DRY_RUN=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --distro)         DISTRO="$2"; shift 2 ;;
        --kernel)         KERNEL="$2"; shift 2 ;;
        --distro-version) DISTRO_VERSION="$2"; shift 2 ;;
        --output)         OUTPUT_DIR="$2"; shift 2 ;;
        --system-map)     SYSTEM_MAP="$2"; shift 2 ;;
        --rebuild-tool)   REBUILD_TOOL=true; shift ;;
        --keep-container) KEEP_CONTAINER=true; shift ;;
        --dry-run)        DRY_RUN=true; shift ;;
        -h|--help)        usage ;;
        -v|--version)     echo "vol3-symbol-generator v${VERSION}"; exit 0 ;;
        *)                err "Unknown option: $1"; usage ;;
    esac
done

if [[ -z "$DISTRO" || -z "$KERNEL" ]]; then
    err "Both --distro and --kernel are required."
    echo ""
    usage
fi

DISTRO=$(echo "$DISTRO" | tr '[:upper:]' '[:lower:]')

# ── Verify Docker ──
if ! command -v docker &>/dev/null; then
    err "Docker is required but not found. Install Docker Desktop or Docker Engine."
    exit 1
fi

if ! docker info &>/dev/null 2>&1; then
    err "Docker daemon is not running."
    exit 1
fi

# ── Build dwarf2json image if needed ──
build_dwarf2json() {
    if [[ "$REBUILD_TOOL" == true ]] || ! docker image inspect "$DWARF2JSON_IMAGE" &>/dev/null; then
        log "Building dwarf2json Docker image..."
        docker build -t "$DWARF2JSON_IMAGE" -f "${SCRIPT_DIR}/Dockerfile" "${SCRIPT_DIR}"
        log "dwarf2json image built successfully."
    else
        info "dwarf2json image already exists (use --rebuild-tool to force rebuild)."
    fi
}

# ── Distro-specific logic ──

# Returns: base_image, install_script (written to a temp file)
generate_install_script() {
    local distro="$1"
    local kernel="$2"
    local distro_ver="$3"

    case "$distro" in
        ubuntu)
            # Determine Ubuntu version from kernel or user input
            local base_tag="${distro_ver:-22.04}"
            BASE_IMAGE="ubuntu:${base_tag}"
            cat <<SCRIPT
#!/bin/bash
set -e
echo "[*] Setting up Ubuntu debug repositories..."

# Enable ddebs (debug symbol packages)
cat > /etc/apt/sources.list.d/ddebs.list <<'DDEBS'
deb http://ddebs.ubuntu.com ${UBUNTU_CODENAME} main restricted universe multiverse
deb http://ddebs.ubuntu.com ${UBUNTU_CODENAME}-updates main restricted universe multiverse
DDEBS

# Import debug symbol signing key
apt-get update -qq
apt-get install -y -qq ubuntu-dbgsym-keyring 2>/dev/null || {
    apt-get install -y -qq gnupg
    apt-key adv --keyserver keyserver.ubuntu.com --recv-keys F2EDC64DC5AEE1F6B9C621F0C8CAB6595FDFF622
}

apt-get update -qq

echo "[*] Installing kernel debug symbols for ${kernel}..."
# Try multiple package name patterns
apt-get install -y -qq "linux-image-${kernel}-dbgsym" 2>/dev/null || \
apt-get install -y -qq "linux-image-unsigned-${kernel}-dbgsym" 2>/dev/null || {
    echo "[!] Could not find debug package. Available packages:"
    apt-cache search "linux-image.*dbgsym" | grep "${kernel%%-*}" || true
    exit 1
}

# Locate vmlinux
VMLINUX="/usr/lib/debug/boot/vmlinux-${kernel}"
if [[ ! -f "\$VMLINUX" ]]; then
    echo "[!] vmlinux not found at \$VMLINUX, searching..."
    VMLINUX=\$(find /usr/lib/debug -name "vmlinux-${kernel}" -type f 2>/dev/null | head -1)
fi

if [[ -z "\$VMLINUX" || ! -f "\$VMLINUX" ]]; then
    echo "[!] Could not find vmlinux for ${kernel}"
    find /usr/lib/debug -name "vmlinux*" -type f 2>/dev/null
    exit 1
fi

echo "[+] Found vmlinux: \$VMLINUX"
echo "\$VMLINUX" > /tmp/vmlinux_path
SCRIPT
            ;;

        debian)
            local base_tag="${distro_ver:-12}"
            BASE_IMAGE="debian:${base_tag}"
            cat <<SCRIPT
#!/bin/bash
set -e
echo "[*] Setting up Debian debug repositories..."

# Enable debug repos
DEBIAN_VERSION=\$(cat /etc/debian_version | cut -d. -f1)
cat > /etc/apt/sources.list.d/debug.list <<DEBS
deb http://debug.mirrors.debian.org/debian-debug/ bookworm-debug main
deb http://debug.mirrors.debian.org/debian-debug/ bookworm-proposed-updates-debug main
DEBS

apt-get update -qq

echo "[*] Installing kernel debug symbols for ${kernel}..."
apt-get install -y -qq "linux-image-${kernel}-dbg" 2>/dev/null || {
    echo "[!] Could not find debug package. Searching..."
    apt-cache search "linux-image.*dbg" | grep "${kernel%%-*}" || true
    exit 1
}

VMLINUX="/usr/lib/debug/vmlinux-${kernel}"
if [[ ! -f "\$VMLINUX" ]]; then
    VMLINUX=\$(find /usr/lib/debug -name "vmlinux-${kernel}" -type f 2>/dev/null | head -1)
fi

if [[ -z "\$VMLINUX" || ! -f "\$VMLINUX" ]]; then
    echo "[!] Could not find vmlinux"
    find /usr/lib/debug -name "vmlinux*" -type f 2>/dev/null
    exit 1
fi

echo "[+] Found vmlinux: \$VMLINUX"
echo "\$VMLINUX" > /tmp/vmlinux_path
SCRIPT
            ;;

        centos|rhel|rocky|alma)
            local base_tag="${distro_ver:-8}"
            case "$distro" in
                centos)
                    if [[ "$base_tag" == "7" ]]; then
                        BASE_IMAGE="centos:7"
                    else
                        BASE_IMAGE="quay.io/centos/centos:stream${base_tag}"
                    fi
                    ;;
                rocky) BASE_IMAGE="rockylinux:${base_tag}" ;;
                alma)  BASE_IMAGE="almalinux:${base_tag}" ;;
                rhel)  BASE_IMAGE="rockylinux:${base_tag}" ;; # Use Rocky as RHEL-compatible
            esac
            cat <<SCRIPT
#!/bin/bash
set -e
echo "[*] Setting up debuginfo repositories..."

# Enable debuginfo repo
dnf install -y -q dnf-plugins-core 2>/dev/null || yum install -y -q yum-utils 2>/dev/null || true
dnf config-manager --set-enabled debuginfo 2>/dev/null || \
dnf config-manager --set-enabled '*-debuginfo' 2>/dev/null || {
    # Manual debuginfo repo for CentOS 7
    cat > /etc/yum.repos.d/debuginfo.repo <<'REPO'
[debuginfo]
name=CentOS Debuginfo
baseurl=http://debuginfo.centos.org/\$releasever/\$basearch/
gpgcheck=0
enabled=1
REPO
}

echo "[*] Installing kernel debug symbols for ${kernel}..."
dnf install -y -q "kernel-debuginfo-${kernel}" 2>/dev/null || \
yum install -y -q "kernel-debuginfo-${kernel}" 2>/dev/null || {
    echo "[!] Could not find exact debug package. Trying partial match..."
    dnf search "kernel-debuginfo" 2>/dev/null || yum search "kernel-debuginfo" 2>/dev/null || true
    exit 1
}

VMLINUX="/usr/lib/debug/lib/modules/${kernel}/vmlinux"
if [[ ! -f "\$VMLINUX" ]]; then
    VMLINUX=\$(find /usr/lib/debug -name "vmlinux" -path "*${kernel}*" -type f 2>/dev/null | head -1)
fi

if [[ -z "\$VMLINUX" || ! -f "\$VMLINUX" ]]; then
    echo "[!] Could not find vmlinux"
    find /usr/lib/debug -name "vmlinux*" -type f 2>/dev/null
    exit 1
fi

echo "[+] Found vmlinux: \$VMLINUX"
echo "\$VMLINUX" > /tmp/vmlinux_path
SCRIPT
            ;;

        fedora)
            local base_tag="${distro_ver:-39}"
            BASE_IMAGE="fedora:${base_tag}"
            cat <<SCRIPT
#!/bin/bash
set -e
echo "[*] Setting up Fedora debuginfo repositories..."

dnf install -y -q dnf-plugins-core
dnf config-manager --set-enabled fedora-debuginfo updates-debuginfo 2>/dev/null || true

echo "[*] Installing kernel debug symbols for ${kernel}..."
dnf install -y -q "kernel-debuginfo-${kernel}" || {
    echo "[!] Could not find debug package."
    dnf search "kernel-debuginfo" || true
    exit 1
}

VMLINUX="/usr/lib/debug/lib/modules/${kernel}/vmlinux"
if [[ ! -f "\$VMLINUX" ]]; then
    VMLINUX=\$(find /usr/lib/debug -name "vmlinux" -path "*${kernel}*" -type f 2>/dev/null | head -1)
fi

if [[ -z "\$VMLINUX" || ! -f "\$VMLINUX" ]]; then
    echo "[!] Could not find vmlinux"
    find /usr/lib/debug -name "vmlinux*" -type f 2>/dev/null
    exit 1
fi

echo "[+] Found vmlinux: \$VMLINUX"
echo "\$VMLINUX" > /tmp/vmlinux_path
SCRIPT
            ;;

        amazon-linux|amzn)
            local base_tag="${distro_ver:-2}"
            BASE_IMAGE="amazonlinux:${base_tag}"
            cat <<SCRIPT
#!/bin/bash
set -e
echo "[*] Setting up Amazon Linux debuginfo..."

yum install -y -q yum-utils
debuginfo-install -y kernel-${kernel} 2>/dev/null || {
    yum install -y -q "kernel-debuginfo-${kernel}" 2>/dev/null || {
        echo "[!] Could not find debug package"
        exit 1
    }
}

VMLINUX="/usr/lib/debug/lib/modules/${kernel}/vmlinux"
if [[ ! -f "\$VMLINUX" ]]; then
    VMLINUX=\$(find /usr/lib/debug -name "vmlinux" -path "*${kernel}*" -type f 2>/dev/null | head -1)
fi

if [[ -z "\$VMLINUX" || ! -f "\$VMLINUX" ]]; then
    echo "[!] Could not find vmlinux"
    exit 1
fi

echo "[+] Found vmlinux: \$VMLINUX"
echo "\$VMLINUX" > /tmp/vmlinux_path
SCRIPT
            ;;

        *)
            err "Unsupported distro: $distro"
            echo "Supported: ubuntu, debian, centos, rhel, rocky, alma, fedora, amazon-linux"
            exit 1
            ;;
    esac
}

# ── Main ──

mkdir -p "$OUTPUT_DIR"

# Sanitize kernel version for filenames
SAFE_KERNEL=$(echo "$KERNEL" | tr '/' '_')
ISF_NAME="linux-${DISTRO}-${SAFE_KERNEL}.json"
CONTAINER_NAME="vol3-symgen-$$"

log "vol3-symbol-generator v${VERSION}"
info "Distro: ${DISTRO}"
info "Kernel: ${KERNEL}"
info "Output: ${OUTPUT_DIR}/${ISF_NAME}.xz"
echo ""

if [[ "$DRY_RUN" == true ]]; then
    warn "Dry run — showing install script without executing."
    echo "─────────────────────────────────────────"
    generate_install_script "$DISTRO" "$KERNEL" "$DISTRO_VERSION"
    echo "─────────────────────────────────────────"
    exit 0
fi

# Step 1: Build dwarf2json
build_dwarf2json

# Step 2: Generate the distro-specific install script
info "Generating install script for ${DISTRO}..."
INSTALL_SCRIPT=$(mktemp)
generate_install_script "$DISTRO" "$KERNEL" "$DISTRO_VERSION" > "$INSTALL_SCRIPT"
chmod +x "$INSTALL_SCRIPT"

# Step 3: Create the runner script (install + dwarf2json conversion)
RUNNER_SCRIPT=$(mktemp)
cat > "$RUNNER_SCRIPT" <<'RUNNER_HEAD'
#!/bin/bash
set -e

# Run the distro-specific install
bash /tmp/install.sh

VMLINUX=$(cat /tmp/vmlinux_path)
echo ""
echo "[*] Running dwarf2json..."

RUNNER_HEAD

# Add System.map handling if provided
if [[ -n "$SYSTEM_MAP" ]]; then
    cat >> "$RUNNER_SCRIPT" <<RUNNER_SYSMAP
/usr/local/bin/dwarf2json linux --elf "\$VMLINUX" --system-map /tmp/System.map > /output/${ISF_NAME}
RUNNER_SYSMAP
else
    cat >> "$RUNNER_SCRIPT" <<RUNNER_NOSYSMAP
/usr/local/bin/dwarf2json linux --elf "\$VMLINUX" > /output/${ISF_NAME}
RUNNER_NOSYSMAP
fi

cat >> "$RUNNER_SCRIPT" <<'RUNNER_TAIL'

if [[ -f /output/*.json ]]; then
    echo "[+] ISF JSON generated successfully."
    ls -lh /output/*.json
else
    echo "[!] ISF generation failed."
    exit 1
fi
RUNNER_TAIL
chmod +x "$RUNNER_SCRIPT"

# Step 4: Extract dwarf2json binary from our builder image
info "Extracting dwarf2json binary..."
DWARF2JSON_BIN=$(mktemp)
docker create --name "${CONTAINER_NAME}-extract" "$DWARF2JSON_IMAGE" >/dev/null 2>&1
docker cp "${CONTAINER_NAME}-extract:/usr/local/bin/dwarf2json" "$DWARF2JSON_BIN"
docker rm "${CONTAINER_NAME}-extract" >/dev/null 2>&1

# Step 5: Run the generation container
log "Starting ${DISTRO} container (${BASE_IMAGE})..."
info "This may take a few minutes to download debug packages..."
echo ""

DOCKER_ARGS=(
    run
    --name "$CONTAINER_NAME"
    -v "${OUTPUT_DIR}:/output"
    -v "${INSTALL_SCRIPT}:/tmp/install.sh:ro"
    -v "${RUNNER_SCRIPT}:/tmp/runner.sh:ro"
    -v "${DWARF2JSON_BIN}:/usr/local/bin/dwarf2json:ro"
)

if [[ -n "$SYSTEM_MAP" ]]; then
    DOCKER_ARGS+=(-v "${SYSTEM_MAP}:/tmp/System.map:ro")
fi

DOCKER_ARGS+=(
    "$BASE_IMAGE"
    bash /tmp/runner.sh
)

if docker "${DOCKER_ARGS[@]}"; then
    log "Container finished successfully."
else
    err "Container exited with error. Check output above."
    if [[ "$KEEP_CONTAINER" != true ]]; then
        docker rm "$CONTAINER_NAME" >/dev/null 2>&1 || true
    fi
    rm -f "$INSTALL_SCRIPT" "$RUNNER_SCRIPT" "$DWARF2JSON_BIN"
    exit 1
fi

# Step 6: Cleanup container
if [[ "$KEEP_CONTAINER" != true ]]; then
    docker rm "$CONTAINER_NAME" >/dev/null 2>&1 || true
fi
rm -f "$INSTALL_SCRIPT" "$RUNNER_SCRIPT" "$DWARF2JSON_BIN"

# Step 7: Compress the ISF
if [[ -f "${OUTPUT_DIR}/${ISF_NAME}" ]]; then
    log "Compressing ISF with LZMA..."
    xz -f "${OUTPUT_DIR}/${ISF_NAME}"
    FINAL="${OUTPUT_DIR}/${ISF_NAME}.xz"
    SIZE=$(du -h "$FINAL" | cut -f1)
    echo ""
    log "Symbol file created: ${FINAL} (${SIZE})"
    echo ""
    info "Install it by copying to your vol3 symbols directory:"
    echo "  cp \"${FINAL}\" /path/to/volatility3/volatility3/symbols/linux/"
    echo ""
    info "Then verify with:"
    echo "  vol -f <dump> linux.pslist"
else
    err "ISF file not found. Generation may have failed."
    exit 1
fi
