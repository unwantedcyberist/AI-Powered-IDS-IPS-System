#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "Hata: Bu betik root (sudo) yetkisi ile calistirilmalidir." >&2
    echo "Kullanim: sudo $0 [arayuz_adi]" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CORE_DIR="${REPO_ROOT}/ids-core"
BINARY_SRC="${CORE_DIR}/target/release/ids_core"
BINARY_DST="/usr/local/bin/ids_core"
CONFIG_DIR="/etc/ids-core"
CONFIG_DST="${CONFIG_DIR}/config.toml"
ENV_DST="${CONFIG_DIR}/ids-core.env"
LOG_DIR="/var/log/ids-core"
LOG_FILE="${LOG_DIR}/ids.log"
SERVICE_DST="/etc/systemd/system/ids-core.service"
IFACE="${1:-}"

if [ ! -x "${BINARY_SRC}" ]; then
    if ! command -v cargo >/dev/null 2>&1; then
        echo "Hata: ${BINARY_SRC} bulunamadi ve cargo yuklu degil." >&2
        echo "Once 'cd ids-core && cargo build --release' calistirin." >&2
        exit 1
    fi
    echo "Release binary derleniyor..."
    cargo build --release --manifest-path "${CORE_DIR}/Cargo.toml"
fi

if ! id -u ids-core >/dev/null 2>&1; then
    echo "Sistem kullanicisi olusturuluyor: ids-core"
    useradd --system --no-create-home --shell /usr/sbin/nologin ids-core
fi

install -d -m 0755 "${CONFIG_DIR}"
install -d -m 0750 -o ids-core -g ids-core "${LOG_DIR}"

install -m 0755 "${BINARY_SRC}" "${BINARY_DST}"
if command -v setcap >/dev/null 2>&1; then
    setcap cap_net_raw,cap_net_admin=eip "${BINARY_DST}"
fi

if [ ! -f "${CONFIG_DST}" ]; then
    install -m 0644 "${CORE_DIR}/config.toml" "${CONFIG_DST}"
    sed -i "s|^log_path = .*|log_path = \"${LOG_FILE}\"|" "${CONFIG_DST}"
    echo "Config olusturuldu: ${CONFIG_DST} (log_path=${LOG_FILE})"
else
    echo "Mevcut config korundu: ${CONFIG_DST}"
fi

if [ -n "${IFACE}" ]; then
    printf "IDS_INTERFACE=%s\n" "${IFACE}" > "${ENV_DST}"
    chmod 0644 "${ENV_DST}"
    echo "Arayuz ayarlandi (${ENV_DST}): IDS_INTERFACE=${IFACE}"
elif [ ! -f "${ENV_DST}" ]; then
    install -m 0644 "${SCRIPT_DIR}/ids-core.env" "${ENV_DST}"
    echo "Varsayilan ortam dosyasi olusturuldu: ${ENV_DST}"
fi

install -m 0644 "${SCRIPT_DIR}/ids-core.service" "${SERVICE_DST}"
systemctl daemon-reload
systemctl enable --now ids-core

echo ""
echo "Kurulum tamamlandi."
echo "  Servis durumu : systemctl status ids-core"
echo "  Canli loglar  : journalctl -u ids-core -f"
echo "  Dosya logu    : ${LOG_FILE}"
echo "  Yapilandirma  : ${CONFIG_DST}"
echo "  Arayuz ayari  : ${ENV_DST}"
