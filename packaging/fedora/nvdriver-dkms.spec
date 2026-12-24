%global debug_package %{nil}

Name:           nvdriver-dkms
Version:        0.4.0
Release:        1%{?dist}
Summary:        Open-source Rust Linux kernel driver for NVIDIA GPUs (DKMS)

License:        MIT
URL:            https://github.com/nvdriver/nvdriver
Source0:        nvdriver-%{version}.tar.gz
Source1:        nvdriver.conf

ExclusiveArch:  x86_64 aarch64

BuildRequires:  systemd-rpm-macros

Requires:       dkms
Requires(post): dkms
Requires(preun): dkms
Requires:       gcc
Requires:       make
Requires:       binutils
Requires:       kmod
Requires:       python3
Requires:       zstd
Requires:       elfutils-libelf-devel
Requires:       openssl
Recommends:     mokutil
Recommends:     kernel-devel

%description
nvdriver builds clean-room #![no_std] Rust kernel modules (nvidia_rs,
nvidia_rs_modeset, nvidia_rs_drm, and nvidia_rs_peermem) for Maxwell
through Blackwell and Rubin GPUs, targeting unmodified NVIDIA userspace.

By default this package installs module options only and does NOT
blacklist or disable the stock nvidia driver at boot (matching
install.sh's safe AUTOLOAD=0 default). Building via DKMS requires the
pinned Rust toolchain specified in rust-toolchain.toml and matching
NVIDIA userspace libraries.

%prep
%autosetup -n nvdriver-%{version}

%build
# DKMS compiles modules against each target kernel at install time.

%install
SRC_DEST="%{buildroot}%{_usrsrc}/nvdriver-%{version}"
install -d -m 0755 "$SRC_DEST" "$SRC_DEST/tools" "$SRC_DEST/reports"
install -m 0644 Makefile utils.mk version.mk Cargo.toml Cargo.lock rust-toolchain.toml "$SRC_DEST/"
cp -a src kernel-open "$SRC_DEST/"
find "$SRC_DEST" \( -name target -o -name .git \) -prune -exec rm -rf {} +
find "$SRC_DEST" -type f \( -name '*.o' -o -name '*.ko' -o -name '*.a' -o -name '*.rlib' -o -name '*.mod' -o -name '*.mod.c' -o -name '*.cmd' -o -name '*.o.d' -o -name '*.o_binary' -o -name 'Module.symvers' -o -name 'modules.order' \) -delete
install -m 0755 tools/check_kernel_module.py tools/check_uvm_symbol_conformance.py tools/check_modeset_symbol_conformance.py tools/timer-timeout-build-product.py tools/prepare_kernel_archive.py "$SRC_DEST/tools/"
install -m 0644 tools/bridge_modversions.py tools/stock_abi.py "$SRC_DEST/tools/"
awk -v ver="%{version}" 'BEGIN { count = 0 } /^PACKAGE_VERSION=/ { if ($0 != "PACKAGE_VERSION=\"" ver "\"") exit 1; count++; print; next } { print } END { if (count != 1) exit 1 }' dkms.conf > "$SRC_DEST/dkms.conf"
chmod 0644 "$SRC_DEST/dkms.conf"
awk 'BEGIN { in_block = 0; blocks = 0; lines = 0; opener = "/etc/udev/rules\\.d/70-nvdriver\\.rules.*<<" sprintf("%%c", 39) "EOF" sprintf("%%c", 39) "$" } !in_block && /\/etc\/udev\/rules\.d\/70-nvdriver\.rules.*<</ && $0 !~ opener { exit 1 } $0 ~ opener { if (in_block) exit 1; in_block = 1; blocks++; next } in_block && /^EOF$/ { in_block = 0; next } in_block { if (/^# Managed by nvdriver/) { print "# Managed by nvdriver-dkms (generated from install.sh 70-nvdriver.rules)"; next } print; if (!/^[[:space:]]*(#|$)/) lines++ } END { if (in_block || blocks != 1 || lines == 0) exit 1 }' install.sh > 70-nvdriver.rules.tmp
install -D -m 0644 70-nvdriver.rules.tmp "%{buildroot}%{_udevrulesdir}/70-nvdriver.rules"
rm -f 70-nvdriver.rules.tmp
install -D -m 0644 "%{SOURCE1}" "%{buildroot}%{_sysconfdir}/modprobe.d/nvdriver.conf"

%post
if command -v dkms >/dev/null 2>&1; then
    state_dir="/var/lib/dkms/nvdriver"
    marker="${state_dir}/.rpm_upgrade_keep"
    rm -f "$marker"
    dkms_ready=1
    if ! dkms status -m nvdriver -v "%{version}" 2>/dev/null | grep -q .; then
        add_rc=0
        dkms add -m nvdriver -v "%{version}" || add_rc=$?
        if [ "$add_rc" -ne 0 ] && [ "$add_rc" -ne 3 ]; then
            echo "nvdriver-dkms: dkms add failed (exit ${add_rc}); register manually with: dkms add -m nvdriver -v %{version}" >&2
            dkms_ready=0
        fi
    fi
    build_ok=0
    if [ "$dkms_ready" -eq 1 ]; then
        force_arg=""
        if [ "${1:-0}" -ge 2 ]; then
            force_arg="--force"
        fi
        kver="$(uname -r)"
        if [ -d "/lib/modules/${kver}/build" ]; then
            if dkms build $force_arg -m nvdriver -v "%{version}" -k "${kver}" && \
               dkms install $force_arg -m nvdriver -v "%{version}" -k "${kver}"; then
                build_ok=1
            else
                echo "nvdriver-dkms: DKMS build/install for kernel ${kver} did not complete." >&2
                echo "nvdriver-dkms: ensure kernel-devel-${kver} and the pinned Rust toolchain in root's environment are installed, then run: dkms autoinstall" >&2
            fi
        else
            echo "nvdriver-dkms: kernel headers missing for ${kver}; install kernel-devel-${kver} and run: dkms autoinstall" >&2
        fi
        if [ "${1:-0}" -ge 2 ]; then
            marker_val="keep:%{version}"
            if [ "$build_ok" -eq 1 ]; then
                marker_val="replace:%{version}"
            fi
            tmp_marker="${marker}.tmp.$$"
            if ! mkdir -p "$state_dir" || \
               ! printf '%s\n' "$marker_val" > "$tmp_marker" || \
               ! mv -f "$tmp_marker" "$marker"; then
                rm -f "$tmp_marker" "$marker"
                echo "nvdriver-dkms: warning: could not write upgrade marker ${marker}." >&2
            fi
        fi
    fi
fi

%preun
if command -v dkms >/dev/null 2>&1; then
    marker="/var/lib/dkms/nvdriver/.rpm_upgrade_keep"
    marker_val=""
    if [ -f "$marker" ]; then
        marker_val="$(cat "$marker" 2>/dev/null || :)"
        rm -f "$marker"
    fi
    do_remove=0
    if [ "${1:-0}" -eq 0 ]; then
        do_remove=1
    else
        case "$marker_val" in
            "replace:%{version}"|"keep:%{version}")
                : # Same-version release upgrade: new package already retains %{version}.
                ;;
            replace:?*)
                do_remove=1
                ;;
            *)
                echo "nvdriver-dkms: preserving DKMS version %{version} because the incoming package did not finish building/installing." >&2
                ;;
        esac
    fi
    if [ "$do_remove" -eq 1 ] && dkms status -m nvdriver -v "%{version}" 2>/dev/null | grep -q .; then
        if ! dkms remove -m nvdriver -v "%{version}" --all; then
            echo "nvdriver-dkms: warning: dkms remove -m nvdriver -v %{version} --all failed; clean up DKMS state manually." >&2
        fi
    fi
fi

%files
%license LICENSE
%{_usrsrc}/nvdriver-%{version}
%{_udevrulesdir}/70-nvdriver.rules
%config(noreplace) %{_sysconfdir}/modprobe.d/nvdriver.conf

%changelog
* Thu Dec 24 2026 nvdriver maintainers <eric@quixi.ai> - 0.4.0-1
- Initial Fedora/RHEL DKMS RPM packaging matching safe AUTOLOAD=0 defaults.
