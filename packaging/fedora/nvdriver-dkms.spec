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
    state_dir="/var/lib/nvdriver-dkms"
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
    if [ "$dkms_ready" -eq 1 ]; then
        force_arg=""
        if [ "${1:-0}" -ge 2 ]; then
            force_arg="--force"
        fi
        running_kver="$(uname -r)"
        target_kvers="$running_kver"
        seen_kvers=" ${running_kver} "
        status_ok=1
        if [ "${1:-0}" -ge 2 ]; then
            status_out=""
            status_rc=0
            status_out="$(dkms status -m nvdriver 2>/dev/null)" || status_rc=$?
            if [ "$status_rc" -ne 0 ]; then
                status_ok=0
                echo "nvdriver-dkms: warning: dkms status -m nvdriver failed (exit ${status_rc}); keeping outgoing version." >&2
            elif [ -n "$status_out" ]; then
                if ! extra_kvers="$(printf '%s\n' "$status_out" | LC_ALL=C awk -F',' '
                    /: installed([[:space:]]|\(|$)/ {
                        if (NF >= 3 && $1 ~ /\// && $3 ~ /: installed([[:space:]]|\(|$)/) {
                            k = $2
                        } else if (NF >= 4 && $1 !~ /\// && $4 ~ /: installed([[:space:]]|\(|$)/) {
                            k = $3
                        } else {
                            bad = 1
                            next
                        }
                        gsub(/^[[:space:]]+|[[:space:]]+$/, "", k)
                        if (k == "" || k == "." || k == ".." || k ~ /^-/ || k ~ /[^A-Za-z0-9._+~^-]/) {
                            bad = 1
                            next
                        }
                        print k
                    }
                    END { exit bad + 0 }
                ')"; then
                    status_ok=0
                    echo "nvdriver-dkms: warning: could not parse dkms status -m nvdriver output; keeping outgoing version." >&2
                else
                    for extra_kver in $extra_kvers; do
                        case "$seen_kvers" in
                            *" $extra_kver "*) continue ;;
                        esac
                        seen_kvers="${seen_kvers}${extra_kver} "
                        target_kvers="${target_kvers} ${extra_kver}"
                    done
                fi
            fi
        fi
        all_ok=1
        for kver in $target_kvers; do
            if [ -d "/lib/modules/${kver}/build" ]; then
                if ! dkms build $force_arg -m nvdriver -v "%{version}" -k "${kver}" || \
                   ! dkms install $force_arg -m nvdriver -v "%{version}" -k "${kver}"; then
                    all_ok=0
                    echo "nvdriver-dkms: DKMS build/install for kernel ${kver} did not complete." >&2
                    echo "nvdriver-dkms: ensure kernel-devel-${kver} and the pinned Rust toolchain in root's environment are installed, then run: dkms autoinstall" >&2
                fi
            else
                all_ok=0
                echo "nvdriver-dkms: kernel headers missing for ${kver}; install kernel-devel-${kver} and run: dkms autoinstall" >&2
            fi
        done
        if [ "${1:-0}" -ge 2 ]; then
            marker_val="keep:%{version}"
            if [ "$all_ok" -eq 1 ] && [ "$status_ok" -eq 1 ]; then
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
    state_dir="/var/lib/nvdriver-dkms"
    marker="${state_dir}/.rpm_upgrade_keep"
    retained_file="${state_dir}/.rpm_retained_versions"
    retained_src="${state_dir}/.retained-src"
    marker_val=""
    if [ -f "$marker" ]; then
        marker_val="$(cat "$marker" 2>/dev/null || :)"
        rm -f "$marker"
    fi
    do_remove=0
    clean_retained=0
    preserve_old=0
    new_ver=""
    if [ "${1:-0}" -eq 0 ]; then
        do_remove=1
        clean_retained=1
    else
        case "$marker_val" in
            "keep:%{version}")
                : # Same-version release upgrade did not finish building; keep %{version} and retained versions.
                ;;
            "replace:%{version}")
                clean_retained=1
                new_ver="%{version}"
                ;;
            replace:?*)
                do_remove=1
                clean_retained=1
                new_ver="${marker_val#replace:}"
                ;;
            *)
                preserve_old=1
                ;;
        esac
    fi
    if [ "$preserve_old" -eq 1 ]; then
        echo "nvdriver-dkms: preserving DKMS version %{version} because the incoming package did not finish building/installing." >&2
        # A failed status query cannot rule out a registration that still needs these sources.
        if [ -d "%{_usrsrc}/nvdriver-%{version}" ] && \
           { ! old_status="$(dkms status -m nvdriver -v "%{version}" 2>/dev/null)" || [ -n "$old_status" ]; }; then
            backup_dir="${retained_src}/%{version}"
            backup_tmp="${retained_src}/.tmp.%{version}.$$"
            if mkdir -p "$retained_src" && \
               rm -rf "$backup_tmp" && \
               cp -a "%{_usrsrc}/nvdriver-%{version}" "$backup_tmp" && \
               rm -rf "$backup_dir" && \
               mv "$backup_tmp" "$backup_dir"; then
                if ! [ -f "$retained_file" ] || ! grep -Fxq "%{version}" "$retained_file"; then
                    if ! printf '%s\n' "%{version}" >> "$retained_file"; then
                        echo "nvdriver-dkms: warning: could not record retained version %{version} in ${retained_file}." >&2
                    fi
                fi
            else
                rm -rf "$backup_tmp"
                echo "nvdriver-dkms: error: could not back up %{_usrsrc}/nvdriver-%{version}; aborting pre-uninstall to avoid erasing sources under preserved DKMS registration %{version}." >&2
                exit 1
            fi
        fi
    fi
    if [ "$clean_retained" -eq 1 ] && { [ -f "$retained_file" ] || [ -d "$retained_src" ]; }; then
        retained_tmp="${retained_file}.tmp.$$"
        retained_write_err=0
        retained_candidates=""
        seen_retained=" "
        record_candidate() {
            cand="$1"
            if ! (LC_ALL=C; case "$cand" in ""|.|..|-*|*[!A-Za-z0-9._+~^-]*) exit 1 ;; esac); then
                return 0
            fi
            case "$seen_retained" in
                *" $cand "*) return 0 ;;
            esac
            seen_retained="${seen_retained}${cand} "
            retained_candidates="${retained_candidates}${cand} "
        }
        if [ -f "$retained_file" ]; then
            while IFS= read -r rver || [ -n "$rver" ]; do
                record_candidate "$rver"
            done < "$retained_file"
        fi
        if [ -d "$retained_src" ]; then
            for entry in "$retained_src"/*; do
                [ -d "$entry" ] && [ ! -L "$entry" ] || continue
                record_candidate "${entry##*/}"
            done
        fi
        if ! mkdir -p "$state_dir" || ! : > "$retained_tmp"; then
            retained_write_err=1
            echo "nvdriver-dkms: warning: could not create ${retained_tmp}; keeping existing retained state." >&2
        else
            for rver in $retained_candidates; do
                if [ "$rver" = "%{version}" ] || [ "$rver" = "$new_ver" ]; then
                    if [ -d "${retained_src}/${rver}" ] && ! rm -rf "${retained_src}/${rver}"; then
                        echo "nvdriver-dkms: warning: could not delete stale backup ${retained_src}/${rver}." >&2
                    fi
                    continue
                fi
                if [ ! -e "%{_usrsrc}/nvdriver-${rver}" ] && [ -d "${retained_src}/${rver}" ] && [ ! -L "${retained_src}/${rver}" ]; then
                    restore_tmp="%{_usrsrc}/nvdriver-${rver}.restore.$$"
                    if ! mkdir -p "%{_usrsrc}" || \
                       ! rm -rf "$restore_tmp" || \
                       ! cp -a "${retained_src}/${rver}" "$restore_tmp" || \
                       ! mv "$restore_tmp" "%{_usrsrc}/nvdriver-${rver}"; then
                        rm -rf "$restore_tmp"
                        echo "nvdriver-dkms: warning: could not restore retained sources for ${rver}; keeping record for retry." >&2
                        if ! printf '%s\n' "$rver" >> "$retained_tmp"; then
                            retained_write_err=1
                        fi
                        continue
                    fi
                fi
                status_rc=0
                rver_status="$(dkms status -m nvdriver -v "$rver" 2>/dev/null)" || status_rc=$?
                if [ "$status_rc" -ne 0 ]; then
                    echo "nvdriver-dkms: warning: dkms status -m nvdriver -v ${rver} failed (exit ${status_rc}); keeping source tree for retry." >&2
                    if ! printf '%s\n' "$rver" >> "$retained_tmp"; then
                        retained_write_err=1
                    fi
                    continue
                fi
                if [ -n "$rver_status" ]; then
                    if ! dkms remove -m nvdriver -v "$rver" --all; then
                        echo "nvdriver-dkms: warning: dkms remove -m nvdriver -v ${rver} --all failed; keeping source tree for retry." >&2
                        if ! printf '%s\n' "$rver" >> "$retained_tmp"; then
                            retained_write_err=1
                        fi
                        continue
                    fi
                fi
                if ! rm -rf "%{_usrsrc}/nvdriver-${rver}" || ! rm -rf "${retained_src}/${rver}"; then
                    echo "nvdriver-dkms: warning: could not delete retained sources for ${rver}; keeping record for retry." >&2
                    if ! printf '%s\n' "$rver" >> "$retained_tmp"; then
                        retained_write_err=1
                    fi
                fi
            done
            if [ "$retained_write_err" -ne 0 ]; then
                rm -f "$retained_tmp"
                echo "nvdriver-dkms: warning: failed updating ${retained_file}; keeping existing file for retry." >&2
            elif [ -s "$retained_tmp" ]; then
                if ! mv -f "$retained_tmp" "$retained_file"; then
                    rm -f "$retained_tmp"
                    echo "nvdriver-dkms: warning: could not replace ${retained_file}; keeping existing file for retry." >&2
                fi
            else
                rm -f "$retained_tmp" "$retained_file"
            fi
        fi
        rmdir "$retained_src" "$state_dir" 2>/dev/null || :
    fi
    if [ "$do_remove" -eq 1 ] && dkms status -m nvdriver -v "%{version}" 2>/dev/null | grep -q .; then
        if ! dkms remove -m nvdriver -v "%{version}" --all; then
            echo "nvdriver-dkms: warning: dkms remove -m nvdriver -v %{version} --all failed; clean up DKMS state manually." >&2
        fi
    fi
fi

%postun
if [ "${1:-0}" -ge 1 ]; then
    state_dir="/var/lib/nvdriver-dkms"
    retained_file="${state_dir}/.rpm_retained_versions"
    retained_src="${state_dir}/.retained-src"
    backup_dir="${retained_src}/%{version}"
    dest_dir="%{_usrsrc}/nvdriver-%{version}"
    if [ -d "$backup_dir" ]; then
        restored=0
        if [ ! -e "$dest_dir" ]; then
            restore_tmp="${dest_dir}.restore.$$"
            if mkdir -p "%{_usrsrc}" && \
               rm -rf "$restore_tmp" && \
               cp -a "$backup_dir" "$restore_tmp" && \
               mv "$restore_tmp" "$dest_dir"; then
                restored=1
            else
                rm -rf "$restore_tmp"
                echo "nvdriver-dkms: warning: could not restore retained sources from ${backup_dir} to ${dest_dir}." >&2
            fi
        elif [ -d "$dest_dir" ] && [ ! -L "$dest_dir" ]; then
            if cp -an "$backup_dir"/. "$dest_dir"/; then
                restored=1
            else
                echo "nvdriver-dkms: warning: could not overlay retained sources from ${backup_dir} into ${dest_dir}." >&2
            fi
        else
            echo "nvdriver-dkms: warning: destination ${dest_dir} blocks restoring retained sources from ${backup_dir}." >&2
        fi
        if [ "$restored" -eq 1 ]; then
            if { [ -f "$retained_file" ] && grep -Fxq "%{version}" "$retained_file"; } || \
               printf '%s\n' "%{version}" >> "$retained_file"; then
                rm -rf "$backup_dir"
            else
                echo "nvdriver-dkms: warning: could not record %{version} in ${retained_file}; keeping ${backup_dir} for cleanup discovery." >&2
            fi
        fi
        rmdir "$retained_src" "$state_dir" 2>/dev/null || :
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
