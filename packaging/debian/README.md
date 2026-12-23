# Debian / Ubuntu DKMS Packaging (`nvdriver-dkms`)

Builds a local DKMS `.deb` package for `nvidia_rs`, `nvidia_rs_modeset`,
`nvidia_rs_drm`, and `nvidia_rs_peermem` on Debian/Ubuntu (`amd64` and `arm64`).

## Prerequisites

- Debian/Ubuntu packaging tools: `sudo apt install debhelper dh-dkms dpkg-dev`
- Kernel headers matching your target kernel: `sudo apt install linux-headers-$(uname -r)`
- The pinned Rust toolchain declared in `rust-toolchain.toml` (with the
  `x86_64-unknown-none` or `aarch64-unknown-none` target installed)
- Matching NVIDIA userspace libraries (`libcuda.so`, `nvidia-smi`, etc.)

## Build a local `.deb`

From the repository root:

```sh
cp -a packaging/debian debian
dpkg-buildpackage -b -us -uc
```

Install the resulting package (from the parent directory):

```sh
sudo dpkg -i ../nvdriver-dkms_*.deb
sudo apt-get install -f   # if any DKMS/build dependencies are missing
```

Remove the temporary `debian/` directory in the repository checkout afterwards:

```sh
rm -rf debian
```

## Safe defaults and Secure Boot

- By default `/etc/modprobe.d/nvdriver.conf` sets module options only and does
  **not** blacklist or disable stock `nvidia` (`AUTOLOAD=0`), and does not
  pin `uvm_sysfs_compat=1` (matching `install.sh`'s non-standalone default).
- This package installs `/usr/lib/udev/rules.d/70-nvdriver.rules` only (not
  `nvdriver-devnodes.service` or `tools/bind_dev_nodes.sh`); run
  `sudo bash tools/bind_dev_nodes.sh --bind` from the source checkout if you
  need `/dev/nvidia*` bind mounts.
- If UEFI Secure Boot is enabled, configure DKMS MOK signing in
  `/etc/dkms/framework.conf` (and enroll the key via `mokutil --import`) before
  loading the built modules. See [docs/INSTALL.md](../../docs/INSTALL.md).

## Uninstall

```sh
sudo apt remove nvdriver-dkms
```
