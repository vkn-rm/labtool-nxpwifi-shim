# labtool-nxpwifi-shim

`LD_PRELOAD` shim that lets NXP's `labtool` work with the upstream Linux
`nxpwifi` driver by translating private `WOAL_ANDROID_PRIV_CMD` (`0x89fe`)
`MRVL_CMDhostcmd` ioctls into `NL80211_CMD_TESTMODE` netlink commands.

## How it works

1. On the first intercepted `MRVL_CMDhostcmd` ioctl, the shim probes whether
   manufacturing firmware is already active.
2. If not, it sends `NXPWIFI_TM_CMD_MFG_START` over `NL80211_CMD_TESTMODE`,
   waits for the driver's card reset to recreate the network interface, and
   polls `MFG_CMD_GET_FW_VER` (`0x102a`) until the manufacturing firmware
   finishes initializing.
3. Subsequent host commands are forwarded via `NXPWIFI_TM_CMD_HOSTCMD` and
   their responses are written back into `labtool`'s ioctl buffer.
4. On clean process exit, the library destructor sends
   `NXPWIFI_TM_CMD_MFG_STOP` to reset the card back to operational firmware.

## Requirements

- Linux kernel with `nxpwifi` manufacturing mode support and
  `CONFIG_NL80211_TESTMODE=y`
- Manufacturing firmware installed in `/lib/firmware/nxp/`
  (e.g. `sd_w61x_mfg_v1.bin.se`)
- `libnl-3` and `libnl-genl-3`

## Build

Native build:

```sh
make
```

Cross-compile (with a Yocto SDK or cross toolchain environment sourced):

```sh
make clean all
```

## Usage

```sh
LD_PRELOAD=/path/to/liblabtool-shim.so ./labtool
```

Set `NXPWIFI_SHIM_DEBUG=1` to enable debug logging to `stderr`:

```sh
NXPWIFI_SHIM_DEBUG=1 LD_PRELOAD=/path/to/liblabtool-shim.so ./labtool
```

