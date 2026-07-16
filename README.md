# OpenPCC (simple-pce)

OpenPCC is a lightweight **stateful Path Computation Client (PCC)** written in C
that speaks PCEP (RFC 5440 / RFC 8231 / RFC 8281) to a Path Computation Element
(PCE). It accepts **PCE-initiated SRv6 LSPs** and programs each SRv6 SID into
the Linux kernel as a **local SID** (`seg6local`), mapping the signalled SRv6
endpoint behavior (End / End.X / uN / uA) to the matching kernel action.

This `simple-pce` branch is designed to interoperate with
[Pola PCE](https://github.com/nttcom/pola), an SRv6/SR-MPLS PCE implementation:
Pola pushes a path with `PCInitiate` (and later `PCUpdate`), OpenPCC applies it
to the kernel and reports the LSP state back with `PCRpt`.

## Features

- PCEP session establishment (OPEN / KEEPALIVE, RFC 5440)
- IPv4 and IPv6 transport with automatic address-family detection
- Stateful PCE capability advertisement with LSP-INSTANTIATION
  (RFC 8231 U-flag + RFC 8281 I-flag)
- `PCInitiate` and `PCUpdate` handling with per-LSP (PLSP-ID) state tracking
- `PCRpt` reporting so the PCE can track, update and delete each LSP
- SRv6-ERO parsing (RFC 9603 SRv6-ERO subobjects: behavior, SID, NAI)
- Local SID installation via RTNETLINK `seg6local`:

  | SRv6 behavior | Kernel action | Extra |
  | ------------- | ------------- | ----- |
  | `End`   (0x0001) | `End`   | — |
  | `End.X` (0x0005) | `End.X` | next-hop from NAI |
  | `uN`    (0x0030) | `End`   | `flavors next-csid` |
  | `uA`    (0x0039) | `End.X` | next-hop + `flavors next-csid` |

## Architecture

```
        +-----------+
        |    PCE    |   e.g. Pola PCE
        +-----------+
              |  PCEP (TCP 4189)
              |   - OPEN / KEEPALIVE
              |   - PCInitiate / PCUpdate  (PCE -> PCC, carry SRv6 ERO)
              |   - PCRpt                  (PCC -> PCE, LSP state)
              v
        +-----------+
        |  OpenPCC  |
        +-----------+
              |  RTNETLINK (AF_NETLINK)
              |   - RTM_NEWROUTE, encap seg6local (per-SID behavior)
              v
        +-----------+
        |   Linux   |   local SIDs in the main table
        |  routing  |
        +-----------+
```

## Requirements

- Linux kernel with SRv6 local processing support
  (`CONFIG_IPV6_SEG6_LWTUNNEL`; `next-csid` flavor needs a recent kernel)
- A running PCE that initiates SRv6 LSPs (e.g. Pola PCE)
- Root privileges (RTNETLINK route installation)

## Build

```bash
make
```

The binary is produced at `build/srv6-pcc`.

## Usage

The client supports **both IPv4 and IPv6**; the address family is detected
automatically from the PCE address.

```bash
# Connect to the PCE over IPv6, install local SIDs on eth0
sudo ./build/srv6-pcc -p fc00::1 -l fc00::2 -i eth0

# Connect to the PCE over IPv4
sudo ./build/srv6-pcc -p 192.168.1.1 -l 192.168.1.2 -i eth0

# Custom uSID locator layout (block 32 bits, node function 16 bits)
sudo ./build/srv6-pcc -p fc00::1 -l fc00::2 -i eth0 -b 32 -n 16
```

### Options

| Option | Description | Default |
| ------ | ----------- | ------- |
| `-p <addr>`      | PCE address (IPv4 or IPv6, auto-detected, required) | — |
| `-l <addr>`      | Local address (same family as the PCE, required) | — |
| `-P <port>`      | PCE port | `4189` |
| `-i <interface>` | Output interface for installed local SIDs | — |
| `-b <bits>`      | uSID locator-block length in bits | `32` |
| `-n <bits>`      | uSID node-function length in bits | `16` |
| `-k <sec>`       | Keepalive timer | `30` |
| `-d <sec>`       | Dead timer | `120` |
| `-s`             | Force stateful PCE capability | auto-detect |
| `-S`             | Disable stateful PCE capability | auto-detect |
| `-h`             | Show help | — |

The local address must belong to the same address family as the PCE address.

## Message Flow

```
PCC -> PCE : OPEN (stateful U+I capability, SRv6 capability)
PCE -> PCC : OPEN
PCC <-> PCE: KEEPALIVE  (session UP)

PCE -> PCC : PCInitiate  (SRP + LSP + ENDPOINTS + ERO with SRv6 SIDs)
PCC        : install local SIDs via RTNETLINK seg6local
PCC -> PCE : PCRpt       (assigns PLSP-ID, reports LSP UP)

PCE -> PCC : PCUpdate    (SRP + LSP(PLSP-ID) + new ERO)
PCC        : withdraw old SIDs, install new SIDs
PCC -> PCE : PCRpt
```

## Verifying installed SIDs

```bash
# Show the local SIDs programmed by OpenPCC
ip -6 route show encap seg6local

# Session logs are written to standard output
sudo ./build/srv6-pcc -p fc00::1 -l fc00::2 -i eth0
```

Example of what the kernel shows after a `PCInitiate` with End / End.X / uN SIDs:

```
2001:db8:aa::100  encap seg6local action End
2001:db8:aa::200  encap seg6local action End.X nh6 2001:db8:aa::1
fcbb:bb00:1::/48  encap seg6local action End flavors next-csid lblen 32 nflen 16
```

## Troubleshooting

### Cannot connect to the PCE

```bash
ping6 fc00::1
nc -6 -v fc00::1 4189
ip6tables -L -n
```

### Route is not installed

```bash
# Confirm the kernel supports seg6 lightweight tunnels
zcat /proc/config.gz | grep SEG6

# Inspect the routing table
ip -6 route show table main
```

## References

- RFC 5440: Path Computation Element (PCE) Communication Protocol (PCEP)
- RFC 8231: PCEP Extensions for Stateful PCE
- RFC 8281: PCEP Extensions for PCE-initiated LSP Setup
- RFC 8408: Conveying Path Setup Type in PCEP Messages
- RFC 8986: SRv6 Network Programming (endpoint behaviors)
- RFC 9256: Segment Routing Policy Architecture
- RFC 9603: PCEP Extensions for SRv6

## License

MIT. See [LICENSE](LICENSE).
