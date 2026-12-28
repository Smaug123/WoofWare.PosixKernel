# The rest of .NET's socket shim: options

*Design note, 2026-12-27. Probes: `docs/probes/darwin-select` (Darwin 27.3.0), and `docs/probes/socket-extras` and `docs/probes/packet-info` (Darwin 27.3.0 and Linux 6.18.5). `docs/design/select-park-options.md` measured `select`'s timeout, signals and closes, and reserved its park.*

`libSystem.Native` makes these kernel calls that this library does not answer:

| shim function | kernel call | who reaches it in .NET |
| --- | --- | --- |
| `Select` | Darwin's `select(2)`; the shim answers ENOTSUP on Linux without a call | `Socket.Select` on macOS |
| `GetAtOutOfBandMark` | `ioctl(SIOCATMARK)` | `Socket.IOControl` |
| `ReceiveSocketError` | Linux's `recvmsg(MSG_ERRQUEUE)`; ENOTSUP on Darwin without a call | `Ping` on a raw socket |
| `Connectx` | Linux's `getsockopt(TCP_FASTOPEN)` and then `connect`; Darwin's `connectx(2)` | `Socket.ConnectAsync` with a buffer to send |
| `TryGetIPPacketInformation` | none, but it reads what `recvmsg` leaves for `IP_PKTINFO` | `Socket.ReceiveMessageFrom` |
| `Get`/`SetIPv4MulticastOption`, `Get`/`SetIPv6MulticastOption` | `IP_ADD_MEMBERSHIP` and its kin | `UdpClient.JoinMulticastGroup` |

## 1. The small ones

- `SIOCATMARK` is 0 in every TCP state on both flavours, there being no out-of-band byte in this library. On Darwin it is 0 on every other socket too. A descriptor that is not a socket is ENOTTY, but for some devices. Refused on Linux: a UDP socket, whose errno depends on whether 40 bytes can be read at the destination, and Unix-domain sockets and epoll instances, over which releases differ.
- Linux's `TCP_FASTOPEN` reads 0 in every TCP state, so `Connectx` there is `connect`.
- Linux's error queue is always empty, since nothing that fills it can be set: `recvmsg` answers EAGAIN on every TCP and UDP socket, leaves the header as it was, and does not take a pending `SO_ERROR`.

There is one answer to each, so no choice to make. `docs/probes/socket-extras` has every row.

## 2. Darwin's `select`

Measured over some 60 states: a socket or a pipe's write end is in the read set exactly when kqueue's READ filter reports it, and in the write set exactly when WRITE does, an EOF included. The exceptions are that a pipe's read end is always writable, though its WRITE filter is idle; that files, directories and `/dev/null` are ready in all three sets; and that the error set has a socket only for an out-of-band byte. The call looks again at everything after each wake, and sleeps on if there is nothing: most sleepers slept to their timeout through a byte written and at once taken again.

A closed descriptor is EBADF if it is within the process's descriptor table, and ignored if past the end of it. The table starts at 25 entries and grows.

- **Option A: no state but the park.** The park holds the descriptors asked for in each set, and is woken when `DarwinReadiness` has one ready. Each wake and finish asks it afresh.
- **Option B: a private kqueue, as Darwin's `poll` has.** One mechanism for both calls. But `poll`'s park keeps its kqueue because `poll` remembers what it has consumed and in what order, and `select` remembers nothing, so everything that B adds would have to be undone after each wake.

**Recommended: A.** Refused: a closed descriptor that is neither below 25 nor below the highest one open, since the table's size is not modelled; and a signal or the deadline found by the same wake as a ready descriptor, as for every Darwin sleeper. Linux's `select` stays refused, since nothing calls it.

## 3. `IP_PKTINFO`

A UDP socket that has it set gets a control message from `recvmsg` with the datagram's destination and the interface it came by. This library delivers only to the machine's own addresses, so the interface is loopback's, index 1 on both flavours. `docs/probes/packet-info` measures the message, the control buffers too short for it, and what it costs a Darwin receiver. Not measured: the IPv6 form, and on Darwin a datagram to a machine address that is not a loopback one.

- **Option A: model it for a datagram delivered to a loopback address**, and refuse the rest until measured.
- **Option B: leave it refused.** `TryGetIPPacketInformation` is then right, but nothing in .NET can reach it with a message to find.

**Recommended: A.**

## 4. Darwin's `connectx`

It connects and queues data to send in one call. `docs/probes/connectx` measures it beside `connect` and then `writev`. It connects as `connect` does, but takes the first 2048 bytes of its data before the connection is made:

- a non-blocking call takes those and no more, whether or not the connection is then refused;
- a blocking one that connects goes on to send the rest, and past the send buffer's size how much it takes varies from call to call;
- a blocking one that is refused fails with `ECONNREFUSED` if that was all its data, and `EPIPE` otherwise;
- one that fails before it sends takes nothing.

**Done:** those states, for IPv4 and dual-mode TCP sockets. Refused: more data than fills seven eighths of the send buffer, which Darwin then grows, and of enough data takes a count that varies; the `EPIPE`; and pointers that fault, addresses not of the family's own length and empty iovec arrays, since which of several errors comes first is not measured.

## 5. Multicast

This library models no network interface and no group membership, and refuses a send, a connect or a bind to a group. Whether a join succeeds, and by which interface, depends on the machine's routes.

- **Option A: all of it.** Interfaces with indices and a default for multicast, membership, the four options, and delivery of a datagram to every member, the sender's own socket included. Several PRs, and a new thing to configure.
- **Option B: membership alone**, for a caller that names loopback. A guest could join, but its first send to the group would be refused, so no program that uses multicast would get further than it does now.
- **Option C: leave it.** The four shim functions stay unimplemented.

**Recommended: C**, until a guest wants multicast; then A, since B serves no one.

## 6. Decision (Patrick, 2026-12-27)

The recommendations of sections 2 to 5, multicast left out, in this order:

1. The small ones, in one PR.
2. `select`.
3. `IP_PKTINFO`.
4. `connectx`.
