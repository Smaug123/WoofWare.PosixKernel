# A client-chosen address in `UserBuffer.Mapped`: options

*Design note, 2026-12-10, at `origin/main` `e981d41b`. Patrick chose to make `UserBuffer.Mapped` carry a token the client chooses, so that a parked call holds its own pointers, over having PawPrint keep a per-thread map of parked iovec bases. This note weighs how that token threads through the library's types. Patrick chose option A on 2026-12-10, and that stage 2 moves every woken connection write (`write`, `send` and `sendmsg`) to copy requests by token.*

## 0. Summary

- **The need.** A woken TCP `sendmsg` copies from the iovec bases it read on entry, as that storage now holds (T9 in `docs/probes/tcp-sendmsg/`, both kernels). Its park keeps only the iovecs' lengths (`TcpSendCall.SendMsg`), because `Mapped` carries no address. So today the client must remember the bases itself.
  - A real kernel's park holds the user addresses, and calls `copy_from_user` on them when woken. The client should only turn an address into bytes, never remember which addresses a parked call holds.
  - `readv`, `writev` and `recvmsg` will need the same. Every park that holds a `UserBuffer` today has the same gap, though for one buffer the client can re-supply it from its own copy of the arguments. These are the connection read and write parks, the pipe parks, the `accept` addresses and `nanosleep`'s `rem`.
- **Options.**
  - **A**: a third type parameter, `'Address`, on everything that holds a buffer, up to `UnixSystem`.
  - **B**: a token type the library defines, `MappedAddress`, a `uint64` the client mints and maps to its pointer.
  - **C**: real numeric addresses, which the kernel would then interpret.
- **Decided: A.** It is the only option under which the park really holds the client's pointer, with nothing for the client to keep alive or look up. Its cost is size: about 600 signatures in the library and about 3,000 in the tests take one more type argument. That change is mechanical and the compiler guides it, and it is stage 1 on its own.

## 1. What has to carry the token

These are the places a pointer must flow, whichever option is chosen:

1. **`UserBuffer.Mapped`**, and so every type that holds a `UserBuffer`:
   - `MessageHeader` and `IoVector`;
   - every park record (`ParkedConnectionRead`, `ParkedConnectionWrite`, `ParkedPipeRead`, `ParkedPipeWrite`, the `accept` and `poll` parks, `SleepRemainder`);
   - so `ParkedSyscall`, the thread state, `ProcessTable`, and `UnixSystem`.
2. **`CopiedArgument.Readable`**, which `UnixSystem.step` takes. It holds the contents but not the address, so a call made through `step` that parks has nothing to put in its park. It would become `Readable of address * contents`.
3. **The copy requests.**
   - `TcpSendCall.SendMsg` keeps its `IoVector`s, bases included, rather than their lengths.
   - `PausedSendMsgBytes.copyRanges` answers, for each iovec, the buffer it names and the range to copy, rather than a bare `CopyRange`.
   - `PausedWrite`'s and `PausedRead`'s ranges would come to name their buffer too.
4. **`Syscall` and `SteppedCall`**, which hold the arguments above.

`Unmapped of address : uint64` stays as it is under every option: NULL and a faulting address are numbers for any client. `Opaque` and `Addressless` stay too; this note does not reopen them.

## 2. Options

### Option A: a third type parameter, `'Address`

`UserBuffer<'Address>` with `Mapped of address : 'Address`, `CopiedArgument<'Address, 'T>`, and `UnixSystem<'Thread, 'Handler, 'Address>`. The parameter also goes on every type between them: `ProcessTable`, the thread state, `ParkedSyscall` and its records, `Syscall`, `SteppedCall`, and the 46 `Paused*` and outcome types already generic in `'Thread, 'Handler`.

- **The constraint is `'Address : equality`.** `UnixSystem` has structural equality, and parks are inside it. Comparison is not needed. PawPrint's token would be what `BufferPointer.Storage` already holds, `ByrefRoot * ByrefProjection list`, which has structural equality and no comparison.
- **What the client gets.** The park holds the pointer itself. A woken call's copy request names it, and the client reads it, with nothing to remember between calls.
  - A pointer from one client cannot reach another, because the type checker carries it.
  - A test that does not care instantiates `unit`, and writes `UserBuffer.Mapped ()`.
- **Cost.**
  - **The library.** About 600 signatures name `UnixSystem<'Thread, 'Handler>`, and each gains `'Address`. The 62 places that build `UserBuffer.Mapped` gain an argument. Every function that takes a buffer stays as it is apart from its signature. `SurfaceBaseline.txt` changes on about 215 lines that name `UserBuffer`, and on every generic member.
  - **The tests.** About 3,000 type annotations name `UnixSystem<…>` (most are the `World` aliases, which absorb the change), and about 1,500 sites build `UserBuffer.Mapped`.
  - **Error messages** grow one type argument.
- **Reversibility.** High. A client can always instantiate `'Address` with a key of its own, which is option B. If the parameter proved too costly, the library could fix it to a token type later, and the change would be mechanical in the other direction too.
- **Blast radius if wrong.** Every client signature changes once. That is no worse than option B, which also changes every site that builds a `Mapped` buffer, and the compiler finds every one.

### Option B: a library-defined token, `MappedAddress`

`Mapped of MappedAddress`, where `MappedAddress` is a struct holding a `uint64` the client mints. No type parameter changes. The client keeps a table from tokens to its own pointers.

- **What the client gets.** The park holds a key. On a wake, the client looks the key up to find its pointer.
  - The client must not reuse a token while any park holds it. It knows when a thread's call has finished, so it can drop the call's tokens then. The library could also answer which tokens the parks still hold, for a client to check.
- **Cost.** Smaller in signatures: the 62 library sites and 1,500 test sites gain a token, and no generic signature changes.
- **What it loses.**
  - It is the per-thread map Patrick declined, moved from the parks to the addresses: the client still remembers which pointers a parked call holds, under another name.
  - A stale or reused token is a runtime error in the client, not a type error.
  - Tokens from different clients or processes share one type.

### Option C: numeric addresses, interpreted by the kernel

`Mapped of address : uint64`, a real user address, which the kernel would also screen. This is the only option that closes the gap `huge-iovec.c` measured: Linux screens one iovec's cut range from its own address, and answers `EFAULT` where that range passes the top of the address space. This kernel, knowing no address, cannot.

- **What the client gets.** The park holds a number, and the client translates it back to storage.
- **What it costs.** A client must give every buffer a faithful number.
  - PawPrint's pointers are provenance-tracked, and have no faithful `uint64`. Patrick's premise for the token is that a raw address will not do.
  - So PawPrint would need a deterministic synthetic address space, and a translation in both directions.
  - The kernel would then screen synthetic numbers, so its answers would be faithful only where the synthetic layout matches a real one. It would trade one divergence, "screens as if at address 0", for another, "screens where the client chose to put it".
- **Why it is listed.** It is the only option that lets the kernel model address-dependent answers. If those ever matter, it is an extension of A rather than a rival: under A, a client whose `'Address` has a number could expose it through a function the kernel is given.

## 3. Recommendation and staging

**Option A.** It is what Patrick asked for: the parked call holds its own pointers. Its cost is size, not complexity, and the compiler checks every site.

1. **Stage 1, mechanical.**
   - `UserBuffer<'Address>` with `Mapped of 'Address`, `CopiedArgument.Readable of address * contents`, and `'Address` threaded to `UnixSystem`.
   - There is no behaviour change. Every existing test passes, with `'Address = unit` where it does not care.
   - The surface baseline and README change. The README's "What every client does" and "Sleeping and waking" sections mention the parameter.
2. **Stage 2, sendmsg.**
   - Tests first: a woken `sendmsg` finished through `UnixWait.finish` is given only the bytes each token names, and never the message again. The T9 replay then supplies bytes by token, and `checkInvariants` holds a parked sendmsg's iovecs to its count.
   - Then `TcpSendCall.SendMsg` keeps its `IoVector<'Address>`s, and `copyRanges` names each iovec's buffer with its range.
   - The woken-`write` and woken-`send` paths ask the same way, so that `finish` never needs the call's arguments again for any connection write.
3. **Release**, then PawPrint's `SystemNative_SendMessage`.

*Since 2026-12-25 every park of a call that moves bytes holds a `TransferBuffer`: one buffer, or the iovecs. `sendmsg`'s iovecs are in its park's `Buffer`, and `TcpSendCall.SendMsg` no longer carries them.*

`readv`, `writev` and `recvmsg` follow stage 2's pattern when they are modelled. A one-buffer park (a read, `accept`'s address, `nanosleep`'s `rem`) already holds its `UserBuffer`, so it holds the token from stage 1 on. Whether its finishing call should stop asking for the arguments again is a question for each park, after stage 2.

## 4. Decided

1. Option A, the type parameter.
2. Stage 2 moves woken `write`, `send` and `sendmsg` alike to copy requests by token.
