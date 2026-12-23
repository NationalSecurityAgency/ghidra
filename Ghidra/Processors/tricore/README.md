# tricore

## Device address maps

The TC1766B, TC1767, TC1782F, TC1793, TC1796B and TC1797 variants provide
device-specific RAM regions and memory-mapped special-function-register labels.
They use the existing `tricore.sla`, compiler specification and context userops.
They do not select a stricter instruction-set revision or add hardware emulation.
Existing `default`, `TC172x`, `TC176x` and `TC29x` variants are unchanged.

| Variant | Core | Local data RAM | Program scratchpad | Notes |
| --- | --- | --- | --- | --- |
| TC1766B | TC1.3 | 56 KiB | 16 KiB | B-derivative register map |
| TC1767 | TC1.3.1 | 72 KiB | 24 KiB | RAM/cache partition is configurable |
| TC1782F | TC1.3.1 | 128 KiB | 40 KiB | F/FlexRay configuration; not the N variant |
| TC1793 | TC1.6 | 128 KiB DSPR | 32 KiB PSPR | Also has 128 KiB LMU SRAM |
| TC1796B | TC1.3 | 56 KiB, plus 8 KiB dual-port RAM | 48 KiB | Also has DMU SRAM and standby RAM |
| TC1797 | TC1.3.1 | 128 KiB | 40 KiB | RAM/cache partition is configurable |

Separate maps avoid assigning registers or RAM to addresses reserved on another
device. For example, TC1766B/TC1796B have SCU at `0xf0000000` and ADC0 at
`0xf0100400`; TC1767/TC1782F/TC1797 use SCU at `0xf0000500` and ADC0 at
`0xf0101000`. TC1793 has a different scratchpad/LMU topology. Even devices
sharing module base addresses have different RAM sizes and module instances.
A union of these maps would create misleading labels and memory blocks.

Memory aliases share bytes through Ghidra byte mappings. Bus-master access
restrictions, cache configuration and runtime overlay redirection are not
emulated. Adjust the affected RAM ranges when analyzing firmware that allocates
part of that RAM to caches. PCP code memory is not marked executable as TriCore
code. Flash and Boot ROM are not pre-created, leaving firmware segment imports
to supply their contents and addresses.

`CPU_*` symbols name the memory-mapped view of core registers. They do not add
register-space definitions to SLEIGH or change MFCR/MTCR semantics. Device names
do not imply that every silicon stepping or optional module is modeled.

### MultiCAN maps

All six CAN modules start at `0xf0004000`. Their message-object and pending/index
register offsets are not interchangeable:

| Variant | CAN nodes | Message objects | First message object | MSPND0 | MSID0 | Interrupt outputs |
| --- | --- | --- | --- | --- | --- | --- |
| TC1766B | 2 | 64 | `0xf0004400` | `0xf0004120` | `0xf0004140` | 6 |
| TC1767 | 2 | 64 | `0xf0005000` | `0xf0004140` | `0xf0004180` | 16 |
| TC1782F | 3 | 128 | `0xf0005000` | `0xf0004140` | `0xf0004180` | 16 |
| TC1793 | 4 | 128 | `0xf0005000` | `0xf0004140` | `0xf0004180` | 16 |
| TC1796B | 4 | 128 | `0xf0004600` | `0xf0004120` | `0xf0004140` | 16 |
| TC1797 | 4 | 128 | `0xf0005000` | `0xf0004140` | `0xf0004180` | 16 |

Each message object has a `0x20`-byte stride. `MOCTRn` (write commands) and
`MOSTATn` (read status) label the same last word of that object. Both names are
provided, without pretending that the peripheral is an ordinary RAM register.
Node registers include control, status, interrupt routing, receive-pin selection,
bit timing, error counters and frame counters. CAN service-request registers are
at module offset `0xfc - 4*m`; the supported range of `m` is device-specific.
Pin multiplexing also involves the existing `Pn_IOCR*`, `Pn_IN`, `Pn_OUT` and
`Pn_OMR` labels. Actual ECU board wiring is not specified by a CPU profile.

For TC1796B, use the detailed absolute map in User Manual V2.0 Table 18-24 and
the `MOCTR0`/`MOSTAT0` descriptions in sections 22.4.3.1/22.4.3.2, which place
the first control/status register at `0xf000461c`. The generic overview in
Table 22-5 incorrectly gives a message-object offset of `0x400`, overlapping
node registers; that overview must not be used to move these symbols.

TC1782 BA Errata V1.2, `MultiCAN_TC.H005` (pages 71-73), explicitly identifies
an incorrect MultiCAN chapter in the TC1784 User Manual V1.1. It documents
`CAN_EDCR` at module offset `0x80`, and corrects clock-source and DMA-routing
descriptions. The profile includes that EDCR label. TTCAN support is advertised
by the TC1782 data sheet, but its timing/control/scheduler addresses are not
populated here: the correct complete derivative register table was unavailable.
Do not infer those addresses from the TC1793 or TC1796B maps. Existing EDCR
labels in TC1766B/TC1796B are retained from derivative headers; they were not
independently confirmed in the supplied user manuals.

CAN capacities are checked against each device's data sheet. Detailed offset
references are TC1766 UM Tables 16-17/20-5; TC1796 UM Table 18-24 and the
individual register descriptions; TC1797 UM Table 19-6 and Figure 19-28; and
TC1798 family UM Tables 24-6/24-15 for TC1793. The complete TC1767 UM V1.1
chapter 18 confirms its CAN map. Table 18-6 has stale MSPND/MSID offsets;
the individual descriptions (18-67/18-68) and address figure use the
profile offsets `0x140`/`0x180`. The complete TC1784 UM V1.1 was also
checked: its revision history mentions TTCAN and EDCR, but their register
descriptions are missing from the incorrect CAN chapter. TC1782 common
offsets remain cross-checked against derivative maps and the shared kernel
table; this does not resolve the missing TTCAN definitions.
The TC1767-to-TC1782 migration overview V1.2,
page 8, independently confirms the TC1782's three nodes and 128 objects.

### Address-map references

* Infineon TC1766 User Manual V2.0 (2007-07), chapters 8 and 16;
  TC1766 Data Sheet V1.0 (2008-04).
* Infineon TC1767 User Manual V1.1 (2009-05), chapters 8 and 18;
  TC1767 Data Sheet V1.4 (2012-07).
* Infineon TC1782 Data Sheet V1.4.1 (2014-05); TC1782/TC1784 family
  register definitions; the memory model in the
  [FreeRTOS TC1782 demo](https://github.com/FreeRTOS/FreeRTOS/blob/V10.1.1/FreeRTOS/Demo/TriCore_TC1782_TriBoard_GCC/models/TriBoard-TC1782.mdm).
* Infineon TC1798 family User Manual V1.1 (2011-03), chapters 2 and 9;
  TC1793 Data Sheet V1.2 (2014-05), for derivative-specific memory sizes.
* Infineon TC1796 User Manual V2.0 (2007-07), chapters 9 and 18;
  TC1796 Data Sheet V1.0 (2008-04).
* Infineon TC1797 User Manual V1.1 (2009-05), chapters 8 and 18;
  TC1797 Data Sheet V1.3 (2014-08).

Register identifiers and addresses were cross-checked with the corresponding
historical TASKING `regtc1766b`, `regtc1767`, `regtc1782`, `regtc1793`,
`regtc1796b` and `regtc1797` XML maps generated from Infineon MIRA/DAVE data.
One public archive is
[Garda-Kernel, commit 4eee233d9b347de333279cb0002ff92446b2dbb0](https://github.com/rubis-lab/Garda-Kernel/tree/4eee233d9b347de333279cb0002ff92446b2dbb0/include/sfr).
The profiles contain register identifiers and addresses, not vendor toolchain
implementations, descriptions or reset-value initializations. Consult the
manufacturer's current documentation and applicable errata for the actual part.
