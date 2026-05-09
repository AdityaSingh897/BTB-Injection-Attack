# attack.c (RISC-V BTB Injection PoC)

This program is a small proof-of-concept that demonstrates a branch target
buffer (BTB) style transient-execution signal inside gem5 SE mode on RISC-V.
It:

- trains an indirect-call site toward a `gadget` function,
- switches the slot to a `safe` function,
- checks cache timing to infer which byte value was touched by the gadget.

## Files

- `attack.c`: PoC source code
- `attack`: statically linked RISC-V binary produced by the build command

## Prerequisites

Run from the gem5 repository root and ensure:

- `build/RISCV/gem5.opt` exists
- `riscv64-linux-gnu-gcc` is installed

## Build and Run

Use this exact command:

```bash
riscv64-linux-gnu-gcc -static -O2 attack.c -o attack && build/RISCV/gem5.opt configs/deprecated/example/se.py --cmd=./attack --cpu-type=O3CPU --caches
```

## What the Program Prints

The program prints:

- a banner (`RISC-V BTB Injection PoC`)
- the configured parameters (`trials`, `train`, `threshold`)
- per-byte leak attempts in hex/ASCII
- a final recovery summary (`Recovered: X/Y bytes`)

## Optional Configuration

`attack.c` supports runtime tuning through environment variables:

- `TRIALS` (default `5`, range `1..1000`)
- `TRAIN` (default `32`, range `1..200`)
- `THR` (default `76`, range `1..9999`)

It also supports compile-time secret override:

```bash
riscv64-linux-gnu-gcc -static -O2 -DSECRET='"MY_SECRET"' attack.c -o attack
```
