---
description: Start here to learn how driver-se05x works, from the chip to your code, one step at a time.
---

# Learn the SE05x driver

Start here: what the SE05x does, how the driver is built, one call followed step by step, and the pages to read next.

## The chip in one paragraph

<!-- generated: chip-summary -->
The **SE05x** is a family of secure elements (SE050, SE051, SE052) that hold keys and credentials isolated from the
host, sign, agree keys and attest with them inside the chip, and talk to the host over I2C with T=1 framing and an
encrypted SCP03 channel (SE050 1 Introduction, p. 1).
<!-- /generated -->

<!-- figure: chip-hero -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/chip-hero.dark.svg">
  <img src="diagrams/chip-hero.svg"
    alt="Overview of the SE05x, a family of secure elements (SE050, SE051, SE052) that hold keys and
    credentials isolated from the host, sign, agree keys and attest with them inside the chip, and talk
    to the host over I2C with T=1 framing and an encrypted SCP03 channel. A MCU talks to it over I2C,
    T=1; it drives Sensor or actuator. Headline figures: EAL 6+ Common Criteria, hardware and OS (SE051
    2.2, p. 3; SE052 3.1, p. 3); 0x48 I2C target address, T=1 framing (SE052: Table 12, p. 18); 1.62 to
    3.6 V VIN and VCC, SE050 and SE051; 3 x 3 mm HX2QFN20, SE050 and SE051; 4 x 4 mm HVQFN20, SE052.">
</picture>
<!-- /figure -->

[More about the chip](index.md){ .md-button }

## How the driver is built

The driver is a stack of layers with one job each, and only the ports at the bottom are yours: the bus, a clock, crypto
and, if you want them, reset and logging. Above them the T=1 link frames and recovers every exchange, the APDU layer
builds and parses commands, the secure channels protect them, a capability gate refuses what the chip cannot do before
it reaches the bus, and the device and facade layers give you slots, keys, identity and attestation. None of the layers
calls an SDK, so the tests run on your computer against a model of the SE05x.

<!-- figure: driver-layers -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/driver-layers.dark.svg">
  <img src="diagrams/driver-layers.svg"
    alt="Layer diagram: your application calls the Device library, which has no platform code.">
</picture>
<!-- /figure -->

[Read the architecture](architecture.md){ .md-button }

## Follow one call

Device identity: Provision creates a signing key pair inside the chip with no key bytes sent, and Sign sends a SHA-256
digest to the chip, which returns a DER signature checked by its response MAC. Open **Step through this figure** under
the drawing to follow it one message at a time; the participant each step involves lights up.

<!-- figure: sign-call -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/sign-call.dark.svg">
  <img src="diagrams/sign-call.svg"
    alt="Device identity: Provision creates a signing key pair inside the chip with no key bytes sent, and
    Sign sends a SHA-256 digest to the chip, which returns a DER signature checked by its response MAC.">
</picture>
<!-- /figure -->

## A reading path

Read these in order the first time; each one builds on the one before.

<div class="kb-steps" markdown>

1. **Pick what you want the chip to do.** [Choose your job](jobs.md) maps each job to its guide, with a diagram,
   compiled code and a bench step.
2. **Get it working.** [The first 15 minutes](first-15-minutes.md) goes from nothing to a chip that signs, in four
   steps.
3. **Know what it protects.** [Security model](security-model.md) says what the chip protects, what it does not and
   where the trust boundaries are.
4. **Run it.** [Quickstart](quickstart.md) builds the host example on your computer and shows what a working start looks
   like, before you wire anything.
5. **Wire the chip.** [Hardware](hardware.md) has the pins, the reference circuit and the parts, each tied to the
   datasheet.
6. **See the bytes.** [On the bus](bus.md) shows the frames the driver sends and the timing the chip needs.
7. **Understand the layers.** [Architecture](architecture.md) maps each layer to its files and explains the design
   choices.
8. **Know your part.** [Contract](contract.md) lists exactly what your port must do, and what the driver promises in
   return.
9. **Write your port.** [Porting](porting.md) walks through a port for your MCU and how to check it.
10. **Use the API.** [API guide](api-guide.md) shows the calls for each task, with code that compiles.
11. **Fix what goes wrong.** [Troubleshooting](troubleshooting.md) goes from symptom to cause, cheapest check first.
12. **Know the limits.** [Safety](safety.md) says what this driver can do to the physical world and what stays your job.

</div>

## How far it has been checked

<span class="kb-badge kb-badge--amber">H0</span>

Level H0: tested against a model of the SE05x written from its datasheet, not yet checked on a real chip. The [hardware
validation levels](https://kokeb-labs.github.io/principles/#hardware-validation-levels) explain what moves a driver to
the next level.

## Words this site uses

Type a word to filter the list. The [Kokeb Labs glossary](https://kokeb-labs.github.io/learn/glossary/) has the rest.

<div class="kb-filter" data-label="Filter the words" data-placeholder="a word, such as port" markdown>

Config
:   The settings the driver applies to the chip when it starts.

Host model
:   Code that behaves like the SE05x, written from the datasheet, so the tests run on a computer with no hardware.

I2C
:   A two-wire bus shared by several chips, each with its own address. The MCU starts every transfer.

Port
:   Your class that moves bytes for the driver on your MCU. It is the only part of a driver-se05x build that calls your
    SDK.

Port contract
:   The functions your port must have. The compiler checks them, so a missing or wrong one is a build error, not a fault
    on the bench.

Register
:   A numbered location inside the chip that holds a setting or a result. The driver reads and writes them for you.

Release candidate
:   A version tagged before its release. It becomes the release once it has been checked on real hardware.

Result
:   What every driver call returns: the value, or an error code that says what went wrong. The driver never throws.

</div>

## Where it fits

driver-se05x is one of the Kokeb Labs chip drivers. [How the system fits
together](https://kokeb-labs.github.io/learn/system/) shows where drivers sit between your firmware, kb-core and the MCU
ports.
