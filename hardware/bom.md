# Bench prototype bill of materials

Status: **parts list accepted; purchase deferred until the software prototype gate passes — nothing purchased**

Checked: 17 December 2026, evening IST. Prices and stock can change. Shipping is not included unless a
row says so; several stores show shipping only at checkout, so the delivered total and delivery
destination must be rechecked before payment. See
[`../docs/prototype-before-hardware.md`](../docs/prototype-before-hardware.md).

Budget frame: balanced Version 1 within ₹40,000. This bench order should stay far below that ceiling.
Buy spares for the cheap audio/control parts and a second camera board because one damaged board
would stop the whole prototype.

## Core electronics

| Qty | Part | Supplier | Checked price | Stock when checked | Notes |
|---:|---|---|---:|---|---|
| 2 | [Seeed Studio XIAO ESP32S3 Sense](https://store.newindiainnovations.com/product?slug=seeed-studio-xiao-esp32s3-sense) | New India Innovations | ₹1,743.50 ex-GST each (₹2,057.33 incl. 18% GST) | In stock; ships in 24–48 hours | ESP32-S3R8, 8MB PSRAM, 8MB flash, camera expansion, digital mic, microSD slot, USB-C, battery charging. Listing names OV3660. Package contents were not listed, so confirm antenna/heatsinks before payment. Robocraze was sold out at ₹1,490 incl. GST; Iotcart and Robosap were out of stock/backorder; ThinkRobotics was pre-order only. |
| 2 | [INMP441 I2S microphone module](https://robodo.in/products/inmp441-mems-high-precision-omnidirectional-microphone-module-i2s) | Robodo | ₹160 incl. GST each | In stock | External mic so the mute switch can physically cut mic power. The Sense board's onboard PDM mic must stay unused in firmware. SD tri-states outside its slot; datasheet asks for a 100 kΩ pulldown on SD (resistor row under bench wiring). |
| 2 | [MAX98357A I2S amplifier module](https://www.hubtronics.in/max98357a-stereo-amplifier-module) | Hubtronics | ₹134 incl. GST each | 504 shown in search result; page check blocked by bot challenge | Mono Class-D amp. Power from battery rail for volume; do not tie either speaker terminal to ground. |
| 2 | [8Ω 1W oval speaker, 24×15mm](https://probots.co.in/8-ohm-1w-2415-mm-oval-mini-audio-speaker.html) | Probots | ₹59 incl. GST each | Listed in stock | Larger driver preferred for speech intelligibility. A 15×10mm version was ₹49. |
| 2 | [1000mAh 3.7V Li-Po battery, 503040](https://ashidhomestore.com/products/1000mah-3-7v-li-po-battery-lithium-polymer-battery-503040) | Ashid Home Store | ₹300 ex-GST each (₹354 incl. 18% GST) | In stock | 5×30×40mm, built-in protection. Connector series/pitch was not verified; confirm before ordering mating leads. XIAO charge current is only about 100mA, so full charge will be slow. |

## Bench wiring and controls

| Qty | Part | Supplier | Checked price | Notes |
|---:|---|---|---:|---|
| 1 | [400 tie-point solderless breadboard](https://ashidhomestore.com/products/400-tie-points-solderless-breadboard) | Ashid Home Store | ₹46 ex-GST | Bench only; not part of wearable frame. |
| 1 | [Dupont jumper combo, 20cm](https://ashidhomestore.com/products/20-cm-40-pin-dupont-cable-male-male-male-female-female-female-cable-combo) | Ashid Home Store | ₹190 ex-GST | M/M, M/F and F/F sets. |
| 1 pack | [Tactile push buttons, 6×6×7mm, pack of 50](https://ashidhomestore.com/products/6x6x7mm-4-pin-micro-switch-push-button-pack-of-50) | Ashid Home Store | ₹85 ex-GST | Capture/ask button plus spares. |
| 5 | [Mini SPDT slide switch](https://probots.co.in/mini-spdt-slide-switch-3-pin-pcb-mount.html) | Probots | ₹9 incl. GST each | Mic-power mute and spares. Do not use this small switch as the main battery switch without checking current rating and contact quality. |
| 1 | [USB-A to USB-C data cable, 1m](https://probots.co.in/usb-a-to-usb-c-1-meter-type-c-cable-black.html) | Probots | ₹119 incl. GST | Flashing and charging. Skip if a known data cable is already available. |
| 2m | [3mm heat-shrink tubing](https://probots.co.in/3-mm-heat-shrink-tube.html) | Probots | ₹20/m incl. GST | Insulate battery and speaker joints. |
| 1 set | [Small aluminium heatsink set](https://probots.co.in/heat-sink-set-aluminum-for-raspberry-1.html) | Probots | ₹59 incl. GST | Bench thermal experiments only; final frame needs measured heat design. |
| 1 pack | [100 kΩ resistor, 1/4W, pack of 10](https://quartzcomponents.com/products/100k-ohm-1-4-watt-resistor-with-1-tolerance-pack-of-10?variant=35648668598425) | Quartz Components | ₹9 per pack as listed (GST inclusion not stated in listing) | Listed in stock when checked 18 Dec 2026 via search listing; not checkout-verified | INMP441 SD pulldown to GND, one per mic module (2 needed, pack gives spares). Datasheet requirement because SD tri-states outside its I2S slot (`docs/audio-pipeline.md`). Fit at the mic end of the SD line. If the delivered breakout already pulls SD down (check with a multimeter), do not fit a second one in parallel without recalculating. Price is a listed-price estimate, not a checked delivered price; adding this supplier also adds its shipping, so prefer adding resistors to an existing supplier's order if one stocks them. |

## Deliberately not buying yet

- **microSD card:** defer. Saved media belongs in encrypted phone storage. An unencrypted card in the
  glasses would weaken the privacy design. Add a card later only for a measured video-buffer need,
  with encryption and retention rules first.
- **Custom frame / 3D printing:** after the bench interaction works and component sizes are measured.
- **Bone-conduction transducer:** test the small speaker first for intelligibility, leakage and comfort.
- **Tools:** soldering iron, multimeter, cutters/strippers and tweezers are not included because it is
  not yet recorded which tools are already available.

## Draft subtotal

Using two XIAO boards at the New India Innovations listed price and the quantities above:

- Core electronics: ₹5,528.66 including GST where stated
- Bench wiring and controls: ₹650.78 including Ashid GST at 18% and the ₹9 resistor pack at its
  listed price (₹641.78 + ₹9; if that ₹9 turns out to be ex-GST, add ₹1.62 at 18%)
- **Draft parts subtotal: ₹6,179.44 before shipping** (₹6,181.06 if the resistor pack price is ex-GST)

Recomputed 18 Dec 2026 after adding the INMP441 SD pulldown resistors; all other rows unchanged from
the 17 Dec check. This is not a delivered total. Battery connector type, XIAO package contents,
resistor-pack GST/shipping, and shipping from each store still need final confirmation before payment.

## Proposed bench pin plan

Avoid D8–D10 initially because they share the microSD SPI bus.

| XIAO pin | GPIO | Use |
|---|---:|---|
| D0 | GPIO1 | I2S BCLK shared by INMP441 and MAX98357A |
| D1 | GPIO2 | I2S WS/LRC shared by INMP441 and MAX98357A |
| D3 | GPIO4 | INMP441 SD data in, with 100 kΩ pulldown to GND at the mic end |
| D4 | GPIO5 | MAX98357A DIN data out |
| D5 | GPIO6 | Capture/ask button to GND, internal pull-up |
| D6 | GPIO43 | Mic-mute sense |
| D7 | GPIO44 | Spare |
| D2 | GPIO3 | Spare; strapping pin, avoid during early bring-up |
| D8–D10 | GPIO7–GPIO9 | Reserved for microSD SPI if later approved |

Mute design: the slide switch physically interrupts INMP441 VDD. Firmware also reads the mute sense
pin and refuses to start a question while muted. The onboard Sense PDM microphone is never
initialised; the wearable revision must remove or electrically disable any always-powered microphone.

## Bench pass condition

One deliberate press captures one photo with no capture light, records only the deliberate question,
sends both to the phone, and plays the answer through the glasses speaker. Mute must produce no usable
microphone audio. Disconnecting private audio must never leak speech through the phone speaker.
“Remember this” must survive phone-app restart and support recall and deletion.
