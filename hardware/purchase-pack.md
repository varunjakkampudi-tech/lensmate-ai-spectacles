# Bench hardware purchase pack

Status: **nothing purchased, nothing ordered, no payment authorised by this document.**
This pack turns [`bom.md`](bom.md) into an order-ready checklist. Every price below is
copied from `bom.md` (checked 17–18 December 2026 IST) and is **stale until rechecked
live at checkout** — stock, GST treatment, and shipping change. Do not pay from this
document's numbers; pay only from the filled delivered-total table in §3 after the
owner approves that exact total.

Rules that bound this purchase: deliberate capture only, no capture light, physical
microphone mute (power cut), private audio fail-closed (never the phone speaker),
no secrets or personal data in the repo. Delivery destination for every shipping
quote: **Bhimavaram, Andhra Pradesh 534204**.

Budget frame from `bom.md`: balanced Version 1 within ₹40,000; this bench order
should stay far below that. Draft parts subtotal in `bom.md`: **₹6,179.44 before
shipping** (₹6,181.06 if the resistor pack price is ex-GST). That is not a
delivered total.

## Live recheck — 18 December 2026 (no purchase made)

- **XIAO ESP32S3 Sense (item 1) is the blocker.** Robocraze: **sold out** at
  ₹1,490 incl. GST, OV3660. Probots: ₹3,259, **out of stock**, and lists OV2640
  (sensor conflict — do not accept as substitute without re-verifying camera
  support/pins). New India Innovations listing **unverified** in this recheck.
- In stock at recheck: INMP441 ₹160, MAX98357A ₹134, speaker ₹59,
  battery ₹354 incl. GST each; accessories as listed.
- Parts total at recheck prices: **₹4,992.10 incl. GST**; delivered estimate
  **₹5,091.10** plus still-unverified Robodo/Hubtronics/Ashid shipping and the
  100 kΩ resistors. This is an estimate, not an approved delivered total.
- Battery JST connector pitch and polarity remain **unverified** — confirm
  before payment (§4); reversed polarity can destroy the board.
- **Decision (Muse, delegated): do not buy a partial kit.** Join Robocraze
  restock waitlist/notification and search alternate Indian suppliers for
  XIAO ESP32S3 Sense OV3660/OV5640 in stock; buy everything in one approved
  delivered total only when the board is confirmed in stock with sensor
  variant and package contents. Buying accessories first risks stranded parts
  if the board variant changes.

## 1. Exact order list (from bom.md — recheck live before payment)

### Core electronics

| # | Qty | Item | Supplier | Link | Checked price in bom.md |
|---:|---:|---|---|---|---|
| 1 | 2 | Seeed Studio XIAO ESP32S3 Sense | New India Innovations | https://store.newindiainnovations.com/product?slug=seeed-studio-xiao-esp32s3-sense | ₹1,743.50 ex-GST each (₹2,057.33 incl. 18% GST) |
| 2 | 2 | INMP441 I2S microphone module | Robodo | https://robodo.in/products/inmp441-mems-high-precision-omnidirectional-microphone-module-i2s | ₹160 incl. GST each |
| 3 | 2 | MAX98357A I2S amplifier module | Hubtronics | https://www.hubtronics.in/max98357a-stereo-amplifier-module | ₹134 incl. GST each |
| 4 | 2 | 8Ω 1W oval speaker, 24×15mm | Probots | https://probots.co.in/8-ohm-1w-2415-mm-oval-mini-audio-speaker.html | ₹59 incl. GST each |
| 5 | 2 | 1000mAh 3.7V Li-Po battery, 503040 | Ashid Home Store | https://ashidhomestore.com/products/1000mah-3-7v-li-po-battery-lithium-polymer-battery-503040 | ₹300 ex-GST each (₹354 incl. 18% GST) |

### Bench wiring and controls

| # | Qty | Item | Supplier | Link | Checked price in bom.md |
|---:|---:|---|---|---|---|
| 6 | 1 | 400 tie-point solderless breadboard | Ashid Home Store | https://ashidhomestore.com/products/400-tie-points-solderless-breadboard | ₹46 ex-GST |
| 7 | 1 | Dupont jumper combo, 20cm (M/M, M/F, F/F) | Ashid Home Store | https://ashidhomestore.com/products/20-cm-40-pin-dupont-cable-male-male-male-female-female-female-cable-combo | ₹190 ex-GST |
| 8 | 1 pack | Tactile push buttons, 6×6×7mm, pack of 50 | Ashid Home Store | https://ashidhomestore.com/products/6x6x7mm-4-pin-micro-switch-push-button-pack-of-50 | ₹85 ex-GST |
| 9 | 5 | Mini SPDT slide switch | Probots | https://probots.co.in/mini-spdt-slide-switch-3-pin-pcb-mount.html | ₹9 incl. GST each |
| 10 | 1 | USB-A to USB-C data cable, 1m | Probots | https://probots.co.in/usb-a-to-usb-c-1-meter-type-c-cable-black.html | ₹119 incl. GST |
| 11 | 2m | 3mm heat-shrink tubing | Probots | https://probots.co.in/3-mm-heat-shrink-tube.html | ₹20/m incl. GST |
| 12 | 1 set | Small aluminium heatsink set | Probots | https://probots.co.in/heat-sink-set-aluminum-for-raspberry-1.html | ₹59 incl. GST |
| 13 | 1 pack | 100 kΩ resistor, 1/4W, pack of 10 | Quartz Components | https://quartzcomponents.com/products/100k-ohm-1-4-watt-resistor-with-1-tolerance-pack-of-10?variant=35648668598425 | ₹9 per pack as listed (GST inclusion not stated) |

Notes carried from `bom.md`, still open:

- Item 1 listing names **OV3660**; package contents were not listed — confirm
  antenna/heatsinks before payment (§4). Spares: two boards because one damaged
  board would stop the prototype. Robocraze was sold out at ₹1,490 incl. GST when
  checked; recheck all suppliers live, a cheaper in-stock board changes the total.
- Item 2 is the external mic so mute can cut mic power; the Sense onboard PDM mic
  must stay unused in firmware. SD needs a 100 kΩ pulldown (item 13) unless the
  delivered breakout already has one — measure, do not parallel blindly.
- Item 3 page check was blocked by a bot challenge when checked; stock/price need
  a live human recheck. Never tie either speaker terminal to ground.
- Item 5 connector series/pitch was **not verified**; confirm before ordering any
  mating leads (§4). XIAO charge current is only about 100mA — slow full charge.
- Item 9 is the mic-power mute switch and spares; do not use it as the main
  battery switch without checking current rating and contact quality.
- Item 10: skip if a known-good USB-C **data** cable is already owned (record in §5).
- Item 13 adds a sixth supplier and its shipping for a ₹9 pack; prefer adding
  100 kΩ resistors to an existing supplier's order if one stocks them, and record
  the substitution in §3 instead of paying separate shipping.
- Deliberately not buying yet (from `bom.md`): microSD card, custom frame/3D
  printing, bone-conduction transducer. Do not add them to this order.

Supplier order groups (one shipment each, to keep shipping honest):
New India Innovations (1) · Robodo (2) · Hubtronics (3) · Probots (4, 9, 10, 11, 12) ·
Ashid Home Store (5, 6, 7, 8) · Quartz Components (13, avoid if possible).

## 2. How to fill the delivered total

For each supplier, go to checkout with delivery PIN **534204**, screenshot or note
the final payable amount, and fill §3 from that screen — not from listing pages.
Unit prices below marked "arithmetic" are `bom.md` ex-GST × 1.18; confirm the
checkout GST line instead of trusting the arithmetic. Any row whose live price,
stock, or variant differs from `bom.md` stops the order until §4 is re-run and the
new total is approved.

## 3. Delivered-total check table (fill at checkout, before payment)

| # | Item | Qty | Unit incl. GST (₹) — recheck live | Line total (₹) | Shipping to 534204 (₹) | Notes / checkout evidence |
|---:|---|---:|---:|---:|---:|---|
| 1 | XIAO ESP32S3 Sense | 2 | 2,057.33 (bom.md) → ____ | ____ | per order below | Sensor variant + contents confirmed? |
| 2 | INMP441 module | 2 | 160 (bom.md) → ____ | ____ | per order below | |
| 3 | MAX98357A module | 2 | 134 (bom.md) → ____ | ____ | per order below | Live stock confirmed? |
| 4 | 8Ω 1W speaker 24×15mm | 2 | 59 (bom.md) → ____ | ____ | Probots order | |
| 5 | 1000mAh Li-Po 503040 | 2 | 354 (bom.md) → ____ | ____ | Ashid order | Connector/polarity confirmed? |
| 6 | Breadboard 400 tie-point | 1 | 54.28 (arithmetic) → ____ | ____ | Ashid order | |
| 7 | Dupont jumper combo 20cm | 1 | 224.20 (arithmetic) → ____ | ____ | Ashid order | |
| 8 | Tactile buttons pack of 50 | 1 | 100.30 (arithmetic) → ____ | ____ | Ashid order | |
| 9 | Mini SPDT slide switch | 5 | 9 (bom.md) → ____ | ____ | Probots order | |
| 10 | USB-A to USB-C data cable 1m | 1 | 119 (bom.md) → ____ | ____ | Probots order | Skip if owned (§5) |
| 11 | Heat-shrink 3mm | 2m | 20/m (bom.md) → ____ | ____ | Probots order | |
| 12 | Aluminium heatsink set | 1 | 59 (bom.md) → ____ | ____ | Probots order | |
| 13 | 100 kΩ resistor pack of 10 | 1 | 9 listed, GST unknown → ____ | ____ | ____ | Prefer existing supplier |

| Supplier order | Items subtotal incl. GST (₹) | Shipping to Bhimavaram 534204 (₹) | COD / payment fee (₹) | Order total (₹) | Delivery estimate | GST invoice? |
|---|---:|---:|---:|---:|---|---|
| New India Innovations | ____ | ____ | ____ | ____ | ____ | ____ |
| Robodo | ____ | ____ | ____ | ____ | ____ | ____ |
| Hubtronics | ____ | ____ | ____ | ____ | ____ | ____ |
| Probots | ____ | ____ | ____ | ____ | ____ | ____ |
| Ashid Home Store | ____ | ____ | ____ | ____ | ____ | ____ |
| Quartz Components (if used) | ____ | ____ | ____ | ____ | ____ | ____ |
| **Delivered grand total** | | | | **____** | | |

Payment gate: the filled grand total, per-supplier totals, and any variant or
substitution change go to the owner for explicit approval. **No payment, no COD
confirmation, and no "order now, adjust later" before that approval.** If any
supplier cannot deliver to 534204, substitutes a variant, or adds undisclosed
charges at payment, stop and re-fill the table.

## 4. Pre-payment verification checklist

Do not pay until every box is checked with evidence (listing screenshot, seller
reply, or checkout screen). "Probably" is a fail.

- [ ] **Camera sensor variant (item 1):** listing/seller confirms the exact sensor
      fitted (listing named OV3660; other XIAO Sense listings ship OV2640). Record
      which one will arrive — firmware/camera settings depend on it. Reject silent
      substitution.
- [ ] **XIAO package contents (item 1):** antenna included? Heatsinks included?
      Camera expansion board included and pre-fitted or separate? USB-C cable
      included or not? Record contents; missing antenna changes BLE range results.
- [ ] **Board revision:** ESP32-S3R8, 8MB PSRAM, 8MB flash as listed; Sense
      version, not the plain XIAO ESP32S3 without camera/mic expansion.
- [ ] **Battery connector (item 5):** connector series and pitch (e.g. JST-PH
      2.0mm vs JST-XH 2.54mm vs bare leads), lead length, and whether it mates with
      the XIAO battery pads/connector without force. Order mating leads only after
      this is known.
- [ ] **Battery polarity:** red = +, black = − on the delivered pack, verified
      against the XIAO battery input marking **before first connection**. Reversed
      JST polarity is common across vendors; never trust wire colour alone — plan
      a multimeter check on arrival (§6 step 0).
- [ ] **Battery spec:** 503040 size (5×30×40mm), 1000mAh, 3.7V nominal, built-in
      protection circuit confirmed by seller. No swollen/used cells.
- [ ] **INMP441 breakout (item 2):** pinout labelled (VDD/GND/SCK/WS/SD/L-R),
      L/R tie state known or settable to GND (left slot), existing SD pulldown
      present or not (decides item 13 fitting).
- [ ] **MAX98357A breakout (item 3):** SD_MODE and GAIN pin wiring/defaults known
      (common default (L+R)/2 at 9dB with pins open — confirm for this module),
      speaker terminals clearly marked, no terminal grounded by design.
- [ ] **Speaker (item 4):** 8Ω, 1W, 24×15mm oval as listed; lead wires or solder
      pads; quantity 2.
- [ ] **Mute switch (item 9):** SPDT, contact rating adequate for mic VDD current
      (small signal only — it is not the battery switch), quantity 5.
- [ ] **Resistors (item 13):** 100 kΩ, 1/4W, pack of 10; GST inclusion and
      shipping confirmed, or sourced from an existing supplier instead.
- [ ] **Every supplier:** live stock for full quantity, GST-inclusive checkout
      total, shipping charge and delivery time to 534204, return/replacement
      policy for dead-on-arrival boards and damaged Li-Po packs, GST invoice
      availability. Record in §3.
- [ ] **No additions:** no microSD, frame, transducer, or "while we're here"
      extras added without updating `bom.md` and re-approval.

## 5. Tools checklist

`bom.md` excluded tools because ownership was not recorded. Fill the Owned?
column before ordering; buy only what is missing, as a separate approved list —
tool prices are not in `bom.md` and must not be invented here.

| Tool | Needed for | Owned? (yes/no) | If buying: supplier/link/price recheck |
|---|---|---|---|
| Multimeter (continuity, DC voltage, resistance) | Mute continuity first, battery polarity/voltage, SD pulldown check, short checks | ____ | ____ |
| Soldering iron + solder + flux | Mic/amp/speaker/switch joints, battery leads | ____ | ____ |
| Wire cutters + strippers | Leads, heat-shrink prep | ____ | ____ |
| Tweezers | Small modules, resistor fitting | ____ | ____ |
| Helping hands / PCB holder | Soldering small breakouts | ____ | ____ |
| Heat gun or lighter | Heat-shrink tubing | ____ | ____ |
| Small screwdriver set | Module/frame screws | ____ | ____ |
| USB-C data cable (known good) | Flashing/charging; decides BOM item 10 | ____ | ____ |
| Computer with ESP-IDF + phone | Firmware build/flash, companion app | ____ | ____ |
| Calipers + kitchen scale | Component size/mass for frame design | ____ | ____ |
| IR thermometer or thermocouple | Heat checks in §6 | ____ | ____ |
| ESD-safe surface / wrist strap | Handling boards and mic module | ____ | ____ |
| Li-Po safe charging area / fireproof pouch | Battery charging and storage | ____ | ____ |
| Bench power supply with current limit (optional) | First power-up without battery risk | ____ | ____ |

## 6. Physical acceptance protocol (bench, in this order)

Record for every run: date, commit, firmware version, board identity (which of the
two XIAO boards), phone model/OS, battery state, result, failures. Keep captures,
recordings, and credentials out of source control (`docs/acceptance.md`). Bench
pass condition from `bom.md`: one deliberate press captures one photo with no
capture light, records only the deliberate question, sends both to the phone, and
plays the answer through the glasses speaker; mute produces no usable mic audio;
disconnecting private audio never leaks through the phone speaker; "remember
this" survives app restart with recall and delete.

**Step 0 — Unbox and inspect (no power).** Photograph package contents against §4
confirmations (sensor marking, antenna, heatsinks). Inspect Li-Po packs: no
swelling, puncture, or damaged leads. Multimeter: battery voltage and polarity on
each pack; continuity/short check on speaker and switch; measure INMP441 SD
pulldown presence. Any §7 stop condition ends the session here.

**Step 1 — Mute continuity first (before any mic power).** Wire the SPDT switch in
series with INMP441 VDD only. Multimeter continuity: switch ON = VDD path closed,
switch OFF (mute) = open circuit, repeatedly, including wiggle test. Confirm the
mute sense pin (GPIO43 per `bom.md` pin plan) changes state with the switch.
Firmware must also refuse a question while muted, but hardware power-cut is the
requirement — software-only mute is a fail. Confirm no capture light is fitted
anywhere and the onboard Sense PDM mic is never initialised.

**Step 2 — Button.** Capture/ask button to GND with internal pull-up (GPIO6):
each deliberate press registers exactly once (debounce), long/short press
behaviour matches firmware spec, no capture on power-up, reset, or button bounce.

**Step 3 — Camera.** One press = one photo, only on press. Record dimensions,
focus, low-light readability, sign-reading distance. No capture light, no
background/ambient capture, camera idle before and after. Uncertain view (glare/
blur) must ask for a clearer view, not guess.

**Step 4 — Microphone.** Deliberate question recording only: starts on the
deliberate action, stops at end/cancel, nothing before or after. Muted: record
attempt produces no usable audio (silence/noise floor only) and the ask is refused
before capture. Check unmute priming (INMP441 startup zeros), level/clipping at
temple distance, and that the external INMP441 — not the onboard mic — is the
source (cover/disconnect test).

**Step 5 — Speaker.** Answer playback through MAX98357A + 8Ω speaker at low gain
first: intelligibility at ear position, leakage at conversational distance, pop
on start/stop, neither terminal grounded. Raise gain only with measured level;
record the gain cap that is safe and private.

**Step 6 — BLE.** Advertisement is service-UUID only (no name/identity leak),
scan/connect/disconnect/reconnect timing, MTU and transfer throughput for photo +
question + answer, behaviour at pocket distance and through a wall. Disconnect
ends capture and speech immediately.

**Step 7 — Pairing.** First pairing shows the numeric comparison code; wrong code
or rejection pairs nothing; button alone and phone alone each cannot complete
pairing; replayed/unpaired sender rejected. Reconnect re-authenticates; forget
deletes pairing material and requires pairing again (plus iOS Settings bond
removal). Persistent peripheral ID: relaunch reconnects to the same glasses;
different glasses are never silently substituted.

**Step 8 — Ask.** Full loop: press, ask "What does that sign say?", one photo +
question to phone, per-send consent required (off = nothing sent, consent resets
after), answer heard privately through the glasses speaker and shown as text.
Record press-to-first-audio latency with timestamps. Muted ask refused before
capture. No consent, no cloud — verify with broker unreachable too.

**Step 9 — Remember.** No memory entry before explicit "remember this". Save,
restart phone app, recall, delete, restart, verify absence. Export warns first.
Stored media is encrypted on the phone; nothing unencrypted on the glasses.

**Step 10 — Disconnect / private-audio failure.** Disconnect before playback and
mid-sentence; route loss; incoming call interruption; phone locked; app
backgrounded/killed. In every case speech stops or stays text — **any sound from
the phone speaker is an automatic fail** of the whole run.

**Step 11 — Battery.** Charge time from empty (expect slow at ~100mA), mixed
ask/capture runtime, standby drain, low-battery behaviour, shutdown without
corrupting state, charge-while-in-use heat. Record measured numbers only; no
battery-life claim without this data.

**Step 12 — Heat.** Surface temperature at board, amp, and battery during
continuous ask cycles and charging; throttling or shutdown behaviour; heatsink
effect. Anything uncomfortable against skin, or rising without stabilising, is a
fail for wearable use even if the bench works.

**Step 13 — Fit (bench-to-wearable gate).** Component sizes/mass measured with
calipers/scale, temple weight split estimate, mute switch and button reachability
by touch, speaker/mic position vs ear/mouth. No frame purchase/printing until
bench interaction passes and these measurements exist.

A step passes only with recorded evidence. Simulator, phone-camera, and
bench-module results are development evidence; they do not pass the physical
spectacles checks in `docs/acceptance.md`.

## 7. Stop conditions (stop immediately, do not "test through")

- **Battery:** swelling, puncture, smell, hissing, heat while idle/charging,
  voltage far outside 3.0–4.2V, reversed polarity discovered after connection,
  or damaged leads. Isolate the pack in a fireproof container; do not charge it.
- **Electrical:** short circuit, hot component, smoke, burning smell, repeated
  brown-out/reset on power-up, speaker terminal found grounded, mute switch
  passing current in the OFF position.
- **Privacy invariants:** capture without a deliberate press, any capture light
  behaviour, usable mic audio while muted, answer audio from the phone speaker
  in any disconnect/route-loss case, pairing completing without owner code
  confirmation, memory saved without explicit request, media stored unencrypted.
  Each is a design fail, not a tuning issue — stop, record, fix in software/
  hardware design before retesting.
- **Purchase:** delivered total above the approved amount, variant substitution
  (sensor, battery connector, module revision), undisclosed charges, supplier
  unable to deliver to 534204 or replace dead-on-arrival parts. Stop before
  payment; re-fill §3 and re-approve.
- **Comfort/safety in wear tests:** pain, pressure injury risk, heat against
  skin, or sound level that hurts. Stop the wear test; bench results do not
  override this.

## 8. After delivery

- [ ] Contents checked against §4 evidence; discrepancies raised with supplier
      within the return window before soldering anything.
- [ ] §3 final totals and invoices filed privately (not in this repo if they
      contain personal address/payment details).
- [ ] `bom.md` updated only with verified facts (delivered variant, connector
      type, contents) — measured results go to acceptance records, not the BOM.
- [ ] Acceptance run (§6) scheduled with the second XIAO board kept as the
      untouched spare until the first board passes steps 0–5.
