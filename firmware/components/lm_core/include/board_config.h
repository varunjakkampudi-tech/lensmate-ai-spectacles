#ifndef LM_BOARD_CONFIG_H
#define LM_BOARD_CONFIG_H

/*
 * Board configuration: Seeed Studio XIAO ESP32S3 Sense bench prototype.
 *
 * Pin assignments D0-D10 come from hardware/bom.md "Proposed bench pin plan"
 * and are the agreed plan. Camera / onboard-mic / LED pin numbers below are
 * from memory of the XIAO ESP32S3 Sense design and common esp32-camera
 * examples. They are NOT verified against the Seeed schematic in this repo.
 *
 * TODO(bench): verify every LM_CAM_* / LM_ONBOARD_* pin against the official
 * Seeed XIAO ESP32S3 Sense schematic and the actual delivered board revision
 * (OV2640 vs OV3660 camera variant) BEFORE first flash with camera enabled.
 * Wrong camera pins can at best fail init and at worst fight another output.
 */

/* ---- Product invariants (compile-time, host-tested) -------------------- */

/* No capture light is fitted or driven. Ever. There is no state, output, or
 * config option for one. The XIAO board has an onboard user LED (believed
 * GPIO21, TODO(bench) verify); firmware must never configure or drive it,
 * because a lit LED during capture would be a capture light in effect. */
#define LM_CAPTURE_LIGHT_PRESENT 0
#define LM_ONBOARD_LED_GPIO 21 /* TODO(bench): verify; never drive this pin */

/* The Sense expansion board has an onboard PDM microphone that is always
 * powered when the expansion board is attached. It must NEVER be
 * initialised: the only microphone is the external INMP441 whose VDD the
 * physical mute switch interrupts. The wearable revision must remove or
 * electrically disable any always-powered microphone (see hardware/bom.md).
 * Believed PDM pins: clock GPIO42, data GPIO41. TODO(bench): verify. */
#define LM_ONBOARD_PDM_MIC_ENABLED 0
#define LM_ONBOARD_PDM_MIC_CLK_GPIO 42 /* TODO(bench): verify; never use */
#define LM_ONBOARD_PDM_MIC_DATA_GPIO 41 /* TODO(bench): verify; never use */

/* No unencrypted media persistence on the glasses. Saved media belongs in
 * encrypted phone storage. The microSD slot stays unused in Version 1. */
#define LM_LOCAL_MEDIA_STORAGE_ENABLED 0

_Static_assert(LM_CAPTURE_LIGHT_PRESENT == 0, "capture light is forbidden");
_Static_assert(LM_ONBOARD_PDM_MIC_ENABLED == 0, "onboard PDM mic must stay unused");
_Static_assert(LM_LOCAL_MEDIA_STORAGE_ENABLED == 0, "no local media storage in v1");

/* ---- Bench pin plan (hardware/bom.md) ---------------------------------- */

#define LM_PIN_I2S_BCLK 1   /* D0 / GPIO1: shared INMP441 + MAX98357A BCLK */
#define LM_PIN_I2S_WS 2     /* D1 / GPIO2: shared INMP441 + MAX98357A WS/LRC */
#define LM_PIN_MIC_SD 4     /* D3 / GPIO4: INMP441 SD (data into ESP32-S3) */
#define LM_PIN_SPK_DIN 5    /* D4 / GPIO5: MAX98357A DIN (data out of ESP32-S3) */
#define LM_PIN_BUTTON 6     /* D5 / GPIO6: capture/ask button to GND, pull-up */
#define LM_PIN_MUTE_SENSE 43 /* D6 / GPIO43: mic-mute switch sense */
#define LM_PIN_SPARE_D7 44  /* D7 / GPIO44: spare, unassigned */
/* D2 / GPIO3 is a strapping pin: avoid during early bring-up. Not assigned. */
#define LM_PIN_STRAPPING_D2 3
/* D8-D10 / GPIO7-GPIO9 reserved for microSD SPI if later approved. Unused. */
#define LM_PIN_SD_RESERVED_0 7
#define LM_PIN_SD_RESERVED_1 8
#define LM_PIN_SD_RESERVED_2 9

/* Mute sense polarity depends on how the slide switch is wired.
 * TODO(bench): confirm with a multimeter before trusting this. Until then
 * the safe assumption is only that firmware refuses recording whenever the
 * sense input reads "muted"; the physical VDD cut is the real guarantee. */
#define LM_MUTE_SENSE_ACTIVE_LEVEL 1 /* TODO(bench): verify wiring polarity */

/* Button is wired to GND with the internal pull-up, so pressed == low. */
#define LM_BUTTON_PRESSED_LEVEL 0

/* ---- Camera pins: MUST VERIFY against Seeed schematic ------------------ */
/* TODO(bench): all of the following are unverified from-memory values for
 * the XIAO ESP32S3 Sense camera expansion board. Do not flash camera code
 * on real hardware until checked pin-by-pin against the schematic for the
 * delivered board revision. -1 means "not connected / handled by board". */
#define LM_CAM_PIN_XCLK 10  /* TODO(bench): verify */
#define LM_CAM_PIN_SIOD 40  /* TODO(bench): verify (SCCB SDA) */
#define LM_CAM_PIN_SIOC 39  /* TODO(bench): verify (SCCB SCL) */
#define LM_CAM_PIN_VSYNC 38 /* TODO(bench): verify */
#define LM_CAM_PIN_HREF 47  /* TODO(bench): verify */
#define LM_CAM_PIN_PCLK 13  /* TODO(bench): verify */
#define LM_CAM_PIN_D7 48    /* TODO(bench): verify (Y9) */
#define LM_CAM_PIN_D6 11    /* TODO(bench): verify (Y8) */
#define LM_CAM_PIN_D5 12    /* TODO(bench): verify (Y7) */
#define LM_CAM_PIN_D4 14    /* TODO(bench): verify (Y6) */
#define LM_CAM_PIN_D3 16    /* TODO(bench): verify (Y5) */
#define LM_CAM_PIN_D2 18    /* TODO(bench): verify (Y4) */
#define LM_CAM_PIN_D1 17    /* TODO(bench): verify (Y3) */
#define LM_CAM_PIN_D0 15    /* TODO(bench): verify (Y2) */
#define LM_CAM_PIN_PWDN (-1)  /* TODO(bench): verify board handling */
#define LM_CAM_PIN_RESET (-1) /* TODO(bench): verify board handling */
#define LM_CAM_XCLK_FREQ_HZ 20000000 /* TODO(bench): verify sensor requirement */

/* ---- Audio defaults ----------------------------------------------------- */
/* One I2S port, full duplex: INMP441 (RX) and MAX98357A (TX) share BCLK/WS.
 * Two separate I2S peripherals must NOT both drive the shared BCLK/WS pins.
 * 16 kHz mono 16-bit suits speech; TODO(bench): measure intelligibility,
 * answer-audio sample rate from the phone, and resampling need. */
#define LM_AUDIO_SAMPLE_RATE_HZ 16000
#define LM_AUDIO_BITS_PER_SAMPLE 16
#define LM_AUDIO_CHANNELS 1

/* INMP441 L/R pin selects the I2S slot. Bench plan assumes L/R tied to GND
 * (left slot). TODO(bench): verify wiring; wrong slot = silence. */
#define LM_MIC_SLOT_IS_LEFT 1 /* TODO(bench): verify L/R wiring */

/* MAX98357A SD_MODE pin is not in the pin plan, so the amp cannot be shut
 * down by firmware as wired. TODO(bench): check pop noise, idle current and
 * whether a shutdown GPIO must be allocated from the D7 spare. */

#endif /* LM_BOARD_CONFIG_H */
