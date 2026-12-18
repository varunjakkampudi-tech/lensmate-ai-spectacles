#ifndef LM_TEST_AUDIO_CODEC_PAIRING_H
#define LM_TEST_AUDIO_CODEC_PAIRING_H

/* Opus-boundary / pairing-gesture / digit-asset host tests
 * (test_audio_codec_pairing.c). Returns the number of failed checks.
 * Registered in the main host suite (Makefile/CMakeLists/test_main.c).
 * Fake Opus vtable and fake SHA-256 only: no codec component, no
 * recorded assets, and no hardware are exercised or claimed. */
int lm_test_audio_codec_pairing(void);

#endif /* LM_TEST_AUDIO_CODEC_PAIRING_H */
