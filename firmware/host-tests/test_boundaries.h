#ifndef LM_TEST_BOUNDARIES_H
#define LM_TEST_BOUNDARIES_H

/* Camera/audio/pairing boundary host tests (test_boundaries.c).
 * Returns the number of failed checks.
 *
 * Registered in the main host suite (Makefile/CMakeLists/test_main.c).
 * It also builds standalone:
 *   cc -std=c11 -Wall -Wextra -Werror -DLM_TEST_BOUNDARIES_MAIN \
 *      -I../components/lm_core/include test_boundaries.c \
 *      ../components/lm_core/src/lm_capture_pipeline.c \
 *      ../components/lm_core/src/lm_audio_task.c \
 *      ../components/lm_core/src/lm_pairing.c \
 *      ../components/lm_core/src/audio_frame.c \
 *      ../components/lm_core/src/button.c \
 *      ../components/lm_core/src/lm_chunk.c \
 *      ../components/lm_core/src/mic.c \
 *      ../components/lm_core/src/mute.c \
 *      ../components/lm_core/src/speaker.c \
 *      ../components/lm_core/src/audio_bus.c \
 *      -o /tmp/lm_boundary_tests && /tmp/lm_boundary_tests
 */
int lm_test_boundaries(void);

#endif /* LM_TEST_BOUNDARIES_H */
