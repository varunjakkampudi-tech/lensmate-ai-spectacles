#ifndef LM_TEST_MEDIA_NEGOTIATION_H
#define LM_TEST_MEDIA_NEGOTIATION_H

/* Media codec negotiation host tests (test_media_negotiation.c):
 * transcription of the shared vectors in
 * media/negotiation-vectors.json against lm_media_negotiation.
 * Pure logic only; no capture, codec, radio, or hardware is
 * exercised or claimed. Returns the number of failed checks. */
int lm_test_media_negotiation(void);

#endif /* LM_TEST_MEDIA_NEGOTIATION_H */
