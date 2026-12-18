#ifndef LM_TEST_PAIRING_FLOW_H
#define LM_TEST_PAIRING_FLOW_H

/* Pairing-flow coordinator host tests (test_pairing_flow.c): gesture
 * -> window -> spoken code -> dual confirmation -> protocol confirm,
 * with fake ops. No radio, speaker, recorded assets, or hardware are
 * exercised or claimed. Returns the number of failed checks. */
int lm_test_pairing_flow(void);

#endif /* LM_TEST_PAIRING_FLOW_H */
