#ifndef LM_TEST_PROVISIONING_H
#define LM_TEST_PROVISIONING_H

/* Identity provisioning + digit-prompt host tests
 * (test_provisioning.c). Returns the number of failed checks.
 *
 * Registered in Makefile/CMakeLists/test_main.c. Standalone:
 *   cc -std=c11 -Wall -Wextra -Werror -DLM_TEST_PROVISIONING_MAIN \
 *      -I../components/lm_core/include test_provisioning.c \
 *      ../components/lm_core/src/ (all .c files) \
 *      -o /tmp/lm_provisioning_tests && /tmp/lm_provisioning_tests
 * (run from firmware/host-tests/)
 */
int lm_test_provisioning(void);

#endif /* LM_TEST_PROVISIONING_H */
