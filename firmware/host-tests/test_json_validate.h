#ifndef LM_TEST_JSON_VALIDATE_H
#define LM_TEST_JSON_VALIDATE_H

/* Per-type JSON field-validation host tests (test_json_validate.c),
 * including deterministic mutation fuzzing of the validator.
 * Returns the number of failed checks. */
int lm_test_json_validate(void);

#endif /* LM_TEST_JSON_VALIDATE_H */
