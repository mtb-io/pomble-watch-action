/** Clear CLI / Action exit codes for Pomble Watch. */
export const EXIT = Object.freeze({
  MATCH: 0,
  DRIFT: 1,
  ERROR: 2,
  POLICY: 3,
});

export const STATUS = Object.freeze({
  MATCH: 'match',
  DRIFT: 'drift',
  POLICY_FAILURE: 'policy_failure',
  UNSUPPORTED: 'unsupported',
  ERROR: 'error',
});
