BEGIN;

-- La suppression reste limitée par l'API aux jetons déjà révoqués.
GRANT DELETE ON api_tokens TO keso_app;

COMMIT;
