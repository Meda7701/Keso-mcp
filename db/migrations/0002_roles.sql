BEGIN;

-- Rôle applicatif utilisé par Keso à l'exécution.
-- NOLOGIN : aucune connexion directe ; le rôle de connexion de DATABASE_URL
-- doit en être membre (exemple : GRANT keso_app TO keso;).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'keso_app') THEN
        CREATE ROLE keso_app NOLOGIN;
    END IF;
END
$$;

-- audit_log est append-only : INSERT et SELECT uniquement.
-- Aucun UPDATE, DELETE ou TRUNCATE n'est accordé, par défaut ni explicitement.
REVOKE ALL ON audit_log FROM keso_app;
GRANT SELECT, INSERT ON audit_log TO keso_app;

-- api_tokens : lecture, création et révocation (colonne revoked_at).
-- Pas de DELETE : un jeton est révoqué, jamais supprimé.
REVOKE ALL ON api_tokens FROM keso_app;
GRANT SELECT, INSERT, UPDATE ON api_tokens TO keso_app;

-- config : lecture et écriture des valeurs (secrets uniquement sous forme
-- d'enveloppe chiffrée AES-256-GCM).
REVOKE ALL ON config FROM keso_app;
GRANT SELECT, INSERT, UPDATE ON config TO keso_app;

-- Séquences des colonnes identity (nécessaire pour INSERT).
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO keso_app;

-- Aucun droit sur le schéma public lui-même au-delà des objets ci-dessus :
-- le rôle ne peut ni créer de table, ni modifier le schéma.
REVOKE CREATE ON SCHEMA public FROM keso_app;

COMMIT;
