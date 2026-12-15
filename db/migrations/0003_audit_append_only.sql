BEGIN;

-- Défense en profondeur : audit_log est append-only au niveau de la base
-- elle-même, au-delà des REVOKE du rôle keso_app (0002_roles.sql). Tant que
-- ces triggers sont actifs, tout UPDATE, DELETE ou TRUNCATE direct est rejeté ;
-- le propriétaire de la table et les superutilisateurs restent des acteurs
-- d'administration de confiance (ils peuvent ALTER TABLE ... DISABLE TRIGGER
-- ou DROP TRIGGER).

-- Une entrée ne peut être référencée comme précédente qu'une seule fois :
-- deux événements concurrents ne peuvent pas partager le même prev_hash.
-- (Dans PostgreSQL, les NULL ne comptent pas dans une contrainte UNIQUE :
-- les entrées de genèse, prev_hash NULL, ne sont pas concernées.)
ALTER TABLE audit_log
    ADD CONSTRAINT audit_log_prev_hash_unique UNIQUE (prev_hash);

-- Une seule genèse autorisée : index unique partiel sur la ligne dont
-- prev_hash IS NULL.
CREATE UNIQUE INDEX audit_log_single_genesis_idx
    ON audit_log (id)
    WHERE prev_hash IS NULL;

-- Triggers append-only : UPDATE, DELETE et TRUNCATE lèvent une exception
-- tant que les triggers sont actifs.
CREATE FUNCTION audit_log_append_only_guard() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % on audit_log is forbidden', TG_OP
        USING ERRCODE = 'raise_exception';
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_no_update_or_delete
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH STATEMENT
    EXECUTE FUNCTION audit_log_append_only_guard();

CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT
    EXECUTE FUNCTION audit_log_append_only_guard();

COMMIT;
