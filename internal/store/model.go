package store

// The derived entities remain queryable by observation ID while their raw
// source lives in the observations table.
const modelMigration = `
CREATE TABLE run_sequence (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    last_id INTEGER NOT NULL
);
INSERT INTO run_sequence SELECT 1, coalesce(max(id), 0) FROM runs;
CREATE INDEX run_observations_by_observation ON run_observations(observation_id);

CREATE VIEW event_documents AS
    SELECT id AS observation_id,
           CASE WHEN json_valid(CAST(payload AS TEXT)) THEN CAST(payload AS TEXT) ELSE '{}' END AS document
    FROM observations;
CREATE VIEW assets AS
    SELECT observation_id, document->>'$.ip' AS ip, document->>'$.host' AS host
    FROM event_documents
    WHERE (json_type(document, '$.ip') = 'text' AND document->>'$.ip' <> '')
       OR (json_type(document, '$.host') = 'text' AND document->>'$.host' <> '');
CREATE VIEW services AS
    SELECT assets.*, document->>'$.port' AS port, document->>'$.protocol' AS protocol
    FROM assets JOIN event_documents USING (observation_id)
    WHERE json_type(document, '$.port') IN ('text', 'integer')
      AND document->>'$.port' <> '';
CREATE VIEW certificates AS
    SELECT observation_id, document->'$.ssl.certificate' AS metadata
    FROM event_documents
    WHERE json_type(document, '$.ssl.certificate') = 'object';
CREATE VIEW domains AS
    SELECT observation_id, names.value AS name
    FROM certificates, json_each(metadata, '$.domain') AS names
    WHERE json_type(metadata, '$.domain') = 'array' AND names.type = 'text';
CREATE VIEW findings AS
    SELECT observation_id, document->>'$.event_type' AS event_type,
           document->>'$.event_source' AS event_source, document->'$.leak' AS metadata
    FROM event_documents
    WHERE document->>'$.event_type' IN ('leak', 'finding');
PRAGMA user_version = 2;`
