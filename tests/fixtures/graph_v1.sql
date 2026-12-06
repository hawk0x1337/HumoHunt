CREATE TABLE configuration(tenant TEXT NOT NULL, limits TEXT NOT NULL);
CREATE TABLE totals(nodes INTEGER NOT NULL, edges INTEGER NOT NULL);
INSERT INTO totals VALUES (0, 0);
CREATE TABLE node(
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, reference TEXT, fingerprint TEXT,
    asset TEXT, boot TEXT, metadata TEXT, joins TEXT, degree INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE edge(
    source TEXT NOT NULL REFERENCES node(id), target TEXT NOT NULL REFERENCES node(id),
    relation TEXT NOT NULL, evidence TEXT NOT NULL REFERENCES node(id),
    stamp TEXT NOT NULL, stage INTEGER NOT NULL, inference TEXT NOT NULL,
    PRIMARY KEY(source,target,relation,evidence,stage)
);
CREATE INDEX forward_edge ON edge(source,stamp,target,relation,evidence,stage);
CREATE INDEX reverse_edge ON edge(target,stamp,source,relation,evidence,stage);
CREATE INDEX evidence_edge ON edge(evidence,relation);
CREATE TRIGGER add_node AFTER INSERT ON node BEGIN
    UPDATE totals SET nodes=nodes+1;
END;
CREATE TRIGGER remove_node AFTER DELETE ON node BEGIN
    UPDATE totals SET nodes=nodes-1;
END;
CREATE TRIGGER add_edge AFTER INSERT ON edge BEGIN
    UPDATE totals SET edges=edges+1;
    UPDATE node SET degree=degree+1 WHERE id IN(NEW.source,NEW.target);
END;
CREATE TRIGGER remove_edge AFTER DELETE ON edge BEGIN
    UPDATE totals SET edges=edges-1;
    UPDATE node SET degree=degree-1 WHERE id IN(OLD.source,OLD.target);
END;
