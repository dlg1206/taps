///
/// NODES
///

// Threat Actor
CREATE CONSTRAINT IF NOT EXISTS FOR (actor:Actor) REQUIRE actor.name IS UNIQUE;

// CVE
CREATE CONSTRAINT IF NOT EXISTS FOR (cve:CVE) REQUIRE cve.id IS UNIQUE;

// CWE
CREATE CONSTRAINT IF NOT EXISTS FOR (cwe:CWE) REQUIRE cwe.id IS UNIQUE;

// todo - other nodes

///
/// RELATIONSHIPS
///

// actor <> actor (alias)
MERGE (actor)-[:ALSO_KNOWN_AS]->(actor)

// actor <> CVE
MERGE (actor)-[:EXPLOITS]->(cve)
MERGE (cve)-[:EXPLOITED_BY]->(actor)

// CVE <> CWE
MERGE (cve)-[:ASSOCIATED_WITH]->(cwe)
MERGE (cwe)-[:ASSOCIATED_WITH]->(cve)